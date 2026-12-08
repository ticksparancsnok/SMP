#!/usr/bin/python3
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The domain controller's provisioning queue (offline domain join, roadmap Phase 9).

Started by entrypoint.sh (`dc-jobs.py serve`) once per container start, in the background
next to Samba. The SMP server and this process talk through the shared volume `dcjobs-tmpfs`
(in memory; mounted at /dc-jobs in both containers), like the gateway's peers.json:

    /dc-jobs/requests/<id>.json   written by the SERVER: atomically (a temporary file whose
                                  name starts with "." in the same directory, then rename);
                                  dot files are ignored here. <id> = 32 lower-case hex digits.
        {"machine_name": "WIN-10-TESTPC", "ou_dn": "OU=Room 101,OU=Main,OU=Computers,OU=SMP,DC=ad,DC=x",
         "reuse": false, "expect_sid": null, "owner": "<the device's id in SMP, a lower-case UUID>"}
                                  expect_sid: the SID of the account the server gave this PC
                                  before, when it is the account under this name.
                                  owner: which PC (SMP device) is asking. An account this process
                                  makes is tagged with it (adminDescription "smp-device:<owner>"),
                                  and a reused one is tagged again.
    /dc-jobs/results/<id>.json    written by THIS process (mode 600, owner uid 10001, rename
                                  from a temporary dot file); read and deleted by the server.
        {"ok": true, "machine_name": "...", "dn": "CN=...", "sid": "S-1-5-21-...",
         "savefile_b64": "<base64 of the exact offline-join file>", "warning": null or "<one line>"}
        {"ok": false, "error": "<one line>", "code": "name_taken" (only then)}

An existing account is reset (reuse) and handed out ONLY to the PC that proves it is its own:
expect_sid equals the account's SID, or owner equals the account's tag (the PC this process made
it for: a retry after the server missed the answer). Anything else under that name (another PC's
account, a retired PC's leftover, one made by hand, one made before the tags existed and whose
SID the server does not know) is refused with code "name_taken" and its password left alone.
Once `net` has reset a password, the result is always delivered (the PC's old trust is gone): what
fails after that (the tag, reading the account back) only adds a warning. The move of a reused
account to the requested OU comes before the reset and a failure there is a warning too: the
account stays where it is (the directory sync moves it later).

Every request is validated strictly, then `net offlinejoin provision` runs as smp-sync (the
password comes from /dc-share/sync-password through the PASSWD environment variable, never
argv), so the account is made with smp-sync's rights: it controls OU=SMP only. The request
file is always deleted after processing (a result is written for every request whose file
name is safe to use). The temporary savefile (it holds the machine password) lives in a
mode-700 directory on tmpfs and is deleted right after it is read. Results the server never
collected are deleted after 15 minutes. Nothing secret is ever logged: one line per request.

Usage:
    dc-jobs.py serve <domain> <netbios>   forever (set up the directories, then poll every 2 s)
    dc-jobs.py selftest                   offline checks of the validation (no Samba needed)
"""

import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata

JOBS_DIR = os.environ.get("SMP_DC_JOBS_DIR", "/dc-jobs")
SHARE_DIR = os.environ.get("SMP_DC_SHARE_DIR", "/dc-share")
SAM_LDB = "/var/lib/samba/private/sam.ldb"
SMB_CONF = "/etc/samba/smb.conf"
SERVER_UID = 10001           # the SMP server's user (server/Dockerfile)
SYNC_USER = "smp-sync"
POLL_SECONDS = 2
RESULT_MAX_AGE = 15 * 60     # seconds a result may wait for the server
NET_TIMEOUT = 120
MAX_REQUEST_BYTES = 4096
MAX_RDN_VALUE = 64           # AD's limit for an OU name
MAX_DEPTH = 8                # OUs below OU=Computers,OU=SMP

ID_RE = re.compile(r"^[a-f0-9]{32}$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")   # a bad id still gets a result when its file name is this plain
ATTR_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,15}$")
SID_RE = re.compile(r"^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$")
OWNER_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TAG_ATTR = "adminDescription"   # not shown in ADUC's General tab; the directory sync writes only description
TAG_PREFIX = "smp-device:"


def log(msg):
    print("smp-dc: jobs: " + msg, flush=True)


# ---- validation ---------------------------------------------------------------------


def valid_machine_name(name):
    """A NetBIOS computer name: 1-15 of A-Z a-z 0-9 -, not all digits, no leading or trailing -."""
    return (
        isinstance(name, str)
        and re.fullmatch(r"[A-Za-z0-9-]{1,15}", name) is not None
        and not name.isdigit()
        and not name.startswith("-")
        and not name.endswith("-")
    )


def parse_dn(text):
    """Parse a distinguished name into [(attribute lower-case, value), ...], leaf first.

    Strict on purpose: single-valued RDNs only, escapes only as RFC 4514 has them (a
    backslash plus one of ' "#+,;<=>\\' or two hex digits), values must decode as UTF-8, no
    control characters, no empty values, no leading or trailing space. Raises ValueError.
    """
    if not isinstance(text, str) or not text or len(text) > 1024:
        raise ValueError("empty or too long")
    rdns = []
    cur: list[str] = []
    i = 0
    n = len(text)
    while i <= n:
        if i == n or text[i] == ",":
            rdns.append("".join(cur))
            cur = []
            i += 1
            continue
        if text[i] == "\\":
            if i + 1 >= n:
                raise ValueError("dangling backslash")
            cur.append(text[i : i + 2])
            i += 2
            continue
        cur.append(text[i])
        i += 1
    out = []
    for rdn in rdns:
        # the first unescaped '=' splits type and value
        j = 0
        eq = -1
        while j < len(rdn):
            if rdn[j] == "\\":
                j += 2
                continue
            if rdn[j] == "=":
                eq = j
                break
            j += 1
        if eq < 1:
            raise ValueError("RDN without type=value")
        attr = rdn[:eq]
        if not ATTR_RE.match(attr):
            raise ValueError("bad attribute type")
        out.append((attr.lower(), _unescape_value(rdn[eq + 1 :])))
    return out


def _unescape_value(raw):
    if raw == "" or raw[0] in " #":
        raise ValueError("empty value, hex-string value or unescaped leading space")
    buf = bytearray()
    i = 0
    n = len(raw)
    literal_space_last = False
    while i < n:
        c = raw[i]
        literal_space_last = c == " "
        if c == "\\":
            nxt = raw[i + 1 : i + 2]
            if nxt and nxt in ' "#+,;<=>\\':
                buf += nxt.encode("ascii")
                i += 2
            elif re.fullmatch(r"[0-9A-Fa-f]{2}", raw[i + 1 : i + 3]):
                buf.append(int(raw[i + 1 : i + 3], 16))
                i += 3
            else:
                raise ValueError("bad escape")
            continue
        if c in '"+;<>=':
            raise ValueError("unescaped special character")
        buf += c.encode("utf-8", "strict")
        i += 1
    if literal_space_last:
        raise ValueError("unescaped trailing space")
    value = bytes(buf).decode("utf-8", "strict")
    if not value or value != value.strip(" ") or len(value) > MAX_RDN_VALUE:
        raise ValueError("bad value")
    for ch in value:
        if unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in ("Zl", "Zp"):
            raise ValueError("control character")
    return value


def escape_value(value):
    out = []
    last = len(value) - 1
    for k, ch in enumerate(value):
        if ch in ',+"\\<>;=' or (k == 0 and ch in " #") or (k == last and ch == " "):
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def format_dn(rdns):
    return ",".join(a.upper() + "=" + escape_value(v) for a, v in rdns)


def computers_ou(ou_dn, base_dn):
    """Validate a request's ou_dn: it must be OU=Computers,OU=SMP,<base_dn> or an OU tree
    below it (every extra RDN an OU, at most MAX_DEPTH of them; compared RDN by RDN, case
    insensitive). Returns the canonical DN text, else raises ValueError."""
    fixed = [("ou", "Computers"), ("ou", "SMP")] + parse_dn(base_dn)
    got = parse_dn(ou_dn)
    if len(got) < len(fixed) or len(got) > len(fixed) + MAX_DEPTH:
        raise ValueError("not below OU=Computers,OU=SMP")
    tail = got[len(got) - len(fixed) :]
    for (ga, gv), (wa, wv) in zip(tail, fixed, strict=False):
        if ga != wa or gv.casefold() != wv.casefold():
            raise ValueError("not below OU=Computers,OU=SMP")
    for attr, _value in got[: len(got) - len(fixed)]:
        if attr != "ou":
            raise ValueError("only OUs may lie between")
    return format_dn(got)


def parse_request(raw, base_dn):
    """-> (machine_name, canonical ou_dn, reuse, expect_sid or None, owner or None) or raises ValueError(one-line message)."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("the request is not valid JSON") from None
    if not isinstance(doc, dict):
        raise ValueError("the request is not a JSON object")
    name = doc.get("machine_name")
    if not valid_machine_name(name):
        raise ValueError("invalid machine_name (a NetBIOS name: 1-15 of A-Z, 0-9 and -, not all digits, no leading or trailing -)")
    ou = doc.get("ou_dn")
    if not isinstance(ou, str):
        raise ValueError("ou_dn is missing")
    try:
        ou_canon = computers_ou(ou, base_dn)
    except ValueError:
        raise ValueError("ou_dn is not OU=Computers,OU=SMP or an OU below it") from None
    reuse = doc.get("reuse", False)
    if not isinstance(reuse, bool):
        raise ValueError("reuse must be true or false")
    expect_sid = doc.get("expect_sid")
    if expect_sid is not None and not (isinstance(expect_sid, str) and SID_RE.match(expect_sid)):
        raise ValueError("expect_sid must be a domain SID (S-1-5-21-...) or null")
    owner = doc.get("owner")
    if owner is not None and not (isinstance(owner, str) and OWNER_RE.match(owner)):
        raise ValueError("owner must be a device id (a lower-case UUID) or null")
    return name, ou_canon, reuse, expect_sid, owner


def proven(account_sid, account_tag, expect_sid, owner):
    """May an existing account be reset for the requester? Only with proof that it is the requester's own: the SID the
    server recorded for it, or the tag this process put on it when it made the account for that same device."""
    if expect_sid is not None and account_sid == expect_sid:
        return True
    return bool(owner) and account_tag == TAG_PREFIX + owner


# ---- Samba --------------------------------------------------------------------------


def open_samdb():
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.samdb import SamDB

    lp = LoadParm()
    lp.load(SMB_CONF)
    return SamDB(url=SAM_LDB, session_info=system_session(lp), lp=lp)


def base_dn_of(samdb):
    return str(samdb.get_default_basedn())


def find_account(samdb, name):
    """-> [(dn text, [objectClass names lower-case])] of everything whose sAMAccountName is NAME$."""
    import ldb

    flt = "(sAMAccountName={})".format(ldb.binary_encode(name + "$"))
    res = samdb.search(base=samdb.get_default_basedn(), scope=ldb.SCOPE_SUBTREE, expression=flt, attrs=["objectClass"])
    return [(str(m.dn), [str(c).lower() for c in m["objectClass"]]) for m in res]


def ou_exists(samdb, ou_dn):
    import ldb

    try:
        res = samdb.search(base=ldb.Dn(samdb, ou_dn), scope=ldb.SCOPE_BASE, attrs=["objectClass"])
    except ldb.LdbError:
        return False
    return len(res) == 1 and "organizationalunit" in [str(c).lower() for c in res[0]["objectClass"]]


def account_info(samdb, name):
    """-> (dn, sid text) of the computer account NAME$."""
    import ldb
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack

    flt = "(&(objectClass=computer)(sAMAccountName={}))".format(ldb.binary_encode(name + "$"))
    res = samdb.search(base=samdb.get_default_basedn(), scope=ldb.SCOPE_SUBTREE, expression=flt, attrs=["objectSid"])
    if len(res) != 1:
        raise RuntimeError("the computer account was not found after provisioning")
    sid = str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0]))
    return str(res[0].dn), sid


def sid_and_tag(samdb, dn):
    """-> (sid text, tag or None) of the account at DN."""
    import ldb
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack

    res = samdb.search(base=ldb.Dn(samdb, dn), scope=ldb.SCOPE_BASE, attrs=["objectSid", TAG_ATTR])
    if len(res) != 1 or "objectSid" not in res[0]:
        raise RuntimeError("the computer account cannot be read")
    tag = str(res[0][TAG_ATTR][0]) if TAG_ATTR in res[0] else None
    return str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0])), tag


def set_tag(samdb, dn, owner):
    import ldb

    msg = ldb.Message()
    msg.dn = ldb.Dn(samdb, dn)
    msg[TAG_ATTR] = ldb.MessageElement(TAG_PREFIX + owner, ldb.FLAG_MOD_REPLACE, TAG_ATTR)
    samdb.modify(msg)


def move_to(samdb, dn, ou_canon):
    """Move the account at DN into OU_CANON (when it is elsewhere). -> the new DN."""
    from ldb import Dn

    if parse_dn(dn)[1:] == parse_dn(ou_canon):
        return dn
    new_dn = f"CN={escape_value(parse_dn(dn)[0][1])},{ou_canon}"
    samdb.rename(Dn(samdb, dn), Dn(samdb, new_dn))
    return new_dn


def failure(e):
    """One line about an exception (Samba's own text for an LdbError or a RuntimeError, else the type)."""
    if isinstance(e, RuntimeError):
        return str(e)[:200]
    args = e.args
    if type(e).__name__ == "LdbError" and len(args) == 2:
        return one_line(str(args[1]), 200)
    return type(e).__name__


def under_computers(dn_text, base_dn):
    """True when the (existing, Samba-formatted) DN lies below OU=Computers,OU=SMP."""
    try:
        got = parse_dn(dn_text)
    except ValueError:
        return False
    fixed = [("ou", "Computers"), ("ou", "SMP")] + parse_dn(base_dn)
    if len(got) <= len(fixed):
        return False
    tail = got[len(got) - len(fixed) :]
    return all(a == wa and v.casefold() == wv.casefold() for (a, v), (wa, wv) in zip(tail, fixed, strict=False))


def one_line(text, limit=200):
    line = ""
    for raw in text.splitlines():
        if raw.strip():
            line = raw.strip()
    line = "".join(ch if ch.isprintable() else " " for ch in line)
    return line[:limit] or "net offlinejoin failed"


def run_net(domain, netbios, name, ou_canon, reuse, password, savefile):
    realm = domain.upper()
    cmd = [
        "net", "offlinejoin", "provision",
        "domain=" + realm,
        "machine_name=" + name,
        "machine_account_ou=" + ou_canon,
        "dcname=dc." + domain,
        "savefile=" + savefile,
    ]
    if reuse:
        cmd.append("reuse")
    cmd += ["-U", f"{SYNC_USER}@{domain}"]
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "PASSWD": password}
    try:
        p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=NET_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        raise RuntimeError("provisioning timed out") from None
    out = p.stdout.decode("utf-8", "replace").replace(password, "***")
    if p.returncode != 0:
        raise RuntimeError("provisioning failed: " + one_line(out))


def provision(domain, netbios, name, ou_canon, reuse, work_root, expect_sid=None, owner=None):
    """Run one validated request. Returns the result dict; never raises.

    Reuse resets the machine password of an existing account and hands it to the requester, so it must only ever
    reach that PC's own account: an existing account is refused (code name_taken) unless `proven` (the SID the server
    recorded for this PC, or this process's tag for this same device). See the module's docstring."""
    try:
        samdb = open_samdb()
        base_dn = base_dn_of(samdb)
        if not ou_exists(samdb, ou_canon):
            return {"ok": False, "error": "the organizational unit does not exist"}
        warnings = []
        existing = find_account(samdb, name)
        if existing:
            dn, classes = existing[0]
            if len(existing) != 1 or "computer" not in classes or not under_computers(dn, base_dn):
                return {"ok": False, "error": f"an account named {name}$ already exists outside OU=Computers,OU=SMP"}
            account_sid, account_tag = sid_and_tag(samdb, dn)
            if not proven(account_sid, account_tag, expect_sid, owner):
                return {"ok": False, "code": "name_taken",
                        "error": f"the computer account {name} belongs to another computer; it is not reused"}
            if not reuse:
                return {"ok": False, "error": f"the computer account already exists ({name}); ask for reuse to join it again"}
            # Before the password is reset: once it is, the answer must go out whatever happens.
            try:
                move_to(samdb, dn, ou_canon)
            except Exception as e:  # noqa: BLE001 - the account stays where it is; the directory sync moves it later
                warnings.append(f"the account stays in {dn}: it could not be moved ({failure(e)})")
        elif reuse:
            reuse = False   # nothing to reuse: provision normally
        with open(os.path.join(SHARE_DIR, "sync-password"), encoding="utf-8") as f:
            password = f.read()
        if not password:
            return {"ok": False, "error": "the sync account's password file is empty"}
        workdir = tempfile.mkdtemp(prefix="odj-", dir=work_root)
        try:
            savefile = os.path.join(workdir, "odj.txt")
            run_net(domain, netbios, name, ou_canon, reuse, password, savefile)
            with open(savefile, "rb") as f:
                blob = f.read()
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        if not blob:
            return {"ok": False, "error": "provisioning produced no join data"}
        # The password is set now (a reused account's old one is gone): from here nothing may drop the blob.
        dn = sid = None
        try:
            dn, sid = account_info(samdb, name)
            if not SID_RE.match(sid):
                warnings.append("the computer account has no usable SID")
                sid = None
        except Exception as e:  # noqa: BLE001
            warnings.append(f"the account could not be read back ({failure(e)})")
        if owner is not None and dn is not None:
            try:
                if sid_and_tag(samdb, dn)[1] != TAG_PREFIX + owner:
                    set_tag(samdb, dn, owner)
            except Exception as e:  # noqa: BLE001
                warnings.append(f"the account could not be tagged for this computer ({failure(e)})")
        return {"ok": True, "machine_name": name, "dn": dn, "sid": sid,
                "savefile_b64": base64.b64encode(blob).decode("ascii"),
                "warning": "; ".join(warnings)[:300] or None}
    except RuntimeError as e:
        return {"ok": False, "error": str(e)[:300]}
    except Exception as e:  # noqa: BLE001 - one line for the server, details are not secret-free
        return {"ok": False, "error": "internal error: " + type(e).__name__}


# ---- the queue ----------------------------------------------------------------------


def open_dir(path):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def setup_dirs():
    """Create requests/ and results/ (owner: the server's user, mode 700) and make the
    volume's root traversable. Raises OSError when /dc-jobs is not usable."""
    os.chmod(JOBS_DIR, 0o711)
    for sub in ("requests", "results"):
        p = os.path.join(JOBS_DIR, sub)
        if os.path.islink(p):
            os.unlink(p)
        os.makedirs(p, mode=0o700, exist_ok=True)
        os.chown(p, SERVER_UID, SERVER_UID)
        os.chmod(p, 0o700)


def read_request(dfd, fname):
    """Read a request file safely (no symlinks, regular file, small). -> bytes or raises ValueError."""
    try:
        fd = os.open(fname, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        raise ValueError("the request file cannot be opened") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("the request is not a regular file")
        if st.st_size > MAX_REQUEST_BYTES:
            raise ValueError("the request is too large")
        data = os.read(fd, MAX_REQUEST_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_REQUEST_BYTES:
        raise ValueError("the request is too large")
    return data


def write_result(rfd, rid, result):
    tmp = f".{rid}.{os.urandom(4).hex()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=rfd)
    try:
        os.fchown(fd, SERVER_UID, SERVER_UID)
        os.fchmod(fd, 0o600)
        data = json.dumps(result).encode("utf-8")
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
    except BaseException:
        os.close(fd)
        os.unlink(tmp, dir_fd=rfd)
        raise
    os.close(fd)
    os.rename(tmp, rid + ".json", src_dir_fd=rfd, dst_dir_fd=rfd)


def clean_old(dfd, max_age):
    now = time.time()
    for fname in os.listdir(dfd):
        try:
            st = os.stat(fname, dir_fd=dfd, follow_symlinks=False)
            if now - st.st_mtime > max_age and not stat.S_ISDIR(st.st_mode):
                os.unlink(fname, dir_fd=dfd)
        except OSError:
            pass


def samba_ready():
    import socket

    try:
        with socket.create_connection(("127.0.0.1", 389), timeout=2):
            return True
    except OSError:
        return False


def work_root():
    for p in ("/dev/shm", "/run"):
        if os.path.isdir(p) and os.access(p, os.W_OK):
            d = os.path.join(p, "smp-dc-jobs")
            os.makedirs(d, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)
            return d
    raise OSError("no writable tmpfs for the join files")


def process_pending(domain, netbios, wroot):
    rq = os.path.join(JOBS_DIR, "requests")
    rs = os.path.join(JOBS_DIR, "results")
    qfd = open_dir(rq)
    rfd = open_dir(rs)
    try:
        names = sorted(f for f in os.listdir(qfd) if not f.startswith("."))
        if names and not samba_ready():
            return
        base_dn = None
        for fname in names:
            m = re.fullmatch(r"([A-Za-z0-9_-]{1,64})\.json", fname)
            rid = m.group(1) if m else None
            result = None
            machine = "-"
            try:
                if rid is None or not SAFE_NAME_RE.match(rid):
                    raise ValueError("invalid request file name")
                if not ID_RE.match(rid):
                    raise ValueError("invalid request id (32 lower-case hex digits)")
                raw = read_request(qfd, fname)
                if base_dn is None:
                    base_dn = base_dn_of(open_samdb())
                name, ou, reuse, expect_sid, owner = parse_request(raw, base_dn)
                machine = name
                result = provision(domain, netbios, name, ou, reuse, wroot, expect_sid, owner)
            except ValueError as e:
                result = {"ok": False, "error": str(e)}
            except Exception as e:  # noqa: BLE001
                result = {"ok": False, "error": "internal error: " + type(e).__name__}
            if rid is not None:
                try:
                    write_result(rfd, rid, result)
                except OSError as e:
                    log(f"{rid}: cannot write the result: {e.strerror or type(e).__name__}")
            try:
                os.unlink(fname, dir_fd=qfd)
            except OSError:
                pass
            if result["ok"]:
                log(f"{rid} {machine} ok" + (" (warning: {})".format(result["warning"]) if result.get("warning") else ""))
            else:
                log("{} {} error: {}".format(rid if rid is not None else "-", machine, result["error"]))
        clean_old(rfd, RESULT_MAX_AGE)
        clean_old(qfd, RESULT_MAX_AGE)
    finally:
        os.close(qfd)
        os.close(rfd)


def serve(domain, netbios):
    try:
        setup_dirs()
        wroot = work_root()
    except OSError as e:
        log(f"cannot set up {JOBS_DIR} ({e.strerror or e}): offline joins are not served")
        return 1
    # leftovers of a crashed run (they hold machine passwords)
    for d in os.listdir(wroot):
        shutil.rmtree(os.path.join(wroot, d), ignore_errors=True)
    log(f"serving {JOBS_DIR}/requests every {POLL_SECONDS} s")
    while True:
        try:
            process_pending(domain, netbios, wroot)
        except Exception as e:  # noqa: BLE001 - the loop must not die
            log("loop error: " + type(e).__name__)
        time.sleep(POLL_SECONDS)


# ---- self test ----------------------------------------------------------------------


def selftest():
    base = "DC=ad,DC=example,DC=hu"
    ok = [
        "OU=Computers,OU=SMP," + base,
        "OU=Room 101,OU=Main,OU=Computers,OU=SMP," + base,
        "ou=room 1,ou=computers,ou=smp,dc=AD,dc=Example,dc=hu",
        "OU=Room 1\\, annex,OU=Computers,OU=SMP," + base,
        "OU=Számítógép,OU=Computers,OU=SMP," + base,
    ]
    bad = [
        "", "OU=SMP," + base, "OU=Computers," + base, "OU=Computers,OU=SMP",
        "CN=Computers," + base, "OU=X,OU=Computers,OU=SMP,DC=evil,DC=hu",
        "OU=X,OU=Users,OU=SMP," + base, "OU=X,OU=Computers,OU=Other," + base,
        "CN=X,OU=Computers,OU=SMP," + base,                       # a leaf that is no OU
        "OU=X+OU=Y,OU=Computers,OU=SMP," + base,                  # multi-valued RDN
        "OU=X,OU=Computers,OU=SMP," + base + ",DC=com",           # extra root RDN
        "OU=X\\,OU=Computers,OU=SMP," + base,                     # escaped comma: one RDN "X,OU=Computers"
        "OU=Room\\2c OU=Computers,OU=SMP," + base,                # hex-escaped comma, no real Computers RDN
        "OU=\\4fU=Computers,OU=SMP," + base,                      # escaped letters inside a value
        "OU=X,OU=Computers\\,OU=SMP," + base,
        "OU=X,OU=Computers,OU=SMP\\," + base,
        "OU=X\\0a,OU=Computers,OU=SMP," + base,                   # control character
        "OU=X\\00,OU=Computers,OU=SMP," + base,
        "OU=X\\zz,OU=Computers,OU=SMP," + base,                   # bad escape
        "OU=X;OU=Computers,OU=SMP," + base,
        "OU=,OU=Computers,OU=SMP," + base,
        "OU= X,OU=Computers,OU=SMP," + base,
        "OU=#41,OU=Computers,OU=SMP," + base,
        "OU=X\\ff,OU=Computers,OU=SMP," + base,                   # not UTF-8
        "OU=X,OU=Computers,OU=SMP," + base + "\\",
        "OU={},OU=Computers,OU=SMP,{}".format("a" * 65, base),
        "OU=X,OU=Computers,OU=SMP,CN=Users," + base,
        "O=X,OU=Computers,OU=SMP," + base,
    ]
    fails = 0
    for d in ok:
        try:
            computers_ou(d, base)
        except ValueError as e:
            print("FAIL (should pass):", repr(d), e)
            fails += 1
    for d in bad:
        try:
            computers_ou(d, base)
            print("FAIL (should be refused):", repr(d))
            fails += 1
        except ValueError:
            pass
    # the canonical form round-trips and keeps an escaped comma escaped
    c = computers_ou("OU=Room 1\\2c annex,OU=Computers,OU=SMP," + base, base)
    if c != "OU=Room 1\\, annex,OU=Computers,OU=SMP," + base:
        print("FAIL canonical:", c)
        fails += 1
    names_ok = ["A", "WIN-10-TESTPC", "PC-01", "1A", "a1", "A" * 15]
    names_bad = ["", "123", "-A", "A-", "A" * 16, "A B", "A_B", "a.b", "A$", "á", "A\n", None, 5, "A;B"]
    for n in names_ok:
        if not valid_machine_name(n):
            print("FAIL name (should pass):", n)
            fails += 1
    for candidate in names_bad:
        if valid_machine_name(candidate):
            print("FAIL name (should be refused):", repr(candidate))
            fails += 1
    reqs_bad = [b"", b"nope", b"[]", b"{}", b'{"machine_name": "A"}',
                json.dumps({"machine_name": "A", "ou_dn": "OU=Computers,OU=SMP," + base, "reuse": "yes"}).encode(),
                json.dumps({"machine_name": "A", "ou_dn": "OU=Computers,OU=SMP," + base, "expect_sid": "S-1-5-32-544"}).encode(),
                json.dumps({"machine_name": "A", "ou_dn": "OU=Computers,OU=SMP," + base, "expect_sid": 5}).encode(),
                json.dumps({"machine_name": "A", "ou_dn": "OU=Computers,OU=SMP," + base, "owner": 5}).encode(),
                json.dumps({"machine_name": "A", "ou_dn": "OU=Computers,OU=SMP," + base, "owner": "x"}).encode(),
                json.dumps({"machine_name": "A", "ou_dn": "OU=Computers,OU=SMP," + base,
                            "owner": "0B9A0E6C-4D7B-4F3E-9C1A-2D3E4F5A6B7C"}).encode(),   # not lower-case
                b"\xff\xfe"]
    for r in reqs_bad:
        try:
            parse_request(r, base)
            print("FAIL request (should be refused):", r)
            fails += 1
        except ValueError:
            pass
    good = json.dumps({"machine_name": "WIN-10-TESTPC", "ou_dn": "OU=Room 101,OU=Main,OU=Computers,OU=SMP," + base, "reuse": False}).encode()
    if parse_request(good, base) != ("WIN-10-TESTPC", "OU=Room 101,OU=Main,OU=Computers,OU=SMP," + base, False, None, None):
        print("FAIL good request")
        fails += 1
    sid = "S-1-5-21-1-2-3-1104"
    good_sid = json.dumps({"machine_name": "PC-01", "ou_dn": "OU=Computers,OU=SMP," + base, "reuse": True,
                           "expect_sid": sid}).encode()
    if parse_request(good_sid, base)[2:] != (True, sid, None):
        print("FAIL good request with expect_sid")
        fails += 1
    dev, other = "0b9a0e6c-4d7b-4f3e-9c1a-2d3e4f5a6b7c", "1c9a0e6c-4d7b-4f3e-9c1a-2d3e4f5a6b7c"
    good_owner = json.dumps({"machine_name": "PC-01", "ou_dn": "OU=Computers,OU=SMP," + base, "reuse": True,
                             "expect_sid": None, "owner": dev}).encode()
    if parse_request(good_owner, base)[3:] != (None, dev):
        print("FAIL good request with owner")
        fails += 1
    # (account sid, account tag, expect_sid, owner) -> may it be reset for the requester?
    proofs = [
        ((sid, None, sid, None), True),                  # the SID the server recorded
        ((sid, TAG_PREFIX + other, sid, dev), True),     # ... also when the tag names another device (taken over)
        ((sid, TAG_PREFIX + dev, None, dev), True),      # made for this device (the server missed the answer)
        ((sid, TAG_PREFIX + dev, "S-1-5-21-1-2-3-9", dev), True),
        ((sid, None, None, None), False),                # no proof at all: a leftover or hand-made account
        ((sid, None, None, dev), False),                 # untagged (hand-made, or made before the tags)
        ((sid, TAG_PREFIX + other, None, dev), False),   # another device's (a retired PC's leftover)
        ((sid, TAG_PREFIX + dev, None, None), False),    # no owner given: the tag proves nothing
        ((sid, "smp-device:", None, ""), False),
        ((sid, None, "S-1-5-21-1-2-3-9", dev), False),   # another SID
    ]
    for args, want in proofs:
        if proven(*args) is not want:
            print("FAIL proof:", args, "should be", want)
            fails += 1
    print("selftest:", "ok" if not fails else f"{fails} FAILED")
    return 1 if fails else 0


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "serve":
        sys.exit(serve(sys.argv[2].lower(), sys.argv[3].upper()))
    if len(sys.argv) == 2 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    print(__doc__.split("Usage:")[1].strip(), file=sys.stderr)
    sys.exit(2)
