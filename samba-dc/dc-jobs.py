#!/usr/bin/python3
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The domain controller's provisioning queue (offline domain join).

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

External mode (`serve-external`, a separate container of the same image): the same queue and results, but the
accounts are made on the school's own Windows domain controller. The bind account (a UPN, member of Protected
Users: no NTLM, so Kerberos only) has delegated rights on ONE flat OU. `net` and the LDAPS connection both use
Kerberos, the TLS peer is checked against the CA file and name. Settings come from the environment:
SMP_AD_DOMAIN, SMP_DC_IP, SMP_EXT_DC_TLS_NAME, SMP_EXT_DC_CA_FILE (empty: the system's CAs),
SMP_EXT_DC_BIND_USER, SMP_EXT_DC_BIND_PASSWORD_FILE (read again for every job), SMP_EXT_DC_COMPUTERS_OU,
SMP_DC_JOBS_DIR. Requests must name that OU or one below it. krb5.conf, smb.conf, the credential cache and the
savefile live in /run/smp (tmpfs). <jobs>/ext-info.json = {"domain", "netbios", "computers_ou"} (the NetBIOS name
is read from CN=Partitions, never guessed) is written atomically once it is known and whenever it changes.

Usage:
    dc-jobs.py serve <domain> <netbios>   forever (set up the directories, then poll every 2 s)
    dc-jobs.py serve-external             the same against an external Windows DC (see above)
    dc-jobs.py selftest                   offline checks of the validation (no Samba needed)
"""

import base64
import ipaddress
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
from typing import Any

EXT: dict[str, str] = {}   # external mode: the settings of load_ext_config(), filled by serve_external(); empty = the Samba DC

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
EXT_RUN_DIR = "/run/smp"     # tmpfs of the external container
EXT_INFO_RETRY = 30          # seconds between tries to read the NetBIOS name
EXT_INFO_REFRESH = 600       # seconds between re-reads once it is known

ID_RE = re.compile(r"^[a-f0-9]{32}$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")   # a bad id still gets a result when its file name is this plain
ATTR_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,15}$")
SID_RE = re.compile(r"^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$")
OWNER_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TAG_ATTR = "adminDescription"   # not shown in ADUC's General tab; the directory sync writes only description
TAG_PREFIX = "smp-device:"
NETBIOS_RE = re.compile(r"^[A-Za-z0-9._ -]{1,15}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
USER_RE = re.compile(r"^[^\s%@/\\\x00-\x1f\x7f]{1,64}(@[A-Za-z0-9.-]{1,253})?$")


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


def computers_root(base_dn):
    """The RDNs (leaf first) every request's OU must equal or lie below: OU=Computers,OU=SMP,<base_dn>, in external
    mode the one configured OU (SMP_EXT_DC_COMPUTERS_OU)."""
    if EXT:
        return parse_dn(EXT["ou"])
    return [("ou", "Computers"), ("ou", "SMP")] + parse_dn(base_dn)


def root_text():
    return EXT["ou"] if EXT else "OU=Computers,OU=SMP"


def computers_ou(ou_dn, base_dn):
    """Validate a request's ou_dn: it must be OU=Computers,OU=SMP,<base_dn> or an OU tree
    below it (every extra RDN an OU, at most MAX_DEPTH of them; compared RDN by RDN, case
    insensitive). Returns the canonical DN text, else raises ValueError."""
    fixed = computers_root(base_dn)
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
        raise ValueError(f"ou_dn is not {root_text()} or an OU below it") from None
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
    if EXT:
        return open_remote_samdb()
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
    """True when the (existing, Samba-formatted) DN lies below OU=Computers,OU=SMP (external mode: the configured OU)."""
    try:
        got = parse_dn(dn_text)
    except ValueError:
        return False
    fixed = computers_root(base_dn)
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
        "dcname=" + (EXT["tls_name"] if EXT else "dc." + domain),
        "savefile=" + savefile,
    ]
    if reuse:
        cmd.append("reuse")
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "PASSWD": password}
    if EXT:   # the bind account is in Protected Users: no NTLM, Kerberos or nothing
        cmd += ["-s", EXT["smb_conf"], "-U", EXT["principal"], "--use-kerberos=required"]
        env.update(KRB5_CONFIG=EXT["krb5_conf"], KRB5CCNAME=EXT["ccache"])
    else:
        cmd += ["-U", f"{SYNC_USER}@{domain}"]
    try:
        p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=NET_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        raise RuntimeError("provisioning timed out") from None
    out = p.stdout.decode("utf-8", "replace").replace(password, "***")
    if p.returncode != 0:
        if EXT and bind_reason(out):
            raise RuntimeError(bind_reason(out))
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
                return {"ok": False, "error": f"an account named {name}$ already exists outside {root_text()}"}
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
        password = read_password()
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


def work_root(candidates=("/dev/shm", "/run")):
    for p in candidates:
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
        unreachable = False
        if names and EXT:
            unreachable = not ext_ready()   # answer the requests (the server shows the reason) instead of leaving them
        elif names and not samba_ready():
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
                    base_dn = ext_base_dn() if EXT else base_dn_of(open_samdb())
                name, ou, reuse, expect_sid, owner = parse_request(raw, base_dn)
                machine = name
                if unreachable:
                    raise ValueError(f"the domain controller cannot be reached ({EXT['ip']}:636)")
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


# ---- external DC (a school's own Windows domain controller) --------------------------


def read_password():
    """The password of the account `net` runs as: smp-sync's file (Samba mode, as it was) or the bind account's (external
    mode: read again for every job, so a rotation applies at once; a trailing newline is not part of it)."""
    if not EXT:
        with open(os.path.join(SHARE_DIR, "sync-password"), encoding="utf-8") as f:
            return f.read()
    try:
        with open(EXT["pw_file"], encoding="utf-8") as f:
            password = f.read().rstrip("\r\n")
    except (OSError, UnicodeDecodeError):
        raise RuntimeError("the bind account's password file cannot be read") from None
    if not password:
        raise RuntimeError("the bind account's password file is empty")
    return password


def load_ext_config(env, run=EXT_RUN_DIR):
    """The settings of external mode from the environment (see the module docstring). Raises ValueError (one line)."""
    def need(key, rx=None):
        v = env.get(key, "").strip()
        if not v:
            raise ValueError(f"{key} is not set")
        if rx is not None and not rx.match(v):
            raise ValueError(f"{key} is not valid")
        return v

    domain = need("SMP_AD_DOMAIN", HOST_RE).lower()
    realm = domain.upper()
    try:
        ip = str(ipaddress.ip_address(need("SMP_DC_IP")))
    except ValueError:
        raise ValueError("SMP_DC_IP is not an IP address") from None
    try:
        ou = format_dn(parse_dn(need("SMP_EXT_DC_COMPUTERS_OU")))
    except ValueError:
        raise ValueError("SMP_EXT_DC_COMPUTERS_OU is not a valid DN") from None
    ca = env.get("SMP_EXT_DC_CA_FILE", "").strip()
    if re.search(r"[\x00-\x1f\x7f]", ca):
        raise ValueError("SMP_EXT_DC_CA_FILE is not valid")
    user = need("SMP_EXT_DC_BIND_USER", USER_RE)
    # the realm is the domain's, whatever the UPN suffix says: Kerberos wants its case right (lsc.local -> LSC.LOCAL)
    return {
        "domain": domain, "realm": realm, "ip": ip, "ou": ou,
        "tls_name": need("SMP_EXT_DC_TLS_NAME", HOST_RE).lower(),
        "ca": ca or "/etc/ssl/certs/ca-certificates.crt",
        "principal": user.split("@")[0] + "@" + realm,
        "pw_file": need("SMP_EXT_DC_BIND_PASSWORD_FILE"),
        "run": run,
        "krb5_conf": os.path.join(run, "krb5.conf"), "smb_conf": os.path.join(run, "smb.conf"),
        "ccache": "FILE:" + os.path.join(run, "krb5cc"),
    }


def krb5_conf_text(cfg):
    return (
        "[libdefaults]\n"
        f"    default_realm = {cfg['realm']}\n"
        "    dns_lookup_kdc = false\n"
        "    dns_lookup_realm = false\n"
        "    rdns = false\n"
        "    udp_preference_limit = 1\n"   # AES tickets of a Protected Users member are large: TCP only
        f"    default_ccache_name = {cfg['ccache']}\n"
        "[realms]\n"
        f"    {cfg['realm']} = {{\n"
        f"        kdc = {cfg['ip']}\n"
        "    }\n"
        "[domain_realm]\n"
        f"    .{cfg['domain']} = {cfg['realm']}\n"
        f"    {cfg['domain']} = {cfg['realm']}\n"
    )


def smb_conf_text(cfg, netbios=None):
    """smb.conf for `net` and the LDAPS connection: only the TLS check, the realm and writable directories (the root is
    read-only)."""
    d = os.path.join(cfg["run"], "samba")
    lines = [
        "[global]",
        f"    realm = {cfg['realm']}",
        "    security = ads",
        "    name resolve order = host",
        "    tls verify peer = ca_and_name",
        f"    tls cafile = {cfg['ca']}",
    ]
    if netbios:
        lines.insert(1, f"    workgroup = {netbios}")
    lines += [f"    {k} = {d}/{v}" for k, v in (("lock directory", "lock"), ("state directory", "state"),
              ("cache directory", "cache"), ("private dir", "private"), ("pid directory", "pid"),
              ("ncalrpc dir", "ncalrpc"))]
    return "\n".join(lines) + "\n"


def write_ext_conf(cfg, netbios=None):
    """krb5.conf and smb.conf (they hold no secret) in the tmpfs; the Samba directories they name."""
    for sub in ("lock", "state", "cache", "private", "pid", "ncalrpc"):
        os.makedirs(os.path.join(cfg["run"], "samba", sub), mode=0o700, exist_ok=True)
    for path, text in ((cfg["krb5_conf"], krb5_conf_text(cfg)), (cfg["smb_conf"], smb_conf_text(cfg, netbios))):
        write_file_atomic(path, text.encode("utf-8"), 0o644)


def write_file_atomic(path, data, mode):
    """Write PATH through a temporary dot file in the same directory and a rename."""
    tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.{os.urandom(4).hex()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
    except BaseException:
        os.close(fd)
        os.unlink(tmp)
        raise
    os.close(fd)
    os.rename(tmp, path)


def ext_base_dn():
    """The domain's base DN: the DC= RDNs at the end of the configured OU (no connection needed)."""
    rdns = [r for r in parse_dn(EXT["ou"]) if r[0] == "dc"]
    return format_dn(rdns)


def ext_ready():
    import socket

    try:
        with socket.create_connection((EXT["ip"], 636), timeout=3):
            return True
    except OSError:
        return False


def bind_reason(text):
    """One line about why the bind account could not be used, from Samba's / Kerberos's own words; None when the text
    says nothing of the kind (an access denied on the OU is a different problem)."""
    t = text.lower()
    if "clock skew" in t or "skew too great" in t or "ap_err_skew" in t:
        return "clock skew: this host's time and the domain controller's differ too much for Kerberos"
    if any(k in t for k in ("preauth", "pre-authentication", "logon_failure", "wrong_password", "account_locked",
                            "account_disabled", "client_revoked", "client not found", "password_expired",
                            "password_must_change", "account_restriction", "logon_type_not_granted")):
        return "the bind account was refused: wrong password, locked, or not allowed"
    if any(k in t for k in ("certificate", "gnutls", "ssl")):
        return "the domain controller's TLS certificate was not accepted (check the CA file and the TLS name)"
    if any(k in t for k in ("connection refused", "unable to open tcp", "no route", "timed out", "unreachable",
                            "no_logon_servers", "failed to connect")):
        return "the domain controller cannot be reached"
    return None


def open_remote_samdb():
    """A SamDB on the external DC: LDAPS, Kerberos only, the TLS peer checked (smb.conf). Raises RuntimeError (one line)."""
    password = read_password()
    try:
        from samba.auth import system_session
        from samba.credentials import MUST_USE_KERBEROS, Credentials
        from samba.param import LoadParm
        from samba.samdb import SamDB

        lp = LoadParm()
        lp.load(EXT["smb_conf"])
        creds = Credentials()
        creds.guess(lp)
        creds.set_username(EXT["principal"].split("@")[0])
        creds.set_realm(EXT["realm"])
        creds.set_password(password)
        creds.set_kerberos_state(MUST_USE_KERBEROS)
        return SamDB(url="ldaps://" + EXT["tls_name"], session_info=system_session(lp), credentials=creds, lp=lp)
    except Exception as e:  # noqa: BLE001 - one safe line for the server
        text = failure(e)
        if type(e).__name__ == "LdbError" and e.args and e.args[0] == 49:   # LDB_ERR_INVALID_CREDENTIALS
            text += " NT_STATUS_LOGON_FAILURE"
        raise RuntimeError(bind_reason(text) or "the bind to the domain controller failed: " + text[:150]) from None


def pick_netbios(entries, domain):
    """[(dnsRoot, nETBIOSName), ...] of the partitions -> the NetBIOS name (upper case) of DOMAIN, or None. Never the
    first entry: a forest may hold child domains."""
    for root, nb in entries:
        if root.casefold() == domain.casefold() and NETBIOS_RE.match(nb):
            return nb.upper()
    return None


def read_netbios(samdb, domain):
    import ldb

    res = samdb.search(base=ldb.Dn(samdb, "CN=Partitions," + str(samdb.get_config_basedn())), scope=ldb.SCOPE_ONELEVEL,
                       expression="(&(objectClass=crossRef)(nETBIOSName=*))", attrs=["dnsRoot", "nETBIOSName"])
    return pick_netbios([(str(r), str(m["nETBIOSName"][0])) for m in res if "dnsRoot" in m for r in m["dnsRoot"]], domain)


def in_protected_users(account_sid, group_sids):
    """True when one of GROUP_SIDS (strings) is <domain SID of the account>-525 (Protected Users). By SID: the group's
    name is localized on non-English Windows."""
    want = account_sid.rsplit("-", 1)[0] + "-525"
    return any(g == want for g in group_sids)


def check_protected_users(samdb, state):
    """Log once per change when the bind account is not in Protected Users (or cannot be checked). Never raises."""
    try:
        import ldb
        from samba.dcerpc import security
        from samba.ndr import ndr_unpack

        flt = "(&(objectClass=user)(sAMAccountName={}))".format(ldb.binary_encode(EXT["principal"].split("@")[0]))
        res = samdb.search(base=samdb.get_default_basedn(), scope=ldb.SCOPE_SUBTREE, expression=flt, attrs=["objectSid"])
        if len(res) != 1 or "objectSid" not in res[0]:
            raise RuntimeError("the bind account was not found")
        sid = str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0]))
        tok = samdb.search(base=res[0].dn, scope=ldb.SCOPE_BASE, attrs=["tokenGroups"])   # nested groups too
        groups = [str(ndr_unpack(security.dom_sid, g)) for g in tok[0]["tokenGroups"]] if "tokenGroups" in tok[0] else []
        msg = None if in_protected_users(sid, groups) else \
            "the bind account is not in Protected Users (docs/domain-controller.md requires it)"
    except Exception as e:  # noqa: BLE001
        msg = "cannot check Protected Users membership: " + failure(e)
    if msg != state.get("pu"):
        state["pu"] = msg
        if msg:
            log(msg)


def ext_info(cfg, netbios):
    return {"domain": cfg["domain"], "netbios": netbios, "computers_ou": cfg["ou"]}


def refresh_ext_info(cfg, state):
    """Read the NetBIOS name now and then; (re)write ext-info.json when it is new. Logs one line per distinct problem."""
    now = time.monotonic()
    if now < state["next"]:
        return
    state["next"] = now + EXT_INFO_RETRY
    try:
        if not ext_ready():
            raise RuntimeError("the domain controller cannot be reached")
        samdb = open_samdb()
        netbios = read_netbios(samdb, cfg["domain"])
        if netbios is None:
            raise RuntimeError(f"no NetBIOS name for {cfg['domain']} in CN=Partitions")
        info = ext_info(cfg, netbios)
        if info != state["info"]:
            write_file_atomic(os.path.join(JOBS_DIR, "ext-info.json"), json.dumps(info).encode("utf-8"), 0o644)
            write_ext_conf(cfg, netbios)
            state["info"] = info
            check_protected_users(samdb, state)  # before the line below, which tests/run.sh waits for
            log(f"ext-info.json written (NetBIOS name {netbios})")
        else:
            check_protected_users(samdb, state)
        state["next"] = now + EXT_INFO_REFRESH
        state["msg"] = None
    except Exception as e:  # noqa: BLE001
        msg = str(e)[:200] if isinstance(e, RuntimeError) else failure(e)
        if msg != state["msg"]:
            log("cannot read the NetBIOS name: " + msg)
            state["msg"] = msg


def serve_external():
    try:
        cfg = load_ext_config(os.environ)
    except ValueError as e:
        log(f"external mode is not configured: {e}")
        return 1
    EXT.update(cfg)
    try:
        setup_dirs()
        os.makedirs(cfg["run"], mode=0o700, exist_ok=True)
        write_ext_conf(cfg)
        wroot = work_root((cfg["run"],))
        try:
            os.unlink(os.path.join(JOBS_DIR, "ext-info.json"))   # a leftover of another domain
        except FileNotFoundError:
            pass
    except OSError as e:
        log(f"cannot set up {JOBS_DIR} or {cfg['run']} ({e.strerror or e}): offline joins are not served")
        return 1
    os.environ["KRB5_CONFIG"] = cfg["krb5_conf"]
    os.environ["KRB5CCNAME"] = cfg["ccache"]
    for d in os.listdir(wroot):
        shutil.rmtree(os.path.join(wroot, d), ignore_errors=True)
    log(f"serving {JOBS_DIR}/requests every {POLL_SECONDS} s against {cfg['tls_name']}, OU {cfg['ou']}")
    state: dict[str, Any] = {"next": 0.0, "info": None, "msg": None}
    while True:
        try:
            refresh_ext_info(cfg, state)
            process_pending(cfg["domain"], (state["info"] or {}).get("netbios"), wroot)
        except Exception as e:  # noqa: BLE001 - the loop must not die
            log("loop error: " + type(e).__name__)
        time.sleep(POLL_SECONDS)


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
    fails += selftest_external()
    print("selftest:", "ok" if not fails else f"{fails} FAILED")
    return 1 if fails else 0


def selftest_external():
    fails = 0
    env = {"SMP_AD_DOMAIN": "LSC.local", "SMP_DC_IP": "172.16.0.4", "SMP_EXT_DC_TLS_NAME": "win-server.lsc.local",
           "SMP_EXT_DC_CA_FILE": "", "SMP_EXT_DC_BIND_USER": "smp@lsc.local",
           "SMP_EXT_DC_BIND_PASSWORD_FILE": "/run/ext_dc/bind_password",
           "SMP_EXT_DC_COMPUTERS_OU": "ou=SMP Computers,dc=lsc,dc=local"}
    cfg = load_ext_config(env)
    for want, got in (("OU=SMP Computers,DC=lsc,DC=local", cfg["ou"]), ("smp@LSC.LOCAL", cfg["principal"]),
                      ("/etc/ssl/certs/ca-certificates.crt", cfg["ca"]), ("FILE:/run/smp/krb5cc", cfg["ccache"])):
        if want != got:
            print("FAIL ext config:", want, got)
            fails += 1
    for key, val in (("SMP_DC_IP", "dc.lsc.local"), ("SMP_EXT_DC_COMPUTERS_OU", "nonsense"), ("SMP_EXT_DC_BIND_USER", "a b"),
                     ("SMP_EXT_DC_TLS_NAME", ""), ("SMP_AD_DOMAIN", "x;y"), ("SMP_EXT_DC_CA_FILE", "a\nb")):
        try:
            load_ext_config({**env, key: val})
            print("FAIL ext config (should be refused):", key, repr(val))
            fails += 1
        except ValueError:
            pass
    krb = krb5_conf_text(cfg)
    for line in ("default_realm = LSC.LOCAL", "dns_lookup_kdc = false", "rdns = false", "kdc = 172.16.0.4",
                 "default_ccache_name = FILE:/run/smp/krb5cc", ".lsc.local = LSC.LOCAL"):
        if line not in krb:
            print("FAIL krb5.conf lacks:", line)
            fails += 1
    smb = smb_conf_text(cfg, "LSC")
    for line in ("workgroup = LSC", "realm = LSC.LOCAL", "tls verify peer = ca_and_name",
                 "tls cafile = /etc/ssl/certs/ca-certificates.crt", "private dir = /run/smp/samba/private"):
        if line not in smb:
            print("FAIL smb.conf lacks:", line)
            fails += 1
    if "workgroup" in smb_conf_text(cfg):
        print("FAIL smb.conf names a workgroup before it is known")
        fails += 1
    if ext_info(cfg, "LSC") != {"domain": "lsc.local", "netbios": "LSC", "computers_ou": "OU=SMP Computers,DC=lsc,DC=local"}:
        print("FAIL ext-info")
        fails += 1
    parts = [("lsc.local", "LSC"), ("newandimproved.lsc.local", "NEWLSC"), ("child.lsc.local", "CH")]
    picks: list[tuple[str, str | None]] = [("lsc.local", "LSC"), ("NEWANDIMPROVED.lsc.local", "NEWLSC"), ("other.local", None)]
    for domain, nb_want in picks:
        if pick_netbios(parts, domain) != nb_want or pick_netbios(parts[::-1], domain) != nb_want:
            print("FAIL netbios pick:", domain)
            fails += 1
    if pick_netbios([("lsc.local", "bad;name")], "lsc.local") is not None:
        print("FAIL netbios with a bad character")
        fails += 1
    me = "S-1-5-21-1-2-3-1105"
    for groups, pu_want in ((["S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-525"], True), (["S-1-5-21-1-2-3-513"], False),
                            (["S-1-5-21-9-9-9-525", "S-1-5-21-1-2-3-5250"], False), ([], False)):
        if in_protected_users(me, groups) != pu_want:
            print("FAIL protected users:", groups)
            fails += 1
    reasons: list[tuple[str, str | None]] = [
        ("Clock skew too great", "clock skew"), ("KRB5KDC_ERR_PREAUTH_FAILED", "refused"),
        ("NT_STATUS_LOGON_FAILURE", "refused"), ("NT_STATUS_ACCOUNT_LOCKED_OUT", "refused"),
        ("gnutls_handshake failed: certificate", "TLS"), ("Connection refused", "reached"),
        ("NT_STATUS_ACCESS_DENIED", None)]
    for text, r_want in reasons:
        got = bind_reason(text)
        if (got is None) != (r_want is None) or (r_want and got and r_want not in got):
            print("FAIL bind reason:", text, "->", got)
            fails += 1
    # the OU rule: the configured OU or an OU below it; the Samba rule does not apply
    base = "DC=lsc,DC=local"
    EXT.update(cfg)
    try:
        if ext_base_dn() != base:
            print("FAIL ext base dn:", ext_base_dn())
            fails += 1
        for d in ("OU=SMP Computers," + base, "ou=smp computers,dc=LSC,dc=local", "OU=Room 1,OU=SMP Computers," + base):
            try:
                computers_ou(d, base)
            except ValueError:
                print("FAIL ext OU (should pass):", d)
                fails += 1
        for d in ("OU=Computers,OU=SMP," + base, "OU=Other," + base, "OU=SMP Computers,DC=evil,DC=local", base,
                  "CN=X,OU=SMP Computers," + base, "OU=X,OU=Y,OU=SMP Computers," + base.replace("local", "com")):
            try:
                computers_ou(d, base)
                print("FAIL ext OU (should be refused):", d)
                fails += 1
            except ValueError:
                pass
        if not under_computers("CN=PC-01,OU=SMP Computers," + base, base) or under_computers("CN=PC-01,CN=Computers," + base, base) \
                or under_computers("OU=SMP Computers," + base, base):
            print("FAIL ext under_computers")
            fails += 1
        req = json.dumps({"machine_name": "PC-01", "ou_dn": "OU=Other," + base}).encode()
        try:
            parse_request(req, base)
            print("FAIL ext request outside the OU")
            fails += 1
        except ValueError as e:
            if "OU=SMP Computers" not in str(e):
                print("FAIL ext request message:", e)
                fails += 1
    finally:
        EXT.clear()
    return fails


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "serve":
        sys.exit(serve(sys.argv[2].lower(), sys.argv[3].upper()))
    if len(sys.argv) == 2 and sys.argv[1] == "serve-external":
        sys.exit(serve_external())
    if len(sys.argv) == 2 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    print(__doc__.split("Usage:")[1].strip(), file=sys.stderr)
    sys.exit(2)
