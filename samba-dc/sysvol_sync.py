#!/usr/bin/python3
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""SYSVOL between two domain controllers (roadmap Phase 11, second domain controller).

Samba replicates the directory between controllers but NOT SYSVOL (group policy files, logon
scripts), and the image has no rsync. So SYSVOL goes ONE WAY, from the primary to the replica:

    primary    keeps a STAMP in SYSVOL: the file <domain>/smp-sysvol.stamp holding
                   v1 <sha256 of a manifest of every file and folder, not counting the stamp>
               The stamp is written when the content is complete: right after the group policy
               tool (gpo.py) changed something ("stamp-now", written last), and by a loop that
               rewrites it whenever the content changed and has then been still for 30 seconds
               (an administrator's edit in the Group Policy console: "stamp-loop").
    replica    every 60 seconds ("pull-loop"): reads the primary's stamp; when it differs from the
               one it applied last, it copies the primary's SYSVOL (smbclient tar mode, as the
               replica's own machine account over Kerberos), checks that the copy matches the stamp
               and that the stamp did not change meanwhile, waits until the GPO objects have
               replicated into its own directory, then replaces its files, rebuilds the Windows
               permissions (`samba-tool ntacl sysvolreset`) and only then keeps the stamp as applied.
               Anything else (primary unreachable, no stamp, a copy that does not match, an empty
               tree) changes NOTHING: the replica keeps serving what it has and says why once.

Usage (entrypoint.sh and gpo.py):
    sysvol_sync.py stamp-now <domain>               write the stamp now (primary); exit 0 = ok
    sysvol_sync.py stamp-loop <domain>              the primary's loop (forever)
    sysvol_sync.py pull-loop <domain> <primary host>   the replica's loop (forever)
    sysvol_sync.py selftest                         offline checks of the pure parts
"""

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

DATA = os.environ.get("SMP_DC_DATA", "/var/lib/samba")
SYSVOL = os.path.join(DATA, "sysvol")
SAM_LDB = os.path.join(DATA, "private", "sam.ldb")
STAMP = "smp-sysvol.stamp"
STAMP_VERSION = "v1"
# `samba-tool domain backup offline` skips directories named *.sock (see dc-restore): the copy
# in progress must not end up in a backup.
STAGE_ROOT = os.path.join(DATA, ".sysvol-pull.sock")
STABLE_SECONDS = 30      # the primary: content must be unchanged this long before it is stamped
PULL_SECONDS = 60
MAX_BYTES = 1 << 30      # a SYSVOL bigger than this is not copied (something is wrong)
MAX_FILES = 200000
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
HOST_RE = DOMAIN_RE
GUID_RE = re.compile(r"^\{[0-9A-Fa-f-]{36}\}$")


def log(msg):
    print("smp-dc: sysvol: " + msg, flush=True)


def warn(msg):
    print("smp-dc: sysvol: " + msg, file=sys.stderr, flush=True)


# ---- the manifest and the stamp --------------------------------------------------------


def manifest(root):
    """(digest, number of files) of everything below root: folders by path, files by path, size and
    SHA-256 of the content. Not the stamp, not owners, modes or times (those differ per controller),
    nothing but regular files and folders."""
    entries = []
    files = 0
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        for d in list(dirnames):
            if os.path.islink(os.path.join(dirpath, d)):
                dirnames.remove(d)
            else:
                entries.append("d\t" + rel_dir + d)
        for n in filenames:
            rel = rel_dir + n
            if rel == STAMP:
                continue
            p = os.path.join(dirpath, n)
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                continue
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            entries.append(f"f\t{st.st_size}\t{h.hexdigest()}\t{rel}")
            files += 1
    entries.sort()
    return hashlib.sha256("\n".join(entries).encode("utf-8", "surrogateescape")).hexdigest(), files


def stamp_text(digest):
    return f"{STAMP_VERSION} {digest}\n"


def parse_stamp(text):
    """The digest in a stamp file's content, or None when it is not a stamp of ours."""
    m = re.fullmatch(rf"{STAMP_VERSION} ([0-9a-f]{{64}})\s*", text or "")
    return m.group(1) if m else None


def read_stamp(path):
    try:
        with open(path, encoding="ascii") as f:
            return parse_stamp(f.read(200))
    except (OSError, UnicodeError):
        return None


def write_atomic(path, data, mode):
    tmp = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".smp-new")
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def write_stamp(domain, digest=None, settled=None):
    """Primary. Writes the stamp when it differs from the content's digest (and, with `settled`, only
    when the content is that digest). Returns the digest when it wrote, else None."""
    root = os.path.join(SYSVOL, domain)
    if not os.path.isdir(root):
        raise RuntimeError(f"{root} does not exist")
    digest = digest or manifest(root)[0]
    if settled is not None and settled != digest:
        return None
    path = os.path.join(root, STAMP)
    if read_stamp(path) == digest:
        return None
    # 0644: readable by the replica's machine account through the permissions Samba derives from
    # the mode (a file without a Windows ACL); the next sysvolreset gives it the standard ones.
    write_atomic(path, stamp_text(digest).encode("ascii"), 0o644)
    log(f"stamp written ({digest[:12]}): SYSVOL is complete")
    return digest


def stamp_loop(domain):
    seen = None
    while True:
        try:
            digest = manifest(os.path.join(SYSVOL, domain))[0]
            write_stamp(domain, digest, settled=seen)
            seen = digest
        except Exception as e:  # keep going: the next round tries again
            warn(f"stamp failed: {type(e).__name__}: {e}")
        time.sleep(STABLE_SECONDS)


# ---- the pull (replica) ----------------------------------------------------------------


class Skip(Exception):
    """Not an error of ours: the replica changes nothing this round, for this reason."""


def smb(primary, extra, timeout):
    """smbclient to the primary's SYSVOL share as this controller's machine account (Kerberos)."""
    cmd = ["smbclient", f"//{primary}/sysvol", "-P", "--use-kerberos=required", "-t", "60"] + extra
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)


def fetch_stamp(domain, primary):
    """The primary's stamp digest. Skip when it cannot be read (and says which of the two it is)."""
    with tempfile.TemporaryDirectory(prefix="sysvol-stamp.") as d:
        dst = os.path.join(d, "stamp")
        try:
            r = smb(primary, ["-c", f"get {domain}/{STAMP} {dst}"], 90)
        except subprocess.TimeoutExpired:
            raise Skip(f"the primary {primary} does not answer (SMB timed out); SYSVOL stays as it is") from None
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        if r.returncode != 0 or not os.path.exists(dst):
            if "NT_STATUS_OBJECT_NAME_NOT_FOUND" in out or "NT_STATUS_NO_SUCH_FILE" in out:
                raise Skip("the primary has not published a SYSVOL stamp yet (is SMP_DC_PEERS set on it, and is it up to date?); SYSVOL stays as it is")
            first = next((ln.strip() for ln in out.splitlines() if ln.strip() and "NT_STATUS" in ln), out.strip()[:120])
            raise Skip(f"cannot read SYSVOL on the primary {primary} ({first[:160]}); SYSVOL stays as it is")
        digest = read_stamp(dst)
    if digest is None:
        raise Skip("the primary's SYSVOL stamp is not one this version understands; SYSVOL stays as it is")
    return digest


def safe_member(name, domain):
    """name inside the tar (as smbclient writes it: ./<domain>/...) -> the path below the domain
    folder, or None for the domain folder itself. Raises ValueError for anything else."""
    if "\0" in name or "\\" in name or "\n" in name:
        raise ValueError(f"odd file name {name!r}")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or parts[0].lower() != domain:
        raise ValueError(f"{name!r} is not below {domain}")
    parts = parts[1:]
    if any(p == ".." for p in parts):
        raise ValueError(f"{name!r} leaves the folder")
    return "/".join(parts) or None


def unpack(stream, domain, dest):
    """Read smbclient's tar stream into dest: regular files and folders only, names checked, total size
    capped. Returns the number of files."""
    files = total = 0
    with tarfile.open(fileobj=stream, mode="r|") as tf:
        for m in tf:
            rel = safe_member(m.name, domain)
            if rel is None or rel == STAMP:
                continue
            path = os.path.join(dest, rel)
            if m.isdir():
                os.makedirs(path, mode=0o770, exist_ok=True)
            elif m.isreg():
                files += 1
                total += m.size
                if files > MAX_FILES or total > MAX_BYTES:
                    raise ValueError(f"SYSVOL on the primary is larger than {MAX_FILES} files or {MAX_BYTES >> 20} MB")
                os.makedirs(os.path.dirname(path), mode=0o770, exist_ok=True)
                src = tf.extractfile(m)
                assert src is not None  # a regular file (isreg above)
                with open(path, "wb") as f:
                    shutil.copyfileobj(src, f)
            else:
                raise ValueError(f"{m.name!r} is neither a file nor a folder")
    return files


def fetch_tree(domain, primary, dest):
    p = subprocess.Popen(
        ["smbclient", f"//{primary}/sysvol", "-P", "--use-kerberos=required", "-t", "120", "-D", domain, "-Tc", "-"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    assert p.stdout is not None and p.stderr is not None  # both PIPE
    try:
        try:
            files = unpack(p.stdout, domain, dest)
        finally:
            p.stdout.close()
        err = p.stderr.read().decode("utf-8", "replace")
        rc = p.wait(timeout=60)
    except (tarfile.TarError, EOFError, ValueError, OSError) as e:
        p.kill()
        p.wait()
        raise Skip(f"the copy of the primary's SYSVOL failed ({type(e).__name__}: {e}); SYSVOL stays as it is") from None
    if rc != 0:
        raise Skip("the copy of the primary's SYSVOL failed (smbclient said {}); SYSVOL stays as it is".format((err.strip().splitlines() or ["?"])[-1][:160]))
    return files


def local_gpo_guids():
    """The GUIDs of the group policy objects in this controller's own directory (upper case)."""
    r = subprocess.run(
        ["ldbsearch", "-H", SAM_LDB, "-s", "sub", "(objectClass=groupPolicyContainer)", "cn"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60,
    )
    if r.returncode != 0:
        raise Skip("cannot read this controller's directory (ldbsearch failed); SYSVOL stays as it is")
    return {m.upper() for m in re.findall(r"^cn: (\{[0-9A-Fa-f-]{36}\})\s*$", r.stdout.decode("utf-8", "replace"), re.MULTILINE)}


def apply_tree(stage, live):
    """Make live equal stage: new and changed files are written (each replaced atomically), what the
    stage lacks is removed. Returns the number of changes."""
    changes = 0
    os.makedirs(live, mode=0o770, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(stage):
        rel = os.path.relpath(dirpath, stage)
        ldir = live if rel == "." else os.path.join(live, rel)
        for d in dirnames:
            p = os.path.join(ldir, d)
            if os.path.islink(p) or (os.path.exists(p) and not os.path.isdir(p)):
                os.remove(p)
            if not os.path.isdir(p):
                os.makedirs(p, mode=0o770)
                changes += 1
        for n in filenames:
            p = os.path.join(ldir, n)
            src = os.path.join(dirpath, n)
            with open(src, "rb") as f:
                data = f.read()
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            elif os.path.islink(p):
                os.remove(p)
            try:
                with open(p, "rb") as f:
                    same = f.read() == data
            except OSError:
                same = False
            if not same:
                write_atomic(p, data, 0o660)
                changes += 1
    # what is no longer on the primary: files first, then (deepest first) folders
    for dirpath, dirnames, filenames in os.walk(live, topdown=False):
        rel = os.path.relpath(dirpath, live)
        sdir = stage if rel == "." else os.path.join(stage, rel)
        for n in filenames:
            if rel == "." and n == STAMP:
                continue
            if not os.path.isfile(os.path.join(sdir, n)):
                os.remove(os.path.join(dirpath, n))
                changes += 1
        for d in dirnames:
            if not os.path.isdir(os.path.join(sdir, d)):
                p = os.path.join(dirpath, d)
                if os.path.islink(p):
                    os.remove(p)
                else:
                    shutil.rmtree(p, ignore_errors=True)
                changes += 1
    return changes


def sysvol_reset():
    r = subprocess.run(["samba-tool", "ntacl", "sysvolreset"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
    if r.returncode != 0:
        raise Skip("`samba-tool ntacl sysvolreset` failed ({}); the next round tries again".format(r.stdout.decode("utf-8", "replace").strip()[-200:]))


def pull_once(domain, primary):
    """One round. Returns what to say (only said when it differs from the last round), or raises Skip."""
    live = os.path.join(SYSVOL, domain)
    if not os.path.isdir(live):
        raise Skip(f"{live} does not exist yet (the join has not created it)")
    applied = read_stamp(os.path.join(live, STAMP))
    want = fetch_stamp(domain, primary)
    if want == applied:
        return f"up to date with the primary (stamp {want[:12]})"

    shutil.rmtree(STAGE_ROOT, ignore_errors=True)
    os.makedirs(STAGE_ROOT, mode=0o700)
    try:
        stage = os.path.join(STAGE_ROOT, "tree")
        os.makedirs(stage, mode=0o770)
        nfiles = fetch_tree(domain, primary, stage)
        digest = manifest(stage)[0]
        if digest != want:
            raise Skip("the primary's SYSVOL does not match its stamp yet (it is being changed, or the copy was incomplete); trying again next round")
        if fetch_stamp(domain, primary) != want:
            raise Skip("the primary's SYSVOL changed while it was copied; trying again next round")
        if not os.path.isdir(os.path.join(stage, "Policies")):
            raise Skip("the primary's SYSVOL has no Policies folder: not applied")
        # The Windows permissions are rebuilt from the GPO objects in the directory: wait until
        # they are here (the directory replicates on its own schedule).
        missing = sorted(g for g in os.listdir(os.path.join(stage, "Policies")) if GUID_RE.match(g) and g.upper() not in local_gpo_guids())
        if missing:
            raise Skip("waiting for the directory to replicate the group policy object(s) {} before SYSVOL is applied".format(", ".join(missing)))
        changes = apply_tree(stage, live)
        sysvol_reset()
        write_atomic(os.path.join(live, STAMP), stamp_text(want).encode("ascii"), 0o644)
    finally:
        shutil.rmtree(STAGE_ROOT, ignore_errors=True)
    return f"SYSVOL updated from the primary (stamp {want[:12]}: {nfiles} files, {changes} changes)"


def wait_for_samba():
    while True:
        r = subprocess.run(
            ["ldapsearch", "-x", "-H", "ldap://127.0.0.1", "-s", "base", "-b", "", "-o", "nettimeout=5", "-LLL", "defaultNamingContext"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
        )
        if r.returncode == 0:
            return
        time.sleep(5)


def pull_loop(domain, primary):
    wait_for_samba()
    last = None
    while True:
        try:
            msg = pull_once(domain, primary)
        except Skip as e:
            msg = str(e)
        except Exception as e:  # never stop the loop; the replica keeps what it has
            msg = f"SYSVOL pull failed ({type(e).__name__}: {e}); SYSVOL stays as it is"
        if msg != last:
            log(msg)
            last = msg
        time.sleep(PULL_SECONDS)


# ---- selftest ----------------------------------------------------------------------


def selftest():
    import io

    def check(cond, what):
        if not cond:
            raise SystemExit("selftest FAILED: " + what)

    with tempfile.TemporaryDirectory() as t:
        a, b = os.path.join(t, "a"), os.path.join(t, "b")
        for r in (a, b):
            os.makedirs(os.path.join(r, "Policies/{X}/Machine"))
            os.makedirs(os.path.join(r, "scripts"))
        for r in (a, b):
            with open(os.path.join(r, "Policies/{X}/GPT.INI"), "wb") as f:
                f.write(b"v=1")
        check(manifest(a) == manifest(b), "same content, same digest")
        with open(os.path.join(a, STAMP), "w") as stamp:
            stamp.write("whatever")
        check(manifest(a) == manifest(b), "the stamp is not part of the digest")
        os.makedirs(os.path.join(b, "Policies/{X}/User"))
        check(manifest(a)[0] != manifest(b)[0], "an extra (empty) folder changes the digest")
        os.rmdir(os.path.join(b, "Policies/{X}/User"))
        with open(os.path.join(b, "Policies/{X}/GPT.INI"), "wb") as f:
            f.write(b"v=2")
        check(manifest(a)[0] != manifest(b)[0], "changed content changes the digest")

        # stamp: written once, then left alone; not written for an unsettled digest
        sv = os.path.join(t, "sysvol")
        global SYSVOL
        old = SYSVOL
        SYSVOL = sv
        try:
            shutil.copytree(a, os.path.join(sv, "x.lan"))
            os.remove(os.path.join(sv, "x.lan", STAMP))
            d = manifest(os.path.join(sv, "x.lan"))[0]
            check(write_stamp("x.lan", d, settled="other") is None, "no stamp for an unsettled digest")
            check(write_stamp("x.lan", d, settled=d) == d, "stamp written when settled")
            check(write_stamp("x.lan", d, settled=d) is None, "stamp not rewritten when equal")
            check(read_stamp(os.path.join(sv, "x.lan", STAMP)) == d, "stamp reads back")
            check(manifest(os.path.join(sv, "x.lan"))[0] == d, "writing the stamp does not change the digest")
        finally:
            SYSVOL = old
        check(parse_stamp("v1 " + "a" * 64 + "\n") == "a" * 64 and parse_stamp("v2 " + "a" * 64) is None and parse_stamp("v1 xyz") is None, "stamp parsing")

        # apply: live becomes equal to the stage, stamp kept, extra files and folders gone
        live = os.path.join(t, "live")
        shutil.copytree(a, live)
        os.makedirs(os.path.join(live, "Policies/{OLD}/Machine"))
        with open(os.path.join(live, "Policies/{OLD}/Machine/x.pol"), "wb") as f:
            f.write(b"old")
        with open(os.path.join(live, "stray.txt"), "wb") as f:
            f.write(b"stray")
        check(apply_tree(b, live) > 0, "apply changes things")
        check(manifest(live)[0] == manifest(b)[0], "live equals the stage after apply")
        check(os.path.exists(os.path.join(live, STAMP)), "apply keeps the local stamp")
        check(apply_tree(b, live) == 0, "apply is idempotent")

        # unpack: a tar as smbclient writes it; hostile names are refused
        def mk(entries):
            bio = io.BytesIO()
            with tarfile.open(fileobj=bio, mode="w") as tf:
                for name, kind, data in entries:
                    ti = tarfile.TarInfo(name)
                    if kind == "d":
                        ti.type = tarfile.DIRTYPE
                    elif kind == "l":
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = "/etc/passwd"
                    else:
                        ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data) if kind == "f" else None)
            bio.seek(0)
            return bio

        out = os.path.join(t, "out")
        os.makedirs(out)
        n = unpack(mk([("./x.lan/Policies/", "d", b""), ("./x.lan/Policies/{X}/", "d", b""), ("./x.lan/Policies/{X}/GPT.INI", "f", b"v=1"), ("./x.lan/" + STAMP, "f", b"s")]), "x.lan", out)
        check(n == 1 and os.path.isfile(os.path.join(out, "Policies/{X}/GPT.INI")) and not os.path.exists(os.path.join(out, STAMP)), "unpack")
        for bad in ("./x.lan/../../etc/passwd", "./other.lan/a", "/etc/passwd", "./x.lan/a\\b"):
            try:
                unpack(mk([(bad, "f", b"x")]), "x.lan", out)
                check(False, f"hostile name accepted: {bad!r}")
            except ValueError:
                pass
        try:
            unpack(mk([("./x.lan/l", "l", b"")]), "x.lan", out)
            check(False, "symlink accepted")
        except ValueError:
            pass
        check(DOMAIN_RE.match("dc.ad.iskola.hu") and not DOMAIN_RE.match("dc;rm -rf") and not DOMAIN_RE.match("nodots"), "name check")
    print("sysvol_sync.py selftest ok")


def main(argv):
    if len(argv) == 2 and argv[1] == "selftest":
        selftest()
        return 0
    if len(argv) >= 3 and argv[1] in ("stamp-now", "stamp-loop", "pull-loop"):
        domain = argv[2].lower()
        if not DOMAIN_RE.match(domain):
            warn(f"'{domain}' is not a domain name")
            return 64
        if argv[1] == "stamp-now" and len(argv) == 3:
            try:
                write_stamp(domain)
            except Exception as e:
                warn(f"stamp failed: {type(e).__name__}: {e}")
                return 1
            return 0
        if argv[1] == "stamp-loop" and len(argv) == 3:
            stamp_loop(domain)
            return 0
        if argv[1] == "pull-loop" and len(argv) == 4 and HOST_RE.match(argv[3].lower()):
            pull_loop(domain, argv[3].lower())
            return 0
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))
