# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Checks and unpacks the backup that `samba-tool domain backup offline` makes.

  backup-tool.py check FILE           verify the archive; exit 0 only if it is a complete,
                                      intact domain backup
  backup-tool.py unpack FILE STAGE    verify, then lay the files out in STAGE the way the
                                      running DC keeps them (STAGE must not exist yet)

Used by dc-backup (check, before the stream leaves the container) and by dc-restore
(unpack). The archive is untrusted input: only plain files and directories under known
top-level names are ever written, and nothing outside STAGE. Messages go to stderr.
"""
import hashlib
import io
import os
import posixpath
import shutil
import sys
import tarfile

REQUIRED = ["backup.txt", "SHA256SUM", "sysvol.tar.gz", "private/sam.ldb",
            "private/secrets.ldb", "state/etc/smb.conf"]


def fail(msg):
    print("smp-dc: backup: " + msg, file=sys.stderr)
    sys.exit(1)


def clean(name):
    """The normalised member name, or None when it could escape the target."""
    name = posixpath.normpath(name)
    if name.startswith("/") or name == ".." or name.startswith("../") or "\0" in name:
        return None
    return name


def members(tar):
    """name -> member, for regular files and directories; other types (links, devices)
    are refused, except the symlink etc/smb.conf that Samba's own backup contains (it is
    never extracted)."""
    out = {}
    for m in tar.getmembers():
        n = clean(m.name)
        if n is None:
            fail("unsafe path in the archive: %r" % m.name)
        if m.isreg() or m.isdir():
            out[n] = m
        elif m.issym() and n == "etc/smb.conf":
            continue
        else:
            fail("unexpected entry in the archive (not a plain file or directory): %r" % m.name)
    return out


def open_tar(path):
    try:
        return tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError) as e:
        fail("not a tar archive: %s" % e)


def verify(tar, mem):
    for need in REQUIRED:
        if need not in mem or not mem[need].isreg():
            fail("not a domain backup: %s is missing" % need)
    sums = tar.extractfile(mem["SHA256SUM"]).read().decode("utf-8", "replace")
    count = 0
    for line in sums.splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        name = clean(name.strip())
        if name == "etc/smb.conf":
            continue   # a symlink in the archive (to state/etc/smb.conf, which is checked)
        if len(digest) != 64 or name is None or name not in mem or not mem[name].isreg():
            fail("SHA256SUM lists a file that is not in the archive: %r" % line[:100])
        h = hashlib.sha256()
        f = tar.extractfile(mem[name])
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
        if h.hexdigest() != digest:
            fail("checksum mismatch: %s" % name)
        count += 1
    if count == 0 or "private/sam.ldb" not in sums or "private/secrets.ldb" not in sums:
        fail("SHA256SUM does not cover the databases")
    return count


def write_file(src, dest, mode):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as out:
        shutil.copyfileobj(src, out)
    os.chmod(dest, mode & 0o777)


def unpack(tar, mem, stage):
    os.makedirs(stage, mode=0o755)
    for n, m in mem.items():
        if n.startswith("private/"):
            dest = posixpath.join(stage, n)
        elif posixpath.dirname(n) == "state" and n.endswith(".tdb"):
            dest = posixpath.join(stage, posixpath.basename(n))   # state dir = the volume's root
        elif n == "state/etc/smb.conf":
            dest = posixpath.join(stage, "etc/smb.conf")
        else:
            continue
        if m.isdir():
            os.makedirs(dest, mode=0o755, exist_ok=True)
        else:
            write_file(tar.extractfile(m), dest, m.mode)
    # SYSVOL: the nested tar holds the files plus *.NTACL dumps of the Windows ACLs; the ACLs
    # are rebuilt from the database afterwards (samba-tool ntacl sysvolreset), so the dumps
    # are skipped.
    sysvol = os.path.join(stage, "sysvol")
    os.makedirs(sysvol, mode=0o755)
    inner = tarfile.open(fileobj=io.BytesIO(tar.extractfile(mem["sysvol.tar.gz"]).read()), mode="r:*")
    for m in inner.getmembers():
        n = clean(m.name)
        if n is None:
            fail("unsafe path in sysvol.tar.gz: %r" % m.name)
        if n.endswith(".NTACL"):
            continue
        dest = posixpath.join(sysvol, n)
        if m.isdir():
            os.makedirs(dest, mode=0o755, exist_ok=True)
        elif m.isreg():
            write_file(inner.extractfile(m), dest, m.mode)
        else:
            fail("unexpected entry in sysvol.tar.gz: %r" % m.name)
    os.makedirs(os.path.join(stage, "bind-dns"), mode=0o750, exist_ok=True)


def clear_backup_markers(path):
    """Samba's offline backup marks the database as "a backup" (attributes on @SAMBA_DSDB),
    and Samba refuses to start from it. Its own restore command removes the markers; since
    this restore keeps the same domain controller, removing them is all that is left to do.
    No Samba modules are loaded (as Samba's own backup and restore code does)."""
    import ldb
    markers = ["sidForRestore", "backupRename", "backupDate", "backupType"]
    db = ldb.Ldb(path, options=["modules:"], flags=ldb.FLG_DONT_CREATE_DB)
    dn = ldb.Dn(db, "@SAMBA_DSDB")
    res = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=markers)
    if len(res) != 1:
        fail("sam.ldb has no @SAMBA_DSDB record: not a Samba domain database")
    m = ldb.Message()
    m.dn = dn
    for attr in markers:
        if attr in res[0]:
            m[attr] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, attr)
    if len(m) > 0:
        db.modify(m)
    res = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=markers)
    if any(a in res[0] for a in markers):
        fail("could not remove the backup markers from sam.ldb")
    db.disconnect()


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("check", "unpack") or (sys.argv[1] == "unpack") != (len(sys.argv) == 4):
        fail("usage: backup-tool.py check FILE | unpack FILE STAGE")
    tar = open_tar(sys.argv[2])
    try:
        mem = members(tar)
        count = verify(tar, mem)
        print("smp-dc: backup: %d files verified" % count, file=sys.stderr)
        if sys.argv[1] == "unpack":
            unpack(tar, mem, sys.argv[3])
            clear_backup_markers(os.path.join(sys.argv[3], "private", "sam.ldb"))
    except (tarfile.TarError, OSError, EOFError, zlib_error) as e:
        fail("damaged archive: %s" % e)


try:
    from zlib import error as zlib_error
except ImportError:  # pragma: no cover
    zlib_error = OSError

if __name__ == "__main__":
    main()
