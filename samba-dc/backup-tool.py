# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Checks and unpacks the backup that `samba-tool domain backup offline` makes.

  backup-tool.py check FILE           verify the archive; exit 0 only if it is a complete,
                                      intact domain backup
  backup-tool.py unpack FILE STAGE    verify, then lay the files out in STAGE the way the
                                      running DC keeps them (STAGE must not exist yet)
  backup-tool.py size FILE            print how many bytes `unpack` would write (no checksums
                                      are verified: for the free-space check before it)
  backup-tool.py prep FILE OUT NAME   verify, then write a copy of the archive (plain tar) that
                                      `samba-tool domain backup restore --newservername=NAME`
                                      accepts: the symlink etc/smb.conf becomes a regular file
                                      (state/etc/smb.conf) and an old domain controller called
                                      NAME is removed from the database; FILE is not changed
                                      (dc-restore --rebuild)

Used by dc-backup (check, before the stream leaves the container) and by dc-restore
(size, then unpack; prep for --rebuild). The archive is untrusted input: only plain files and directories under known
top-level names are ever written, and nothing outside STAGE. Messages go to stderr.
"""
import functools
import hashlib
import io
import os
import posixpath
import shutil
import sys
import tarfile
import tempfile
from typing import IO, NoReturn

REQUIRED = ["backup.txt", "SHA256SUM", "sysvol.tar.gz", "private/sam.ldb",
            "private/secrets.ldb", "state/etc/smb.conf"]


def fail(msg: str) -> NoReturn:
    print("smp-dc: backup: " + msg, file=sys.stderr)
    sys.exit(1)


def clean(name: str) -> str | None:
    """The normalised member name, or None when it could escape the target."""
    name = posixpath.normpath(name)
    if name.startswith("/") or name == ".." or name.startswith("../") or "\0" in name:
        return None
    return name


def members(tar: tarfile.TarFile) -> dict[str, tarfile.TarInfo]:
    """name -> member, for regular files and directories; other types (links, devices)
    are refused, except the symlink etc/smb.conf that Samba's own backup contains (it is
    never extracted)."""
    out: dict[str, tarfile.TarInfo] = {}
    for m in tar.getmembers():
        n = clean(m.name)
        if n is None:
            fail(f"unsafe path in the archive: {m.name!r}")
        if "before-restore" in n or ".restore-" in n:
            fail(f"the archive contains dc-restore's safety copy ({m.name!r}): Samba's backup no longer skips it, see the comment in dc-restore")
        if m.isreg() or m.isdir():
            out[n] = m
        elif m.issym() and n == "etc/smb.conf":
            continue
        else:
            fail(f"unexpected entry in the archive (not a plain file or directory): {m.name!r}")
    return out


def open_tar(path: str) -> tarfile.TarFile:
    try:
        return tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError) as e:
        fail(f"not a tar archive: {e}")


def extract(tar: tarfile.TarFile, m: tarfile.TarInfo) -> IO[bytes]:
    """The content of the regular file M (tarfile only returns None for other member types,
    which members() and the callers already keep out)."""
    f = tar.extractfile(m)
    if f is None:
        fail(f"not a regular file in the archive: {m.name!r}")
    return f


def verify(tar: tarfile.TarFile, mem: dict[str, tarfile.TarInfo]) -> int:
    for need in REQUIRED:
        if need not in mem or not mem[need].isreg():
            fail(f"not a domain backup: {need} is missing")
    sums = extract(tar, mem["SHA256SUM"]).read().decode("utf-8", "replace")
    count = 0
    for line in sums.splitlines():
        if not line.strip():
            continue
        digest, _, listed = line.partition("  ")
        name = clean(listed.strip())
        if name == "etc/smb.conf":
            continue   # a symlink in the archive (to state/etc/smb.conf, which is checked)
        if len(digest) != 64 or name is None or name not in mem or not mem[name].isreg():
            fail(f"SHA256SUM lists a file that is not in the archive: {line[:100]!r}")
        h = hashlib.sha256()
        f = extract(tar, mem[name])
        for chunk in iter(functools.partial(f.read, 1 << 20), b""):
            h.update(chunk)
        if h.hexdigest() != digest:
            fail(f"checksum mismatch: {name}")
        count += 1
    if count == 0 or "private/sam.ldb" not in sums or "private/secrets.ldb" not in sums:
        fail("SHA256SUM does not cover the databases")
    return count


def unpacked_size(tar: tarfile.TarFile, mem: dict[str, tarfile.TarInfo]) -> int:
    """The bytes unpack() would write: the files it lays out, plus SYSVOL's tree."""
    total = 0
    for n, m in mem.items():
        if m.isreg() and (n.startswith("private/") or n == "state/etc/smb.conf"
                          or (posixpath.dirname(n) == "state" and n.endswith(".tdb"))):
            total += m.size
    inner = tarfile.open(fileobj=io.BytesIO(extract(tar, mem["sysvol.tar.gz"]).read()), mode="r:*")
    for m in inner.getmembers():
        if m.isreg() and not m.name.endswith(".NTACL"):
            total += m.size
    return total


def write_file(src: IO[bytes], dest: str, mode: int) -> None:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as out:
        shutil.copyfileobj(src, out)
    os.chmod(dest, mode & 0o777)


def dir_mode(archived: int) -> int:
    """A directory's mode as the backup has it, never writable by group or others."""
    return archived & 0o755


def unpack(tar: tarfile.TarFile, mem: dict[str, tarfile.TarInfo], stage: str) -> None:
    os.makedirs(stage, mode=0o755)
    # private/ (the databases, secrets.ldb, the TLS key) is 0700 on a running DC: every directory below it is made
    # 0700 here and gets the mode the backup has for it at the end (its files are written first).
    os.makedirs(os.path.join(stage, "private"), mode=0o700)
    modes: dict[str, int] = {}
    for n, m in mem.items():
        if n == "private" or n.startswith("private/"):
            dest = posixpath.join(stage, n)
        elif posixpath.dirname(n) == "state" and n.endswith(".tdb"):
            dest = posixpath.join(stage, posixpath.basename(n))   # state dir = the volume's root
        elif n == "state/etc/smb.conf":
            dest = posixpath.join(stage, "etc/smb.conf")
        else:
            continue
        if m.isdir():
            os.makedirs(dest, mode=0o700, exist_ok=True)
            modes[dest] = dir_mode(m.mode)
        else:
            if n.startswith("private/"):
                parent = os.path.dirname(dest)
                old = os.umask(0o077)   # directories the archive does not list stay 0700
                try:
                    os.makedirs(parent, exist_ok=True)
                finally:
                    os.umask(old)
            write_file(extract(tar, m), dest, m.mode)
    for dest, mode in modes.items():
        os.chmod(dest, mode)
    os.chmod(os.path.join(stage, "private"), modes.get(os.path.join(stage, "private"), 0o700) & 0o700)   # never more open
    # SYSVOL: the nested tar holds the files plus *.NTACL dumps of the Windows ACLs; the ACLs
    # are rebuilt from the database afterwards (samba-tool ntacl sysvolreset), so the dumps
    # are skipped.
    sysvol = os.path.join(stage, "sysvol")
    os.makedirs(sysvol, mode=0o755)
    inner = tarfile.open(fileobj=io.BytesIO(extract(tar, mem["sysvol.tar.gz"]).read()), mode="r:*")
    for m in inner.getmembers():
        rel = clean(m.name)
        if rel is None:
            fail(f"unsafe path in sysvol.tar.gz: {m.name!r}")
        if rel.endswith(".NTACL"):
            continue
        dest = posixpath.join(sysvol, rel)
        if m.isdir():
            os.makedirs(dest, mode=0o755, exist_ok=True)
        elif m.isreg():
            write_file(extract(inner, m), dest, m.mode)
        else:
            fail(f"unexpected entry in sysvol.tar.gz: {m.name!r}")
    os.makedirs(os.path.join(stage, "bind-dns"), mode=0o750, exist_ok=True)


def drop_dc(work: str, conf: str, name: str) -> bool:
    """Remove the domain controller NAME from the database copy in WORK/private (the restore
    would stop at the account of that name it finds). True when it was there. The database is
    opened like Samba's own restore does, with the Samba modules loaded. Its DNS records stay:
    the new controller has the same name, and without the zone's NS record for it Samba's own
    DNS update (nsupdate) cannot find a server to update and never registers the new one."""
    import logging

    import ldb
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.remove_dc import DemoteException, offline_remove_ntds_dc
    from samba.samdb import SamDB
    lp = LoadParm()
    lp.load(conf)
    db = SamDB(url=os.path.join(work, "private", "sam.ldb"), session_info=system_session(), lp=lp,
               flags=ldb.FLG_DONT_CREATE_DB)
    ntds = [r.dn for r in db.search(base=db.get_config_basedn(), expression="(objectClass=nTDSDSA)", attrs=[])]
    mine = [d for d in ntds if str(d).upper().startswith(f"CN=NTDS SETTINGS,CN={name.upper()},")]
    others = [d for d in ntds if d not in mine]
    if not mine:
        db.disconnect()
        return False
    if not others:
        fail(f"the backup has no other domain controller than {name}")
    # the removal refuses to remove the database's own DC (dsServiceName): point that at another one
    m = ldb.Message()
    m.dn = ldb.Dn(db, "@ROOTDSE")
    m["dsServiceName"] = ldb.MessageElement(str(others[0]), ldb.FLAG_MOD_REPLACE, "dsServiceName")
    db.modify(m)
    logger = logging.getLogger("drop_dc")
    logger.propagate = False   # its progress messages (every FSMO role seized) are noise here
    logger.addHandler(logging.NullHandler())
    db.transaction_start()
    try:
        offline_remove_ntds_dc(db, logger, mine[0], remove_computer_obj=True, remove_server_obj=True,
                               remove_connection_obj=True, seize_stale_fsmo=True, remove_sysvol_obj=True,
                               remove_dns_names=False, remove_dns_account=True)
    except (DemoteException, ldb.LdbError) as e:
        db.transaction_cancel()
        fail(f"could not remove the old domain controller {name}: {e}")
    db.transaction_commit()
    db.disconnect()
    return True


def prep(tar: tarfile.TarFile, mem: dict[str, tarfile.TarInfo], out_path: str, name: str) -> None:
    """Write a copy of the archive to OUT_PATH that `samba-tool domain backup restore
    --newservername=NAME` accepts: etc/smb.conf (a symlink out of the archive, which the tool
    stops on) is a regular file holding state/etc/smb.conf, and the old domain controller
    called NAME is gone from the database (the tool would stop at its account). Everything else
    is copied as it is."""
    conf = extract(tar, mem["state/etc/smb.conf"]).read()
    # shortcut: the database copy is unpacked next to OUT_PATH (the container's /tmp), whose free
    # space is not checked; upgrade when a domain database outgrows it (it is a few MB per 1000 accounts).
    work = tempfile.mkdtemp(dir=os.path.dirname(os.path.abspath(out_path)))
    try:
        for n, m in mem.items():
            if m.isreg() and n.startswith("private/sam.ldb"):
                write_file(extract(tar, m), os.path.join(work, n), m.mode)
        conf_path = os.path.join(work, "smb.conf")
        with open(conf_path, "wb") as f:
            f.write(conf)
        dropped = drop_dc(work, conf_path, name)
        with tarfile.open(out_path, "w") as out:
            for m in tar.getmembers():
                arc = clean(m.name)
                if arc is None:   # members() already refused such names
                    fail(f"unsafe path in the archive: {m.name!r}")
                if arc == "etc/smb.conf":
                    continue
                if m.isreg() and arc.startswith("private/sam.ldb"):
                    out.add(os.path.join(work, arc), arcname=arc)
                else:
                    out.addfile(m, tar.extractfile(m) if m.isreg() else None)
            info = tarfile.TarInfo("etc/smb.conf")
            info.size, info.mode, info.mtime = len(conf), 0o644, mem["state/etc/smb.conf"].mtime
            out.addfile(info, io.BytesIO(conf))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("smp-dc: backup: prepared for the restore%s" % (f" (old {name} removed)" if dropped else ""), file=sys.stderr)


def clear_backup_markers(path: str) -> None:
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


def main() -> None:
    argc = {"check": 3, "size": 3, "unpack": 4, "prep": 5}
    if len(sys.argv) < 2 or argc.get(sys.argv[1]) != len(sys.argv):
        fail("usage: backup-tool.py check FILE | unpack FILE STAGE | size FILE | prep FILE OUT NAME")
    tar = open_tar(sys.argv[2])
    try:
        mem = members(tar)
        if sys.argv[1] == "size":
            if "sysvol.tar.gz" not in mem or not mem["sysvol.tar.gz"].isreg() or "private/sam.ldb" not in mem:
                fail("not a domain backup")
            print(unpacked_size(tar, mem))
            return
        count = verify(tar, mem)
        print(f"smp-dc: backup: {count} files verified", file=sys.stderr)
        if sys.argv[1] == "unpack":
            unpack(tar, mem, sys.argv[3])
            clear_backup_markers(os.path.join(sys.argv[3], "private", "sam.ldb"))
        elif sys.argv[1] == "prep":
            prep(tar, mem, sys.argv[3], sys.argv[4])
    except (tarfile.TarError, OSError, EOFError, zlib_error) as e:
        fail(f"damaged archive: {e}")


zlib_error: type[Exception]
try:
    import zlib
    zlib_error = zlib.error
except ImportError:  # pragma: no cover
    zlib_error = OSError

if __name__ == "__main__":
    main()
