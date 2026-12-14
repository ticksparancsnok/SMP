# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The users' files in the scheduled backups: `smp files-backup export|list|keep|missing|import`, run by
tools/db-backup.sh in a one-off server container (stdin -> stdout, like `smp backup`), so the host never needs
the files volume's permissions and the key reaches only that container.

The contents never change (storage.py keeps each under its SHA-256), so the backups keep them in one **store**
next to the dated backups, each added once: backups/scheduled/files/<name[:2]>/<name>.smpbackup, one encrypted
stream each (smp/core/backup.py). <name> is an HMAC of the unit and the SHA-256 under SMP_BACKUP_KEY: the store
(and its copy off the server) tells neither which unit a file belongs to nor its hash (which would let someone
check whether a known file is there). Each dated backup gets an **index**, files-index.smpbackup: the unit and
SHA-256 of every content on the volume when it was made (encrypted too). A restore puts back the contents its
index lists that the volume lacks; the clean-up of the store keeps what any remaining index lists.

    export    stdin: the names in the store, one per line. stdout: a tar of `files/<name[:2]>/<name>.smpbackup`
              for every content not there yet, and `files-index.smpbackup`
    list      stdin: an index. stdout: its lines (<org_id>/<sha256>)
    keep      stdin: a tar of indexes. stdout: the store names any of them lists
    missing   stdin: an index. stdout: the store names of the contents it lists that the volume lacks
    import    stdin: a tar of an index (first) and store files. Each is decrypted, its SHA-256 checked, and written
              into the volume where it is missing. A bad one fails the command (after the others)
"""

from __future__ import annotations

import hashlib
import hmac
import io
import logging
import os
import re
import sys
import tarfile
import tempfile
import uuid
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import IO, BinaryIO, cast

from smp.core.backup import BackupError, decrypt, encrypt
from smp.modules.files.storage import SHA256_RE

log = logging.getLogger(__name__)

INDEX = "files-index.smpbackup"
STORE_DIR = "files"
SUFFIX = ".smpbackup"
_NAME_RE = re.compile(r"^[0-9a-f]{64}$")
_SPOOL = 8 * 1024**2  # in memory up to this, on disk beyond (a content is at most 25 MB)


class FilesBackupError(Exception):
    """What makes the command fail; the message says why."""


Content = tuple[str, str]  # (org id, sha256)


def store_name(key: str, org: str, sha256: str) -> str:
    """The content's name in the store: says nothing without the key."""
    return hmac.new(key.encode(), f"smp files store\0{org}/{sha256}".encode(), hashlib.sha256).hexdigest()


def store_member(name: str) -> str:
    """Its path in the store (and in export's tar)."""
    return f"{STORE_DIR}/{name[:2]}/{name}{SUFFIX}"


def _blob(base: Path, org: str, sha256: str) -> Path:
    return base / org / "blobs" / sha256[:2] / sha256


def live_contents(base: Path | None) -> list[Content]:
    """Every content on the volume (storage.py's layout), sorted; nothing without a files folder."""
    out: list[Content] = []
    if base is None or not base.is_dir():
        return out
    for org_dir in base.iterdir():
        try:
            uuid.UUID(org_dir.name)
        except ValueError:
            continue
        for p in (org_dir / "blobs").glob("??/*"):
            if SHA256_RE.match(p.name) and p.parent.name == p.name[:2] and p.is_file():
                out.append((org_dir.name, p.name))
    return sorted(out)


def _encrypted(data: BinaryIO, key: str) -> IO[bytes]:
    out = tempfile.SpooledTemporaryFile(max_size=_SPOOL)  # noqa: SIM115 - returned open, closed by the caller
    encrypt(data, cast("BinaryIO", out), key)
    out.seek(0)
    return cast("IO[bytes]", out)


def _add(tar: tarfile.TarFile, name: str, f: IO[bytes]) -> None:
    f.seek(0, os.SEEK_END)
    info = tarfile.TarInfo(name)
    info.size, info.mode = f.tell(), 0o600
    f.seek(0)
    tar.addfile(info, f)


def export(base: Path | None, have: set[str], out: BinaryIO, key: str) -> tuple[int, int]:
    """New contents and the index -> a tar on `out`. Returns (contents added, their size). A content whose bytes
    no longer match its name (a damaged disk) is left out of the backup with a warning: a copy of damage is no
    use, and the restore then gives it back from an older backup or the PCs."""
    lines, added, size = [], 0, 0
    with tarfile.open(fileobj=out, mode="w|") as tar:
        for org, sha256 in live_contents(base):
            assert base is not None
            name = store_name(key, org, sha256)
            if name not in have:
                try:
                    data = _blob(base, org, sha256).read_bytes()
                except FileNotFoundError:
                    continue  # removed by the clean-up meanwhile: no file uses it
                if hashlib.sha256(data).hexdigest() != sha256:
                    log.warning("files backup: %s/%s doesn't match its SHA-256 (damaged?): not backed up", org, sha256)
                    print(f"warning: the content {org}/{sha256} is damaged: not in this backup", file=sys.stderr)  # noqa: T201
                    continue
                with _encrypted(io.BytesIO(data), key) as f:
                    _add(tar, store_member(name), f)
                added, size = added + 1, size + len(data)
            lines.append(f"{org}/{sha256}\n")
        with _encrypted(io.BytesIO("".join(lines).encode()), key) as f:
            _add(tar, INDEX, f)
    return added, size


def read_index(src: BinaryIO, key: str) -> list[Content]:
    """An index's contents; BackupError for a wrong key or a damaged file, FilesBackupError for a bad line."""
    plain = io.BytesIO()
    decrypt(src, plain, key)
    out = []
    for line in plain.getvalue().decode("ascii").splitlines():
        org, _, sha256 = line.partition("/")
        try:
            uuid.UUID(org)
        except ValueError:
            raise FilesBackupError(f"not a files index (line {line[:80]!r})") from None
        if not SHA256_RE.match(sha256):
            raise FilesBackupError(f"not a files index (line {line[:80]!r})")
        out.append((org, sha256))
    return out


class _Hashing:
    """A file that also hashes what is written to it."""

    def __init__(self, out: BinaryIO) -> None:
        self.out, self.digest = out, hashlib.sha256()

    def write(self, b: bytes) -> int:
        self.digest.update(b)
        return self.out.write(b)


def _members(src: BinaryIO) -> Iterator[tuple[tarfile.TarInfo, BinaryIO]]:
    with tarfile.open(fileobj=src, mode="r|") as tar:
        for info in tar:
            if not info.isfile():
                continue
            f = tar.extractfile(info)
            assert f is not None
            yield info, cast("BinaryIO", f)


def keep(src: BinaryIO, key: str) -> set[str]:
    """The store names a tar of indexes lists."""
    out: set[str] = set()
    for _, f in _members(src):
        out.update(store_name(key, org, sha256) for org, sha256 in read_index(f, key))
    return out


def missing(contents: Iterable[Content], base: Path | None, key: str) -> list[str]:
    """The store names of the contents the volume lacks."""
    return sorted({store_name(key, org, sha256) for org, sha256 in contents
                   if base is None or not _blob(base, org, sha256).is_file()})


def import_(src: BinaryIO, base: Path, key: str) -> tuple[int, int, list[str]]:
    """Puts store files back into the volume, where missing. The tar's first file is the index (which says whose
    and what each store name is). Returns (written, already there, problems)."""
    names: dict[str, Content] | None = None
    written, already, problems = 0, 0, []
    for info, f in _members(src):
        if names is None:
            if Path(info.name).name != INDEX:
                raise FilesBackupError("the first file must be the backup's files-index.smpbackup")
            names = {store_name(key, org, sha256): (org, sha256) for org, sha256 in read_index(f, key)}
            continue
        name = Path(info.name).name.removesuffix(SUFFIX)
        if not _NAME_RE.match(name) or name not in names:
            problems.append(f"{info.name}: not one of this backup's contents")
            continue
        org, sha256 = names[name]
        target = _blob(base, org, sha256)
        if target.is_file():
            already += 1
            continue
        incoming = base / org / "incoming"
        incoming.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=incoming, suffix=".part")
        try:
            with os.fdopen(fd, "wb") as out:
                hashing = _Hashing(out)
                decrypt(f, hashing, key)  # type: ignore[arg-type]
                out.flush()
                os.fsync(out.fileno())
            if hashing.digest.hexdigest() != sha256:
                problems.append(f"{org}/{sha256}: the backup's copy doesn't match its SHA-256")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(tmp, target)
            written += 1
        except BackupError as e:
            problems.append(f"{org}/{sha256}: {e}")
        finally:
            Path(tmp).unlink(missing_ok=True)
    if names is None:
        raise FilesBackupError("no files-index.smpbackup in the input")
    return written, already, problems
