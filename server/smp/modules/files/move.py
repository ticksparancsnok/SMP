# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Moving the users' files to another store: `smp files-store prepare|copy|check`, run by tools/files-storage.sh in
a one-off server container (as the `smp` user, so everything it writes is the server's).

    prepare  makes a folder (a mounted share) a store: writes its marker (storage.STORE_MARKER) and runs the
             server's own check on it. Refuses a folder that holds files and no marker, or another store's marker.
    copy     copies every content the target lacks. Contents never change once written (they are kept under their
             SHA-256), so this is "copy what's missing": safe to run again, and the second run (with the server
             stopped) only moves what came in meanwhile. Each content is checked against its SHA-256 while it is
             read, and read back from the target and checked again; a damaged one is reported, never copied.

The source is never changed: going back is the same copy in the other direction.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from smp.modules.files.storage import HOLD_FILE, RESTORE_ID_FILE, SHA256_RE, STORE_MARKER, check_store, valid_store_id

log = logging.getLogger(__name__)

_CHUNK = 1024 * 1024
# What a fresh file system or a share may hold before SMP has written anything.
_IGNORED = {"lost+found", ".snapshot", ".zfs", "#recycle", "$RECYCLE.BIN", "System Volume Information"}


class MoveError(Exception):
    """What stops the command; the message says why."""


def prepare(base: Path, store_id: str) -> None:
    """Makes `base` the store `store_id` (or finds it is already), then checks it as the server will."""
    if not valid_store_id(store_id):
        raise MoveError("the store id must be 8-64 letters, digits or '-'")
    if not base.is_dir():
        raise MoveError(f"{base} is not a folder (is the share mounted?)")
    marker = base / STORE_MARKER
    try:
        found = marker.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        found = None
    except (OSError, UnicodeDecodeError) as e:
        raise MoveError(f"can't read {marker}: {e}") from e
    if found is not None and found != store_id:
        raise MoveError(f"this folder is another store already (its id is {found[:64]}): if it is this server's "
                        "earlier one, use that id (tools/files-storage.sh --store-id), else choose an empty folder")
    if found is None:
        try:
            others = sorted(p.name for p in base.iterdir() if p.name not in _IGNORED)
        except OSError as e:
            raise MoveError(f"can't list {base}: {e.strerror or e}") from e
        if others:
            raise MoveError(f"the folder isn't empty ({', '.join(others[:5])}{', ...' if len(others) > 5 else ''}): "
                            "give SMP an empty folder of its own")
        part = base / f"{STORE_MARKER}.part"
        try:
            with open(part, "w", encoding="ascii") as f:
                f.write(store_id + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(part, marker)
        except OSError as e:
            with contextlib.suppress(OSError):
                part.unlink(missing_ok=True)
            raise MoveError(f"can't write to {base}: {e.strerror or e} (files must be writable by uid 10001)") from e
    if problem := check_store(base, store_id):
        raise MoveError(problem)


@dataclass
class CopyResult:
    copied: int = 0
    already: int = 0
    copied_bytes: int = 0
    problems: list[str] = field(default_factory=list)


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _contents(src: Path):
    """(org folder name, sha256, path) of every content under src (storage.py's layout)."""
    for org_dir in sorted(src.iterdir()):
        try:
            uuid.UUID(org_dir.name)
        except ValueError:
            continue
        blobs = org_dir / "blobs"
        if not blobs.is_dir():
            continue
        for p in sorted(blobs.glob("??/*")):
            if SHA256_RE.match(p.name) and p.parent.name == p.name[:2] and p.is_file():
                yield org_dir.name, p.name, p


def _copy_one(src: Path, org: str, sha256: str, dst: Path) -> int:
    """Copies one content into dst (via dst/<org>/incoming, so an abandoned part is cleaned up like an upload's).
    Returns its size; raises MoveError when it is damaged or doesn't read back right."""
    incoming = dst / org / "incoming"
    incoming.mkdir(parents=True, exist_ok=True)
    part = incoming / f"{uuid.uuid4().hex}.part"
    target = dst / org / "blobs" / sha256[:2] / sha256
    h, size = hashlib.sha256(), 0
    try:
        with open(src, "rb") as fin, open(part, "wb") as fout:
            while chunk := fin.read(_CHUNK):
                h.update(chunk)
                fout.write(chunk)
                size += len(chunk)
            fout.flush()
            os.fsync(fout.fileno())
        if h.hexdigest() != sha256:
            raise MoveError(f"{org}/{sha256}: damaged in the source (its contents don't match its SHA-256): not copied")
        target.parent.mkdir(parents=True, exist_ok=True)
        os.replace(part, target)
    finally:
        with contextlib.suppress(OSError):
            part.unlink(missing_ok=True)
    if _hash_file(target) != sha256:
        with contextlib.suppress(OSError):
            target.unlink()
        raise MoveError(f"{org}/{sha256}: read back differently from the target: removed there")
    return size


def _copy_small(src: Path, dst: Path) -> None:
    """A restore's hold and id (storage.HOLD_FILE, RESTORE_ID_FILE): the target gets the source's, or none."""
    for name in (HOLD_FILE, RESTORE_ID_FILE):
        s, d = src / name, dst / name
        if s.is_file():
            part = dst / f"{name}.part"
            part.write_bytes(s.read_bytes())
            os.replace(part, d)
        else:
            d.unlink(missing_ok=True)


def copy(src: Path, dst: Path) -> CopyResult:
    """Copies every content of src that dst lacks (see the module's docstring)."""
    if not src.is_dir():
        raise MoveError(f"{src} is not a folder")
    if not dst.is_dir():
        raise MoveError(f"{dst} is not a folder (is the share mounted?)")
    if src.resolve() == dst.resolve():
        raise MoveError("the source and the target are the same folder")
    out = CopyResult()
    for org, sha256, path in _contents(src):
        target = dst / org / "blobs" / sha256[:2] / sha256
        try:
            if target.is_file() and target.stat().st_size == path.stat().st_size:
                out.already += 1
                continue
            out.copied_bytes += _copy_one(path, org, sha256, dst)
            out.copied += 1
        except MoveError as e:
            out.problems.append(str(e))
        except OSError as e:
            out.problems.append(f"{org}/{sha256}: {e.strerror or e}")
    try:
        _copy_small(src, dst)
    except OSError as e:
        out.problems.append(f"the restore's hold and id: {e.strerror or e}")
    return out
