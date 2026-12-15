# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The users' files on the server's disk, and the rules for their names.

Layout under SMP_FILES_DIR (a Docker volume in the stack), one folder named after the school's org_id:

    <org_id>/blobs/<sha256[:2]>/<sha256>   file contents, once per content (two users saving the same
                                           worksheet store it once; quotas still count it for each)
    <org_id>/incoming/<random>.part        uploads still arriving
    .keep-unused-until, .restore-id       after a database restore (HOLD_FILE, RESTORE_ID_FILE)

Names: the files end up in Documents\\SMP on the school's Windows PCs, so every path must be one Windows can
create there (clean_path). Checked here, on the server, for every path from the browser and the PCs alike.

Clean-up (collect_garbage, at startup and every few hours): tombstones older than TOMBSTONE_TTL, contents no
file uses any more, abandoned partial uploads.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import re
import shutil
import time
import unicodedata
import uuid
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import BinaryIO, Protocol

from fastapi import status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.config import get_settings
from smp.core.errors import AppError

log = logging.getLogger(__name__)

# The largest file at all, whatever the settings say: a PC's upload is signed as a whole, so the server holds its
# body in memory (agent api.authenticate_agent). Bigger files are a later step (#58).
MAX_FILE_BYTES_CAP = 25 * 1024**2
# Keep this much disk free after an upload (a full disk would stop the database too).
FREE_MARGIN = 1024**3
# A deletion is remembered this long, so that a PC that was off learns about it. A PC that last synced before the
# oldest one still remembered gets the whole list instead (api.agent_changes, FileSpace.purged_revision).
TOMBSTONE_TTL = timedelta(days=30)
# Contents and partial uploads younger than this are never removed (an upload may be between "file stored" and
# "row committed").
FILE_GRACE_S = 3600
WRITE_CHUNK = 1024 * 1024
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Path rules (clean_path). Windows can't create these names, or treats them as devices.
MAX_DEPTH = 8  # folders above a file
MAX_NAME = 255
MAX_PATH = 400
_BAD_CHARS = set('<>:"|?*\\')
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
             *(f"COM{i}" for i in "123456789¹²³"), *(f"LPT{i}" for i in "123456789¹²³")}
# The PC's agent keeps its partial downloads in this folder of Documents\SMP: never a user's name.
AGENT_WORK_DIR = ".smp-sync"

# After a database restore (tools/db-backup.sh smp_files_restored writes both into SMP_FILES_DIR):
# - HOLD_FILE: until this time (Unix seconds) no content is removed as unused. The restored database doesn't know
#   the files made after its backup, but their contents are still needed: the PCs give those files back, and going
#   back to the database from before the restore needs them too.
# - RESTORE_ID_FILE: a new random id per restore. A space that hasn't seen it yet was restored (api.agent_changes).
HOLD_FILE = ".keep-unused-until"
RESTORE_ID_FILE = ".restore-id"
_RESTORE_ID_RE = re.compile(r"^[0-9A-Za-z-]{1,64}$")


def restore_id() -> str:
    """The id of the last database restore ("" when there was none, or the server has no files folder)."""
    folder = get_settings().files_dir
    if not folder:
        return ""
    try:
        value = (Path(folder) / RESTORE_ID_FILE).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return ""
    except (OSError, UnicodeDecodeError) as e:
        log.warning("files: can't read %s (%s): taking it as no restore", RESTORE_ID_FILE, e)
        return ""
    if not _RESTORE_ID_RE.match(value):
        log.warning("files: %s holds no valid id: taking it as no restore", RESTORE_ID_FILE)
        return ""
    return value


def _held(base: Path) -> bool:
    """Whether HOLD_FILE says to keep unused contents for now (a file that has run out is removed)."""
    hold = base / HOLD_FILE
    try:
        until = int(hold.read_text(encoding="ascii").strip())
    except FileNotFoundError:
        return False
    except (OSError, ValueError, UnicodeDecodeError) as e:
        log.warning("files: can't read %s (%s): keeping every content", hold, e)
        return True
    if time.time() < until:
        log.info("files: a restore asked to keep contents the database doesn't know until %s", time.ctime(until))
        return True
    with contextlib.suppress(OSError):
        hold.unlink(missing_ok=True)
    return False


def root() -> Path:
    """SMP_FILES_DIR, or 503 when this server has nowhere to keep files."""
    folder = get_settings().files_dir
    if not folder:
        raise AppError(status.HTTP_503_SERVICE_UNAVAILABLE, "files.no_storage",
                       "this SMP server has no folder for users' files (SMP_FILES_DIR)")
    return Path(folder)


def org_root(org_id: uuid.UUID) -> Path:
    """The school's own folder (its name is the org id, never anything a user typed)."""
    return root() / str(org_id)


def blob_path(org_id: uuid.UUID, sha256: str) -> Path:
    if not SHA256_RE.match(sha256):  # it becomes a path: never anything else than hex
        raise ValueError("not a SHA-256")
    return org_root(org_id) / "blobs" / sha256[:2] / sha256


# --------------------------------------------------------------------------- names


def bad_path(reason: str, path: str) -> AppError:
    return AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "files.bad_path",
                    f"{path!r} can't be used as a file or folder name: {reason}", reason=reason)


def path_key(path: str) -> str:
    """What makes two paths the same file on Windows: letter case doesn't count. Upper case one character at a
    time, like NTFS (str.upper() would turn "ß" into "SS", two names Windows keeps apart)."""
    return "".join(u if len(u := c.upper()) == 1 else c for c in path)


def clean_path(raw: str) -> str:
    """The path a user or a PC sent, as stored: "/"-separated, relative, in NFC, every part a name Windows can
    create. Raises 422 files.bad_path (with a `reason`) for anything else; nothing is silently renamed, so what
    is stored is what the user typed."""
    path = unicodedata.normalize("NFC", (raw or "").replace("\\", "/")).strip("/")
    if not path:
        raise bad_path("empty", raw)
    if len(path) > MAX_PATH:
        raise bad_path("too_long", raw)
    parts = path.split("/")
    if len(parts) > MAX_DEPTH + 1:
        raise bad_path("too_deep", raw)
    for part in parts:
        if not part or part in (".", ".."):
            raise bad_path("empty_part", raw)
        if len(part) > MAX_NAME:
            raise bad_path("name_too_long", raw)
        if any(c in _BAD_CHARS or ord(c) < 32 or ord(c) == 127 for c in part):
            raise bad_path("bad_character", raw)
        if part[-1] in ". ":
            raise bad_path("trailing_dot_or_space", raw)
        if part.split(".")[0].rstrip(" ").upper() in _RESERVED:
            raise bad_path("reserved_name", raw)
    if path_key(parts[0]) == path_key(AGENT_WORK_DIR):
        raise bad_path("reserved_name", raw)
    return "/".join(parts)


def parent_of(path: str) -> str:
    """"a/b/c.txt" -> "a/b"; a top-level name -> ""."""
    return path.rpartition("/")[0]


def ancestors(path: str) -> list[str]:
    """The folders above `path`: "a/b/c.txt" -> ["a", "a/b"]."""
    parts = path.split("/")[:-1]
    return ["/".join(parts[: i + 1]) for i in range(len(parts))]


# --------------------------------------------------------------------------- contents


def too_large(limit: int) -> AppError:
    return AppError(status.HTTP_413_CONTENT_TOO_LARGE, "files.too_large",
                    f"the file is larger than {limit / 1024**2:g} MB", max_bytes=limit)


def disk_full() -> AppError:
    return AppError(status.HTTP_507_INSUFFICIENT_STORAGE, "files.disk_full",
                    "not enough free disk space on the SMP server for this file")


class Upload(Protocol):
    """What receive() reads of the request: its headers and its body, as a stream."""

    @property
    def headers(self) -> Mapping[str, str]: ...

    def stream(self) -> AsyncIterator[bytes]: ...


def _write(f: BinaryIO, hasher, data: bytes) -> None:
    # In a worker thread: hashing and disk writes shouldn't hold up the event loop.
    hasher.update(data)
    f.write(data)


def _finish(f: BinaryIO) -> None:
    f.flush()
    os.fsync(f.fileno())
    f.close()


def _check_disk(base: Path, writing: int) -> None:
    if shutil.disk_usage(base).free < writing + FREE_MARGIN:
        raise disk_full()


def _place(base: Path, part: Path, digest: str) -> None:
    """Move a finished upload to its content's place (or drop it: the content is there already)."""
    target = base / "blobs" / digest[:2] / digest
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        part.unlink(missing_ok=True)
        os.utime(target)  # "recent": the clean-up leaves it alone until our row exists
    else:
        os.replace(part, target)


def _prepare(org_id: uuid.UUID) -> Path:
    base = org_root(org_id)
    (base / "incoming").mkdir(parents=True, exist_ok=True)
    return base


async def receive(request: Upload, org_id: uuid.UUID, limit: int) -> tuple[str, int]:
    """Store a browser's upload (streamed: not held in memory) and return its (sha256, size). Raises 413
    files.too_large past `limit` bytes, 507 files.disk_full when the disk would get too full."""
    declared = int(request.headers.get("content-length") or 0)
    if declared > limit:
        raise too_large(limit)
    base = await run_in_threadpool(_prepare, org_id)
    _check_disk(base, declared)
    part = base / "incoming" / f"{uuid.uuid4().hex}.part"
    hasher = hashlib.sha256()
    size, buf = 0, bytearray()
    f = await run_in_threadpool(open, part, "wb")
    try:
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise too_large(limit)
            buf += chunk
            if len(buf) >= WRITE_CHUNK:
                _check_disk(base, len(buf))
                await run_in_threadpool(_write, f, hasher, bytes(buf))
                buf.clear()
        if buf:
            _check_disk(base, len(buf))
            await run_in_threadpool(_write, f, hasher, bytes(buf))
        await run_in_threadpool(_finish, f)
    except BaseException:  # also a client that went away (ClientDisconnect), or cancellation
        f.close()
        part.unlink(missing_ok=True)
        raise
    digest = hasher.hexdigest()
    await run_in_threadpool(_place, base, part, digest)
    return digest, size


def _store_bytes(org_id: uuid.UUID, data: bytes) -> str:
    base = _prepare(org_id)
    _check_disk(base, len(data))
    digest = hashlib.sha256(data).hexdigest()
    part = base / "incoming" / f"{uuid.uuid4().hex}.part"
    try:
        with open(part, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        _place(base, part, digest)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return digest


async def store_bytes(org_id: uuid.UUID, data: bytes) -> str:
    """Store a body already in memory (a PC's signed upload); its sha256."""
    return await run_in_threadpool(_store_bytes, org_id, data)


# --------------------------------------------------------------------------- clean-up


async def collect_garbage(db: AsyncSession) -> int:
    """Forget old tombstones, then remove contents no file uses and abandoned partial uploads. Returns how many
    files were deleted from the disk. Safe to run any time; a failure only leaves leftovers for the next run."""
    from smp.modules.files.models import FileEntry, FileSpace

    cutoff = datetime.now(UTC) - TOMBSTONE_TTL
    old = (FileEntry.deleted.is_(True)) & (FileEntry.deleted_at < cutoff)
    # A space whose tombstones go remembers the newest of them: a PC that synced before it gets the whole list.
    newest = (select(FileEntry.owner_id, func.max(FileEntry.revision).label("rev"))
              .where(old).group_by(FileEntry.owner_id).subquery())
    await db.execute(update(FileSpace).where(FileSpace.owner_id == newest.c.owner_id,
                                             FileSpace.purged_revision < newest.c.rev)
                     .values(purged_revision=newest.c.rev))
    await db.execute(delete(FileEntry).where(old))
    await db.commit()
    folder = get_settings().files_dir
    if not folder:
        return 0
    keep: dict[str, set[str]] = {}
    for org_id, sha256 in (await db.execute(
        select(FileEntry.org_id, FileEntry.sha256).where(FileEntry.deleted.is_(False), FileEntry.sha256.is_not(None))
        .distinct()
    )).all():
        if sha256:
            keep.setdefault(str(org_id), set()).add(sha256)
    return await run_in_threadpool(_remove_unused_files, Path(folder), keep)


def _remove_unused_files(base: Path, keep: dict[str, set[str]]) -> int:
    """Per school folder (<org_id>); anything else in the files folder is left alone."""
    removed = 0
    if not base.is_dir():
        return 0
    now, held = time.time(), _held(base)
    for org_dir in base.iterdir():
        try:
            uuid.UUID(org_dir.name)
        except ValueError:
            continue
        wanted = keep.get(org_dir.name, set())
        # (abandoned partial uploads go even while a restore holds the contents: they are never anybody's file)
        candidates = [*([] if held else (org_dir / "blobs").glob("??/*")), *(org_dir / "incoming").glob("*")]
        for p in candidates:
            try:
                if (p.parent.parent.name == "blobs" and p.name in wanted) or not p.is_file() \
                        or now - p.stat().st_mtime < FILE_GRACE_S:
                    continue
                p.unlink()
                removed += 1
            except OSError as e:
                log.warning("files: couldn't remove %s: %s", p, e)
    if removed:
        log.info("files: removed %d unused file(s)", removed)
    return removed


# --------------------------------------------------------------------------- downloads


class RangeNotSatisfiable(Exception):
    pass


def parse_range(value: str | None, size: int) -> tuple[int, int] | None:
    """A single `Range: bytes=...` as (first, last) byte, or None for the whole file (no header, or several
    ranges, which aren't supported). Lets a browser continue an interrupted download."""
    if not value:
        return None
    m = re.fullmatch(r"\s*bytes=(\d*)-(\d*)\s*", value)
    if not m or m.groups() == ("", ""):
        return None
    first, last = m.groups()
    if first == "":  # the last N bytes
        n = int(last)
        if n == 0:
            raise RangeNotSatisfiable
        return max(0, size - n), size - 1
    start = int(first)
    end = min(int(last), size - 1) if last else size - 1
    if start >= size or start > end:
        raise RangeNotSatisfiable
    return start, end
