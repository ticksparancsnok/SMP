# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Installer files on the server's disk, and handing them out without flooding the network.

Layout under SMP_SOFTWARE_DIR (a Docker volume in the stack), one folder per school
(unit) so that schools sharing one SMP stack never share files or bytes:

    <org_id>/files/<sha256>        every installer the school uploaded, once per content
    <org_id>/incoming/<id>.part    uploads still arriving

Uploads are streamed to disk (installers are often hundreds of MB; nothing is held in
memory), hashed on the way, and checked to really be an .msi / .exe by their first bytes.

Downloads: only signed agents whose computer should have the package get the file
(api.py; installers can contain license keys, so they are not public like the agent).
Schools often have 100 Mbps: DownloadSlots caps how many computers download at once
(Settings: max_parallel_downloads); the others are told to come back later.
"""

from __future__ import annotations

import contextlib
import hashlib
import itertools
import logging
import os
import re
import shutil
import time
import uuid
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Protocol

from fastapi import status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import delete, exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.config import get_settings
from smp.core.errors import AppError

log = logging.getLogger(__name__)

# Windows Installer packages are OLE compound files; programs start with "MZ".
MSI_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
EXE_MAGIC = b"MZ"
KINDS = {".msi": ("msi", MSI_MAGIC), ".exe": ("exe", EXE_MAGIC)}
# Keep this much disk free after an upload: a full disk would stop the database too.
# Checked before the upload starts and again while it arrives (a body without a length,
# or several uploads at once, would otherwise pass a check made once).
FREE_MARGIN = 1024**3
# An upload no package uses is kept this long (time to fill in the package form).
ORPHAN_TTL = timedelta(days=1)
# Files and partial uploads younger than this are never removed (an upload may be
# between "file stored" and "row committed").
FILE_GRACE_S = 3600
# After a database restore (tools/backup.sh --restore, upgrade.sh --rollback) the restored database doesn't know
# the installers uploaded since its backup. Until the time (Unix seconds) in this file of the software folder
# they are kept (going back to the database from before the restore needs them); tools/db-backup.sh writes it.
HOLD_FILE = ".keep-unused-until"
WRITE_CHUNK = 1024 * 1024
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def root() -> Path:
    """SMP_SOFTWARE_DIR, or 503 when this server has nowhere to keep installers."""
    folder = get_settings().software_dir
    if not folder:
        raise AppError(status.HTTP_503_SERVICE_UNAVAILABLE, "software.no_storage",
                       "this SMP server has no folder for installers (SMP_SOFTWARE_DIR)")
    return Path(folder)


def org_root(org_id: uuid.UUID) -> Path:
    """The school's own folder (its name is the org id, never anything a user typed)."""
    return root() / str(org_id)


def file_path(org_id: uuid.UUID, sha256: str) -> Path:
    if not SHA256_RE.match(sha256):  # it becomes a path: never anything else than hex
        raise ValueError("not a SHA-256")
    return org_root(org_id) / "files" / sha256


def clean_file_name(name: str) -> str:
    """The base name only (an upload's name is just a label), without control characters."""
    base = PurePosixPath(name.replace("\\", "/")).name
    return "".join(c for c in base if c.isprintable())[:255].strip()


@dataclass(frozen=True)
class Received:
    sha256: str
    size: int
    kind: str  # "msi" | "exe"
    file_name: str


def _bad_file() -> AppError:
    return AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "software.bad_file",
                    "only Windows Installer packages (.msi) and programs (.exe) can be uploaded")


def _too_large(limit: int) -> AppError:
    return AppError(status.HTTP_413_CONTENT_TOO_LARGE, "software.too_large",
                    f"the file is larger than {limit // 1024**2} MB", max_mb=limit // 1024**2)


def _write(f: BinaryIO, hasher, data: bytes) -> None:
    # In a worker thread: hashing and disk writes shouldn't hold up the event loop.
    hasher.update(data)
    f.write(data)


def _finish(f: BinaryIO) -> None:
    f.flush()
    os.fsync(f.fileno())
    f.close()


class Upload(Protocol):
    """What receive() reads of the request: its headers and its body, as a stream."""

    @property
    def headers(self) -> Mapping[str, str]: ...

    def stream(self) -> AsyncIterator[bytes]: ...


def _disk_full() -> AppError:
    return AppError(status.HTTP_507_INSUFFICIENT_STORAGE, "software.disk_full",
                    "not enough free disk space on the SMP server for this file")


def _over_quota(quota: int) -> AppError:
    return AppError(status.HTTP_507_INSUFFICIENT_STORAGE, "software.quota_exceeded",
                    f"this school's installers would use more than {quota // 1024**2} MB",
                    quota_mb=quota // 1024**2)


@dataclass
class _Incoming:
    """An upload arriving right now."""

    org_id: uuid.UUID
    declared: int  # its Content-Length (0: none given)
    written: int = 0

    @property
    def still_coming(self) -> int:
        return max(self.declared - self.written, 0)


# The uploads arriving right now (one server process): each check counts the others too, so two uploads that each
# fit alone can't fill the disk (or a school's quota) together.
_incoming: dict[int, _Incoming] = {}
_upload_ids = itertools.count()


def _others(me: int, org_id: uuid.UUID | None = None) -> tuple[int, int]:
    """(bytes the other uploads still announce, bytes those of `org_id` hold or announce)."""
    others = [u for k, u in _incoming.items() if k != me]
    return (sum(u.still_coming for u in others),
            sum(max(u.declared, u.written) for u in others if u.org_id == org_id))


def _check_room(base: Path, me: int, quota: int, stored: int, writing: int = 0) -> None:
    """Room for what upload `me` is about to write (`writing` bytes) and what it still announces, next to the others:
    on the disk (keeping FREE_MARGIN free) and in the school's quota (`quota` bytes, 0: none; `stored`: what its
    installers use already)."""
    upload = _incoming[me]
    still_coming, org_in_flight = _others(me, upload.org_id)
    if shutil.disk_usage(base).free < writing + upload.still_coming + still_coming + FREE_MARGIN:
        raise _disk_full()
    if quota and stored + org_in_flight + max(upload.declared, upload.written) > quota:
        raise _over_quota(quota)


async def receive(request: Upload, file_name: str, org_id: uuid.UUID, stored: int = 0) -> Received:
    """Store the request body as an installer in the school's folder. Raises AppError for anything that isn't
    one (checked by extension AND content), too large, no room on the disk, or more than the school's quota
    (SMP_SOFTWARE_UNIT_QUOTA_BYTES; `stored`: the bytes its installers use already)."""
    base = org_root(org_id)
    name = clean_file_name(file_name)
    kind, magic = KINDS.get(Path(name).suffix.lower(), (None, b""))
    if not name or kind is None:
        raise _bad_file()
    limit = get_settings().software_max_upload_bytes
    quota = get_settings().software_unit_quota_bytes
    declared = int(request.headers.get("content-length") or 0)
    if declared > limit:
        raise _too_large(limit)
    for sub in ("files", "incoming"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    me = next(_upload_ids)
    _incoming[me] = _Incoming(org_id, declared)
    try:
        _check_room(base, me, quota, stored)
        return await _receive(request, base, name, kind, magic, limit, me, quota, stored)
    finally:
        del _incoming[me]


async def _receive(request: Upload, base: Path, name: str, kind: str, magic: bytes, limit: int, me: int, quota: int,
                   stored: int) -> Received:
    upload = _incoming[me]
    part = base / "incoming" / f"{uuid.uuid4().hex}.part"
    hasher = hashlib.sha256()
    size, head, buf = 0, b"", bytearray()
    f = await run_in_threadpool(open, part, "wb")
    try:
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise _too_large(limit)
            if len(head) < len(MSI_MAGIC):
                head += chunk[: len(MSI_MAGIC) - len(head)]
                if len(head) >= len(magic) and not head.startswith(magic):
                    raise _bad_file()  # say so at once, not after 2 GB
            buf += chunk
            if len(buf) >= WRITE_CHUNK:
                upload.written = size
                _check_room(base, me, quota, stored, len(buf))  # before each write: the disk is shared with the database
                await run_in_threadpool(_write, f, hasher, bytes(buf))
                buf.clear()
        if buf:
            upload.written = size
            _check_room(base, me, quota, stored, len(buf))
            await run_in_threadpool(_write, f, hasher, bytes(buf))
        await run_in_threadpool(_finish, f)
        if size == 0 or not head.startswith(magic):
            raise _bad_file()
    except BaseException:  # also a client that went away (ClientDisconnect), or cancellation
        f.close()
        part.unlink(missing_ok=True)
        raise

    digest = hasher.hexdigest()
    target = base / "files" / digest
    if target.exists():
        part.unlink(missing_ok=True)
        os.utime(target)  # "recent": the clean-up below leaves it alone until our row exists
    else:
        os.replace(part, target)
    return Received(sha256=digest, size=size, kind=kind, file_name=name)


async def collect_garbage(db: AsyncSession) -> int:
    """Remove uploads no package uses (after ORPHAN_TTL), files no upload row refers to,
    and abandoned partial uploads. Returns how many files were deleted. Safe to run any
    time; a failure only means leftovers stay until the next run."""
    from smp.modules.software.models import SoftwarePackage, SoftwareUpload

    cutoff = datetime.now(UTC) - ORPHAN_TTL
    used = exists().where(SoftwarePackage.upload_id == SoftwareUpload.id)
    await db.execute(delete(SoftwareUpload).where(SoftwareUpload.created_at < cutoff, ~used))
    await db.commit()
    folder = get_settings().software_dir
    if not folder:
        return 0
    keep: dict[str, set[str]] = {}
    for org_id, sha256 in (await db.execute(select(SoftwareUpload.org_id, SoftwareUpload.sha256).distinct())).all():
        keep.setdefault(str(org_id), set()).add(sha256)
    return await run_in_threadpool(_remove_unused_files, Path(folder), keep)


def _remove_unused_files(base: Path, keep: dict[str, set[str]] | None) -> int:
    """Per school folder (<org_id>); a folder of a school without uploads keeps nothing.
    Anything else in the software folder (e.g. a pre-1.1 `files/`) is left alone."""
    removed = 0
    if not base.is_dir():
        return 0
    if _held(base):
        keep = None  # every installer stays; only abandoned partial uploads go
    for org_dir in base.iterdir():
        try:
            uuid.UUID(org_dir.name)
        except ValueError:
            continue
        if org_dir.is_dir():
            removed += _remove_unused_in(org_dir, None if keep is None else keep.get(org_dir.name, set()))
    return removed


def _held(base: Path) -> bool:
    """Whether HOLD_FILE says to keep unused installers for now (a file that has run out is removed)."""
    hold = base / HOLD_FILE
    try:
        until = int(hold.read_text(encoding="ascii").strip())
    except FileNotFoundError:
        return False
    except (OSError, ValueError, UnicodeDecodeError) as e:
        log.warning("software: can't read %s (%s): keeping every installer", hold, e)
        return True
    if time.time() < until:
        log.info("software: a restore asked to keep installers the database doesn't know until %s", time.ctime(until))
        return True
    with contextlib.suppress(OSError):
        hold.unlink(missing_ok=True)
    return False


def _remove_unused_in(base: Path, keep: set[str] | None) -> int:
    """`keep` None: no installer is removed (HOLD_FILE)."""
    now, removed = time.time(), 0
    for sub, wanted in (("files", lambda p: keep is None or p.name in keep), ("incoming", lambda p: False)):
        folder = base / sub
        if not folder.is_dir():
            continue
        for p in folder.iterdir():
            try:
                if wanted(p) or not p.is_file() or now - p.stat().st_mtime < FILE_GRACE_S:
                    continue
                p.unlink()
                removed += 1
            except OSError as e:
                log.warning("software: couldn't remove %s: %s", p, e)
    if removed:
        log.info("software: removed %d unused installer file(s)", removed)
    return removed


# --------------------------------------------------------------------------- downloads


class DownloadSlots:
    """How many computers download installers right now (one server process), counted
    per `key`: per school (unit), so that one school's downloads never use up another's
    slots (each school's limit is its own setting, for its own network).

    Everything here runs on the event loop thread, so no lock is needed. A lease that
    was never released (a response that never started streaming) expires after
    `stale_after` seconds, so a slot can't stay taken forever."""

    def __init__(self, stale_after: float = 6 * 3600, clock=time.monotonic) -> None:
        self._leases: dict[int, tuple[object, float]] = {}  # lease id -> (key, when it was taken)
        self._next = 0
        self._stale_after = stale_after
        self._clock = clock

    def try_acquire(self, limit: int, key: object = None) -> Lease | None:
        now = self._clock()
        self._leases = {i: (k, t) for i, (k, t) in self._leases.items() if now - t < self._stale_after}
        if self.active_for(key) >= limit:
            return None
        self._next += 1
        self._leases[self._next] = (key, now)
        return Lease(self, self._next)

    @property
    def active(self) -> int:
        return len(self._leases)

    def active_for(self, key: object) -> int:
        return sum(1 for k, _ in self._leases.values() if k == key)

    def _release(self, lease_id: int) -> None:
        self._leases.pop(lease_id, None)


class Lease:
    def __init__(self, slots: DownloadSlots, lease_id: int) -> None:
        self._slots, self._id = slots, lease_id

    def release(self) -> None:  # idempotent
        self._slots._release(self._id)


class RangeNotSatisfiable(Exception):
    pass


def parse_range(value: str | None, size: int) -> tuple[int, int] | None:
    """A single `Range: bytes=...` as (first, last) byte, or None for the whole file
    (no header, or one we don't support: several ranges). Lets an interrupted download
    continue where it stopped instead of starting a 500 MB file over."""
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
