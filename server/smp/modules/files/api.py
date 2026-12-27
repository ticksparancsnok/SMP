# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Cloud folder endpoints (mounted at /api/v1/files). Always the caller's own folder: there is no way to name
someone else's.

The portal (session, files.own; users only, not API tokens):
    GET    /tree                          every file and folder, the usage and the limits
    GET    /content?path=                 a file (Range for resuming)
    PUT    /content?path=&base=           a file as the raw body. `base`: the sha256 of the version the client
                                          last saw, or "new" for a file it thinks doesn't exist yet; anything
                                          else than the current version -> 409 files.conflict (params.current)
    DELETE /content?path=&base=           a file, same check
    POST   /folder                        {"path"}: an empty folder
    DELETE /folder?path=                  a folder and everything in it
    POST   /move                          {"from_path", "to_path"}: rename or move a file or a folder

Settings (core.settings.read): GET /storage, where the files are kept and whether that store works.

The PCs (signed agent requests, include_in_schema=False). `sid` is the Windows user the PC syncs for: refused
unless it is still the user logged on at that PC (Device.logged_in_sid, from its heartbeats), so a PC can only
ever reach the folder of whoever sits at it right now:
    GET    /agent/changes?sid=&since=N&epoch=   what changed after revision N (deletions too); the whole list
                                          when N is 0 or older than the deletions still remembered ("full": true),
                                          or when the PC remembers more than a restored database ("reset": true)
    GET    /agent/content?sid=&path=      a file
    PUT    /agent/content?sid=&path=&base=   a file (signed as a whole, so at most storage.MAX_FILE_BYTES_CAP)
    DELETE /agent/content?sid=&path=&base=
    PUT    /agent/folder?sid=&path=       an empty folder the user made in Documents\\SMP
    DELETE /agent/folder?sid=&path=       a folder the user deleted there (only the folder itself: its files
                                          are deleted one by one, each with its own check)

Every change bumps the space's revision, which is part of the PCs' config section (FilesModule.agent_config):
the PCs where the user is logged on wake and sync at once.
"""

from __future__ import annotations

import logging
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db
from smp.core.config import get_settings
from smp.core.context import Ctx, principal_for_user, require
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import Device, DeviceStatus, User
from smp.modules.agent.api import authenticate_agent
from smp.modules.files import OWN, FilesSettings, settings_for, storage
from smp.modules.files.models import FileEntry, FileSpace

router = APIRouter()
log = logging.getLogger(__name__)

READ_CHUNK = 256 * 1024
# The most files and folders one space may hold (the PCs' sync lists them all).
MAX_ENTRIES = 5000
NEW = "new"
BASE_PATTERN = r"^(new|[0-9a-f]{64})$"


# --------------------------------------------------------------------------- schemas


class FileEntryOut(BaseModel):
    path: str
    is_folder: bool
    size: int
    sha256: str | None
    modified_at: datetime


class TreeOut(BaseModel):
    revision: int
    used_bytes: int
    quota_bytes: int
    max_file_bytes: int
    entries: list[FileEntryOut]


class FolderIn(BaseModel):
    path: str = Field(min_length=1, max_length=storage.MAX_PATH)


class MoveIn(BaseModel):
    from_path: str = Field(min_length=1, max_length=storage.MAX_PATH)
    to_path: str = Field(min_length=1, max_length=storage.MAX_PATH)


class StorageOut(BaseModel):
    """Where the users' files are (Settings -> My files, read-only: tools/files-storage.sh changes it)."""

    kind: Literal["local", "nfs", "smb", "path", "none"]
    address: str = ""  # nfs: host:/export, smb: //host/share, path: the host's folder; never a password
    reachable: bool
    problem: str = ""
    checked_at: datetime | None = None  # the last check (a file server only)
    free_bytes: int | None = None
    total_bytes: int | None = None


class AgentEntry(FileEntryOut):
    deleted: bool
    revision: int
    # Only in a `reset` answer: written after the database restore (by the portal, or by a PC that gave it back
    # already), so not the backup's version.
    fresh: bool = False


class ChangesOut(BaseModel):
    revision: int
    full: bool  # True: `entries` is every file and folder (no deletions): anything else the PC knows is gone
    # True: the database went back to a backup, and this PC synced after the backup's time: what it remembers is
    # newer than the server, so it gives back what it has instead of deleting what the server lacks (`full` too).
    reset: bool = False
    epoch: str = ""  # the last restore's id (storage.restore_id): the PC sends it back as `epoch`
    entries: list[AgentEntry]


def _out(e: FileEntry) -> FileEntryOut:
    return FileEntryOut(path=e.path, is_folder=e.is_folder, size=e.size, sha256=e.sha256, modified_at=e.modified_at)


def _agent_out(e: FileEntry) -> AgentEntry:
    return AgentEntry(path=e.path, is_folder=e.is_folder, size=e.size, sha256=e.sha256, modified_at=e.modified_at,
                      deleted=e.deleted, revision=e.revision)


# --------------------------------------------------------------------------- errors


def _conflict(current: str | None) -> AppError:
    return AppError(status.HTTP_409_CONFLICT, "files.conflict",
                    "the file was changed (or created, or deleted) since you last saw it", current=current)


def _not_found() -> AppError:
    return AppError(status.HTTP_404_NOT_FOUND, "files.not_found", "no such file or folder")


def _exists() -> AppError:
    return AppError(status.HTTP_409_CONFLICT, "files.exists", "a file or folder of that name exists already")


def _over_quota(scope: Literal["user", "school"], quota: int) -> AppError:
    return AppError(status.HTTP_507_INSUFFICIENT_STORAGE, "files.quota_exceeded",
                    f"this would use more than the {quota // 1024**2} MB allowed", scope=scope, quota_bytes=quota)


# --------------------------------------------------------------------------- the space


async def space_owner(s: AsyncSession, registry, org_id: uuid.UUID, sid: str | None) -> tuple[User, FileSpace | None] | None:
    """The user with a cloud folder behind a Windows SID, and their space (None while they have never stored
    anything); None when the SID is no SMP user's (local account, no directory module), the user is disabled, or
    they may not have a folder (guests)."""
    from smp.modules.directory.lookup import user_by_sid
    from smp.modules.directory.staff import is_domain_sid

    if not is_domain_sid(sid) or registry is None or registry.get("directory") is None:
        return None

    user = await user_by_sid(s, org_id, sid or "")
    if user is None or user.disabled or not (await principal_for_user(s, user, registry)).can(OWN):
        return None
    space = (await s.execute(select(FileSpace).where(FileSpace.owner_id == user.id))).scalar_one_or_none()
    return user, space


async def _lock_space(s: AsyncSession, org_id: uuid.UUID, owner_id: uuid.UUID) -> FileSpace:
    """The user's space, made if need be, locked until the commit: changes to one space happen one at a time (the
    revision counts them, the usage adds them up). A space that hasn't seen the last restore yet notes it first, so
    the change about to be made counts as one after the restore."""
    rid = storage.restore_id()
    await s.execute(insert(FileSpace).values(id=uuid.uuid4(), org_id=org_id, owner_id=owner_id, revision=0,
                                             used_bytes=0, purged_revision=0, restore_id=rid, restored_revision=0)
                    .on_conflict_do_nothing(index_elements=["owner_id"]))
    space = (await s.execute(select(FileSpace).where(FileSpace.owner_id == owner_id).with_for_update())).scalar_one()
    if (space.restore_id or "") != rid:
        space.restore_id, space.restored_revision = rid, space.revision
    return space


async def note_restore(s: AsyncSession, owner_id: uuid.UUID | None = None) -> int:
    """Spaces (all, or one user's) that haven't seen the last database restore note it: their revision now is the
    restored one (see agent_changes). Run at startup, before any change, and again by agent_changes. Returns how
    many spaces it changed."""
    rid = storage.restore_id()
    q = (update(FileSpace).where(func.coalesce(FileSpace.restore_id, "") != rid)
         .values(restore_id=rid, restored_revision=FileSpace.revision))
    if owner_id is not None:
        q = q.where(FileSpace.owner_id == owner_id)
    return (await s.execute(q)).rowcount or 0  # type: ignore[attr-defined]


async def _entry(s: AsyncSession, owner_id: uuid.UUID, path: str) -> FileEntry | None:
    """The row of this path (live or a tombstone), whatever the letter case."""
    return (await s.execute(select(FileEntry).where(
        FileEntry.owner_id == owner_id, FileEntry.path_key == storage.path_key(path)))).scalar_one_or_none()


async def _live_under(s: AsyncSession, owner_id: uuid.UUID, folder: str) -> list[FileEntry]:
    """Every live file and folder inside `folder` (at any depth)."""
    prefix = storage.path_key(folder) + "/"
    return list((await s.execute(select(FileEntry).where(
        FileEntry.owner_id == owner_id, FileEntry.deleted.is_(False),
        FileEntry.path_key.startswith(prefix, autoescape=True)))).scalars())


async def _check_parents(s: AsyncSession, owner_id: uuid.UUID, path: str) -> None:
    """None of the folders above `path` may be a file."""
    keys = [storage.path_key(a) for a in storage.ancestors(path)]
    if keys and await s.scalar(select(func.count()).where(
            FileEntry.owner_id == owner_id, FileEntry.deleted.is_(False), FileEntry.is_folder.is_(False),
            FileEntry.path_key.in_(keys))):
        raise AppError(status.HTTP_409_CONFLICT, "files.not_a_folder", "a folder in this path is a file")


async def _check_count(s: AsyncSession, owner_id: uuid.UUID, adding: int = 1) -> None:
    n = await s.scalar(select(func.count()).where(FileEntry.owner_id == owner_id, FileEntry.deleted.is_(False))) or 0
    if n + adding > MAX_ENTRIES:
        raise AppError(status.HTTP_507_INSUFFICIENT_STORAGE, "files.too_many",
                       f"a folder can hold at most {MAX_ENTRIES} files and folders", max_entries=MAX_ENTRIES)


async def _check_quota(s: AsyncSession, org_id: uuid.UUID, space: FileSpace, growth: int, settings: FilesSettings) -> None:
    if growth <= 0:  # making things smaller is always allowed, even over the quota (lowered since)
        return
    if space.used_bytes + growth > settings.user_quota_bytes:
        raise _over_quota("user", settings.user_quota_bytes)
    if settings.school_quota_bytes:
        # One at a time until the commit, or uploads side by side would each see room for themselves.
        await s.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"files-quota:{org_id}", 0))))
        total = await s.scalar(select(func.coalesce(func.sum(FileSpace.used_bytes), 0))
                               .where(FileSpace.org_id == org_id)) or 0
        if total + growth > settings.school_quota_bytes:
            raise _over_quota("school", settings.school_quota_bytes)


def _revive(s: AsyncSession, row: FileEntry | None, org_id: uuid.UUID, owner_id: uuid.UUID, path: str) -> FileEntry:
    """The row to write `path` into: its tombstone brought back, or a new one."""
    if row is None:
        row = FileEntry(org_id=org_id, owner_id=owner_id)
        s.add(row)
    row.path, row.path_key = path, storage.path_key(path)
    row.deleted, row.deleted_at = False, None
    return row


def _tombstone(e: FileEntry, revision: int, now: datetime) -> None:
    e.deleted, e.deleted_at, e.revision = True, now, revision


async def put_file(s: AsyncSession, org_id: uuid.UUID, owner_id: uuid.UUID, path: str, base: str, sha256: str,
                   size: int, settings: FilesSettings) -> tuple[FileEntry, bool]:
    """Store a file version (its content already in storage) if `base` is the current version. Returns the entry
    and whether anything changed. The caller commits."""
    space = await _lock_space(s, org_id, owner_id)
    row = await _entry(s, owner_id, path)
    live = row if row is not None and not row.deleted else None
    if live is not None and live.is_folder:
        raise AppError(status.HTTP_409_CONFLICT, "files.is_folder", "a folder of that name exists already")
    current = live.sha256 if live is not None else None
    if base != (current or NEW):
        raise _conflict(current)
    if live is not None and live.sha256 == sha256 and live.path == path:
        return live, False  # the same content again (a PC re-sending what it has): nothing to do
    if live is None:
        await _check_parents(s, owner_id, path)
        if await _live_under(s, owner_id, path):
            raise AppError(status.HTTP_409_CONFLICT, "files.is_folder", "a folder of that name exists already")
        await _check_count(s, owner_id)
    old = live.size if live is not None else 0
    await _check_quota(s, org_id, space, size - old, settings)
    space.revision += 1
    e = _revive(s, row, org_id, owner_id, path)
    e.is_folder, e.sha256, e.size = False, sha256, size
    e.modified_at, e.revision = datetime.now(UTC), space.revision
    space.used_bytes += size - old
    await s.flush()
    return e, True


async def delete_file(s: AsyncSession, org_id: uuid.UUID, owner_id: uuid.UUID, path: str, base: str) -> FileEntry:
    space = await _lock_space(s, org_id, owner_id)
    row = await _entry(s, owner_id, path)
    if row is None or row.deleted:
        raise _conflict(None) if base != NEW else _not_found()
    if row.is_folder:
        raise AppError(status.HTTP_409_CONFLICT, "files.is_folder", "this is a folder")
    if base != row.sha256:
        raise _conflict(row.sha256)
    space.revision += 1
    _tombstone(row, space.revision, datetime.now(UTC))
    space.used_bytes = max(space.used_bytes - row.size, 0)
    await s.flush()
    return row


async def make_folder(s: AsyncSession, org_id: uuid.UUID, owner_id: uuid.UUID, path: str) -> tuple[FileEntry | None, bool]:
    """An empty folder. Returns (its entry, whether anything changed); making one that exists is no error."""
    space = await _lock_space(s, org_id, owner_id)
    row = await _entry(s, owner_id, path)
    if row is not None and not row.deleted:
        if not row.is_folder:
            raise _exists()
        return row, False
    await _check_parents(s, owner_id, path)
    await _check_count(s, owner_id)
    space.revision += 1
    e = _revive(s, row, org_id, owner_id, path)
    e.is_folder, e.sha256, e.size = True, None, 0
    e.modified_at, e.revision = datetime.now(UTC), space.revision
    await s.flush()
    return e, True


async def delete_folder(s: AsyncSession, org_id: uuid.UUID, owner_id: uuid.UUID, path: str, *, contents: bool) -> int:
    """Delete a folder: with `contents`, everything in it too (the portal); without, only its own entry (a PC:
    files that are still there keep it, as an implied folder). Returns how many entries went."""
    space = await _lock_space(s, org_id, owner_id)
    row = await _entry(s, owner_id, path)
    marker = row if row is not None and not row.deleted else None
    if marker is not None and not marker.is_folder:
        raise AppError(status.HTTP_409_CONFLICT, "files.not_a_folder", "this is a file")
    inside = await _live_under(s, owner_id, path) if contents else []
    gone = [*([marker] if marker is not None else []), *inside]
    if not gone:
        if contents:
            raise _not_found()
        return 0
    space.revision += 1
    now = datetime.now(UTC)
    for e in gone:
        _tombstone(e, space.revision, now)
    space.used_bytes = max(space.used_bytes - sum(e.size for e in gone), 0)
    await s.flush()
    return len(gone)


async def move(s: AsyncSession, org_id: uuid.UUID, owner_id: uuid.UUID, src: str, dst: str) -> int:
    """Rename or move a file or a folder (with everything in it). Returns how many entries moved. For the PCs a
    move is a deletion at the old path and a new file at the new one (same content: they copy what they have)."""
    space = await _lock_space(s, org_id, owner_id)
    src_key, dst_key = storage.path_key(src), storage.path_key(dst)
    if dst_key.startswith(src_key + "/"):
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "files.into_itself", "a folder can't be moved into itself")
    row = await _entry(s, owner_id, src)
    marker = row if row is not None and not row.deleted else None
    moving = [*([marker] if marker is not None else []),
              *([] if marker is not None and not marker.is_folder else await _live_under(s, owner_id, src))]
    if not moving:
        raise _not_found()
    if src == dst:
        return 0
    await _check_parents(s, owner_id, dst)
    now = datetime.now(UTC)
    revision = space.revision + 1
    plans: list[tuple[FileEntry, str]] = [(e, dst + e.path[len(src):]) for e in moving]
    for _, new_path in plans:
        storage.clean_path(new_path)  # the longer prefix may push a deep path over the limits
    if src_key != dst_key:  # not only another letter case: nothing may be in the way
        for _, new_path in plans:
            target = await _entry(s, owner_id, new_path)
            if target is not None and not target.deleted:
                raise _exists()
        in_the_way = await _entry(s, owner_id, dst)  # also for a folder without an entry of its own, whose name isn't in `plans`
        if (in_the_way is not None and not in_the_way.deleted) or await _live_under(s, owner_id, dst):  # `dst` is a folder already (its files imply it)
            raise _exists()
    space.revision = revision
    for e, new_path in plans:
        if storage.path_key(new_path) == e.path_key:  # only the letter case changes: the same row
            e.path, e.revision = new_path, revision
            continue
        target = await _entry(s, owner_id, new_path)
        n = _revive(s, target, org_id, owner_id, new_path)
        n.is_folder, n.sha256, n.size, n.modified_at, n.revision = e.is_folder, e.sha256, e.size, e.modified_at, revision
        _tombstone(e, revision, now)
    await s.flush()
    return len(plans)


# --------------------------------------------------------------------------- waking the PCs


async def devices_of(s: AsyncSession, org_id: uuid.UUID, owner_id: uuid.UUID) -> list[uuid.UUID]:
    """The PCs the user is logged on at right now (by the SIDs of their domain account)."""
    from smp.modules.directory.models import KIND_USER, DirectoryObject

    sids = select(DirectoryObject.object_sid).where(
        DirectoryObject.org_id == org_id, DirectoryObject.kind == KIND_USER, DirectoryObject.smp_key == str(owner_id),
        DirectoryObject.object_sid.is_not(None))
    return list((await s.execute(select(Device.id).where(
        Device.org_id == org_id, Device.status == DeviceStatus.ACTIVE, Device.logged_in_sid.in_(sids)))).scalars())


async def _wake_events(s: AsyncSession, registry, org_id: uuid.UUID, owner_id: uuid.UUID) -> list[Event]:
    """One agent.config.changed per PC the user sits at: only their config changed (its revision)."""
    if registry is None or registry.get("directory") is None:
        return []
    return [Event(subject="agent.config.changed", org_id=org_id,
                  payload={"only_device_id": str(d), "reason": "cloud folder changed"})
            for d in await devices_of(s, org_id, owner_id)]


async def _wake(ctx: Ctx) -> None:
    for ev in await _wake_events(ctx.db, ctx.registry, ctx.org_id, ctx.principal.id):
        ctx.emit(ev.subject, ev.payload)


# --------------------------------------------------------------------------- downloads


async def _stream(path: Path, start: int, length: int):
    f = await run_in_threadpool(open, path, "rb")
    try:
        await run_in_threadpool(f.seek, start)
        remaining = length
        while remaining > 0:
            chunk = await run_in_threadpool(f.read, min(READ_CHUNK, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            yield chunk
    finally:
        f.close()


async def _send(org_id: uuid.UUID, sha256: str, size: int, range_header: str | None, *,
                name: str | None) -> StreamingResponse:
    """A file's content; `name`: as a download of that name (the portal), else the bare bytes (a PC)."""
    path = storage.blob_path(org_id, sha256)
    if not await run_in_threadpool(path.is_file):
        log.error("files: the content %s is missing from %s", sha256, path.parent)
        raise AppError(status.HTTP_404_NOT_FOUND, "files.content_missing", "the file's content is missing on the server")
    try:
        wanted = storage.parse_range(range_header, size) if size else None
    except storage.RangeNotSatisfiable:
        raise AppError(status.HTTP_416_RANGE_NOT_SATISFIABLE, "files.bad_range", "range not satisfiable",
                       headers={"Content-Range": f"bytes */{size}"}) from None
    start, end = wanted or (0, size - 1)
    length = max(end - start + 1, 0)
    headers = {"Accept-Ranges": "bytes", "Content-Length": str(length), "Cache-Control": "no-store",
               "X-Checksum-SHA256": sha256,
               # Never shown as a page of the portal: a user's .html file must not run with the portal's cookies.
               "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox"}
    if name is not None:
        ascii_name = name.encode("ascii", "replace").decode().replace('"', "_").replace("?", "_")
        headers["Content-Disposition"] = f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}"
    if wanted is not None:
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
    return StreamingResponse(_stream(path, start, length), media_type="application/octet-stream",
                             status_code=206 if wanted is not None else 200, headers=headers)


# --------------------------------------------------------------------------- the portal


def _me(ctx: Ctx) -> uuid.UUID:
    """The caller's own folder: a user's (an API token has none)."""
    if ctx.principal.kind != "user":
        raise AppError(status.HTTP_403_FORBIDDEN, "files.users_only", "only users have a cloud folder")
    return ctx.principal.id


async def usage(ctx: Ctx) -> tuple[int, int]:
    """(bytes the caller's files use, their quota)."""
    used = await ctx.db.scalar(select(FileSpace.used_bytes).where(FileSpace.owner_id == ctx.principal.id)) or 0
    return int(used), (await settings_for(ctx.db, ctx.org_id)).user_quota_bytes


@router.get("/tree", response_model=TreeOut)
async def tree(ctx: Ctx = Depends(require(OWN))):
    me = _me(ctx)
    settings = await settings_for(ctx.db, ctx.org_id)
    space = (await ctx.db.execute(select(FileSpace).where(FileSpace.owner_id == me))).scalar_one_or_none()
    entries = (await ctx.db.execute(select(FileEntry).where(FileEntry.owner_id == me, FileEntry.deleted.is_(False))
                                    .order_by(FileEntry.path_key))).scalars()
    return TreeOut(revision=space.revision if space else 0, used_bytes=space.used_bytes if space else 0,
                   quota_bytes=settings.user_quota_bytes, max_file_bytes=settings.max_file_bytes,
                   entries=[_out(e) for e in entries])


async def _live_file(s: AsyncSession, owner_id: uuid.UUID, path: str) -> FileEntry:
    e = await _entry(s, owner_id, storage.clean_path(path))
    if e is None or e.deleted or e.is_folder:
        raise _not_found()
    return e


@router.get("/content", response_class=StreamingResponse, responses={200: {"content": {"application/octet-stream": {}}}})
async def download(request: Request, path: str = Query(max_length=storage.MAX_PATH), ctx: Ctx = Depends(require(OWN))):
    e = await _live_file(ctx.db, _me(ctx), path)
    org_id, sha256, size, name = ctx.org_id, e.sha256, e.size, e.path.rpartition("/")[2]
    assert sha256 is not None
    await ctx.db.rollback()  # no transaction held while the file streams
    return await _send(org_id, sha256, size, request.headers.get("range"), name=name)


@router.put("/content", response_model=FileEntryOut)
async def upload(
    request: Request,
    path: str = Query(max_length=storage.MAX_PATH),
    base: str = Query(pattern=BASE_PATTERN, description='the sha256 of the version replaced, or "new"'),
    ctx: Ctx = Depends(require(OWN)),
):
    """The file as the raw request body (not a form)."""
    me, clean = _me(ctx), storage.clean_path(path)
    settings = await settings_for(ctx.db, ctx.org_id)
    declared = int(request.headers.get("content-length") or 0)
    space = (await ctx.db.execute(select(FileSpace).where(FileSpace.owner_id == me))).scalar_one_or_none()
    if declared and (space.used_bytes if space else 0) + declared > settings.user_quota_bytes:
        current = await _entry(ctx.db, me, clean)  # replacing a file frees its size
        if (space.used_bytes if space else 0) - (current.size if current and not current.deleted else 0) + declared \
                > settings.user_quota_bytes:
            raise _over_quota("user", settings.user_quota_bytes)  # say so before the bytes arrive
    await ctx.db.rollback()  # no transaction held while the body arrives
    sha256, size = await storage.receive(request, ctx.org_id, settings.max_file_bytes)
    e, changed = await put_file(ctx.db, ctx.org_id, me, clean, base, sha256, size, settings)
    if changed:
        ctx.audit("files.file.upload", target_type="file", target_id=e.id, details={"path": e.path, "size": e.size})
        await _wake(ctx)
    out = _out(e)
    await ctx.commit()
    return out


@router.delete("/content", status_code=204)
async def delete_content(
    path: str = Query(max_length=storage.MAX_PATH),
    base: str = Query(pattern=BASE_PATTERN),
    ctx: Ctx = Depends(require(OWN)),
):
    e = await delete_file(ctx.db, ctx.org_id, _me(ctx), storage.clean_path(path), base)
    ctx.audit("files.file.delete", target_type="file", target_id=e.id, details={"path": e.path})
    await _wake(ctx)
    await ctx.commit()


@router.post("/folder", response_model=FileEntryOut, status_code=201)
async def create_folder(body: FolderIn, ctx: Ctx = Depends(require(OWN))):
    e, changed = await make_folder(ctx.db, ctx.org_id, _me(ctx), storage.clean_path(body.path))
    assert e is not None
    if changed:
        ctx.audit("files.folder.create", target_type="file", target_id=e.id, details={"path": e.path})
        await _wake(ctx)
    out = _out(e)
    await ctx.commit()
    return out


@router.delete("/folder", status_code=204)
async def remove_folder(path: str = Query(max_length=storage.MAX_PATH), ctx: Ctx = Depends(require(OWN))):
    clean = storage.clean_path(path)
    n = await delete_folder(ctx.db, ctx.org_id, _me(ctx), clean, contents=True)
    ctx.audit("files.folder.delete", target_type="file", details={"path": clean, "entries": n})
    await _wake(ctx)
    await ctx.commit()


@router.post("/move", status_code=204)
async def move_entry(body: MoveIn, ctx: Ctx = Depends(require(OWN))):
    src, dst = storage.clean_path(body.from_path), storage.clean_path(body.to_path)
    n = await move(ctx.db, ctx.org_id, _me(ctx), src, dst)
    if n:
        ctx.audit("files.move", target_type="file", details={"from": src, "to": dst, "entries": n})
        await _wake(ctx)
    await ctx.commit()


# --------------------------------------------------------------------------- the storage (Settings)


def _local_usage(folder: str) -> tuple[int, int] | None:
    try:
        u = shutil.disk_usage(folder)
    except OSError:
        return None
    return u.total, u.free


@router.get("/storage", response_model=StorageOut)
async def storage_status(ctx: Ctx = Depends(require("core.settings.read"))):
    settings = get_settings()
    if not settings.files_dir:
        return StorageOut(kind="none", reachable=False, problem="no folder for users' files (SMP_FILES_DIR)")
    if not storage.store_id():
        usage = await run_in_threadpool(_local_usage, settings.files_dir)
        return StorageOut(kind="local", reachable=usage is not None, problem="" if usage else "can't read the files folder",
                          total_bytes=usage[0] if usage else None, free_bytes=usage[1] if usage else None)
    st = storage.STATE
    kind = settings.files_store_kind if settings.files_store_kind in ("nfs", "smb", "path") else "path"
    return StorageOut(kind=kind, address=settings.files_store_addr or "", reachable=storage.store_reachable(),
                      problem=st.problem if not storage.store_reachable() else "",
                      checked_at=datetime.fromtimestamp(st.checked_at, UTC) if st.checked_at else None,
                      free_bytes=st.free_bytes, total_bytes=st.total_bytes)


# --------------------------------------------------------------------------- the PCs


def _not_logged_on() -> AppError:
    return AppError(status.HTTP_403_FORBIDDEN, "files.not_logged_on",
                    "this user isn't logged on at this computer (or has no cloud folder)")


async def _agent_user(request: Request, sid: str, max_body: int | None = None) -> tuple[uuid.UUID, uuid.UUID, bytes]:
    """(org id, owner id, body) of a signed PC request for the folder of `sid`: refused unless that is the user
    logged on at the PC now, and one with a folder."""
    device, raw = await (authenticate_agent(request) if max_body is None else authenticate_agent(request, max_body))
    registry = request.app.state.registry
    async with db.sessionmaker()() as s:
        logged_on = await s.scalar(select(Device.logged_in_sid).where(Device.id == device.id))
        if not logged_on or logged_on != sid.strip().upper():
            raise _not_logged_on()
        found = await space_owner(s, registry, device.org_id, logged_on)
    if found is None:
        raise _not_logged_on()
    return device.org_id, found[0].id, raw


async def _publish(request: Request, s: AsyncSession, org_id: uuid.UUID, owner_id: uuid.UUID) -> None:
    """Commit a PC's change, then wake the user's other PCs (and this one: its config's revision changed too)."""
    events = await _wake_events(s, request.app.state.registry, org_id, owner_id)
    await s.commit()
    for ev in events:
        await request.app.state.bus.publish(ev)


SID = Query(min_length=1, max_length=256)


@router.get("/agent/changes", response_model=ChangesOut, include_in_schema=False)
async def agent_changes(request: Request, sid: str = SID, since: int = Query(0, ge=0),
                        epoch: str = Query("", max_length=64)):
    """What changed after revision `since`. After a database restore the revisions start again from the backup's,
    so a PC that synced after the backup's time knows files (and revisions) the server lost: it gets `reset`, the
    whole list, and `fresh` on what was written after the restore. `epoch` is the restore id the PC last saw: a
    different one with `since` at the restored revision or past it is such a PC (at it: its own uploads after that
    pass don't move its `since`, and the backup may not have them). One that synced before the backup's time gets
    the plain changes: the restored history is the one it knew. `since` past the revision means the same
    without a restore id (a database put back by hand): every entry counts as the backup's."""
    org_id, owner_id, _ = await _agent_user(request, sid)
    rid = storage.restore_id()
    async with db.sessionmaker()() as s:
        if await note_restore(s, owner_id):
            await s.commit()
        space = (await s.execute(select(FileSpace).where(FileSpace.owner_id == owner_id))).scalar_one_or_none()
        revision = space.revision if space else 0
        restored = space.restored_revision if space else 0
        after_restore = since > 0 and epoch != rid and since >= restored
        reset = after_restore or since > revision
        cutoff = restored if after_restore else revision  # entries written after it are `fresh`
        full = reset or since == 0 or since < (space.purged_revision if space else 0)
        q = select(FileEntry).where(FileEntry.owner_id == owner_id)
        q = q.where(FileEntry.deleted.is_(False)) if full else q.where(FileEntry.revision > since)
        entries = (await s.execute(q.order_by(FileEntry.revision, FileEntry.path_key))).scalars()
        out = [_agent_out(e) for e in entries]
        if reset:
            log.warning("files: a PC of user %s remembers more than the restored database (since %d, revision %d)",
                        owner_id, since, revision)
            for o in out:
                o.fresh = o.revision > cutoff
        return ChangesOut(revision=revision, full=full, reset=reset, epoch=rid, entries=out)


@router.get("/agent/content", include_in_schema=False)
async def agent_download(request: Request, sid: str = SID, path: str = Query(max_length=storage.MAX_PATH)):
    org_id, owner_id, _ = await _agent_user(request, sid)
    async with db.sessionmaker()() as s:
        e = await _live_file(s, owner_id, path)
        sha256, size = e.sha256, e.size
    assert sha256 is not None
    return await _send(org_id, sha256, size, request.headers.get("range"), name=None)


@router.put("/agent/content", response_model=AgentEntry, include_in_schema=False)
async def agent_upload(request: Request, sid: str = SID, path: str = Query(max_length=storage.MAX_PATH),
                       base: str = Query(pattern=BASE_PATTERN)):
    clean = storage.clean_path(path)
    org_id, owner_id, raw = await _agent_user(request, sid, storage.MAX_FILE_BYTES_CAP)
    async with db.sessionmaker()() as s:
        settings = await settings_for(s, org_id)
    if len(raw) > settings.max_file_bytes:
        raise storage.too_large(settings.max_file_bytes)
    sha256 = await storage.store_bytes(org_id, raw)
    async with db.sessionmaker()() as s:
        e, changed = await put_file(s, org_id, owner_id, clean, base, sha256, len(raw), settings)
        out = _agent_out(e)
        if changed:
            await _publish(request, s, org_id, owner_id)
        else:
            await s.commit()
    return out


@router.delete("/agent/content", status_code=204, include_in_schema=False)
async def agent_delete(request: Request, sid: str = SID, path: str = Query(max_length=storage.MAX_PATH),
                       base: str = Query(pattern=BASE_PATTERN)):
    clean = storage.clean_path(path)
    org_id, owner_id, _ = await _agent_user(request, sid)
    async with db.sessionmaker()() as s:
        await delete_file(s, org_id, owner_id, clean, base)
        await _publish(request, s, org_id, owner_id)


@router.put("/agent/folder", response_model=AgentEntry, include_in_schema=False)
async def agent_make_folder(request: Request, sid: str = SID, path: str = Query(max_length=storage.MAX_PATH)):
    clean = storage.clean_path(path)
    org_id, owner_id, _ = await _agent_user(request, sid)
    async with db.sessionmaker()() as s:
        e, changed = await make_folder(s, org_id, owner_id, clean)
        assert e is not None
        out = _agent_out(e)
        if changed:
            await _publish(request, s, org_id, owner_id)
        else:
            await s.commit()
    return out


@router.delete("/agent/folder", status_code=204, include_in_schema=False)
async def agent_delete_folder(request: Request, sid: str = SID, path: str = Query(max_length=storage.MAX_PATH)):
    clean = storage.clean_path(path)
    org_id, owner_id, _ = await _agent_user(request, sid)
    async with db.sessionmaker()() as s:
        if await delete_folder(s, org_id, owner_id, clean, contents=False):
            await _publish(request, s, org_id, owner_id)
