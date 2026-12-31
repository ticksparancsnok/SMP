# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Classroom endpoints (mounted at /api/v1/classroom).

Agents:   PUT  /frames                      latest screen of a PC (signed, JPEG body)
          GET  /agent/lock-logo             the school's lock screen logo (signed, PNG)
          PUT  /agent/remote/frame          the controlled PC's screen (signed, JPEG body)
          GET  /agent/remote/input          the teacher's input for it (signed, long poll)
          POST /agent/actions/done          the orders it has taken over (signed JSON; they are deleted)
          POST /agent/screen-state          what the PC's screen really shows: the lock up or not, another
                                            desktop (signed JSON; memory only, shown on the room's PCs)
Viewers:  GET  /rooms                       rooms the caller may watch
          GET  /rooms/{id}                  room, layout, PCs, current parameters
          POST /rooms/{id}/watch            start / keep watching (every few seconds)
          DELETE /rooms/{id}/watch          stop watching
          GET  /devices/{id}/frame          the latest JPEG (thumb | detail)
Editors:  PUT  /rooms/{id}/layout           auto order or seating-plan grid
          DELETE /rooms/{id}/layout         back to the room's prebuilt plan (or the default)
          GET|PUT|DELETE /layouts?rooms=a,b the shared plan of several rooms shown together
Lockers:  POST /rooms/{id}/lock             lock all / some PCs of a room, with a message
                                            (PCs in a staff session are skipped and counted)
          POST /rooms/{id}/unlock           unlock all / some
Power:    POST /rooms/{id}/actions          shut down / restart / sign out / open a link on some or all PCs
Control:  WS   /devices/{id}/remote         remote control of one PC (see remote.py)
Admins:   GET|POST|DELETE /lock-logo        the school's logo on locked screens (PNG)
          GET  /lock-logo/info              its size and fingerprint, or null

Every viewing session is audited (start, stop or time-out, which PC was enlarged),
and so is every lock, unlock, power action, logo change and remote control session. A PC with a staff
member logged in (staff_session.py) sends no pictures, can't be locked or controlled.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import logging
import struct
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Query, Request, Response, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert

from smp.core import db
from smp.core.context import Ctx, get_ctx, require, websocket_ctx
from smp.core.dashboard import ONLINE_WINDOW
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import AuditLog, Device, DeviceStatus, Room
from smp.core.uploads import read_limited
from smp.modules.agent.api import _json, authenticate_agent
from smp.modules.classroom import (
    ACTION_MARKERS,
    ClassroomSettings,
    lock_default_text,
    room_building_ids,
    screen_params,
    staff_exemption_enabled,
)
from smp.modules.classroom.models import (
    ClassroomAction,
    ClassroomLayout,
    ClassroomLock,
    ClassroomLockLogo,
    ClassroomSetLayout,
)
from smp.modules.classroom.remote import RemoteFrame, RemoteSession, RemoteSessions, clean_events
from smp.modules.classroom.staff_session import device_in_staff_session, is_staff
from smp.modules.classroom.watch import Frame, ScreenStates

router = APIRouter()
log = logging.getLogger(__name__)

VIEW = "classroom.screens.view"
EDIT = "classroom.layout.edit"
LOCK = "classroom.screens.lock"
CONTROL = "classroom.screens.control"
POWER = "classroom.power"
OPEN_URL = "classroom.open_url"
ACTION_TTL = timedelta(seconds=120)  # a PC that was off doesn't shut down when it starts hours later
MAX_URL = 2048
MAX_FRAME_BYTES = 3 * 1024 * 1024
MAX_LOGO_BYTES = 1024 * 1024  # the web UI shrinks logos to 1024 px before uploading: far less
MAX_LOGO_SIDE = 2048  # the agent accepts at most this (capabilities/lock/picture.rs)


def _mod(request: Request):
    return request.app.state.registry.get("classroom")


async def _config_changed(request: Request, org_id: uuid.UUID, reason: str) -> None:
    """Watching changed: wake the agents so they start/stop sending right away."""
    mod = _mod(request)
    mod.frames.drop_rooms_except(mod.watches.watched_rooms())
    await request.app.state.bus.publish(Event(subject="agent.config.changed", org_id=org_id, payload={"reason": reason}))


# --------------------------------------------------------------------------- time-outs

_pruner: asyncio.Task | None = None


def _ensure_pruner(request: Request) -> None:
    """Viewers that vanish (closed tab, sleeping laptop) time out; this notices it,
    stops the PCs' uploads and writes the audit entry."""
    global _pruner
    if _pruner is not None and not _pruner.done():
        return
    mod, bus = _mod(request), request.app.state.bus

    async def loop() -> None:
        while True:
            await asyncio.sleep(5)
            try:
                gone = mod.watches.prune()
                if not gone:
                    continue
                mod.frames.drop_rooms_except(mod.watches.watched_rooms())
                async with db.sessionmaker()() as s:
                    for room_id, v in gone:
                        s.add(AuditLog(org_id=v.org_id, actor_type="user", actor_id=str(v.user_id), actor_name=v.user_name,
                                       action="classroom.watch.stop", target_type="room", target_id=str(room_id),
                                       details={"reason": "timeout"}, building_ids=room_building_ids(room_id)))
                    await s.commit()
                for org_id in {v.org_id for _, v in gone}:
                    await bus.publish(Event(subject="agent.config.changed", org_id=org_id, payload={"reason": "viewer timed out"}))
            except Exception:  # noqa: BLE001 - keep pruning whatever happens
                log.exception("classroom watch pruner")

    _pruner = asyncio.get_running_loop().create_task(loop())


# --------------------------------------------------------------------------- agents: frames


async def _frame_refused(org_id: uuid.UUID, device_id: uuid.UUID) -> AppError | None:
    """Why this PC may not send a picture now, whoever watches: a staff member is logged in, or its classroom
    policy has monitoring off right now (a schedule ended the lesson before the PC's config said so)."""
    async with db.sessionmaker()() as s:
        if await device_in_staff_session(s, org_id, device_id):  # its config says "inactive": a stale or foreign upload
            return AppError(status.HTTP_409_CONFLICT, "classroom.staff_session", "a staff member is logged in at this computer")
        device = await s.get(Device, device_id)
        if device is None or not (await screen_params(s, org_id, device=device))["enabled"]:
            return AppError(status.HTTP_409_CONFLICT, "classroom.monitoring_off", "monitoring is off for this computer now")
    return None


@router.put("/frames", status_code=204, include_in_schema=False)
async def put_frame(request: Request):
    """An agent's latest screen. Accepted only while its room is watched (and, for a
    full-size frame, while someone has it enlarged)."""
    device, body = await authenticate_agent(request)
    mod = _mod(request)
    kind = request.headers.get("x-smp-frame-kind", "thumb")
    if kind not in ("thumb", "detail"):
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "classroom.bad_frame", "unknown frame kind")
    if not mod.watches.is_watched(device.room_id) or (kind == "detail" and device.id not in mod.watches.detail_devices(device.room_id)):
        raise AppError(status.HTTP_409_CONFLICT, "classroom.not_watched", "nobody is watching this screen")
    if (refused := await _frame_refused(device.org_id, device.id)) is not None:
        raise refused
    if request.headers.get("x-smp-frame-unchanged") == "1":
        # Same screen as last time (a test sheet, a document): a few hundred bytes
        # instead of the JPEG again. The browser keeps its cached copy too.
        if not mod.frames.confirm(device.id, kind, device.room_id):
            raise AppError(status.HTTP_409_CONFLICT, "classroom.need_frame", "send the full frame")
        return
    if len(body) > MAX_FRAME_BYTES or not body.startswith(b"\xff\xd8"):
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "classroom.bad_frame", "expected a JPEG of at most 3 MB")

    def size(header: str) -> tuple[int, int]:
        try:
            w, h = (int(x) for x in request.headers.get(header, "0x0").lower().split("x"))
            return max(w, 0), max(h, 0)
        except ValueError:
            return 0, 0

    w, h = size("x-smp-frame-size")
    sw, sh = size("x-smp-screen-size")
    assert device.room_id is not None  # is_watched() is False without a room: answered 409 above
    mod.frames.put(device.id, kind, Frame(jpeg=body, width=w, height=h, screen_width=sw or w, screen_height=sh or h,
                                          room_id=device.room_id))


class ScreenStateIn(BaseModel):
    lock: str | None = Field(None, max_length=32)  # "applied", "not_applied", "held", "unknown"; None: no lock wanted
    foreign_desktop: bool = False


@router.post("/agent/screen-state", status_code=204, include_in_schema=False)
async def put_screen_state(request: Request):
    """What an agent says its screen really shows (sent when that changes, and every minute while it says something):
    whether a lock it was sent is up, and whether the screen is on a desktop of a program's own, which the lock and
    the pictures don't reach. Agents without this never send it: nothing is shown for them."""
    device, body = await authenticate_agent(request)
    state = _json(body, ScreenStateIn)
    _mod(request).screens.put(device.id, state.lock, state.foreign_desktop)


async def _purge_actions(ctx: Ctx, now: datetime) -> None:
    """Delete the orders nobody took: not at once, or a late confirmation finds none and is taken for a repeated one."""
    await ctx.db.execute(delete(ClassroomAction).where(ClassroomAction.expires_at < now - timedelta(minutes=10)))


class ActionsDoneIn(BaseModel):
    ids: list[uuid.UUID] = Field(max_length=50)


@router.post("/agent/actions/done", status_code=204, include_in_schema=False)
async def actions_done(request: Request):
    """An agent confirms the orders it took over (before doing them, so a restart can't repeat one): they are deleted.
    Only this PC's own. One that is over by now is refused (409): the agent then doesn't run it. An unknown one isn't,
    as the answer to an earlier confirmation may have been lost."""
    device, body = await authenticate_agent(request)
    done = _json(body, ActionsDoneIn)
    mine = (ClassroomAction.device_id == device.id, ClassroomAction.id.in_(done.ids))
    async with db.sessionmaker()() as s:
        over = (await s.execute(select(ClassroomAction.id).where(*mine, ClassroomAction.expires_at <= datetime.now(UTC)).limit(1))).first()
        if over is not None:
            raise AppError(status.HTTP_409_CONFLICT, "classroom.action_expired", "this order is over")
        await s.execute(delete(ClassroomAction).where(*mine))
        await s.commit()


# --------------------------------------------------------------------------- viewers


class RoomSummary(BaseModel):
    id: uuid.UUID
    name: str
    # The room's building ("" for none): two buildings may each have a room of the same name.
    building: str = ""
    devices: int
    online: int


@router.get("/rooms", response_model=list[RoomSummary])
async def list_rooms(ctx: Ctx = Depends(require(VIEW, any_room=True))):
    allowed = ctx.principal.rooms_with(VIEW)
    stmt = ctx.select(Room).order_by(Room.name)
    if allowed is not None:
        stmt = stmt.where(Room.id.in_(allowed))
    since = datetime.now(UTC) - ONLINE_WINDOW
    out = []
    for room in (await ctx.db.execute(stmt)).scalars():
        total = await ctx.db.scalar(select(func.count()).where(Device.org_id == ctx.org_id, Device.room_id == room.id,
                                                               Device.agent_id.is_not(None)))
        online = await ctx.db.scalar(select(func.count()).where(Device.org_id == ctx.org_id, Device.room_id == room.id,
                                                                Device.agent_id.is_not(None), Device.last_seen_at >= since))
        out.append(RoomSummary(id=room.id, name=room.name, building=room.building.name if room.building else "",
                               devices=total or 0, online=online or 0))
    return out


class LayoutModel(BaseModel):
    mode: Literal["auto", "grid"] = "auto"
    rows: int = Field(4, ge=1, le=20)
    cols: int = Field(6, ge=1, le=20)
    positions: dict[uuid.UUID, tuple[int, int]] = {}  # device id -> (row, col), 0-based


class ScreenDevice(BaseModel):
    id: uuid.UUID
    hostname: str
    display_name: str
    user: str | None
    online: bool
    locked: bool = False  # screen lock on (the PC shows it once it gets the config); never for a PC that can't lock
    can_lock: bool = False  # its agent can lock the screen (reports the "lock" capability); others are skipped by a lock
    can_remote: bool = False  # its agent can be remote controlled (reports the "remote" capability)
    can_power: bool = False  # its agent can shut down and restart ("power" capability)
    can_logoff: bool = False  # its agent can sign the user out ("logoff" capability)
    can_open_url: bool = False  # its agent can open a link ("open_url" capability)
    controlled_by: str | None = None  # who controls it right now
    staff_session: bool = False  # a staff member is logged in (online PCs only): no lock, pictures or remote control
    lock_not_applied: bool = False  # locked, but its agent says the lock screen isn't up (online PCs only)
    foreign_desktop: bool = False  # its screen is on a desktop of a program's own: the lock and pictures don't reach it


class RoomView(BaseModel):
    id: uuid.UUID
    name: str
    layout: LayoutModel  # the room's own plan; else the admin's prebuilt one (room_layout); else the default
    room_layout: LayoutModel | None = None  # the admin's prebuilt plan, if any (what "reset" goes back to)
    devices: list[ScreenDevice]
    can_edit_layout: bool
    can_lock: bool
    can_control: bool
    can_power: bool  # may shut down, restart and sign out PCs of this room
    can_open_url: bool  # may open a link on them
    lock_message: str  # the school's suggested lock text (settings), to start the lock dialog with
    lock_default: str  # what locked PCs show without a message (block page language)
    params: dict  # interval_s, thumb_width, ..., enabled


async def _room(ctx: Ctx, room_id: uuid.UUID, perm: str = VIEW) -> Room:
    room = await ctx.get(Room, room_id)
    ctx.check(perm, room.id)
    return room


async def _devices(ctx: Ctx, room_id: uuid.UUID) -> list[Device]:
    return list((await ctx.db.execute(
        ctx.select(Device).where(Device.room_id == room_id, Device.agent_id.is_not(None)).order_by(Device.hostname)
    )).scalars())


async def _locked(ctx: Ctx, room_id: uuid.UUID) -> set[uuid.UUID]:
    """The room's locked PCs (locks of PCs that left the room don't count; see ClassroomLock)."""
    return set((await ctx.db.execute(
        select(ClassroomLock.device_id).join(Device, Device.id == ClassroomLock.device_id)
        .where(ClassroomLock.org_id == ctx.org_id, ClassroomLock.room_id == room_id, Device.room_id == room_id)
    )).scalars())


def _can_lock(d: Device) -> bool:
    """Its agent can lock the screen: it reports the "lock" capability. An agent too old to lock (or one that hasn't
    reported since it was approved) would ignore a lock while the teacher believes the PC locked. A retired PC's is refused
    by the server, so it would never hear of it."""
    return d.status == DeviceStatus.ACTIVE and "lock" in (d.agent_capabilities or [])


def _online(d: Device) -> bool:
    return d.last_seen_at is not None and d.last_seen_at >= datetime.now(UTC) - ONLINE_WINDOW


def _screen_device(d: Device, locked: set[uuid.UUID], controllers: dict[uuid.UUID, str],
                   staff_exemption: bool = False, screens: ScreenStates | None = None) -> ScreenDevice:
    online = _online(d)
    lockable = _can_lock(d)
    is_locked = lockable and d.id in locked
    # What the agent says its screen shows (agents that can tell); only while the PC still reports.
    shown = screens.get(d.id) if screens is not None and online else None
    # The last reported user only means something while the PC still reports.
    return ScreenDevice(id=d.id, hostname=d.hostname, display_name=d.display_name,
                        user=d.logged_in_user if online else None, online=online, locked=is_locked,
                        can_lock=lockable,
                        can_remote="remote" in (d.agent_capabilities or []),
                        can_power="power" in (d.agent_capabilities or []), can_logoff="logoff" in (d.agent_capabilities or []),
                        can_open_url="open_url" in (d.agent_capabilities or []), controlled_by=controllers.get(d.id),
                        staff_session=online and is_staff(d, staff_exemption),
                        lock_not_applied=is_locked and shown is not None and shown.lock == "not_applied",
                        foreign_desktop=shown is not None and shown.foreign_desktop)


def _layout_model(row: ClassroomLayout | ClassroomSetLayout, here: set[uuid.UUID]) -> LayoutModel:
    """The saved plan, without the PCs that left (not in `here`): sent back with them, it would be refused."""
    return LayoutModel(mode=row.mode, rows=row.rows, cols=row.cols,
                       positions={uuid.UUID(k): tuple(v) for k, v in row.positions.items() if uuid.UUID(k) in here})


@router.get("/rooms/{room_id}", response_model=RoomView)
async def get_room(room_id: uuid.UUID, ctx: Ctx = Depends(require(VIEW, any_room=True))):
    room = await _room(ctx, room_id)
    devices = await _devices(ctx, room.id)
    row = (await ctx.db.execute(ctx.select(ClassroomLayout).where(ClassroomLayout.room_id == room.id))).scalar_one_or_none()
    # The admin's plan, without computers that left the room.
    in_room = {d.id for d in devices}
    prebuilt = None if not room.layout else LayoutModel(
        mode="grid", rows=room.layout["rows"], cols=room.layout["cols"],
        positions={uuid.UUID(k): tuple(v) for k, v in room.layout["positions"].items() if uuid.UUID(k) in in_room})
    layout = _layout_model(row, in_room) if row is not None else prebuilt or LayoutModel()
    locked = await _locked(ctx, room.id)
    settings = await ctx.settings("classroom")
    assert isinstance(settings, ClassroomSettings)
    return RoomView(
        id=room.id, name=room.name, layout=layout, room_layout=prebuilt,
        devices=[_screen_device(d, locked, _mod(ctx.request).remote.controllers(), settings.staff_exemption,
                                _mod(ctx.request).screens)
                 for d in devices],
        can_edit_layout=ctx.principal.can(EDIT, room.id),
        can_lock=ctx.principal.can(LOCK, room.id),
        can_control=ctx.principal.can(CONTROL, room.id),
        can_power=ctx.principal.can(POWER, room.id),
        can_open_url=ctx.principal.can(OPEN_URL, room.id),
        lock_message=settings.lock_message,
        lock_default=await lock_default_text(ctx.db, ctx.org_id),
        params=await screen_params(ctx.db, ctx.org_id, room_id=room.id),
    )


class WatchIn(BaseModel):
    session: str = Field(min_length=8, max_length=64)  # random id per open page
    detail_device_id: uuid.UUID | None = None  # the PC shown enlarged, if any


class FrameInfo(BaseModel):
    at: float  # server's unix time; changes with every new picture (the UI's cache key)
    age_s: float  # seconds since the PC last confirmed it (the browser's clock may be off)
    width: int
    height: int
    screen_width: int
    screen_height: int


class WatchDevice(ScreenDevice):
    """The room's PCs as they are now (a laptop may have joined or left the room
    since the page loaded), plus their latest pictures."""

    thumb: FrameInfo | None
    detail: FrameInfo | None


class WatchOut(BaseModel):
    devices: list[WatchDevice]
    enabled: bool  # false: monitoring isn't allowed right now (policy)
    interval_s: int
    detail_interval_s: int


def _info(f: Frame | None) -> FrameInfo | None:
    if f is None:
        return None
    return FrameInfo(at=f.at, age_s=round(max(time.time() - f.seen, 0.0), 1), width=f.width, height=f.height,
                     screen_width=f.screen_width, screen_height=f.screen_height)


@router.post("/rooms/{room_id}/watch", response_model=WatchOut)
async def watch(room_id: uuid.UUID, body: WatchIn, request: Request, ctx: Ctx = Depends(require(VIEW, any_room=True))):
    room = await _room(ctx, room_id)
    devices = await _devices(ctx, room.id)
    if body.detail_device_id is not None and body.detail_device_id not in {d.id for d in devices}:
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "device not in this room", entity="Device")
    mod = _mod(request)
    _ensure_pruner(request)
    new, detail_changed = mod.watches.touch(room.id, body.session, ctx.principal.id, ctx.principal.name, ctx.org_id,
                                            body.detail_device_id)
    if new:
        ctx.audit("classroom.watch.start", room, {"room": room.name})
    if detail_changed and body.detail_device_id is not None:
        d = next(d for d in devices if d.id == body.detail_device_id)
        ctx.audit("classroom.watch.detail", room, {"device_id": str(d.id), "hostname": d.hostname, "user": d.logged_in_user})
    await ctx.commit()
    if new or detail_changed:
        await _config_changed(request, ctx.org_id, "watching changed")
    params = await screen_params(ctx.db, ctx.org_id, room_id=room.id)
    if not params["enabled"]:
        mod.frames.drop_room(room.id)  # monitoring isn't allowed now (e.g. the lesson ended): no picture stays readable
    locked = await _locked(ctx, room.id)
    exemption = await staff_exemption_enabled(ctx.db, ctx.org_id)

    def frame(d: Device, kind: str) -> FrameInfo | None:
        f = mod.frames.get(d.id, kind)
        return _info(f) if f is not None and f.room_id == room.id else None

    return WatchOut(
        devices=[WatchDevice(**_screen_device(d, locked, mod.remote.controllers(), exemption, mod.screens).model_dump(),
                             thumb=frame(d, "thumb"), detail=frame(d, "detail"))
                 for d in devices],
        enabled=params["enabled"], interval_s=params["interval_s"], detail_interval_s=params["detail_interval_s"],
    )


@router.delete("/rooms/{room_id}/watch", status_code=204)
async def stop_watching(room_id: uuid.UUID, session: str, request: Request, ctx: Ctx = Depends(require(VIEW, any_room=True))):
    room = await _room(ctx, room_id)
    if _mod(request).watches.stop(room.id, session, ctx.principal.id) is not None:
        ctx.audit("classroom.watch.stop", room, {"reason": "closed"})
        await ctx.commit()
        await _config_changed(request, ctx.org_id, "viewer left")


@router.get("/devices/{device_id}/frame", responses={200: {"content": {"image/jpeg": {}}}})
async def get_frame(device_id: uuid.UUID, request: Request, kind: Literal["thumb", "detail"] = "thumb",
                    ctx: Ctx = Depends(require(VIEW, any_room=True))):
    """The latest picture, for someone watching the PC's room now (their watching is audited), taken in the room the
    PC is in now; a full-size one only for a viewer who has the PC enlarged."""
    device = await ctx.get(Device, device_id)
    ctx.check(VIEW, device.room_id)
    mod = _mod(request)
    frame = mod.frames.get(device.id, kind)
    if frame is not None and frame.room_id != device.room_id:
        mod.frames.drop_device(device.id)  # taken in the room the PC left: not for the new room's teachers
        frame = None
    watching = mod.watches.watching(device.room_id, ctx.principal.id)
    if frame is None or watching is None or (kind == "detail" and device.id not in watching):
        raise AppError(status.HTTP_404_NOT_FOUND, "classroom.no_frame", "no current screen", entity="Frame")
    # no-store: a picture of a student's screen must not end up in the teacher's browser cache (on disk).
    return Response(frame.jpeg, media_type="image/jpeg", headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------- layout


def _check_layout(body: LayoutModel, allowed: set[uuid.UUID]) -> None:
    """The placed computers are `allowed` ones, on distinct cells of the grid."""
    seen: set[tuple[int, int]] = set()
    for device_id, (r, c) in body.positions.items():
        if device_id not in allowed:
            raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "classroom.bad_layout", "a placed computer isn't in this room")
        if not (0 <= r < body.rows and 0 <= c < body.cols) or (r, c) in seen:
            raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "classroom.bad_layout", "positions must be distinct cells of the grid")
        seen.add((r, c))


def _store_layout(row: ClassroomLayout | ClassroomSetLayout, body: LayoutModel) -> None:
    row.mode, row.rows, row.cols = body.mode, body.rows, body.cols
    row.positions = {str(k): list(v) for k, v in body.positions.items()}


@router.put("/rooms/{room_id}/layout", response_model=LayoutModel)
async def put_layout(room_id: uuid.UUID, body: LayoutModel, request: Request,
                     ctx: Ctx = Depends(require(EDIT, any_room=True))):
    room = await _room(ctx, room_id, EDIT)
    _check_layout(body, {d.id for d in await _devices(ctx, room.id)})
    row = (await ctx.db.execute(ctx.select(ClassroomLayout).where(ClassroomLayout.room_id == room.id))).scalar_one_or_none()
    if row is None:
        row = ClassroomLayout(org_id=ctx.org_id, room_id=room.id)
        ctx.db.add(row)
    _store_layout(row, body)
    ctx.audit("classroom.layout.update", room, {"mode": body.mode, "rows": body.rows, "cols": body.cols,
                                                "placed": len(body.positions)})
    await ctx.commit()
    return body


@router.delete("/rooms/{room_id}/layout", status_code=204)
async def reset_layout(room_id: uuid.UUID, ctx: Ctx = Depends(require(EDIT, any_room=True))):
    """Forget the room's own plan: the admin's prebuilt plan shows again (or the default one)."""
    room = await _room(ctx, room_id, EDIT)
    deleted = (await ctx.db.execute(delete(ClassroomLayout).where(ClassroomLayout.org_id == ctx.org_id,
                                                                  ClassroomLayout.room_id == room.id)
                                    .returning(ClassroomLayout.id))).first()
    if deleted is not None:
        ctx.audit("classroom.layout.reset", room, {})
        await ctx.commit()


# --------------------------------------------------------------------------- layout of several rooms

MAX_SET_ROOMS = 10


class SetLayoutView(BaseModel):
    layout: LayoutModel
    can_edit: bool  # may edit every one of the rooms


async def _set_rooms(ctx: Ctx, rooms: str, perm: str) -> tuple[list[Room], str]:
    """The rooms of `?rooms=a,b,...` (2 to 10 different ones), each needing `perm`, and the plan's key (their ids,
    sorted and joined by ",")."""
    try:
        ids = [uuid.UUID(i) for i in rooms.split(",")]
    except ValueError:
        ids = []
    if not 2 <= len(ids) <= MAX_SET_ROOMS or len(set(ids)) != len(ids):
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "classroom.bad_rooms",
                       f"name 2 to {MAX_SET_ROOMS} different rooms, as ids separated by commas")
    return [await _room(ctx, i, perm) for i in ids], ",".join(sorted(str(i) for i in ids))


def _buildings(rooms: list[Room]) -> list[uuid.UUID] | None:
    """The rooms' buildings, whose managers may read the audit entry (None: none of them is in a building)."""
    return list({r.building_id: None for r in rooms if r.building_id is not None}) or None


async def _set_devices(ctx: Ctx, rooms: list[Room]) -> set[uuid.UUID]:
    """The PCs of all these rooms."""
    return set((await ctx.db.execute(select(Device.id).where(Device.org_id == ctx.org_id, Device.room_id.in_([r.id for r in rooms]),
                                                             Device.agent_id.is_not(None)))).scalars())


async def _set_row(ctx: Ctx, key: str) -> ClassroomSetLayout | None:
    return (await ctx.db.execute(ctx.select(ClassroomSetLayout).where(ClassroomSetLayout.key == key))).scalar_one_or_none()


@router.get("/layouts", response_model=SetLayoutView)
async def get_set_layout(rooms: str = Query(description="2 to 10 room ids, separated by commas"),
                         ctx: Ctx = Depends(require(VIEW, any_room=True))):
    """The shared seating plan of several rooms shown together (the default one until someone saves it)."""
    found, key = await _set_rooms(ctx, rooms, VIEW)
    row = await _set_row(ctx, key)
    return SetLayoutView(layout=LayoutModel() if row is None else _layout_model(row, await _set_devices(ctx, found)),
                         can_edit=all(ctx.principal.can(EDIT, r.id) for r in found))


@router.put("/layouts", response_model=LayoutModel)
async def put_set_layout(body: LayoutModel, rooms: str = Query(description="2 to 10 room ids, separated by commas"),
                         ctx: Ctx = Depends(require(EDIT, any_room=True))):
    found, key = await _set_rooms(ctx, rooms, EDIT)
    _check_layout(body, await _set_devices(ctx, found))
    row = await _set_row(ctx, key)
    if row is None:
        row = ClassroomSetLayout(org_id=ctx.org_id, key=key)
        ctx.db.add(row)
    _store_layout(row, body)
    ctx.audit("classroom.layout.update", None, {"rooms": [r.name for r in found], "mode": body.mode, "rows": body.rows,
                                                "cols": body.cols, "placed": len(body.positions)},
              target_type="room_set", building_ids=_buildings(found))
    await ctx.commit()
    return body


@router.delete("/layouts", status_code=204)
async def reset_set_layout(rooms: str = Query(description="2 to 10 room ids, separated by commas"),
                           ctx: Ctx = Depends(require(EDIT, any_room=True))):
    found, key = await _set_rooms(ctx, rooms, EDIT)
    row = await _set_row(ctx, key)
    if row is not None:
        await ctx.db.delete(row)
        ctx.audit("classroom.layout.reset", None, {"rooms": [r.name for r in found]}, target_type="room_set",
                  building_ids=_buildings(found))
        await ctx.commit()


# --------------------------------------------------------------------------- screen lock


class LockIn(BaseModel):
    message: str = Field("", max_length=500)  # empty: the agent's built-in sentence
    device_ids: list[uuid.UUID] | None = None  # None: every computer in the room


class UnlockIn(BaseModel):
    device_ids: list[uuid.UUID] | None = None  # None: every computer in the room


class LockOut(BaseModel):
    locked: list[uuid.UUID]  # the room's locked computers now
    skipped: int = 0  # asked for, but not locked: a staff member is logged in at them
    unsupported: int = 0  # asked for, but not locked: their agent can't lock the screen (too old, or not reported yet)


def _chosen(devices: list[Device], ids: list[uuid.UUID] | None) -> list[Device]:
    """The room's computers asked for. Retired ones are left out: the server refuses their agent, nothing reaches them."""
    if ids is None:
        return [d for d in devices if d.status == DeviceStatus.ACTIVE]
    by_id = {d.id: d for d in devices}
    if missing := [i for i in ids if i not in by_id]:
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", f"device {missing[0]} not in this room", entity="Device")
    return [by_id[i] for i in dict.fromkeys(ids) if by_id[i].status == DeviceStatus.ACTIVE]


def _lock_details(devices: list[Device], skipped: int = 0, **extra) -> dict:
    """Audit details of a lock/unlock. `skipped` (staff sessions) appears only when there were some."""
    return {"count": len(devices), "hostnames": [d.hostname for d in devices][:100],
            **({"skipped": skipped, "skipped_reason": "staff session"} if skipped else {}), **extra}


@router.post("/rooms/{room_id}/lock", response_model=LockOut)
async def lock_screens(room_id: uuid.UUID, body: LockIn, request: Request,
                       ctx: Ctx = Depends(require(LOCK, any_room=True))):
    """Lock the room's computers (or `device_ids`): they show `message` with the school's
    logo and block keyboard and mouse until unlocked. Locking a locked one again changes
    its message. Stays until someone unlocks it (also across server restarts), while
    the computer is in this room. Computers with a staff member logged in are skipped
    (counted in `skipped`, and in the audit entry): their lock isn't stored either. So are computers whose agent
    can't lock (`unsupported`): it would ignore the lock."""
    room = await _room(ctx, room_id, LOCK)
    chosen = _chosen(await _devices(ctx, room.id), body.device_ids)
    exemption = await staff_exemption_enabled(ctx.db, ctx.org_id)
    lockable = [d for d in chosen if _can_lock(d)]
    devices = [d for d in lockable if not is_staff(d, exemption)]
    skipped, unsupported = len(lockable) - len(devices), len(chosen) - len(lockable)
    message = body.message.replace("\r\n", "\n").strip()
    if devices:
        stmt = insert(ClassroomLock).values([
            {"id": uuid.uuid4(), "org_id": ctx.org_id, "room_id": room.id, "device_id": d.id, "message": message,
             "locked_by": ctx.principal.name}
            for d in devices
        ])
        # One lock per computer: locking again (also from another room) replaces it.
        await ctx.db.execute(stmt.on_conflict_do_update(
            index_elements=[ClassroomLock.device_id],
            set_={"room_id": stmt.excluded.room_id, "message": stmt.excluded.message,
                  "locked_by": stmt.excluded.locked_by, "updated_at": func.now()},
        ))
    if chosen:
        ctx.audit("classroom.lock", room, _lock_details(devices, skipped, message=message,
                                                         **({"unsupported": unsupported} if unsupported else {})))
    await ctx.commit()
    if devices:
        # A locked PC's input is blocked anyway: end remote control instead of fighting it.
        _mod(request).remote.end_devices({d.id for d in devices}, "locked")
        await _config_changed(request, ctx.org_id, "screens locked")
    return LockOut(locked=sorted(await _locked(ctx, room.id)), skipped=skipped, unsupported=unsupported)


@router.post("/rooms/{room_id}/unlock", response_model=LockOut)
async def unlock_screens(room_id: uuid.UUID, body: UnlockIn, request: Request,
                         ctx: Ctx = Depends(require(LOCK, any_room=True))):
    room = await _room(ctx, room_id, LOCK)
    stmt = delete(ClassroomLock).where(ClassroomLock.org_id == ctx.org_id, ClassroomLock.room_id == room.id)
    if body.device_ids is not None:
        stmt = stmt.where(ClassroomLock.device_id.in_(body.device_ids))
    unlocked = set((await ctx.db.execute(stmt.returning(ClassroomLock.device_id))).scalars())
    if unlocked:
        devices = [d for d in await _devices(ctx, room.id) if d.id in unlocked]
        ctx.audit("classroom.unlock", room, _lock_details(devices) | {"count": len(unlocked)})
    await ctx.commit()
    if unlocked:
        await _config_changed(request, ctx.org_id, "screens unlocked")
    return LockOut(locked=sorted(await _locked(ctx, room.id)))


# --------------------------------------------------------------------------- power and session actions


class ActionIn(BaseModel):
    kind: Literal["shutdown", "reboot", "logoff", "open_url", "wake"]
    device_ids: list[uuid.UUID] | None = None  # None: every computer in the room
    url: str | None = None  # open_url only: an http(s) link
    browser: Literal["default", "edge", "chrome", "firefox"] = "default"  # open_url only


class ActionOut(BaseModel):
    sent: int  # computers that were told
    offline: int = 0  # asked for, but not told: not online now (an order is no use to a PC that is off)
    unsupported: int = 0  # asked for, but not told: their agent can't do it (too old, or not reported yet)
    skipped: int = 0  # asked for, but not told: a staff member is logged in at them
    already_on: int = 0  # wake only: the PC is online already
    no_relay: int = 0  # wake only: no online PC on its network can send the packet (`sent` counts the woken ones)


def _bad_url(why: str) -> AppError:
    return AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "classroom.bad_url", f"the link {why}", max_length=MAX_URL)


def _checked_url(body: ActionIn) -> str | None:
    """open_url needs an http(s) link without spaces, control characters or quotes (it is handed to a browser on the
    student's PC); the other kinds take none."""
    if body.kind != "open_url":
        if body.url is not None:
            raise _bad_url("is only for opening a link")
        return None
    url = (body.url or "").strip()
    if not url:
        raise _bad_url("is missing")
    if len(url) > MAX_URL or any(c.isspace() or not c.isprintable() or c in "\"'`\\" for c in url):  # \ as the agent: it would escape the closing quote
        raise _bad_url(f"must be at most {MAX_URL} characters without spaces, control characters, quotes or backslashes")
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:  # e.g. an unclosed [ of an IPv6 address
        raise _bad_url("is not a valid address") from None
    if parts.scheme not in ("http", "https") or not host:
        raise _bad_url("must start with http:// or https://")
    return url


async def _action_ctx(ctx: Ctx = Depends(get_ctx)) -> Ctx:
    """Whoever may power or open links in some room; which of them (and which room) is checked per request."""
    if not any(ctx.principal.can_anywhere(p) for p in (POWER, OPEN_URL)):
        raise AppError(status.HTTP_403_FORBIDDEN, "permission.missing", f"missing permission {POWER}", permission=POWER)
    return ctx


WAKE_RELAYS = 2  # online PCs per network that send the packets (one may be off or busy)
WAKE_MACS = 200  # per order


def _v4(text: str | None) -> ipaddress.IPv4Address | None:
    try:
        ip = ipaddress.ip_address(text or "")
    except ValueError:
        return None
    return ip if isinstance(ip, ipaddress.IPv4Address) else None


async def _wake(ctx: Ctx, request: Request, room: Room, chosen: list[Device], exemption: bool) -> ActionOut:
    """Wake-on-LAN: the PC is off, so the order goes to online PCs on its network (the room's subnet its address is in;
    every subnet of the room when it is in none; without subnets the PC's /24) that report "wol"; they broadcast the
    magic packet, which stays on their own network. Same-room PCs first, at most WAKE_RELAYS per network."""
    chosen = [d for d in chosen if d.status == DeviceStatus.ACTIVE]  # never a retired PC
    on = [d for d in chosen if _online(d)]
    off = [d for d in chosen if not _online(d)]
    candidates = [d for d in off if d.mac]
    room_nets = [n for n in (ipaddress.ip_network(s, strict=False) for s in room.subnets) if isinstance(n, ipaddress.IPv4Network)]
    groups: dict[ipaddress.IPv4Network, list[Device]] = {}  # network -> the PCs to wake there
    for d in candidates:
        ip = _v4(d.last_ip)
        own = [n for n in room_nets if ip is not None and ip in n]
        for net in own or room_nets or ([ipaddress.IPv4Network(f"{ip}/24", strict=False)] if ip else []):
            groups.setdefault(net, []).append(d)
    pool = [d for d in (await ctx.db.execute(ctx.select(Device).where(Device.agent_id.is_not(None), Device.last_ip.is_not(None)))).scalars()
            if "wol" in (d.agent_capabilities or []) and _online(d) and not is_staff(d, exemption)]
    pool.sort(key=lambda d: (d.room_id != room.id, d.hostname))
    orders: dict[uuid.UUID, tuple[Device, list[str]]] = {}  # relay -> MACs
    reached: set[uuid.UUID] = set()
    for net, pcs in groups.items():
        found = [d for d in pool if (ip := _v4(d.last_ip)) is not None and ip in net]
        for relay in found[:WAKE_RELAYS]:
            macs = orders.setdefault(relay.id, (relay, []))[1]
            macs.extend(d.mac for d in pcs if d.mac and d.mac not in macs)
            reached.update(d.id for d in pcs)
    woken = [d for d in candidates if d.id in reached]
    out = ActionOut(sent=len(woken), unsupported=len(off) - len(candidates), already_on=len(on),
                    no_relay=len(candidates) - len(woken))
    now = datetime.now(UTC)
    await _purge_actions(ctx, now)
    for relay, macs in orders.values():
        for i in range(0, len(macs), WAKE_MACS):
            ctx.db.add(ClassroomAction(org_id=ctx.org_id, device_id=relay.id, kind="wake", created_by=ctx.principal.id,
                                       payload={"macs": macs[i:i + WAKE_MACS]}, expires_at=now + ACTION_TTL))
    if chosen:
        extra = {k: v for k, v in (("already_on", out.already_on), ("unsupported", out.unsupported), ("no_relay", out.no_relay)) if v}
        ctx.audit("classroom.action.wake", room, _lock_details(woken, relays=[r.hostname for r, _ in orders.values()][:100], **extra))
    await ctx.commit()
    if orders:
        await _config_changed(request, ctx.org_id, "action sent")
    return out


@router.post("/rooms/{room_id}/actions", response_model=ActionOut)
async def run_action(room_id: uuid.UUID, body: ActionIn, request: Request, ctx: Ctx = Depends(_action_ctx)):
    """Shut down, restart or sign out the room's computers (or `device_ids`), open a link on them, or wake them (`wake`: the
    ones that are off and have a MAC; online PCs on their network send the packet, see `_wake`). One-shot: the
    order waits two minutes for the PC's agent, then is dropped. Only online computers whose agent can do it are told;
    the others are counted (`offline`, `unsupported`, and `skipped` for a staff member logged in), and written
    in the audit entry with the signed-in users."""
    perm = OPEN_URL if body.kind == "open_url" else POWER
    ctx.check(perm, room_id)  # before the lookup: a 404 must not tell a stranger which rooms exist
    room = await _room(ctx, room_id, perm)
    url = _checked_url(body)
    chosen = _chosen(await _devices(ctx, room.id), body.device_ids)
    exemption = await staff_exemption_enabled(ctx.db, ctx.org_id)
    if body.kind == "wake":
        return await _wake(ctx, request, room, chosen, exemption)
    able = [d for d in chosen if ACTION_MARKERS[body.kind] in (d.agent_capabilities or [])]
    online = [d for d in able if _online(d)]
    targets = [d for d in online if not is_staff(d, exemption)]
    out = ActionOut(sent=len(targets), offline=len(able) - len(online), unsupported=len(chosen) - len(able),
                    skipped=len(online) - len(targets))
    now = datetime.now(UTC)
    await _purge_actions(ctx, now)
    ctx.db.add_all(ClassroomAction(org_id=ctx.org_id, device_id=d.id, kind=body.kind, created_by=ctx.principal.id,
                                   payload={"url": url, "browser": body.browser} if url else {}, expires_at=now + ACTION_TTL)
                   for d in targets)
    if chosen:
        extra = {k: v for k, v in (("offline", out.offline), ("unsupported", out.unsupported)) if v}
        ctx.audit(f"classroom.action.{body.kind}", room, _lock_details(
            targets, out.skipped, users=[d.logged_in_user for d in targets if d.logged_in_user][:100],
            **({"url": url} if url else {}), **extra))
    await ctx.commit()
    if targets:
        await _config_changed(request, ctx.org_id, "action sent")
    return out


# --------------------------------------------------------------------------- lock screen logo

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _bad_logo(why: str) -> AppError:
    return AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "classroom.bad_logo", f"the logo must be a PNG image: {why}",
                    max_side=MAX_LOGO_SIDE)


def png_size(data: bytes) -> tuple[int, int]:
    """Width and height of a complete PNG file (from its header; the agent decodes the
    rest, and rejects anything damaged on its own)."""
    if not data.startswith(PNG_SIGNATURE) or len(data) < 45 or data[12:16] != b"IHDR":
        raise _bad_logo("not a PNG file")
    if data[-8:-4] != b"IEND":
        raise _bad_logo("the file is incomplete")
    width, height = struct.unpack(">II", data[16:24])
    if not (1 <= width <= MAX_LOGO_SIDE and 1 <= height <= MAX_LOGO_SIDE):
        raise _bad_logo(f"{width}x{height} is larger than {MAX_LOGO_SIDE}x{MAX_LOGO_SIDE}")
    return width, height


class LogoInfo(BaseModel):
    sha256: str
    size: int
    width: int
    height: int
    updated_at: datetime


async def _logo(ctx: Ctx) -> ClassroomLockLogo | None:
    return (await ctx.db.execute(ctx.select(ClassroomLockLogo))).scalar_one_or_none()


@router.get("/lock-logo/info", response_model=LogoInfo | None)
async def lock_logo_info(ctx: Ctx = Depends(require("core.settings.read"))):
    """The school's lock screen logo, or null: locked screens show the SMP logo."""
    row = await _logo(ctx)
    return None if row is None else LogoInfo(sha256=row.sha256, size=row.size, width=row.width, height=row.height,
                                             updated_at=row.updated_at)


@router.get("/lock-logo", responses={200: {"content": {"image/png": {}}}})
async def get_lock_logo(ctx: Ctx = Depends(require("core.settings.read"))):
    row = await _logo(ctx)
    if row is None:
        raise AppError(status.HTTP_404_NOT_FOUND, "classroom.no_logo", "no lock screen logo", entity="Logo")
    return Response(row.png, media_type="image/png", headers={"Cache-Control": "private, no-cache"})


@router.post("/lock-logo", response_model=LogoInfo,
             openapi_extra={"requestBody": {"content": {"image/png": {"schema": {"type": "string", "format": "binary"}}}}})
async def upload_lock_logo(request: Request, ctx: Ctx = Depends(require("core.settings.write"))):
    """Replace the logo on locked screens (raw PNG body, at most 1 MB and 2048x2048).
    Locked computers switch to it right away."""
    data = await read_limited(request, MAX_LOGO_BYTES)
    width, height = png_size(data)
    sha256 = hashlib.sha256(data).hexdigest()
    row = await _logo(ctx)
    if row is None:
        row = ClassroomLockLogo(org_id=ctx.org_id)
        ctx.db.add(row)
    row.png, row.sha256, row.size, row.width, row.height = data, sha256, len(data), width, height
    ctx.audit("classroom.lock_logo.update", None, {"size": len(data), "width": width, "height": height, "sha256": sha256},
              target_type="lock_logo")
    await ctx.commit()
    await ctx.db.refresh(row)
    await _config_changed(request, ctx.org_id, "lock screen logo changed")
    return LogoInfo(sha256=sha256, size=len(data), width=width, height=height, updated_at=row.updated_at)


@router.delete("/lock-logo", status_code=204)
async def delete_lock_logo(request: Request, ctx: Ctx = Depends(require("core.settings.write"))):
    """Back to the SMP logo on locked screens."""
    row = await _logo(ctx)
    if row is not None:
        await ctx.db.delete(row)
        ctx.audit("classroom.lock_logo.delete", None, target_type="lock_logo")
        await ctx.commit()
        await _config_changed(request, ctx.org_id, "lock screen logo removed")


@router.get("/agent/lock-logo", include_in_schema=False)
async def agent_lock_logo(request: Request):
    """For locked computers (a signed request): the logo their config names by SHA-256."""
    device, _ = await authenticate_agent(request)
    async with db.sessionmaker()() as s:
        png = (await s.execute(select(ClassroomLockLogo.png).where(ClassroomLockLogo.org_id == device.org_id))).scalar_one_or_none()
    if png is None:
        raise AppError(status.HTTP_404_NOT_FOUND, "classroom.no_logo", "no lock screen logo", entity="Logo")
    return Response(png, media_type="image/png", headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------- remote control
#
# Close codes the web UI shows a message for (WebSocket codes 4000-4999 are ours).
WS_NOT_SIGNED_IN, WS_FORBIDDEN, WS_NOT_FOUND, WS_CONFLICT, WS_UNSUPPORTED, WS_ENDED = 4401, 4403, 4404, 4409, 4426, 4000
MAX_INPUT_MESSAGE = 64 * 1024
REMOTE_RECHECK_S = 5.0  # how soon control ends once the teacher may no longer have it
BLOCK_INPUT_MIN_S = 1.0  # the student-input switch changes at most this often per session (each change is audited)


async def _refuse(websocket: WebSocket, code: int, reason: str) -> None:
    """Accept, then close with our code: a refused handshake would only show the
    browser "connection failed" (code 1006), without saying why."""
    await websocket.accept()
    await websocket.close(code=code, reason=reason)


@router.websocket("/devices/{device_id}/remote")
async def remote_control(websocket: WebSocket, device_id: uuid.UUID):
    """The teacher's side of remote control. The browser sends input as JSON text
    messages ({"events": [...]}, see remote.clean_events) and gets each new frame as a
    JSON text message (sizes) followed by a binary message (the JPEG). Closing it ends
    control."""
    mod = websocket.app.state.registry.get("classroom")
    session: RemoteSession | None = None
    tasks: list[asyncio.Task] = []
    try:
        async with db.sessionmaker()() as s:
            ctx = await websocket_ctx(websocket, s)
            if ctx is None:
                return await _refuse(websocket, WS_NOT_SIGNED_IN, "auth.not_authenticated")
            device = await s.get(Device, device_id)
            if device is None or device.org_id != ctx.org_id or device.agent_id is None or device.room_id is None:
                return await _refuse(websocket, WS_NOT_FOUND, "not_found")
            if not ctx.principal.can(CONTROL, device.room_id):
                return await _refuse(websocket, WS_FORBIDDEN, "permission.missing")
            if "remote" not in (device.agent_capabilities or []):
                return await _refuse(websocket, WS_UNSUPPORTED, "classroom.remote_unsupported")
            if not (await screen_params(s, ctx.org_id, device=device))["enabled"]:
                return await _refuse(websocket, WS_CONFLICT, "classroom.remote_monitoring_off")
            if is_staff(device, await staff_exemption_enabled(s, ctx.org_id)):
                return await _refuse(websocket, WS_CONFLICT, "classroom.remote_staff_session")
            if await _locked_now(s, device):
                return await _refuse(websocket, WS_CONFLICT, "classroom.remote_locked")
            current = mod.remote.get(device.id)
            if current is not None and not current.ended.is_set() and current.user_id != ctx.principal.id:
                return await _refuse(websocket, WS_CONFLICT, "classroom.remote_busy")
            # The same teacher again (a second tab, a reload): the new view takes over. From here on the
            # `finally` below ends the session, whatever happens (the browser may leave during the handshake).
            session = RemoteSession(device.id, device.room_id, ctx.org_id, device.hostname, ctx.principal.id,
                                    ctx.principal.name)
            mod.remote.start(session)
            room = await s.get(Room, device.room_id)
            ctx.audit("classroom.remote.start", room, {"device_id": str(device.id), "hostname": device.hostname,
                                                        "user": device.logged_in_user})
            await ctx.commit()
            hostname, user = device.hostname, device.logged_in_user

        await websocket.accept()
        await _remote_config_changed(websocket, session, "remote control started")
        await websocket.send_json({"type": "ready", "hostname": hostname, "user": user})
        tasks = [asyncio.create_task(_forward_frames(websocket, session)),
                 asyncio.create_task(_receive_input(websocket, session)),
                 asyncio.create_task(_recheck(websocket, session)),
                 asyncio.create_task(session.ended.wait())]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        if session is not None:
            await _remote_finished(websocket, mod.remote, session)


async def _remote_finished(websocket: WebSocket, remote: RemoteSessions, session: RemoteSession) -> None:
    """End a session that was started: forget it, close the view, audit the end and tell the PC."""
    reason = session.end_reason or "closed"
    remote.finish(session, reason)
    with contextlib.suppress(Exception):  # the browser may be gone already
        await websocket.close(code=WS_ENDED, reason=f"classroom.remote_{reason.replace(' ', '_')}")
    async with db.sessionmaker()() as s:
        s.add(AuditLog(org_id=session.org_id, actor_type="user", actor_id=str(session.user_id),
                       actor_name=session.user_name, action="classroom.remote.stop", target_type="room",
                       target_id=str(session.room_id), details={"device_id": str(session.device_id),
                                                                "hostname": session.hostname, "reason": reason,
                                                                "seconds": session.seconds()},
                       building_ids=room_building_ids(session.room_id)))
        await s.commit()
    await _remote_config_changed(websocket, session, "remote control ended")


async def _recheck(websocket: WebSocket, session: RemoteSession) -> None:
    """Control lasts only as long as the right to it: every REMOTE_RECHECK_S the checks made when the view
    opened are made again, so a teacher who is signed out, disabled or moved to another room, or whose PC
    is moved to another room or has monitoring switched off by its classroom policy, loses control at once
    rather than when the tab closes. A check that can't be made (the database unreachable) ends control too."""
    while True:
        await asyncio.sleep(REMOTE_RECHECK_S)
        try:
            reason = await _remote_denied(websocket, session)
        except Exception:
            log.warning("remote control of %s: access could not be checked; ending it", session.hostname, exc_info=True)
            reason = "access lost"
        if reason is not None:
            session.end(reason)
            return


async def _remote_denied(websocket: WebSocket, session: RemoteSession) -> str | None:
    """Why the session's teacher may no longer control its PC (an end reason), or None."""
    async with db.sessionmaker()() as s:
        ctx = await websocket_ctx(websocket, s)  # the session cookie again: expired, signed out, disabled
        if ctx is None or ctx.principal.id != session.user_id or ctx.org_id != session.org_id:
            return "signed out"
        device = await s.get(Device, session.device_id)
        if (device is None or device.org_id != session.org_id or device.room_id is None
                or device.room_id != session.room_id or not ctx.principal.can(CONTROL, device.room_id)):
            return "access lost"
        if not (await screen_params(s, session.org_id, device=device))["enabled"]:
            return "monitoring off"  # the room's classroom policy switched monitoring off (e.g. the lesson ended)
        if is_staff(device, await staff_exemption_enabled(s, session.org_id)):
            return "staff session"
        if await _locked_now(s, device):
            return "locked"  # a colleague's lock landed while control was starting (locking ends control)
    return None


async def _locked_now(s, device: Device) -> bool:
    """The PC is locked in the room it is in (its lock applies)."""
    return bool(await s.scalar(select(func.count()).where(ClassroomLock.device_id == device.id,
                                                          ClassroomLock.room_id == device.room_id)))


async def _remote_config_changed(websocket: WebSocket, session: RemoteSession, reason: str) -> None:
    """Only the controlled PC's config changes (its "remote" entry): only its long poll wakes."""
    await websocket.app.state.bus.publish(Event(subject="agent.config.changed", org_id=session.org_id, payload={
        "reason": reason, "only_device_id": str(session.device_id)}))


async def _forward_frames(websocket: WebSocket, session: RemoteSession) -> None:
    """Each new frame to the browser. Only the newest counts: a slow connection gets
    fewer frames, never a growing backlog."""
    while True:
        await session.frame_ready.wait()
        session.frame_ready.clear()
        if session.ended.is_set():
            return
        f = session.frame
        if f is not None:
            await websocket.send_json({"type": "frame", "width": f.width, "height": f.height,
                                       "screen_width": f.screen_width, "screen_height": f.screen_height})
            await websocket.send_bytes(f.jpeg)


async def _receive_input(websocket: WebSocket, session: RemoteSession) -> None:
    """The browser's messages: input batches ({"events": [...]}, checked, to the PC's
    queue) and the student-input switch ({"block_input": true|false}). Returns when the
    browser goes."""
    try:
        while True:
            text = await websocket.receive_text()
            if len(text) > MAX_INPUT_MESSAGE:
                continue
            try:
                message = json.loads(text)
            except ValueError:
                continue
            if isinstance(message, dict) and isinstance(message.get("block_input"), bool):
                await _set_block_input(websocket, session, message["block_input"])
            elif events := clean_events(message):
                session.push_input(events)
    except (WebSocketDisconnect, RuntimeError, KeyError):  # closed, or a binary message (not ours)
        return


async def _set_block_input(websocket: WebSocket, session: RemoteSession, on: bool) -> None:
    """Block (or allow again) the student's own keyboard and mouse: audited, sent to the
    PC with its config, and confirmed to the browser (it shows what is in effect). At most
    one change per BLOCK_INPUT_MIN_S: a faster switch is answered with what is in effect."""
    now = time.monotonic()
    if on != session.block_local and now - session.block_changed_at >= BLOCK_INPUT_MIN_S:
        session.block_local, session.block_changed_at = on, now
        async with db.sessionmaker()() as s:
            s.add(AuditLog(org_id=session.org_id, actor_type="user", actor_id=str(session.user_id),
                           actor_name=session.user_name, action="classroom.remote.block_input", target_type="room",
                           target_id=str(session.room_id),
                           details={"device_id": str(session.device_id), "hostname": session.hostname, "on": on},
                           building_ids=room_building_ids(session.room_id)))
            await s.commit()
        await _remote_config_changed(websocket, session, "student input blocked" if on else "student input allowed")
    await websocket.send_json({"type": "block_input", "on": session.block_local})


def _remote_session(request: Request, device_id: uuid.UUID, session_id: str | None) -> RemoteSession:
    """The PC's current session, if `session_id` is it (a PC still sending for an old
    session is turned away, like a frame nobody watches)."""
    remote: RemoteSessions = _mod(request).remote
    session = remote.get(device_id)
    if session is None or session.ended.is_set() or session.id != session_id:
        raise AppError(status.HTTP_409_CONFLICT, "classroom.not_controlled", "nobody controls this computer")
    return session


@router.put("/agent/remote/frame", status_code=204, include_in_schema=False)
async def put_remote_frame(request: Request):
    """The controlled PC's screen (with the mouse pointer). "Unchanged" costs nothing:
    the teacher simply keeps the picture they have."""
    device, body = await authenticate_agent(request)
    session = _remote_session(request, device.id, request.headers.get("x-smp-remote-session"))
    if request.headers.get("x-smp-frame-unchanged") == "1":
        return
    if len(body) > MAX_FRAME_BYTES or not body.startswith(b"\xff\xd8"):
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "classroom.bad_frame", "expected a JPEG of at most 3 MB")
    w, h = _size(request.headers.get("x-smp-frame-size"))
    sw, sh = _size(request.headers.get("x-smp-screen-size"))
    session.put_frame(RemoteFrame(jpeg=body, width=w, height=h, screen_width=sw or w, screen_height=sh or h))


@router.get("/agent/remote/input", include_in_schema=False)
async def get_remote_input(request: Request, session: str = ""):
    """The teacher's input for the controlled PC: answered at once when there is some,
    else after up to 20 s with none. 409 when the session has ended: the agent stops
    asking. No database connection is held while waiting."""
    device, _ = await authenticate_agent(request)
    events = await _remote_session(request, device.id, session).take_input()
    if events is None:
        raise AppError(status.HTTP_409_CONFLICT, "classroom.not_controlled", "nobody controls this computer")
    return {"events": events}


def _size(value: str | None) -> tuple[int, int]:
    try:
        w, h = (int(x) for x in (value or "0x0").lower().split("x"))
        return max(w, 0), max(h, 0)
    except ValueError:
        return 0, 0
