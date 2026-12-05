# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Classroom monitoring: teachers see the screens of a room's PCs.

How it uses the agent module: agent_config() tells each PC whether to send screen
frames, how often, how large and at what JPEG quality. PCs send nothing unless
someone watches their room, and full-size frames only for a PC someone enlarged
(schools often have 100 Mbps networks). Frames live in memory only (watch.py).

Settings (school defaults) and the "classroom" policy kind (per room / schedule,
e.g. a slower interval for a room on weak Wi-Fi, or monitoring only during lessons)
decide the numbers.

Screen lock: teachers lock a room's PCs (all or some) from the Monitoring page; a
locked PC shows the teacher's message with the school's logo (Settings -> Monitoring)
and blocks keyboard and mouse. Locks are stored (a server restart doesn't unlock a
room) and apply while the PC is in the room it was locked in. The agent side:
agent/smp-agent/src/capabilities/lock/. Monitoring policies don't affect locking.

Remote control: a teacher sees one PC's screen live and uses its mouse and keyboard,
through a WebSocket between browser and server; the PC sends frames and fetches the
input with signed HTTP requests (remote.py, api.py). Sessions live in memory and end
with the WebSocket. A locked PC can't be controlled, and locking ends control.

Staff sessions (Phase S, staff_session.py): with the setting `staff_exemption` on, a PC
where a staff member is logged in (`device.staff_session`, set from the heartbeat) gets
no lock, no monitoring and no remote control; room locks skip it and stay stored for
its other users. Off by default. The decision (step 2) is by the domain SID the agent
reports, matched with the directory module's users; a role change re-checks the PCs where
that user is logged in (recheck_staff_sessions).
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.events import Event
from smp.core.module import EventSubject, Module, Permission, UiRoute

log = logging.getLogger(__name__)


class ClassroomSettings(BaseModel):
    interval_s: int = Field(5, ge=1, le=300, description="Seconds between thumbnails of a watched room")
    thumb_width: int = Field(480, ge=160, le=1280, description="Thumbnail width in pixels")
    detail_width: int = Field(1600, ge=640, le=3840, description="Width of an enlarged screen in pixels")
    detail_interval_s: int = Field(2, ge=1, le=60, description="Seconds between frames of an enlarged screen")
    jpeg_quality: int = Field(60, ge=20, le=95, description="JPEG quality (lower: less traffic)")
    remote_fps: int = Field(
        5, ge=1, le=15,
        description="Pictures per second of a remote-controlled screen (unchanged screens send nothing). "
        "5 is about 2-6 Mbit/s for that one computer",
    )
    lock_message: str = Field(
        "", max_length=500,
        description="Suggested text for locked screens (teachers can change it each time). "
        "Empty: a built-in sentence in the block page's language (DNS settings)",
    )
    staff_exemption: bool = Field(
        True,
        description="While a staff member is logged in at a computer, its screen lock, monitoring and remote control "
        "are off. Staff are recognised by their domain account: without the school domain nobody is exempt",
    )


class ClassroomPolicy(BaseModel):
    """Per room / schedule. Empty fields use the school's settings."""

    enabled: bool = Field(True, description="Monitoring allowed (e.g. false outside lessons)")
    interval_s: int | None = Field(None, ge=1, le=300)
    thumb_width: int | None = Field(None, ge=160, le=1280)
    detail_width: int | None = Field(None, ge=640, le=3840)
    detail_interval_s: int | None = Field(None, ge=1, le=60)
    jpeg_quality: int | None = Field(None, ge=20, le=95)


LOCK_LOGO_AGENT_PATH = "/api/v1/classroom/agent/lock-logo"
REMOTE_FRAME_PATH = "/api/v1/classroom/agent/remote/frame"
REMOTE_INPUT_PATH = "/api/v1/classroom/agent/remote/input"

# Shown when neither the teacher nor the school's settings give a text. Same sentences
# as the agent's own fallback (capabilities/lock/mod.rs).
LOCK_DEFAULT_TEXT = {"hu": "A számítógépet a tanár zárolta.", "en": "This computer was locked by the teacher."}


async def lock_language(db: AsyncSession, org_id) -> str:
    """The locked screens' language: the block page's (DNS settings), so one school-wide
    setting decides what students read, not each PC's Windows language."""
    from smp.core.models import ModuleSetting
    from smp.modules.dns import DnsSettings

    row = await db.get(ModuleSetting, (org_id, "dns"))
    return DnsSettings.model_validate(row.data if row else {}).block_page_language


async def lock_default_text(db: AsyncSession, org_id) -> str:
    """What a lock without a message of its own shows: the school's suggested text, else
    the built-in sentence in the block page's language."""
    from smp.core.models import ModuleSetting

    row = await db.get(ModuleSetting, (org_id, "classroom"))
    suggested = ClassroomSettings.model_validate(row.data if row else {}).lock_message.strip()
    return suggested or LOCK_DEFAULT_TEXT[await lock_language(db, org_id)]


async def staff_exemption_enabled(db: AsyncSession, org_id) -> bool:
    """The school's switch for staff sessions (setting `staff_exemption`, on by default)."""
    from smp.core.models import ModuleSetting

    row = await db.get(ModuleSetting, (org_id, "classroom"))
    return ClassroomSettings.model_validate(row.data if row else {}).staff_exemption


async def _guest_config(db: AsyncSession, org_id) -> dict[str, Any]:
    """The guest keys of the classroom section: `guest_group_sid` (the SMP-Guests group's objectSid) and `guest_sids` (the
    objectSids of the guests that have a domain account, for a profile no agent saw logged on). Each only when there is a
    value, and none without the directory module or a domain. Any failure means "no keys", never a failed config (every
    agent's config hangs on this). shortcut: one small query per config build, cache per org when heartbeats get heavy."""
    from smp.core.config import get_settings

    enabled = get_settings().enabled_module_names()
    if enabled is not None and "directory" not in enabled:
        return {}
    try:
        from smp.modules.directory.lookup import guest_group_sid, guest_sids

        found = {"guest_group_sid": await guest_group_sid(db, org_id), "guest_sids": await guest_sids(db, org_id)}
    except Exception:  # noqa: BLE001
        log.warning("couldn't read the guests' SIDs", exc_info=True)
        return {}
    return {k: v for k, v in found.items() if v}


async def lock_config(db: AsyncSession, device) -> dict[str, Any] | None:
    """The "lock" entry of a PC's config, or None when it isn't locked (see
    agent/smp-agent/src/capabilities/lock/mod.rs for what the agent does with it).
    A few small queries, only for locked PCs; the logo itself is never in the config,
    only its fingerprint. The text is always resolved here (the teacher's, the school's,
    or the built-in one), so changing a setting changes what locked screens show."""
    from sqlalchemy import select

    from smp.modules.classroom.models import ClassroomLock, ClassroomLockLogo

    if device.room_id is None:
        return None
    message = (await db.execute(
        select(ClassroomLock.message).where(ClassroomLock.device_id == device.id, ClassroomLock.room_id == device.room_id)
    )).scalar_one_or_none()
    if message is None:
        return None
    logo = (await db.execute(
        select(ClassroomLockLogo.sha256, ClassroomLockLogo.size).where(ClassroomLockLogo.org_id == device.org_id)
    )).one_or_none()
    return {
        "message": message or await lock_default_text(db, device.org_id),
        "language": await lock_language(db, device.org_id),  # for the agent's own fallback text
        "logo": None if logo is None else {"sha256": logo.sha256, "size": logo.size, "url": LOCK_LOGO_AGENT_PATH},
    }


async def screen_params(db: AsyncSession, org_id, *, device=None, room_id=None) -> dict[str, Any]:
    """The school's settings, overridden by the effective classroom policy."""
    from smp.core.models import ModuleSetting
    from smp.core.policy import effective_policies

    row = await db.get(ModuleSetting, (org_id, "classroom"))
    params = ClassroomSettings.model_validate(row.data if row else {}).model_dump()
    effective = await effective_policies(db, org_id, device=device, room_id=room_id, kinds={"classroom"})
    policy = ClassroomPolicy.model_validate(effective["classroom"].policy.data) if "classroom" in effective else ClassroomPolicy()
    params.update({k: v for k, v in policy.model_dump().items() if v is not None and k != "enabled"})
    params["enabled"] = policy.enabled
    return params


class ClassroomModule(Module):
    name = "classroom"
    title = "Monitoring"
    description = "Screens of a room's computers for its teachers"
    permissions = (
        Permission("classroom.screens.view", "Watch the screens of a room's computers", ("teacher",), room_scoped=True),
        Permission("classroom.layout.edit", "Arrange a room's computers on the monitoring page", ("teacher",), room_scoped=True),
        Permission("classroom.screens.lock", "Lock the screens, keyboards and mice of a room's computers", ("teacher",),
                   room_scoped=True),
        Permission("classroom.screens.control", "Control a room's computers remotely (screen, mouse, keyboard)",
                   ("teacher",), room_scoped=True),
        # Not a power to use but a property of who is logged in at a PC: while such a user is
        # (staff_session.decide), the PC is exempt from lock, monitoring and remote control.
        Permission("classroom.staff_session", "Be exempt from screen locks, monitoring and remote control "
                   "while logged in at a shared computer", ("teacher",), org_wide=True),
    )
    ui_routes = (UiRoute("/classroom", "Monitoring", "🖥️", "classroom.screens.view", "services"),)
    events = (
        EventSubject("classroom.watch.started", "Someone started watching a room"),
        EventSubject("classroom.watch.stopped", "Nobody watches a room any more"),
    )
    settings_model = ClassroomSettings
    policy_model = ClassroomPolicy

    def __init__(self) -> None:
        from smp.modules.classroom.remote import RemoteSessions
        from smp.modules.classroom.watch import FrameStore, WatchRegistry

        self.watches = WatchRegistry()
        self.frames = FrameStore()
        self.remote = RemoteSessions()
        # device id -> (org id, the domain SID its console user reported in the last heartbeat):
        # what a role change needs to find the PCs of a user. Not persisted: the agents report
        # again within one long poll after a restart.
        self._domain_sessions: dict[uuid.UUID, tuple[uuid.UUID, str]] = {}
        self._registry: Any = None  # the module registry, from the first heartbeat (the event handler needs it)

    def router(self) -> APIRouter:
        from smp.modules.classroom.api import router

        return router

    def subscribe(self, bus) -> None:
        async def user_changed(event: Event) -> None:
            await self.recheck_staff_sessions(bus, event)

        # A role change (or a disabled or deleted user) can make a logged-in teacher a student or back.
        for subject in ("core.user.updated", "core.user.deleted"):
            bus.subscribe(subject, user_changed)

        async def guest_changed(event: Event) -> None:
            # A guest made or deleted changes `guest_sids` in the agents' config.
            if event.payload.get("guest"):
                await bus.publish(Event(subject="agent.config.changed", org_id=event.org_id, payload={"reason": "guest changed"}))

        for subject in ("core.user.created", "core.user.deleted"):
            bus.subscribe(subject, guest_changed)

    async def agent_config(self, db: AsyncSession, device) -> dict[str, Any] | None:
        from smp.modules.classroom.staff_session import is_staff, staff_group_sid

        exemption = await staff_exemption_enabled(db, device.org_id)
        if is_staff(device, exemption):
            section: dict[str, Any] = {"active": False}  # a staff member's screen is nobody's to watch, lock or control
        else:
            section = await self._screen_config(db, device)
            if (lock := await lock_config(db, device)) is not None:
                section["lock"] = lock  # unlocked PCs get no "lock" key at all
            if (remote := await self._remote_config(db, device)) is not None:
                section["remote"] = remote  # likewise: only the one PC being controlled
        if exemption and device.logged_in_user:
            section["session_user"] = device.logged_in_user  # whom this config was made for (the agent's session guard)
        if exemption and (sid := await staff_group_sid(db, device.org_id)):
            section["staff_group_sid"] = sid  # the agent's offline staff check (a stale config, a teacher just logged on)
        # The agent wipes the profile of a guest after logoff (not tied to the exemption), and any it finds of a listed SID.
        section |= await _guest_config(db, device.org_id)
        return section

    async def update_staff_session(self, db: AsyncSession, registry, device, user_name: str | None,
                                   user_sid: str | None) -> bool:
        """Called from the heartbeat after the presence was stored on `device`: decide whether
        the logged-in user is staff and store it. Returns True when the flag changed (the
        caller commits and then wakes the waiting agents). A PC that turns staff loses its
        remote session and pictures at once."""
        from smp.modules.classroom.staff_session import decide, is_domain_sid

        self._registry = registry
        if user_name and is_domain_sid(user_sid):
            assert user_sid is not None
            self._domain_sessions[device.id] = (device.org_id, user_sid)
        else:
            self._domain_sessions.pop(device.id, None)
        staff = False
        if user_name and await staff_exemption_enabled(db, device.org_id):
            staff = await decide(db, registry, device, user_name, user_sid)
        if staff == device.staff_session:
            return False
        device.staff_session = staff
        if staff:
            self.remote.end_devices({device.id}, "staff session")
            self.frames.drop_device(device.id)
        return True

    async def recheck_staff_sessions(self, bus, event: Event) -> None:
        """A user's roles, state or existence changed (core.user.updated / deleted): decide again
        for the PCs where a domain user is logged in and whose SID belongs to that user (or to
        nobody, for a deleted user), and wake the agents of those whose answer changed. Only PCs
        with a domain SID are looked at (a local account is never staff), and one lookup serves
        all PCs of the same SID."""
        from smp.core import db as database
        from smp.core.models import Device
        from smp.modules.classroom.staff_session import _user_by_sid

        by_sid: dict[str, list[uuid.UUID]] = {}
        for device_id, (org_id, sid) in list(self._domain_sessions.items()):
            if org_id == event.org_id:
                by_sid.setdefault(sid, []).append(device_id)
        if not by_sid or self._registry is None:
            return
        changed_user = str(event.payload.get("id", ""))
        changed: list[uuid.UUID] = []
        async with database.sessionmaker()() as db:
            if not await staff_exemption_enabled(db, event.org_id):
                return
            for sid, device_ids in by_sid.items():
                user = await _user_by_sid(db, event.org_id, sid)
                if user is not None and str(user.id) != changed_user:
                    continue  # another user's PCs
                devices = (await db.execute(
                    select(Device).where(Device.id.in_(device_ids), Device.org_id == event.org_id)
                )).scalars()
                for device in devices:
                    if user is None and not device.staff_session:
                        continue  # nobody owns this SID (a deleted user): only a staff flag can be stale
                    if await self.update_staff_session(db, self._registry, device, device.logged_in_user, sid):
                        changed.append(device.id)
            await db.commit()
        if changed:
            await bus.publish(Event(subject="agent.config.changed", org_id=event.org_id, payload={
                "device_ids": [str(i) for i in changed], "reason": "staff session changed"}))

    async def _remote_config(self, db: AsyncSession, device) -> dict[str, Any] | None:
        """The "remote" entry while a teacher controls this PC (see remote.py and
        agent/smp-agent/src/capabilities/remote/)."""
        session = self.remote.get(device.id)
        if session is None or session.ended.is_set():
            return None
        from smp.core.models import ModuleSetting

        row = await db.get(ModuleSetting, (device.org_id, "classroom"))
        settings = ClassroomSettings.model_validate(row.data if row else {})
        return {
            "session": session.id,
            "block_local": session.block_local,
            "interval_ms": 1000 // settings.remote_fps,
            "width": settings.detail_width,
            "quality": settings.jpeg_quality,
            "frame_path": REMOTE_FRAME_PATH,
            "input_path": REMOTE_INPUT_PATH,
        }

    async def _screen_config(self, db: AsyncSession, device) -> dict[str, Any]:
        off = {"active": False}
        if not self.watches.is_watched(device.room_id):
            return off
        p = await screen_params(db, device.org_id, device=device)
        if not p["enabled"]:
            return off
        return {
            "active": True,
            "interval_s": p["interval_s"],
            "width": p["thumb_width"],
            "quality": p["jpeg_quality"],
            "detail": device.id in self.watches.detail_devices(device.room_id),
            "detail_width": p["detail_width"],
            "detail_interval_s": p["detail_interval_s"],
            "upload_path": "/api/v1/classroom/frames",
        }


from smp.modules.classroom import models  # noqa: E402, F401  (so Alembic sees the tables)
