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

Power and session actions: teachers shut down, restart or sign out a room's PCs, or open a link on them. One-shot
orders (classroom_actions) ride in the PC's config ("actions") until its agent confirms them (POST /agent/actions/done)
or they expire after two minutes. Only agents that report the capability get them ("power", "logoff", "open_url",
"wol"). A wake order goes not to the sleeping PC but to up to two online PCs on its network that report "wol"
(api.py: payload {"macs": [...]}).

Staff sessions (staff_session.py): with the setting `staff_exemption` on, a PC
where a staff member is logged in (`device.staff_session`, set from the heartbeat) gets
no lock, no monitoring and no remote control; room locks skip it and stay stored for
its other users. Off by default. The decision is the directory module's (directory/staff.py):
by the domain SID the agent reports, matched with its users; a role change re-checks the PCs
where that user is logged in.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.events import Event
from smp.core.module import EventSubject, Module, ModuleRegistry, Permission, UiRoute
from smp.core.orgs import module_on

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
        False,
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


# The capability an agent reports for each kind of action; an agent without it never gets that kind.
ACTION_MARKERS = {"shutdown": "power", "reboot": "power", "logoff": "logoff", "open_url": "open_url", "wake": "wol"}

LOCK_LOGO_AGENT_PATH = "/api/v1/classroom/agent/lock-logo"
REMOTE_FRAME_PATH = "/api/v1/classroom/agent/remote/frame"
REMOTE_INPUT_PATH = "/api/v1/classroom/agent/remote/input"

# Shown when neither the teacher nor the school's settings give a text. Same sentences
# as the agent's own fallback (capabilities/lock/mod.rs).
LOCK_DEFAULT_TEXT = {"hu": "A számítógépet a tanár zárolta.", "en": "This computer was locked by the teacher."}


def room_building_ids(room_id: uuid.UUID | None) -> Any:
    """AuditLog.building_ids for an entry written outside a request (no Ctx.audit): the room's building, looked up
    by the INSERT itself like Ctx.audit does; NULL for a room in no building (or a deleted one)."""
    from types import SimpleNamespace

    from smp.core.context import audit_building_ids

    return audit_building_ids(SimpleNamespace(room_id=room_id), None)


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
    """The school's switch for staff sessions (setting `staff_exemption`, off by default)."""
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


async def actions_config(db: AsyncSession, device) -> list[dict[str, Any]] | None:
    """The "actions" entry of a PC's config: its open orders, only of the kinds its agent reports it can do. None when
    it reports none of them (agents from before power actions must never see the key)."""
    from sqlalchemy import select

    from smp.modules.classroom.models import ClassroomAction

    caps = set(device.agent_capabilities or [])
    kinds = [k for k, marker in ACTION_MARKERS.items() if marker in caps]
    if not kinds:
        return None
    rows = (await db.execute(
        select(ClassroomAction).where(ClassroomAction.device_id == device.id, ClassroomAction.kind.in_(kinds),
                                      ClassroomAction.expires_at > datetime.now(UTC)).order_by(ClassroomAction.created_at, ClassroomAction.id)
    )).scalars()
    return [{"id": str(a.id), "kind": a.kind, **a.payload} for a in rows]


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
    feature = "monitoring"
    title = "Monitoring"
    description = "Screens of a room's computers for its teachers"
    permissions = (
        Permission("classroom.screens.view", "Watch the screens of a room's computers", ("teacher",), room_scoped=True),
        Permission("classroom.layout.edit", "Arrange a room's computers on the monitoring page", ("teacher",), room_scoped=True),
        Permission("classroom.screens.lock", "Lock the screens, keyboards and mice of a room's computers", ("teacher",),
                   room_scoped=True),
        Permission("classroom.screens.control", "Control a room's computers remotely (screen, mouse, keyboard)",
                   ("teacher",), room_scoped=True),
        Permission("classroom.power", "Shut down, restart or sign out a room's computers", ("teacher",), room_scoped=True),
        Permission("classroom.open_url", "Open a link on a room's computers", ("teacher",), room_scoped=True),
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
        from smp.modules.classroom.watch import FrameStore, ScreenStates, WatchRegistry

        self.watches = WatchRegistry()
        self.frames = FrameStore()
        self.remote = RemoteSessions()
        self.screens = ScreenStates()

    def router(self) -> APIRouter:
        from smp.modules.classroom.api import router

        return router

    def subscribe(self, bus) -> None:
        async def guest_changed(event: Event) -> None:
            # A guest made or deleted changes `guest_sids` in the agents' config.
            if event.payload.get("guest"):
                await bus.publish(Event(subject="agent.config.changed", org_id=event.org_id, payload={"reason": "guest changed"}))

        for subject in ("core.user.created", "core.user.deleted"):
            bus.subscribe(subject, guest_changed)

        async def user_deleted(event: Event) -> None:
            payload = event.payload or {}
            if event.org_id is not None and payload.get("id") and payload.get("username"):
                await self.forget_user_name(event.org_id, payload["username"], payload["id"])

        bus.subscribe("core.user.deleted", user_deleted)

        async def modules_changed(event: Event) -> None:
            if event.payload.get("feature") == self.feature and event.org_id is not None:
                await self.close_sessions(event.org_id)

        bus.subscribe("core.modules.changed", modules_changed)

    @staticmethod
    async def forget_user_name(org_id: uuid.UUID, username: str, user_id: str) -> None:
        """A deleted user's name on the locks they made ("locked by") becomes a pseudonym (deleted_user_name)."""
        from sqlalchemy import func, update

        from smp.core import db as database
        from smp.core.usernames import deleted_user_name
        from smp.modules.classroom.models import ClassroomLock

        try:
            async with database.sessionmaker()() as s:
                await s.execute(update(ClassroomLock).where(
                    ClassroomLock.org_id == org_id, func.lower(ClassroomLock.locked_by) == username.lower(),
                ).values(locked_by=deleted_user_name(user_id)).execution_options(synchronize_session=False))
                await s.commit()
        except Exception:  # noqa: BLE001 - a handler never raises
            log.exception("classroom: could not replace a deleted user's name on the locks")

    async def close_sessions(self, org_id: uuid.UUID) -> None:
        """Monitoring was switched off for a school: end its live watches and remote control sessions at once (the
        control WebSocket notices and audits its own end). The PCs drop their lock and capture with their config, and
        the saved locks are deleted, so switching Monitoring on again locks nobody."""
        from sqlalchemy import delete

        from smp.core import db as database
        from smp.core.models import AuditLog, Organization
        from smp.modules.classroom.models import ClassroomAction, ClassroomLock

        async with database.sessionmaker()() as s:
            org = await s.get(Organization, org_id)
            if org is None or self.registry is None or module_on(self.registry, org, self.name):
                return  # switched on (or gone): nothing to close
            gone = self.watches.drop_org(org_id)
            self.remote.end_org(org_id, "monitoring switched off")
            self.frames.drop_rooms_except(self.watches.watched_rooms())
            for room_id, v in gone:
                s.add(AuditLog(org_id=org_id, actor_type="user", actor_id=str(v.user_id), actor_name=v.user_name,
                               action="classroom.watch.stop", target_type="room", target_id=str(room_id),
                               details={"reason": "monitoring switched off"}, building_ids=room_building_ids(room_id)))
            await s.execute(delete(ClassroomAction).where(ClassroomAction.org_id == org_id))  # no order outlives the switch
            unlocked = (await s.execute(delete(ClassroomLock).where(ClassroomLock.org_id == org_id)
                                        .returning(ClassroomLock.device_id))).scalars().all()
            if unlocked:
                s.add(AuditLog(org_id=org_id, actor_type="system", actor_name="modules", action="classroom.unlock",
                               target_type="organization", target_id=str(org_id),
                               details={"count": len(unlocked), "reason": "monitoring switched off"}))
            await s.commit()

    async def agent_config(self, db: AsyncSession, device) -> dict[str, Any] | None:
        from smp.modules.classroom.staff_session import is_staff
        from smp.modules.directory.staff import staff_group_sid

        exemption = await staff_exemption_enabled(db, device.org_id)
        if is_staff(device, exemption):
            section: dict[str, Any] = {"active": False}  # a staff member's screen is nobody's to watch, lock or control
        else:
            section = await self._screen_config(db, device)
            if (lock := await lock_config(db, device)) is not None:
                section["lock"] = lock  # unlocked PCs get no "lock" key at all
            elif (remote := await self._remote_config(db, device)) is not None:
                section["remote"] = remote  # likewise: only the one PC being controlled, and never while it is locked
            if (actions := await actions_config(db, device)) is not None:
                section["actions"] = actions  # shut down, restart, sign out, open a link (also for a locked PC)
        if exemption and device.logged_in_user:
            section["session_user"] = device.logged_in_user  # whom this config was made for (the agent's session guard)
        if exemption and self._siblings().get("directory") is not None and (sid := await staff_group_sid(db, device.org_id)):
            section["staff_group_sid"] = sid  # the agent's offline staff check (a stale config, a teacher just logged on)
        # The agent wipes the profile of a guest after logoff (not tied to the exemption), and any it finds of a listed SID.
        section |= await _guest_config(db, device.org_id)
        return section

    async def agent_config_off(self, db: AsyncSession, device) -> dict[str, Any] | None:
        """Monitoring is off for the school: nothing is watched, locked or controlled, but the PC still wipes guests'
        profiles, so the guest keys still come, in a section that is otherwise off. No guest keys: no section."""
        guest = await _guest_config(db, device.org_id)
        return {"active": False} | guest if guest else None

    def _siblings(self) -> ModuleRegistry:
        assert self.registry is not None  # set when the module was registered
        return self.registry

    def staff_session_started(self, device_id: uuid.UUID) -> None:
        """A staff member logged on at this PC (directory/staff.py): it loses its remote session and pictures at once."""
        self.remote.end_devices({device_id}, "staff session")
        self.frames.drop_device(device_id)

    async def _remote_config(self, db: AsyncSession, device) -> dict[str, Any] | None:
        """The "remote" entry while a teacher controls this PC (see remote.py and
        agent/smp-agent/src/capabilities/remote/)."""
        session = self.remote.get(device.id)
        if session is None or session.ended.is_set():
            return None
        if not (await screen_params(db, device.org_id, device=device))["enabled"]:
            return None  # the classroom policy switched monitoring off: no control either (the view ends it too)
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
