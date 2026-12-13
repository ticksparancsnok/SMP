# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Staff sessions on shared PCs (Phase S, docs/plans/domain-tunnel-roadmap.md; moved here from classroom,
so DNS doesn't depend on Monitoring; docs/architecture.md, "Staff detection").

While a staff member (a user with `directory.staff_session`) is logged in at a PC, `device.staff_session` is
true. The heartbeat (modules/agent/api.py) asks StaffTracker.update() on every presence report; that asks
decide() and stores the answer. Who reads the flag is up to them: classroom (screen lock, monitoring and remote
control are off, its setting `staff_exemption`) and agentdns (the PC resolves unfiltered, the dns switch
`staff_unfiltered` and the setting `unfiltered_upstream`), each with its own check on the reading side.

The flag is only computed while a consumer wants it for the PC's unit (wanted() below); otherwise it is cleared.
The agent decides nothing here: the server matches the domain SID the agent reports with a directory user. The one
exception is the directory setting `local_admins_are_staff` (off by default): then the agent's report that a local
account is in the PC's Administrators group counts as staff too (local_admin_staff()).
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.events import Event
from smp.core.models import Device, ModuleSetting, Organization
from smp.core.orgs import module_on
from smp.modules.directory import STAFF_PERMISSION, lookup

if TYPE_CHECKING:
    from smp.core.module import ModuleRegistry

log = logging.getLogger(__name__)
# A user of a Windows domain: S-1-5-21-<three domain numbers>-<RID>. The SID of a local
# account is S-1-5-21-<the PC's numbers>-<RID> and looks the same; it is told apart only by
# not matching any user's objectSid.
DOMAIN_USER_SID_RE = re.compile(r"S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}")
# The consumers of the flag: (the modules that must be on for the unit, the (module, setting field) pairs that must
# all be set for it to want the flag). Classroom is Monitoring; DNS needs its switch and the unfiltered server (D-L4).
CONSUMERS = (
    (("classroom",), (("classroom", "staff_exemption"),)),
    (("dns", "agentdns"), (("dns", "staff_unfiltered"), ("agentdns", "unfiltered_upstream"))),
)


# unit id -> (the answer of wanted(), until when it holds). Every heartbeat asks; the answer only changes with the unit's
# modules or settings, and StaffTracker.config_changed() forgets it on exactly those events. The TTL is the safety net
# for a change that sends no event here (a settings row edited in the database, another server process).
WANTED_TTL_S = 60.0
_wanted_cache: dict[uuid.UUID, tuple[bool, float]] = {}


def is_domain_sid(sid: str | None) -> bool:
    """Does `sid` have the shape of a domain user's SID (the only kind that is ever looked up)?"""
    return bool(sid) and DOMAIN_USER_SID_RE.fullmatch(sid or "") is not None


async def staff_group_sid(db: AsyncSession, org_id: uuid.UUID) -> str | None:
    """The objectSid of the SMP-Staff group for the agents' offline check; None without a domain or a synced
    group. Read from the mapping table, so an unreachable domain controller changes nothing; any failure means
    "no key", never a failed config."""
    try:
        return await lookup.staff_group_sid(db, org_id)
    except Exception:  # noqa: BLE001 - the config of every agent hangs on this
        log.warning("couldn't read the SMP-Staff group's SID", exc_info=True)
        return None


async def wanted(db: AsyncSession, registry: ModuleRegistry, org_id: uuid.UUID) -> bool:
    """Does a consumer want `device.staff_session` for this unit: Monitoring on and its setting `staff_exemption`
    on, or DNS on with its switch `staff_unfiltered` on and the Agent DNS setting `unfiltered_upstream` set."""
    if (hit := _wanted_cache.get(org_id)) is not None and hit[1] > time.monotonic():
        return hit[0]
    org = await db.get(Organization, org_id)
    if org is None:
        return False
    answer = False
    for names, fields in CONSUMERS:
        if all(module_on(registry, org, n) for n in names) and all([await _setting(db, registry, org_id, owner, field)
                                                                     for owner, field in fields]):
            answer = True
            break
    _wanted_cache[org_id] = (answer, time.monotonic() + WANTED_TTL_S)
    return answer


async def _setting(db: AsyncSession, registry: ModuleRegistry, org_id: uuid.UUID, owner: str, field: str) -> Any:
    row = await db.get(ModuleSetting, (org_id, owner))
    return getattr(registry.get(owner).settings_model.model_validate(row.data if row else {}), field)  # type: ignore[union-attr]


async def decide(db: AsyncSession, registry: ModuleRegistry, device: Device, user_name: str | None, user_sid: str | None) -> bool:
    """Is the user now logged in at `device` a staff member? Called only while a consumer wants it and a user is
    logged in.

    The agent's `user_sid`, if it is a domain user's SID, is matched against the objectSid of an SMP user
    (lookup.py); that user is staff when their principal has `directory.staff_session` (any teacher-or-higher
    assignment anywhere, O7). Everything else is False: a local account, an unknown SID, a missing SID (an agent
    from before Phase S), a disabled user, a PC without a domain. `user_name` is never matched against SMP
    usernames: a bare account name is spoofable (roadmap section 6 / 11).
    """
    return await staff_for_sid(db, registry, device.org_id, user_sid)


async def local_admin_staff(db: AsyncSession, registry: ModuleRegistry, device: Device, user_sid: str | None,
                            user_local_admin: bool | None) -> bool:
    """Is the user at `device` staff as a local administrator: the agent reports a local account in the PC's
    Administrators group, the unit's setting `local_admins_are_staff` is on, and the SID is not an SMP user's
    (a domain user is always decided by their role)."""
    if user_local_admin is not True or not await _setting(db, registry, device.org_id, "directory", "local_admins_are_staff"):
        return False
    return not (is_domain_sid(user_sid) and await lookup.user_by_sid(db, device.org_id, user_sid or "") is not None)


async def staff_for_sid(db: AsyncSession, registry: ModuleRegistry, org_id: uuid.UUID, user_sid: str | None) -> bool:
    """decide() for a SID alone (the re-check after a role change has no heartbeat to ask)."""
    if not is_domain_sid(user_sid):
        return False
    assert user_sid is not None
    user = await lookup.user_by_sid(db, org_id, user_sid)
    if user is None or user.disabled:
        return False
    from smp.core.context import principal_for_user

    return (await principal_for_user(db, user, registry)).can(STAFF_PERMISSION)


class StaffTracker:
    """Decides, stores and re-checks the flag. One per directory module (see DirectoryModule.staff)."""

    def __init__(self) -> None:
        # device id -> (org id, the domain SID its console user reported in the last heartbeat): what a role
        # change needs to find the PCs of a user, and what agentdns asks for the user's permission. Not
        # persisted: the agents report again within one long poll after a restart.
        # Kept only while a consumer wants the flag for the unit (update(), config_changed()).
        self.domain_sessions: dict[uuid.UUID, tuple[uuid.UUID, str]] = {}
        # device id -> org id of the PCs whose staff flag is the local-administrator rule (no SMP user behind it, so
        # agentdns must not look for one). Same lifetime as domain_sessions.
        self.local_admins: dict[uuid.UUID, uuid.UUID] = {}
        self._registry: ModuleRegistry | None = None  # from the first heartbeat (the event handler needs it)

    async def update(self, db: AsyncSession, registry: ModuleRegistry, device: Device, user_name: str | None,
                     user_sid: str | None, user_local_admin: bool | None = None) -> bool:
        """Called from the heartbeat after the presence was stored on `device`: decide whether the logged-in user
        is staff and store it. Returns True when the flag changed (the caller commits and then wakes the waiting
        agents). A PC that turns staff loses its remote session and pictures at once."""
        self._registry = registry
        want = bool(user_name) and await wanted(db, registry, device.org_id)
        if want and is_domain_sid(user_sid):
            assert user_sid is not None
            self.domain_sessions[device.id] = (device.org_id, user_sid)
        else:
            self.domain_sessions.pop(device.id, None)
        local = want and await local_admin_staff(db, registry, device, user_sid, user_local_admin)
        if local:
            self.local_admins[device.id] = device.org_id
        else:
            self.local_admins.pop(device.id, None)
        staff = local or (want and await decide(db, registry, device, user_name, user_sid))
        if staff == device.staff_session:
            return False
        device.staff_session = staff
        if staff and (classroom := registry.get("classroom")) is not None:
            from smp.modules.classroom import ClassroomModule

            assert isinstance(classroom, ClassroomModule)  # the module registered as "classroom"
            classroom.staff_session_started(device.id)
        return True

    async def config_changed(self, event: Event) -> None:
        """core.settings.changed / core.modules.changed of a unit: forget the cached wanted() answer (before any await, so
        the next heartbeat already sees the change) and, when no consumer wants the flag any more, the unit's sessions
        (the PCs' flags are cleared by their next heartbeat)."""
        org_id = event.org_id
        _wanted_cache.pop(org_id, None)
        if self._registry is None or not (any(o == org_id for o, _ in self.domain_sessions.values())
                                          or org_id in self.local_admins.values()):
            return
        from smp.core import db as database

        async with database.sessionmaker()() as db:
            if await wanted(db, self._registry, org_id):
                return
        for device_id in [d for d, (o, _) in self.domain_sessions.items() if o == org_id]:
            self.domain_sessions.pop(device_id, None)
        for device_id in [d for d, o in self.local_admins.items() if o == org_id]:
            self.local_admins.pop(device_id, None)

    async def recheck(self, bus: Any, event: Event) -> None:
        """A user's roles, state or existence changed (core.user.updated / deleted): decide again for the PCs
        where a domain user is logged in and whose SID belongs to that user (or to nobody, for a deleted user),
        and wake the agents of those whose answer changed. Only PCs with a domain SID are looked at (a local
        account is never staff), and one lookup serves all PCs of the same SID."""
        from smp.core import db as database

        by_sid: dict[str, list[uuid.UUID]] = {}
        for device_id, (org_id, sid) in list(self.domain_sessions.items()):
            if org_id == event.org_id:
                by_sid.setdefault(sid, []).append(device_id)
        if not by_sid or self._registry is None:
            return
        changed_user = str(event.payload.get("id", ""))
        changed: list[uuid.UUID] = []
        async with database.sessionmaker()() as db:
            if not await wanted(db, self._registry, event.org_id):
                return
            for sid, device_ids in by_sid.items():
                user = await lookup.user_by_sid(db, event.org_id, sid)
                if user is not None and str(user.id) != changed_user:
                    continue  # another user's PCs
                devices = (await db.execute(
                    select(Device).where(Device.id.in_(device_ids), Device.org_id == event.org_id)
                )).scalars()
                for device in devices:
                    if user is None and not device.staff_session:
                        continue  # nobody owns this SID (a deleted user): only a staff flag can be stale
                    # A PC whose flag is the local-administrator rule keeps what its last heartbeat reported (a local
                    # account's SID has a domain SID's shape and belongs to nobody): an edit of some user must not clear it.
                    local_admin = True if device.id in self.local_admins else None
                    if await self.update(db, self._registry, device, device.logged_in_user, sid, local_admin):
                        changed.append(device.id)
            await db.commit()
        if changed:
            await bus.publish(Event(subject="agent.config.changed", org_id=event.org_id, payload={
                "device_ids": [str(i) for i in changed], "reason": "staff session changed"}))
