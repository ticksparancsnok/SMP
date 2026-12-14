# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""What SMP says exists, as plain data: the input of the desired-state builder (desired.py),
which can then be tested and run without a database or an ORM session."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import lazyload

from smp.core.db import Base
from smp.core.models import Building, Device, DeviceStatus, Group, GroupBuilding, GroupMember, Room, User
from smp.core.roles import is_guest
from smp.core.security import decrypt_secret
from smp.modules.directory.models import KIND_COMPUTER, DirectoryObject

log = logging.getLogger(__name__)

# The join states (domainjoin module, table domain_joins, column `state`) in which a device has a computer account.
JOINED_STATES = frozenset({"joined", "joined_pending_reboot", "ready"})


@dataclass(frozen=True)
class SUser:
    id: uuid.UUID
    username: str
    display_name: str
    email: str | None
    disabled: bool
    local_only: bool
    created_at: datetime
    # (role, room_id, building_id) for every role assignment
    assignments: tuple[tuple[str, uuid.UUID | None, uuid.UUID | None], ...] = ()
    guest_password: str | None = field(default=None, repr=False)  # a guest's fixed password, decrypted


@dataclass(frozen=True)
class SGroup:
    id: uuid.UUID
    name: str
    description: str
    created_at: datetime
    member_ids: frozenset[uuid.UUID] = frozenset()
    # Its buildings (none = school-wide): when two classes share a name, the building tells them apart in the domain.
    building_ids: frozenset[uuid.UUID] = frozenset()


@dataclass(frozen=True)
class SBuilding:
    id: uuid.UUID
    name: str
    created_at: datetime


@dataclass(frozen=True)
class SRoom:
    id: uuid.UUID
    name: str
    building_id: uuid.UUID | None
    created_at: datetime


@dataclass(frozen=True)
class SComputer:
    """A device that has (or is about to have) a computer account. `name`: the machine name (domain_joins.machine_name,
    else the device's hostname); empty when unknown (an account that is already mapped is found by its GUID anyway)."""

    device_id: uuid.UUID
    name: str
    room_id: uuid.UUID | None
    # The device is retired but its PC never reported that it left the domain (a forced retire: a dead or stolen PC that
    # still holds the account's password): the account is disabled until the device is active again or another PC takes it.
    disable: bool = False


@dataclass
class Snapshot:
    users: list[SUser] = field(default_factory=list)
    groups: list[SGroup] = field(default_factory=list)
    buildings: list[SBuilding] = field(default_factory=list)
    rooms: list[SRoom] = field(default_factory=list)
    # The devices that exist in SMP and have a computer account (joined, or mapped by an earlier sync). A mapped
    # computer whose device is not in this list was deleted in SMP.
    computers: list[SComputer] = field(default_factory=list)
    # objectSid (upper case) -> the device whose domain join holds that computer account (domain_joins.computer_sid)
    computer_sids: dict[str, uuid.UUID] = field(default_factory=dict)


async def joined_devices(db: AsyncSession, org_id: uuid.UUID) -> dict[uuid.UUID, str | None]:
    """Devices of the school that have a computer account according to the domainjoin module: device id -> machine name.

    What this relies on (the table of the domainjoin module, `domain_joins`): `device_id`, `state`, `computer_dn`,
    `machine_name`. A device counts when `computer_dn` is set or `state` is one of JOINED_STATES. The table is found in the
    metadata by name, so nothing here imports the module: without it (not installed) the answer is empty. A failure
    here only means that no new account is adopted this time, so it is logged, never raised into the sync."""
    table = Base.metadata.tables.get("domain_joins")
    if table is None:
        return {}
    try:
        c = table.c
        stmt = (select(c.device_id, c.machine_name, c.computer_dn, c.state)
                .join(Device, Device.id == c.device_id).where(Device.org_id == org_id))
        async with db.begin_nested():  # a failed query must not poison the caller's transaction
            found = (await db.execute(stmt)).all()
    except Exception:  # noqa: BLE001
        log.warning("directory: could not read the domain joins; no new computer accounts are adopted now", exc_info=True)
        return {}
    return {dev: name or None for dev, name, dn, state in found if dn or state in JOINED_STATES}


async def computer_sids(db: AsyncSession, org_id: uuid.UUID) -> dict[str, uuid.UUID]:
    """objectSid (upper case) -> the device whose domain join holds that computer account (`domain_joins.computer_sid`, as
    `joined_devices` reads the table). A PC that took over a retired PC's account (Retry join) holds its SID, so the
    retired device, which still has the name, doesn't adopt the account back by name. Empty without the module or on a
    failure (then accounts are adopted by name alone, as before)."""
    table = Base.metadata.tables.get("domain_joins")
    if table is None or "computer_sid" not in table.c:
        return {}
    try:
        c = table.c
        stmt = (select(c.computer_sid, c.device_id).join(Device, Device.id == c.device_id)
                .where(Device.org_id == org_id, c.computer_sid.is_not(None)))
        if "updated_at" in c:
            stmt = stmt.order_by(c.updated_at)  # held twice (should not happen): the latest holder wins
        async with db.begin_nested():
            found = (await db.execute(stmt)).all()
    except Exception:  # noqa: BLE001
        log.warning("directory: could not read the SIDs of the domain joins", exc_info=True)
        return {}
    return {sid.strip().upper(): dev for sid, dev in found if sid and sid.strip()}


async def left_devices(db: AsyncSession, org_id: uuid.UUID) -> set[uuid.UUID]:
    """Devices whose PC reported that it left the domain (`domain_joins.state` is "left", as `joined_devices` reads the
    table): the PC no longer has the account's password. Empty without the module or on a failure (then every retired
    device's account is disabled, the safe side)."""
    table = Base.metadata.tables.get("domain_joins")
    if table is None:
        return set()
    try:
        c = table.c
        stmt = select(c.device_id).join(Device, Device.id == c.device_id).where(Device.org_id == org_id, c.state == "left")
        async with db.begin_nested():
            return set((await db.execute(stmt)).scalars())
    except Exception:  # noqa: BLE001
        log.warning("directory: could not read which computers left the domain", exc_info=True)
        return set()


async def has_left(db: AsyncSession, device_id: uuid.UUID) -> bool:
    """Did this PC leave the domain cleanly: its domainjoin row says `left`, or `left_pending_reboot` (it has unjoined; only
    the restart is missing, and the PC may be wiped before it)? Read like joined_devices: by table name, False without
    the module, never raises."""
    table = Base.metadata.tables.get("domain_joins")
    if table is None:
        return False
    try:
        async with db.begin_nested():
            return await db.scalar(select(table.c.state).where(table.c.device_id == device_id)) in ("left", "left_pending_reboot")
    except Exception:  # noqa: BLE001
        log.warning("directory: could not read whether a computer left the domain", exc_info=True)
        return False


async def _load_computers(db: AsyncSession, org_id: uuid.UUID, joins: bool) -> list[SComputer]:
    """Devices with a computer account: those the domainjoin module says have one (`joins`), and those already mapped
    (they stay managed even when the module is switched off or its row is gone: only deleting the device ends it).
    A retired device whose PC did not leave the domain has its account disabled (SComputer.disable)."""
    joined = await joined_devices(db, org_id) if joins else {}
    mapped = {r for r in (await db.execute(select(DirectoryObject.smp_key).where(
        DirectoryObject.org_id == org_id, DirectoryObject.kind == KIND_COMPUTER))).scalars()}
    left: set[uuid.UUID] | None = None
    out = []
    for dev_id, hostname, room_id, dev_status in (await db.execute(
            select(Device.id, Device.hostname, Device.room_id, Device.status)
            .where(Device.org_id == org_id).order_by(Device.created_at, Device.id))):
        if dev_id in joined or str(dev_id) in mapped:
            disable = False
            if dev_status == DeviceStatus.RETIRED:
                if left is None:
                    left = await left_devices(db, org_id)
                disable = dev_id not in left
            out.append(SComputer(dev_id, (joined.get(dev_id) or hostname or "").strip(), room_id, disable))
    return out


async def load_snapshot(db: AsyncSession, org_id: uuid.UUID, *, computers: bool = False, joins: bool = True) -> Snapshot:
    """Read everything the directory mirrors (all users even for a single-user sync: the names of
    users depend on each other). `computers`: also the devices with a computer account (a full run only);
    `joins`: ask the domainjoin module which devices have one (False when that module is not enabled)."""
    stmt = select(User).where(User.org_id == org_id).options(lazyload(User.groups))
    users = [
        SUser(
            id=u.id, username=u.username, display_name=u.display_name or "", email=u.email, disabled=bool(u.disabled),
            local_only=bool(u.local_only), created_at=u.created_at,
            assignments=tuple((a.role, a.room_id, a.building_id) for a in u.roles),
            guest_password=decrypt_secret(u.guest_password) if u.guest_password and is_guest(a.role for a in u.roles) else None,
        )
        for u in (await db.execute(stmt)).scalars()
    ]
    members: dict[uuid.UUID, set[uuid.UUID]] = {}
    for gid, uid in (await db.execute(select(GroupMember.group_id, GroupMember.user_id).where(GroupMember.org_id == org_id))):
        members.setdefault(gid, set()).add(uid)
    group_buildings: dict[uuid.UUID, set[uuid.UUID]] = {}
    for gid, bid in (await db.execute(select(GroupBuilding.group_id, GroupBuilding.building_id)
                                      .where(GroupBuilding.org_id == org_id))):
        group_buildings.setdefault(gid, set()).add(bid)
    groups = [
        SGroup(id=g.id, name=g.name, description=g.description or "", created_at=g.created_at,
               member_ids=frozenset(members.get(g.id, ())), building_ids=frozenset(group_buildings.get(g.id, ())))
        for g in (await db.execute(
            select(Group).where(Group.org_id == org_id).options(lazyload(Group.teachers), lazyload(Group.buildings))
        )).scalars()
    ]
    buildings = [SBuilding(b.id, b.name, b.created_at)
                 for b in (await db.execute(select(Building).where(Building.org_id == org_id))).scalars()]
    rooms = [SRoom(r.id, r.name, r.building_id, r.created_at)
             for r in (await db.execute(select(Room).where(Room.org_id == org_id))).scalars()]
    return Snapshot(users, groups, buildings, rooms, await _load_computers(db, org_id, joins) if computers else [],
                    await computer_sids(db, org_id) if computers and joins else {})
