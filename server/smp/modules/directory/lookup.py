# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Questions other modules ask about the link between an SMP user and the user's domain account.

Answered from the mapping table (directory_objects), never from the domain controller, so they are
cheap and work while the DC is down."""

from __future__ import annotations

import uuid

from sqlalchemy import String, cast, select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db as core_db
from smp.core.config import get_settings
from smp.core.models import Device, Organization, RoleAssignment, User
from smp.core.orgs import Unit, unit_of
from smp.core.roles import GUEST
from smp.modules.directory import naming
from smp.modules.directory.desired import STAFF_GROUP_KEY
from smp.modules.directory.ldapconn import DirectoryError
from smp.modules.directory.models import KIND_ROLEGROUP, KIND_USER, STATE_ACTIVE, DirectoryObject

# org id -> objectSid of its SMP-Staff group. Only a found SID is kept; every directory sync forgets them
# (forget_group_sids), so a group deleted and re-made (new SID) is noticed at the next sync.
_staff_group_sids: dict[uuid.UUID, str] = {}
_guest_group_sids: dict[uuid.UUID, str] = {}  # the same for SMP-Guests


def forget_group_sids(org_id: uuid.UUID) -> None:
    _staff_group_sids.pop(org_id, None)
    _guest_group_sids.pop(org_id, None)


async def unit_of_org_id(org_id: uuid.UUID, session: AsyncSession | None = None) -> Unit:
    """The unit (core/orgs.py) of the school with this id: its AD domain and the folders shared with its DC. `session`:
    the caller's, if it has one (else a short one of our own: the login check has none). Raises DirectoryError
    `directory.not_configured` when there is no such school."""
    if session is not None:
        org = await session.get(Organization, org_id)
    else:
        async with core_db.sessionmaker()() as s:
            org = await s.get(Organization, org_id)
    if org is None:
        raise DirectoryError("directory.not_configured", "no such school", 409)
    return unit_of(org)


def upn_of(user: User, unit: Unit | None = None) -> str:
    """The user's userPrincipalName, `username@<AD domain>`: what the user types to log on, and what
    ldapconn.user_bind() wants. For a username made under the current rule it is simply that. `unit`: the user's
    own unit (unit_of_org_id(user.org_id)), whose domain it is; None: the install-wide SMP_AD_DOMAIN."""
    domain = unit.ad_domain if unit is not None else get_settings().ad_domain
    return naming.upn_of_username(user.username, domain.strip().lower())


async def dn_of_user(db: AsyncSession, user: User) -> str | None:
    """The DN of the user's account as the last sync knew it, or None (no account yet, or a local-only user).
    A DN can change when the user moves between Staff/Students; ask again each time, don't keep it."""
    return (await db.execute(select(DirectoryObject.dn).where(
        DirectoryObject.org_id == user.org_id, DirectoryObject.kind == KIND_USER,
        DirectoryObject.smp_key == str(user.id), DirectoryObject.state == STATE_ACTIVE,
    ))).scalar_one_or_none()


async def account_of_user(db: AsyncSession, user: User) -> tuple[str, str] | None:
    """(DN, objectGUID) of the user's account as the last sync knew them, or None (see dn_of_user). The GUID is what
    names the account for sure: the DN of a moved account can belong to another one by now."""
    row = (await db.execute(select(DirectoryObject.dn, DirectoryObject.object_guid).where(
        DirectoryObject.org_id == user.org_id, DirectoryObject.kind == KIND_USER,
        DirectoryObject.smp_key == str(user.id), DirectoryObject.state == STATE_ACTIVE,
    ))).one_or_none()
    return (row[0], row[1]) if row is not None else None


async def user_by_sid(db: AsyncSession, org_id: uuid.UUID, sid: str) -> User | None:
    """The SMP user whose domain account has this objectSid ("S-1-5-21-...-<rid>"), roles loaded; None if
    nobody does (a local account, a deleted user, a SID we have not synced)."""
    key = (await db.execute(select(DirectoryObject.smp_key).where(
        DirectoryObject.org_id == org_id, DirectoryObject.kind == KIND_USER,
        DirectoryObject.object_sid == sid.strip().upper(), DirectoryObject.state == STATE_ACTIVE,
    ))).scalar_one_or_none()
    if key is None:
        return None
    try:
        user = await db.get(User, uuid.UUID(key))
    except ValueError:
        return None
    return user if user is not None and user.org_id == org_id else None


async def staff_group_sid(db: AsyncSession, org_id: uuid.UUID) -> str | None:
    """The objectSid of the SMP-Staff group (desired.py: every user with `directory.staff_session`), from the mapping
    table like the lookups above; None while the group isn't in the directory (no domain, no sync yet)."""
    return await _group_sid(db, org_id, STAFF_GROUP_KEY, _staff_group_sids)


async def guest_group_sid(db: AsyncSession, org_id: uuid.UUID) -> str | None:
    """The objectSid of the SMP-Guests group (every user with the guest role), like staff_group_sid(); the agents wipe the
    profile of its members after logoff."""
    return await _group_sid(db, org_id, f"role:{GUEST}", _guest_group_sids)


async def guest_sids(db: AsyncSession, org_id: uuid.UUID) -> list[str]:
    """The objectSids of the guests (users with the guest role) that have a domain account, sorted (the agents' config
    is hashed). A few at most: a school has a handful of guest accounts."""
    guests = select(cast(RoleAssignment.user_id, String)).where(RoleAssignment.org_id == org_id, RoleAssignment.role == GUEST)
    sids = (await db.execute(select(DirectoryObject.object_sid).where(
        DirectoryObject.org_id == org_id, DirectoryObject.kind == KIND_USER, DirectoryObject.state == STATE_ACTIVE,
        DirectoryObject.object_sid.is_not(None), DirectoryObject.smp_key.in_(guests),
    ))).scalars()
    return sorted({sid.strip().upper() for sid in sids if sid})


async def _group_sid(db: AsyncSession, org_id: uuid.UUID, key: str, cache: dict[uuid.UUID, str]) -> str | None:
    if (sid := cache.get(org_id)) is not None:
        return sid
    sid = (await db.execute(select(DirectoryObject.object_sid).where(
        DirectoryObject.org_id == org_id, DirectoryObject.kind == KIND_ROLEGROUP,
        DirectoryObject.smp_key == key, DirectoryObject.state == STATE_ACTIVE,
    ))).scalar_one_or_none()
    if sid:
        cache[org_id] = sid = sid.strip().upper()
    return sid or None


async def computer_ou_dn(db: AsyncSession, device: Device) -> str:
    """The DN of the OU in which the device's computer account belongs: its room's OU under its building's OU in
    OU=Computers, under OU=No building when the room has no building, OU=Unassigned when the device has no room. The OU
    exists in the directory when this returns (the missing ones are made first, with one quick directory pass that sees
    `db`'s uncommitted changes). For the domain join: `machine_account_ou=<this>`. The DN can change later (a building or
    room renamed or moved): ask each time, don't keep it. Raises DirectoryError (smp.modules.directory.ldapconn) when
    the directory can't be used: `directory.not_configured` / `dc_not_ready` / `sync_disabled` / `unavailable` /
    `bind_failed` / `sync_failed`."""
    from smp.modules.directory.service import service  # service imports far more than the lookups need

    return await service.computer_ou_dn(db, device)
