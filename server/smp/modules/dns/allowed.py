# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The "allow only" DNS mode (DnsListPolicy.mode): the set of names a PC may resolve, and the teachers' quick add
("allow this site for my room until the end of the lesson", mounted under /api/v1/dns/rooms/{room_id}/allowed).

The allowed set of a device is the union of the winning policy's `allowed`, the school's allowlist, the essentials
(essentials.py), the school's own host name, AD domain and tunnel endpoints, and the room's unexpired quick adds. The agent (feature
dns_allow_only) gets it as the agentdns config key `allow_only`, the DoH relay checks it for everybody
(agentdns/proxy.py). The sites of the policy and the quick adds also go to the agent as `allow_only.bookmarks`: it puts
them on the browsers' bookmarks bar, because the students can't search for them. The relay caches a device for up to 60 s, but a quick add or remove wakes the agents and clears
that cache in the same process (agent.config.changed); an expiry changes nothing until the cache or the agent's next
config poll catches up (about a minute, like the end of a policy window)."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.api import ORMModel
from smp.core.context import Ctx, require
from smp.core.errors import AppError
from smp.core.models import Device, DeviceStatus, ModuleSetting, Room
from smp.core.orgs import School, the_school
from smp.core.policy import effective_policies
from smp.modules.dns import MAX_ALLOWED
from smp.modules.dns.domains import is_public_suffix, normalize_domain
from smp.modules.dns.essentials import ESSENTIALS
from smp.modules.dns.models import DnsAllowlistEntry, DnsRoomAllowed

log = logging.getLogger(__name__)

router = APIRouter()

ROOM_ALLOW = "dns.room_allow"
CAPABILITY = "dns_allow_only"  # what an agent reports when its resolver can enforce allow_only
MAX_BOOKMARKS = 100  # the agent caps them too (capabilities/dns/config.rs)
DEFAULT_MINUTES = 45
MAX_MINUTES = 720


def is_allow_only(data: object) -> bool:
    """Is this policy data in allow_only mode? Reads the raw value, so that data that fails validation still counts
    (it then fails closed)."""
    return isinstance(data, dict) and data.get("mode") == "allow_only"


def base_names(school: School | None) -> list[str]:
    """What always resolves in allow_only mode: the essentials, the school's host name (the agent never asks for it,
    but its browser allow list needs it) and its AD domain."""
    names = list(ESSENTIALS)
    if school is not None:
        for raw in (school.hostname, school.ad_domain):
            if (name := normalize_domain(raw)) is not None and not is_public_suffix(name):
                names.append(name)
    return names


async def _tunnel_names(db: AsyncSession, org_id: uuid.UUID) -> list[str]:
    """The host names the tunnel's settings give as endpoints: a PC away from school asks its own filter for them, and
    without an answer it can't reach the school. (Empty settings use the school's host name or an address.)"""
    row = await db.get(ModuleSetting, (org_id, "tunnel"))
    data = (row.data if row else None) or {}
    names = (normalize_domain(str(data.get(key) or "")) for key in ("endpoint_lan", "endpoint_public"))
    return [name for name in names if name is not None and not is_public_suffix(name)]


async def allowed_and_bookmarks(db: AsyncSession, device: Device, policy_allowed: Iterable[str] | None) -> tuple[frozenset[str], tuple[str, ...]]:
    """The names this device may resolve, and the sites for its browsers' bookmarks bar. `policy_allowed` None = the
    policy data is invalid: only the base set, no bookmarks (fail closed). Over MAX_ALLOWED the policy's own names are
    cut first, so that the base set and the teachers' additions stay. The bookmarks are the policy's own list, then the
    room's quick adds (what the students can't search for): not the essentials, the school allowlist or the school."""
    names = dict.fromkeys(base_names(await the_school(db)) + await _tunnel_names(db, device.org_id))
    bookmarks: dict[str, None] = {}
    if policy_allowed is not None:
        policy_allowed = list(policy_allowed)
        quick: list[str] = []
        if device.room_id is not None:
            rows = await db.execute(select(DnsRoomAllowed.name).where(
                DnsRoomAllowed.room_id == device.room_id, DnsRoomAllowed.expires_at > datetime.now(UTC)).order_by(DnsRoomAllowed.name))
            quick = list(rows.scalars())
            names.update(dict.fromkeys(quick))
        names.update(dict.fromkeys((await db.execute(
            select(DnsAllowlistEntry.domain).where(DnsAllowlistEntry.org_id == device.org_id))).scalars()))
        names.update(dict.fromkeys(policy_allowed))
        bookmarks = dict.fromkeys(policy_allowed + quick)
    if len(names) > MAX_ALLOWED:
        log.warning("dns: device %s: %d allowed names, keeping %d", device.id, len(names), MAX_ALLOWED)
    return frozenset(list(names)[:MAX_ALLOWED]), tuple(list(bookmarks)[:MAX_BOOKMARKS])


# --------------------------------------------------------------------------- the quick add


class RoomAllowIn(BaseModel):
    name: str = Field(max_length=253, description="A domain (it covers its subdomains)")
    minutes: int | None = Field(
        None, ge=1, le=MAX_MINUTES,
        description=f"How long it counts when no allow-only window of the room ends it (default {DEFAULT_MINUTES})")


class RoomAllowedItem(ORMModel):
    id: uuid.UUID
    name: str
    expires_at: datetime
    created_by: str


class RoomAllowedOut(BaseModel):
    allow_only: bool  # the room's winning dns policy is allow_only now
    ends_at: datetime | None  # when that assignment ends (None: it doesn't, or allow_only is false)
    items: list[RoomAllowedItem]
    too_old: list[str]  # hostnames of the room's PCs whose agent can't enforce allow_only itself (only while allow_only)


async def _room(ctx: Ctx, room_id: uuid.UUID) -> Room:
    room = await ctx.get(Room, room_id)
    ctx.check(ROOM_ALLOW, room.id)
    return room


async def _window(ctx: Ctx, room: Room) -> tuple[bool, datetime | None]:
    """Is allow_only the room's winning dns policy now, and when does its assignment end? Device-targeted policies
    are not looked at: this is the room's rule."""
    ep = (await effective_policies(ctx.db, ctx.org_id, room_id=room.id, kinds={"dns"})).get("dns")
    if ep is None or not is_allow_only(ep.policy.data):
        return False, None
    return True, ep.assignment.ends_at


@router.get("/rooms/{room_id}/allowed", response_model=RoomAllowedOut)
async def list_room_allowed(room_id: uuid.UUID, ctx: Ctx = Depends(require(ROOM_ALLOW, any_room=True))):
    room = await _room(ctx, room_id)
    allow_only, ends_at = await _window(ctx, room)
    items = (await ctx.db.execute(ctx.select(DnsRoomAllowed).where(
        DnsRoomAllowed.room_id == room.id, DnsRoomAllowed.expires_at > datetime.now(UTC)).order_by(DnsRoomAllowed.name))).scalars()
    too_old: list[str] = []
    if allow_only:
        devices = (await ctx.db.execute(ctx.select(Device).where(
            Device.room_id == room.id, Device.agent_id.is_not(None), Device.status == DeviceStatus.ACTIVE).order_by(Device.hostname))).scalars()
        too_old = [d.hostname for d in devices if CAPABILITY not in (d.agent_capabilities or [])]
    return RoomAllowedOut(allow_only=allow_only, ends_at=ends_at, items=[RoomAllowedItem.model_validate(i) for i in items], too_old=too_old)


@router.post("/rooms/{room_id}/allowed", response_model=RoomAllowedItem, status_code=status.HTTP_201_CREATED)
async def add_room_allowed(room_id: uuid.UUID, body: RoomAllowIn, ctx: Ctx = Depends(require(ROOM_ALLOW, any_room=True))):
    """Allow a site for the room: until the end of its allow-only window, else for `minutes`. Adding a name again
    renews it. Wakes the room's agents."""
    room = await _room(ctx, room_id)
    name = normalize_domain(body.name)
    if name is None or is_public_suffix(name):
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "dns.invalid_domain", "invalid domain")
    now = datetime.now(UTC)
    _, ends_at = await _window(ctx, room)
    expires_at = ends_at or now + timedelta(minutes=body.minutes or DEFAULT_MINUTES)
    await ctx.db.execute(delete(DnsRoomAllowed).where(DnsRoomAllowed.org_id == ctx.org_id, DnsRoomAllowed.expires_at <= now))
    stmt = insert(DnsRoomAllowed).values(id=uuid.uuid4(), org_id=ctx.org_id, room_id=room.id, name=name,
                                         expires_at=expires_at, created_by=ctx.principal.name)
    row = (await ctx.db.execute(stmt.on_conflict_do_update(
        index_elements=[DnsRoomAllowed.room_id, DnsRoomAllowed.name],
        set_={"expires_at": stmt.excluded.expires_at, "created_by": stmt.excluded.created_by},
    ).returning(DnsRoomAllowed))).scalar_one()
    ctx.audit("dns.room_allowed.add", room, {"room": room.name, "name": name, "expires_at": expires_at.isoformat()})
    ctx.emit("agent.config.changed", {"reason": "room site allowed"})
    item = RoomAllowedItem.model_validate(row)
    await ctx.commit()
    return item


@router.delete("/rooms/{room_id}/allowed/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_room_allowed(room_id: uuid.UUID, item_id: uuid.UUID, ctx: Ctx = Depends(require(ROOM_ALLOW, any_room=True))):
    room = await _room(ctx, room_id)
    row = await ctx.get(DnsRoomAllowed, item_id)
    if row.room_id != room.id:
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "DnsRoomAllowed not found", entity="DnsRoomAllowed")
    ctx.audit("dns.room_allowed.remove", room, {"room": room.name, "name": row.name})
    ctx.emit("agent.config.changed", {"reason": "room site removed"})
    await ctx.db.delete(row)
    await ctx.commit()
