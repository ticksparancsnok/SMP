# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Tunnel endpoints (mounted at /api/v1/tunnel).

For agents (signed requests, like every agent endpoint):
    POST /agent/register   give the PC's WireGuard public key, get its tunnel address

For people:
    GET  /status    per computer: is the tunnel on, registered, last handshake (Devices page)
    GET  /gateway   the gateway's key and how many peers it has (Settings, admins)
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, ValidationError
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from smp.core import db
from smp.core.context import Ctx, require
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import Device, DeviceStatus, Policy, PolicyAssignment, Room
from smp.modules.agent.api import _audit, authenticate_agent
from smp.modules.tunnel import allocator, effective_subnet, load_settings, tunnel_enabled, wg
from smp.modules.tunnel.models import TunnelPeer
from smp.modules.tunnel.service import TunnelService, make_plan, unit_problem

log = logging.getLogger(__name__)
router = APIRouter()

# Who may read the per-computer status: whoever may see the computer in the Devices list,
# and only those computers (same filter as there). The status shows nothing beyond what
# that page already implies (a switch from the policies the caller can read anyway, an
# address in the tunnel network, a handshake time), so no permission of its own.
READ_DEVICES = "core.devices.read"
READ_SETTINGS = "core.settings.read"
# If two registrations still pick the same address (the lock in register() prevents it), the loser picks again.
ALLOCATION_TRIES = 5


def _service(request: Request) -> TunnelService:
    return request.app.state.registry.get("tunnel").service


# --------------------------------------------------------------------------- agents: register


class RegisterIn(BaseModel):
    public_key: str  # base64 of the 32-byte X25519 key


class RegisterOut(BaseModel):
    address: str


def _lock_key(org_id: uuid.UUID) -> int:
    """A signed 64-bit key for the advisory lock (the tunnel's own, derived from the school)."""
    return int.from_bytes(org_id.bytes[:8], "big", signed=True) ^ 0x54554E4E454C  # "TUNNEL"


async def _building_ids(s, device: Device) -> list[uuid.UUID] | None:
    if device.room_id is None:
        return None
    building_id = await s.scalar(select(Room.building_id).where(Room.id == device.room_id))
    return [building_id] if building_id else None


@router.post("/agent/register", response_model=RegisterOut, include_in_schema=False)
async def register(request: Request) -> RegisterOut:
    """For a PC whose tunnel is on (a signed request): record its WireGuard public key and
    answer with its address. Same key again: same address. A new key replaces the old one
    (rotation) and keeps the address."""
    found, raw = await authenticate_agent(request)
    try:
        body = RegisterIn.model_validate_json(raw or b"{}")
    except ValidationError as e:
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "tunnel.bad_request", "invalid body") from e
    key = wg.normalize_public_key(body.public_key)
    if key is None:
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "tunnel.bad_key", "public_key must be base64 of a 32-byte key")

    changed = False
    async with db.sessionmaker()() as s:
        device = await s.get(Device, found.id)
        if (device is None or device.org_id != found.org_id or device.status != DeviceStatus.ACTIVE
                or device.agent_public_key is None or not await tunnel_enabled(s, device)):
            raise AppError(status.HTTP_403_FORBIDDEN, "tunnel.not_enabled", "the tunnel is not enabled for this computer")
        if (net := await effective_subnet(s, found.org_id)) is None:  # several units, none of its own for this one
            raise AppError(status.HTTP_403_FORBIDDEN, "tunnel.not_enabled", "this school has no tunnel network")

        details: dict[str, str | bool]
        for _ in range(ALLOCATION_TRIES):
            # Looked up again each time: after a rollback the objects of the failed attempt are gone.
            device = (await s.execute(select(Device).where(Device.id == found.id))).scalar_one()
            peer = (await s.execute(select(TunnelPeer).where(TunnelPeer.device_id == found.id))).scalar_one_or_none()
            if peer is not None and allocator.in_pool(net, peer.address):
                if peer.public_key == key:
                    return RegisterOut(address=peer.address)  # nothing to do, nothing to audit
                action, details = "tunnel.peer.rotate", {"old_public_key": peer.public_key}
                peer.public_key = key
            else:
                # One allocation at a time per school (held until this transaction ends, also across
                # server processes): after a mass switch-on hundreds of PCs register within seconds,
                # and without it they would all race for the same "first free" address.
                await s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _lock_key(found.org_id)})
                used = (await s.execute(select(TunnelPeer.address).where(TunnelPeer.org_id == found.org_id))).scalars().all()
                address = allocator.first_free(net, used)
                if address is None:
                    raise AppError(status.HTTP_409_CONFLICT, "tunnel.pool_exhausted",
                                   "the tunnel network has no free address left")
                action, details = "tunnel.peer.register", {"readdressed": peer is not None}
                if peer is None:
                    peer = TunnelPeer(org_id=found.org_id, device_id=found.id, public_key=key, address=address)
                    s.add(peer)
                else:  # its address was in an older subnet
                    peer.public_key, peer.address = key, address
            _audit(s, found.org_id, action, request, device, {
                "hostname": device.hostname, "public_key": key, "address": peer.address, **details,
            }, building_ids=await _building_ids(s, device))
            try:
                await s.commit()
            except IntegrityError:
                await s.rollback()
                taken = await s.scalar(select(TunnelPeer.id).where(
                    TunnelPeer.org_id == found.org_id, TunnelPeer.public_key == key, TunnelPeer.device_id != found.id))
                if taken is not None:  # another computer has this key: a copied image, say
                    raise AppError(status.HTTP_409_CONFLICT, "tunnel.key_in_use",
                                   "another computer already uses this key") from None
                continue  # an address clash: pick the next free one
            changed = True
            result = RegisterOut(address=peer.address)
            break
        else:
            raise AppError(status.HTTP_409_CONFLICT, "tunnel.busy", "could not allocate an address, try again")

    if changed:
        await _service(request).render()  # the gateway knows the peer before the PC tries to connect
        await request.app.state.bus.publish(Event(subject="agent.config.changed", org_id=found.org_id, payload={
            "device_id": str(found.id), "reason": "tunnel registered"}))
    return result


# --------------------------------------------------------------------------- status


class DeviceTunnel(BaseModel):
    device_id: uuid.UUID
    enabled: bool  # the tunnel is on for it by policy
    registered: bool  # it has given its key and has an address
    address: str | None = None
    last_handshake_at: datetime | None = None
    route: str | None = None  # how its agent reaches the server (lan / public), as it reported in its last heartbeat


@router.get("/status", response_model=list[DeviceTunnel])
async def tunnel_status(ctx: Ctx = Depends(require(READ_DEVICES, any_room=True))) -> list[DeviceTunnel]:
    stmt = ctx.select(Device).order_by(Device.hostname)
    if (rooms := ctx.principal.rooms_with(READ_DEVICES)) is not None:  # as in the Devices list
        stmt = stmt.where(Device.room_id.in_(rooms))
    devices = list((await ctx.db.execute(stmt)).scalars())
    peers = {p.device_id: p for p in (await ctx.db.execute(ctx.select(TunnelPeer))).scalars()}
    net = await effective_subnet(ctx.db, ctx.org_id)  # None: several units and none of its own: no tunnel
    # Nobody assigned a tunnel policy yet (the usual case): off for all, without a lookup per computer.
    any_policy = await ctx.db.scalar(
        select(PolicyAssignment.id).join(Policy, Policy.id == PolicyAssignment.policy_id)
        .where(PolicyAssignment.org_id == ctx.org_id, Policy.kind == "tunnel").limit(1)
    ) is not None
    out: list[DeviceTunnel] = []
    for d in devices:
        peer = peers.get(d.id)
        registered = net is not None and peer is not None and allocator.in_pool(net, peer.address)
        out.append(DeviceTunnel(
            device_id=d.id,
            enabled=net is not None and any_policy and await tunnel_enabled(ctx.db, d),
            registered=registered,
            address=peer.address if registered and peer else None,
            last_handshake_at=peer.last_handshake_at if registered and peer else None,
            route=d.route,
        ))
    return out


# --------------------------------------------------------------------------- gateway


class GatewayOut(BaseModel):
    gateway_public_key: str | None  # null until the gateway has written its status
    peers_total: int  # computers the gateway is told about (registered and allowed)
    peers_with_handshake: int  # ... of which have connected at least once
    shared_dir_present: bool  # false: no gateway container on this install
    # Why this school has no tunnel network although the install could give it one (several schools share
    # the gateway): "no_subnet" (it has no `subnet` of its own in its settings), "subnet_overlap" (another
    # school's network overlaps it: the gateway's list is not updated for anyone until one is changed),
    # "unit_id" (its slug can't be a gateway unit id), "no_endpoint" (neither endpoint is set, so no PC gets a tunnel).
    # null: nothing wrong.
    problem: str | None = None


async def _endpoint_problem(s, org_id: uuid.UUID) -> str | None:
    """Without an endpoint agent_config() sends no tunnel section at all: say so where the endpoints are set."""
    settings = await load_settings(s, org_id)
    return None if settings.endpoint_lan or settings.endpoint_public else "no_endpoint"


@router.get("/gateway", response_model=GatewayOut)
async def gateway(ctx: Ctx = Depends(require(READ_SETTINGS))) -> GatewayOut:
    gw = wg.read_status()
    plan = await make_plan(ctx.db, ctx.org_id)
    return GatewayOut(
        gateway_public_key=gw.public_key,
        peers_total=len(plan.peers),
        peers_with_handshake=sum(1 for p in plan.peers if (stat := gw.peers.get(p.public_key)) and stat.last_handshake > 0),
        shared_dir_present=wg.dir_present(),
        problem=await unit_problem(ctx.db, ctx.org_id) or await _endpoint_problem(ctx.db, ctx.org_id),
    )
