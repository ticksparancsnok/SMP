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
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, ValidationError
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from smp.core import db
from smp.core.context import Ctx, require
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import Device, DeviceStatus, Policy, PolicyAssignment, Room
from smp.modules.agent.api import _agent_online, _audit, authenticate_agent
from smp.modules.tunnel import Resolved, allocator, effective_subnet, load_settings, resolved_values, tunnel_enabled, wg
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

        # A key is one computer's, in every unit: the gateway serves all units, so a key registered in two would have to
        # be dropped from both (another unit's computer could cut this one off by reusing its public key).
        own_key = await s.scalar(select(TunnelPeer.public_key).where(TunnelPeer.device_id == found.id))
        if own_key != key and await s.scalar(
                select(TunnelPeer.id).where(TunnelPeer.public_key == key, TunnelPeer.device_id != found.id).limit(1)):
            raise AppError(status.HTTP_409_CONFLICT, "tunnel.key_in_use", "another computer already uses this key")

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
                    TunnelPeer.public_key == key, TunnelPeer.device_id != found.id))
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


# How long a computer may go without a WireGuard handshake before its tunnel counts as not working. A healthy
# tunnel handshakes again about every 2 minutes (the agent's REKEY_AFTER is 120 s), but only when a packet is
# sent: the persistent keep-alive (`keepalive` setting, 5-600 s, default 25) is that packet. So the age of the
# newest handshake stays under 120 s + keepalive, plus up to 70 s until the server has read it (the gateway
# writes status.json every 10 s, the server stores it at most every 60 s). 10 minutes covers the default with a
# wide margin; a slower keep-alive widens it.
HANDSHAKE_GRACE_S = 600


def handshake_grace(keepalive: int) -> timedelta:
    return timedelta(seconds=max(HANDSHAKE_GRACE_S, keepalive + 300))


def tunnel_state(*, gateway_running: bool, registered: bool, online: bool, last_handshake: datetime | None,
                 changed_at: datetime | None, grace: timedelta, now: datetime) -> str:
    """One word for a computer whose tunnel is on: gateway_down (no gateway running: nothing can connect),
    unregistered (no key given yet), connected (handshake within `grace`), no_handshake (online, but no
    handshake within `grace`, never or no more, and not just registered: the tunnel doesn't work: a closed UDP
    port, say), offline (it had handshakes, but the computer is off now), registered (the rest: registered
    within `grace`, or never connected and off)."""
    if not gateway_running:
        return "gateway_down"
    if not registered:
        return "unregistered"
    if last_handshake is not None and now - last_handshake <= grace:
        return "connected"
    if not online:
        return "offline" if last_handshake is not None else "registered"
    # `changed_at` is when the row last changed: the registration, a key change or a new handshake
    if changed_at is not None and now - changed_at <= grace:
        return "registered"
    return "no_handshake"


class DeviceTunnel(BaseModel):
    device_id: uuid.UUID
    enabled: bool  # the tunnel is on for it by policy
    registered: bool  # it has given its key and has an address
    address: str | None = None
    last_handshake_at: datetime | None = None
    route: str | None = None  # how its agent reaches the server (lan / public), as it reported in its last heartbeat
    # "off" (not enabled), else tunnel_state(): gateway_down, unregistered, registered, connected, no_handshake, offline
    state: str = "off"


# How many computers one status request may name (the Devices page asks for the rows it shows, in chunks).
STATUS_IDS_MAX = 200


@router.get("/status", response_model=list[DeviceTunnel])
async def tunnel_status(
    ctx: Ctx = Depends(require(READ_DEVICES, any_room=True)),
    device_id: list[uuid.UUID] = Query(
        default=[], max_length=STATUS_IDS_MAX, description="only these computers (repeat the parameter); none: every one"
    ),
) -> list[DeviceTunnel]:
    stmt = ctx.select(Device).order_by(Device.hostname)
    if (rooms := ctx.principal.rooms_with(READ_DEVICES)) is not None:  # as in the Devices list
        stmt = stmt.where(Device.room_id.in_(rooms))
    if device_id:
        stmt = stmt.where(Device.id.in_(device_id))
    devices = list((await ctx.db.execute(stmt)).scalars())
    peer_rows = ctx.select(TunnelPeer)
    if device_id:
        peer_rows = peer_rows.where(TunnelPeer.device_id.in_(device_id))
    peers = {p.device_id: p for p in (await ctx.db.execute(peer_rows)).scalars()}
    net = await effective_subnet(ctx.db, ctx.org_id)  # None: several units and none of its own: no tunnel
    # Nobody assigned a tunnel policy yet (the usual case): off for all, without a lookup per computer.
    any_policy = await ctx.db.scalar(
        select(PolicyAssignment.id).join(Policy, Policy.id == PolicyAssignment.policy_id)
        .where(PolicyAssignment.org_id == ctx.org_id, Policy.kind == "tunnel").limit(1)
    ) is not None
    gateway_running = wg.is_running(wg.read_status())
    grace = handshake_grace((await load_settings(ctx.db, ctx.org_id)).keepalive)
    now = datetime.now(UTC)
    out: list[DeviceTunnel] = []
    for d in devices:
        peer = peers.get(d.id)
        registered = net is not None and peer is not None and allocator.in_pool(net, peer.address)
        # A retired computer has no tunnel: no policy is looked up for it.
        enabled = net is not None and any_policy and d.status != DeviceStatus.RETIRED and await tunnel_enabled(ctx.db, d)
        out.append(DeviceTunnel(
            device_id=d.id,
            enabled=enabled,
            registered=registered,
            address=peer.address if registered and peer else None,
            last_handshake_at=peer.last_handshake_at if registered and peer else None,
            route=d.route,
            state=tunnel_state(
                gateway_running=gateway_running, registered=registered, online=_agent_online(d),
                last_handshake=peer.last_handshake_at if registered and peer else None,
                changed_at=peer.updated_at if registered and peer else None, grace=grace, now=now,
            ) if enabled else "off",
        ))
    return out


# --------------------------------------------------------------------------- gateway


class GatewayPortsOut(BaseModel):
    """How the gateway container is published, as it reports it (what `port` and `public_port` should match)."""

    lan: int | None  # SMP_WG_PORT
    public_udp: int | None  # SMP_WG_PUBLIC_UDP_PORT (the frp route's UDP port); null: none
    route: str | None  # "frp", "direct" or "local"


class AutoValueOut(BaseModel):
    """What a tunnel setting is while it is empty, and where that comes from."""

    value: str | int | None  # null: nothing (no LAN address in .env, no public route)
    # "env" (.env: SMP_SINKHOLE_IP, SMP_PUBLIC_HOSTNAME, SMP_WG_PORT), "unit" (this school's own public host name),
    # "gateway" (what the gateway reports), "port" (the same as the port), "default"; null when value is null
    source: str | None


class TunnelAutoOut(BaseModel):
    """The values the four overridable settings take while empty (Settings shows them read-only)."""

    endpoint_lan: AutoValueOut
    endpoint_public: AutoValueOut
    port: AutoValueOut
    public_port: AutoValueOut


def _auto_out(values: Resolved) -> TunnelAutoOut:
    return TunnelAutoOut(
        endpoint_lan=AutoValueOut(value=values.auto_lan or None, source=values.auto_lan_source),
        endpoint_public=AutoValueOut(value=values.auto_public or None, source=values.auto_public_source),
        port=AutoValueOut(value=values.auto_port, source=values.auto_port_source),
        public_port=AutoValueOut(value=values.auto_public_port, source=values.auto_public_port_source),
    )


class GatewayOut(BaseModel):
    gateway_public_key: str | None  # null until the gateway has written its status
    peers_total: int  # computers the gateway is told about (registered and allowed)
    peers_with_handshake: int  # ... of which have connected at least once
    # Why this school has no working tunnel although it may want one. The first that applies: "no_gateway" (no
    # gateway container running: no status.json, no key in it, or it has not been updated for a minute),
    # "no_subnet" (several schools share the gateway and this one has no `subnet` of its own in its settings),
    # "subnet_overlap" (another school's network overlaps it: the gateway's list is not updated for anyone until
    # one is changed), "unit_id" (its slug can't be a gateway unit id), "no_endpoint" (neither endpoint is set,
    # so no PC gets a tunnel: neither the settings nor .env give one). null: nothing wrong.
    problem: str | None = None
    # Things that are set, but will not work, in no particular order (the tunnel itself is not blocked); they
    # compare the effective values (an empty setting is automatic and never differs from the gateway):
    # "port_mismatch" (the port PCs are told is not the port the gateway is published on), "no_public_udp" (a
    # public endpoint is in effect and the public route is frp, but frpc forwards no UDP port:
    # SMP_WG_PUBLIC_UDP_PORT is empty) and "public_port_mismatch" (the public port PCs are told is not the one
    # frpc forwards). Empty without a gateway, or when the gateway is too old to report its ports.
    warnings: list[str] = []
    ports: GatewayPortsOut | None = None  # null: no gateway, or an older one that does not report them
    auto: TunnelAutoOut  # what the endpoint and port settings are while empty


def _endpoint_problem(values: Resolved) -> str | None:
    """Without an endpoint agent_config() sends no tunnel section at all: say so where the endpoints are set."""
    return None if values.lan or values.public else "no_endpoint"


def _port_warnings(values: Resolved, ports: wg.GatewayPorts) -> list[str]:
    """What PCs are told (the effective values) against how the gateway is published. The public checks apply
    to the frp route only: with `direct` the school's router forwards whatever public port it likes."""
    found: list[str] = []
    if ports.lan is not None and values.port != ports.lan:
        found.append("port_mismatch")
    if ports.route == "frp" and values.public:
        if ports.public_udp is None:
            found.append("no_public_udp")
        elif values.public_port != ports.public_udp:
            found.append("public_port_mismatch")
    return found


@router.get("/gateway", response_model=GatewayOut)
async def gateway(ctx: Ctx = Depends(require(READ_SETTINGS))) -> GatewayOut:
    gw = wg.read_status()
    running = wg.is_running(gw)
    plan = await make_plan(ctx.db, ctx.org_id)
    ports = gw.ports if running else None
    values = await resolved_values(ctx.db, ctx.org_id, gw)
    return GatewayOut(
        gateway_public_key=gw.public_key,
        peers_total=len(plan.peers),
        peers_with_handshake=sum(1 for p in plan.peers if (stat := gw.peers.get(p.public_key)) and stat.last_handshake > 0),
        problem=(None if running else "no_gateway")
        or await unit_problem(ctx.db, ctx.org_id) or _endpoint_problem(values),
        warnings=_port_warnings(values, ports) if ports is not None else [],
        ports=GatewayPortsOut(lan=ports.lan, public_udp=ports.public_udp, route=ports.route) if ports is not None else None,
        auto=_auto_out(values),
    )
