# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Agent endpoints (mounted at /api/v1/agent).

For agents (signed requests, see crypto.py; no user session involved):
    POST /join            "manage me": creates/refreshes a join request
    POST /join/status     pending | approved | retired | unknown (rejected/expired: join again)
    POST /heartbeat       report state, get the config; long-polls while unchanged
    POST /uninstalled     "I was uninstalled": deletes the device

For admins and managers (core.devices.write; a manager only inside their buildings):
    GET  /join-requests                       pending machines
    POST /join-requests/{id}/approve          -> a new Device, or a new identity for one
    POST /join-requests/{id}/reject           remembered: this key can't ask again
    GET  /join-requests/rejected              those remembered rejections
    POST /join-requests/{id}/allow            forget a rejection
    POST /devices/{id}/reset-identity         forget the key: the agent must join again
    GET  /download                            version, size, SHA-256 of the offered agent
    GET  /install-command?building_id=        the install command with the building preset

A join request may carry the building the installer named (JoinIn.building: an id or a
name). It is resolved to a building; that building's managers see and approve the
request, but only into rooms of their buildings. Requests without a (matching) building
are for those with the school-wide permission.

For anyone (no sign-in), outside /api:
    GET  /downloads/smp-agent.exe             the Windows agent (see download.py)

Automatic updates: the heartbeat config's "agent" section carries "update" (version,
size, SHA-256, download path of the build for the agent's platform) unless the school
turned them off (agent settings). The agent installs it when the version differs
from its own: the server is the source of truth, also after it went back to an older
version. See agent/smp-agent/src/capabilities/update.rs.

Uninstall: while an admin's Delete is pending (Device.uninstall_requested_at),
the config's "agent" section carries "uninstall": true (once no module still needs the PC: Module.uninstall_blocked,
e.g. a domain PC leaves the domain first). The agent (capability "uninstall") then removes itself and
calls POST /uninstalled: that deletes the device, also when nobody asked (the PC's owner uninstalled the agent by
hand): both ways end the same, and Retire is how to keep a device.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
import unicodedata
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from pydantic import BaseModel, BeforeValidator, Field, ValidationError
from sqlalchemy import Table, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db
from smp.core.api.devices import remove_device
from smp.core.config import get_settings
from smp.core.context import Ctx, client_ip, require
from smp.core.dashboard import ONLINE_WINDOW
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import AuditLog, Building, Device, DeviceStatus, ModuleSetting, Organization, Room
from smp.core.orgs import module_on, require_org, unit_of, unknown_unit
from smp.core.policy import emit_policy_changed, room_for_ip
from smp.core.uploads import read_limited
from smp.modules.agent import AgentSettings, RolloutSettings, crypto, dcsettings, download
from smp.modules.agent.models import AgentJoinRequest

router = APIRouter()
public = APIRouter()  # outside /api/v1/agent: the download link

WRITE = "core.devices.write"
RLWRITE, RLREAD = "agent.rollout.manage", "agent.rollout.read"
ROLLOUT_KEY = "agent_rollout"  # ModuleSetting key of RolloutSettings (not a module: no generic settings endpoint)
ROUTES = ("lan", "public")  # what an agent may report as the route it connects by (Device.route)
JOIN_TTL = timedelta(days=7)
# A rejected machine is remembered (by its key) this long after it last asked, so
# it doesn't come back with a new request every few seconds or after an IP change.
# Not by MAC: anyone can claim a MAC, and rejecting the claim must not lock the real PC out.
# "Allow again" in Devices forgets it at once.
REJECT_TTL = timedelta(days=90)
# Pending requests per network (one IPv4 address; an IPv6 /64, which a single machine
# can fill with addresses) and in total: a flood can't crowd out the school's own PCs.
MAX_PENDING_PER_NETWORK = 20
MAX_PENDING_TOTAL = 500
_MAC_RE = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$")
# The largest body an agent sends is a classroom picture (3 MB, classroom/api.py MAX_FRAME_BYTES): anything bigger
# is refused (413) before it is read. A request whose X-SMP-Key isn't a key fingerprint is refused before its
# body is read at all, and authenticate_agent looks the key up before reading it too.
MAX_BODY_BYTES = 4 * 1024 * 1024
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
RoomMode = Literal["fixed", "network"]


def _module(request: Request):
    return request.app.state.registry.get("agent")


def _join_table() -> Table:
    """The agent_join_requests table, for the bulk deletes that bypass the ORM."""
    table = AgentJoinRequest.__table__
    assert isinstance(table, Table)  # a declarative model's own table
    return table


def _unauthorized(why: str) -> AppError:
    # One answer for every failure: no hints about which keys exist.
    return AppError(status.HTTP_401_UNAUTHORIZED, "agent.unauthorized", f"agent request rejected: {why}")


async def _verify(request: Request, public_key_b64: str, body: bytes) -> None:
    """Check the signature headers against `public_key_b64` (raises 401)."""
    parsed = crypto.parse_public_key(public_key_b64)
    if parsed is None:
        raise _unauthorized("bad key")
    ts = request.headers.get("x-smp-time", "")
    sig = request.headers.get("x-smp-signature", "")
    try:
        skew = abs(time.time() - int(ts))
    except ValueError:
        raise _unauthorized("bad time") from None
    if skew > crypto.MAX_SKEW_SECONDS:
        raise _unauthorized("clock skew")
    path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    if not crypto.verify(parsed[0], sig, crypto.signed_message(request.method, path, ts, body)):
        raise _unauthorized("bad signature")
    key = crypto.replay_key(sig)
    if key is None or not _module(request).replay.first_time(key.hex()):  # one entry per signature, however spelled
        raise _unauthorized("replayed")


def _json(body: bytes, model: type[BaseModel]) -> Any:
    try:
        return model.model_validate_json(body or b"{}")
    except ValidationError as e:
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "agent.bad_request", f"invalid body: {e.error_count()} error(s)") from e


def _server_time() -> str:
    return datetime.now(UTC).isoformat()


async def _host_org(s: AsyncSession, request: Request) -> Organization:
    """The unit this request's Host belongs to (smp/core/orgs.py): the one school of a single-unit
    install on any host name; with several, the one whose host name it is, else 404 core.unknown_unit."""
    return await require_org(
        s, request.headers.get("host"),
        none_exist=AppError(status.HTTP_503_SERVICE_UNAVAILABLE, "agent.not_ready", "the school isn't set up yet"),
    )


async def _check_unit(s: AsyncSession, request: Request, device: Device) -> None:
    """A device only talks on its own unit's host name (401 like any unknown device otherwise)."""
    if (await _host_org(s, request)).id != device.org_id:
        raise _unauthorized("unknown device")


def _audit(s: AsyncSession, org_id, action: str, request: Request, target: Any = None, details: dict | None = None,
           actor: str = "agent", building_ids: list[uuid.UUID] | None = None) -> None:
    s.add(AuditLog(
        org_id=org_id, actor_type="agent", actor_name=actor, action=action, building_ids=building_ids,
        target_type=type(target).__name__.lower() if target is not None else None,
        target_id=str(target.id) if target is not None else None,
        details=details or {}, ip=client_ip(request),
        user_agent=(request.headers.get("user-agent") or "")[:400] or None,
    ))


# --------------------------------------------------------------------------- addresses
#
# Two addresses per agent:
#   reported  what the agent says its address is: the one its system uses to reach SMP
#             (agent/smp-agent/src/core/presence.rs). Right also behind a NAT, e.g. a lab
#             with its own router, where every PC would otherwise look like the router.
#   observed  where SMP sees the request come from (client_ip: nginx passes it on).
# The device's IP (Device.last_ip) is the reported one; the observed one is kept too
# (Device.observed_ip). Limits that must not be dodged (pending join requests per
# address) use the observed one: a reported address is only the agent's word.


def reported_address(value: str | None) -> str | None:
    """The agent's own address, normalized, or None if missing or not a usable address."""
    if not value:
        return None
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if addr.is_unspecified or addr.is_multicast:
        return None
    return str(addr)


def normalize_mac(value: str | None) -> str | None:
    """aa:bb:cc:dd:ee:ff, or None for nothing / not a MAC / all zeros or all ones."""
    mac = (value or "").strip().lower().replace("-", ":")
    if not _MAC_RE.match(mac) or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    return mac


def network_of(ip: str | None) -> str | None:
    """What counts as one sender for the join limits: an IPv4 address, or an IPv6 /64
    (one machine gets a whole /64 and can use any address in it)."""
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:  # ::ffff:10.0.0.5 is the IPv4 address 10.0.0.5
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


async def network_room(s: AsyncSession, org_id: uuid.UUID, reported: str | None, observed: str | None) -> Room | None:
    """The room for a "by network" device: whose subnet holds the agent's own address,
    else the address SMP sees (a NATted lab can be set up either by its inner subnet or
    by its router's address; two labs reusing the same inner range: by router address)."""
    for ip in (reported, observed):
        if ip and (room := await room_for_ip(s, org_id, ip)) is not None:
            return room
    return None


def _agent_online(device: Device) -> bool:
    """The device has an agent key that reported within the online window (dashboard.py)."""
    return bool(device.agent_id) and device.last_seen_at is not None and \
        device.last_seen_at >= datetime.now(UTC) - ONLINE_WINDOW


# --------------------------------------------------------------------------- join


class JoinIn(BaseModel):
    public_key: str = Field(max_length=200)
    hostname: str = Field(min_length=1, max_length=255)
    mac: str | None = Field(default=None, max_length=17)
    os_name: str | None = Field(default=None, max_length=64)
    os_version: str | None = Field(default=None, max_length=64)
    agent_version: str | None = Field(default=None, max_length=32)
    org: str | None = None
    address: str | None = Field(default=None, max_length=64)  # the machine's own IP (see above)
    # Which building the PC is in (a building's id or name; the installer's --building).
    # Only a hint for who sees the request: whoever approves it still picks the room.
    building: str | None = Field(default=None, max_length=200)


class JoinOut(BaseModel):
    # rejected: an admin said no; the agent waits (asking again changes nothing)
    # retired: this key's device was retired; the agent waits long (it would never be accepted).
    # Older agents take any other value as "not approved yet" and ask again every few seconds.
    status: Literal["pending", "approved", "retired", "rejected", "unknown"]
    fingerprint: str
    fingerprint_display: str
    server_time: str


async def resolve_building(s: AsyncSession, org_id: uuid.UUID, hint: str | None) -> uuid.UUID | None:
    """The building a hint names: its id, else its name (case-insensitive, exact, and whether its accents are typed
    as one character or as a letter and a combining mark: NFC), else None. A name that fits two buildings only by
    case is taken as written, or not at all."""
    if not hint:
        return None
    try:
        wanted = uuid.UUID(hint)
    except ValueError:
        pass
    else:
        if (found := (await s.execute(select(Building.id).where(Building.org_id == org_id, Building.id == wanted))).scalar_one_or_none()) is not None:
            return found
    def nfc(text: str) -> str:
        return unicodedata.normalize("NFC", text)

    want = nfc(hint)
    rows = [(b, nfc(name)) for b, name in (await s.execute(select(Building.id, Building.name).where(
        Building.org_id == org_id))).all() if nfc(name).lower() == want.lower()]  # a unit has a handful of buildings
    if len(rows) == 1:
        return rows[0][0]
    return next((b for b, name in rows if name == want), None)


@router.post("/join", response_model=JoinOut)
async def join(request: Request):
    """Signed with the key being registered, proving the agent holds it."""
    raw = await read_limited(request, MAX_BODY_BYTES)
    body: JoinIn = _json(raw, JoinIn)
    parsed = crypto.parse_public_key(body.public_key)
    if parsed is None:
        raise _unauthorized("bad key")
    fp = crypto.fingerprint(parsed[1])
    if request.headers.get("x-smp-key") != fp:
        raise _unauthorized("key mismatch")
    await _verify(request, body.public_key, raw)
    ip = client_ip(request)
    now = datetime.now(UTC)
    async with db.sessionmaker()() as s:
        org = await _host_org(s, request)
        if body.org and body.org != org.slug:  # no longer how the school is chosen; if sent, it must be this host's
            raise unknown_unit()
        owner_row = (await s.execute(select(Device.org_id, Device.status).where(Device.agent_id == fp))).one_or_none()
        if owner_row is not None and owner_row.org_id != org.id:  # this PC is enrolled in another unit (a key belongs to one)
            return JoinOut(status="rejected", fingerprint=fp, fingerprint_display=crypto.display_fingerprint(fp),
                           server_time=_server_time())
        if owner_row is not None:
            return JoinOut(status=_device_state(owner_row.status), fingerprint=fp,
                           fingerprint_display=crypto.display_fingerprint(fp), server_time=_server_time())
        # One join at a time per unit: the limits below are counted, then a row is added (parallel joins can't each
        # pass a count that only one of them may).
        await s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _unit_lock_key(org.id, _JOIN_LOCK)})
        await s.execute(_join_table().delete().where(AgentJoinRequest.expires_at <= now))
        mac = normalize_mac(body.mac)
        req = (
            await s.execute(select(AgentJoinRequest).where(AgentJoinRequest.org_id == org.id, AgentJoinRequest.fingerprint == fp))
        ).scalar_one_or_none()
        # Rejected before: by this key. Not by MAC: anyone can send another PC's MAC, and a rejection must not lock
        # that PC out (nor may a new request push its request off the list).
        rejected = req if req is not None and req.rejected_at is not None else None
        if rejected is not None:
            rejected.expires_at = now + REJECT_TTL  # remembered while it keeps asking
            await s.commit()
            return JoinOut(status="rejected", fingerprint=fp, fingerprint_display=crypto.display_fingerprint(fp),
                           server_time=_server_time())
        hint = (body.building or "").strip() or None
        building_id = await resolve_building(s, org.id, hint)
        if req is None:
            pending = AgentJoinRequest.rejected_at.is_(None)
            # A reinstalled PC's old request stays until it expires (or is rejected): the admin tells the two apart by
            # the fingerprint the PC shows.
            # Don't let anyone flood the admins' approval list. Counted by where the
            # requests come from (what a script can't fake), not by key or MAC (it can).
            ips = (await s.execute(select(AgentJoinRequest.ip).where(AgentJoinRequest.org_id == org.id, pending))).scalars().all()
            here = network_of(ip)
            if sum(1 for other in ips if network_of(other) == here) >= MAX_PENDING_PER_NETWORK or len(ips) >= MAX_PENDING_TOTAL:
                raise AppError(status.HTTP_429_TOO_MANY_REQUESTS, "agent.too_many_join_requests", "too many pending join requests")
            req = AgentJoinRequest(org_id=org.id, fingerprint=fp, public_key=body.public_key)
            s.add(req)
            _audit(s, org.id, "agent.join.request", request, details={"hostname": body.hostname, "fingerprint": fp},
                   building_ids=[building_id] if building_id else None)
        req.hostname, req.mac, req.ip = body.hostname, mac, ip  # ip: observed (the limit above)
        req.reported_ip = reported_address(body.address)
        req.os_name, req.os_version, req.agent_version = body.os_name, body.os_version, body.agent_version
        if hint is not None:  # an agent that sends none (it was told nothing) leaves what it said before
            req.building_hint, req.building_id = hint, building_id
        req.expires_at = now + JOIN_TTL
        await s.commit()
    return JoinOut(status="pending", fingerprint=fp, fingerprint_display=crypto.display_fingerprint(fp), server_time=_server_time())


_JOIN_LOCK, _ROLLOUT_LOCK = 0x4A4F494E, 0x524F4C4C  # "JOIN", "ROLL"


def _unit_lock_key(org_id: uuid.UUID, tag: int) -> int:
    """A signed 64-bit key for an advisory lock of this module about one unit (`tag`: which one)."""
    return int.from_bytes(org_id.bytes[:8], "big", signed=True) ^ tag


def _device_state(status: str) -> Literal["approved", "pending", "retired"]:
    """What a key's device answers to join and join/status: a device an admin set back to pending waits like a
    request (its heartbeats are refused meanwhile)."""
    return "retired" if status == DeviceStatus.RETIRED else "pending" if status == DeviceStatus.PENDING else "approved"


@router.post("/join/status", response_model=JoinOut)
async def join_status(request: Request):
    raw = await read_limited(request, MAX_BODY_BYTES)
    fp = request.headers.get("x-smp-key", "")
    async with db.sessionmaker()() as s:
        org = await _host_org(s, request)
        device = (await s.execute(select(Device).where(Device.agent_id == fp, Device.agent_public_key.is_not(None)))).scalar_one_or_none()
        if device is not None and device.org_id != org.id:
            device = None  # another unit's PC: nothing is known about it here (its join then answers "rejected")
        req = None
        if device is None:
            req = (
                await s.execute(
                    select(AgentJoinRequest).where(
                        AgentJoinRequest.org_id == org.id, AgentJoinRequest.fingerprint == fp,
                        AgentJoinRequest.expires_at > datetime.now(UTC))
                )
            ).scalar_one_or_none()
    key = device.agent_public_key if device else (req.public_key if req else None)
    if key is None:
        # Expired, forgotten ("allow again") or never asked: the agent should join (again).
        return JoinOut(status="unknown", fingerprint=fp, fingerprint_display=crypto.display_fingerprint(fp), server_time=_server_time())
    await _verify(request, key, raw)
    state: Literal["approved", "pending", "retired", "rejected"]
    if device is not None:
        state = _device_state(device.status)
    else:
        state = "rejected" if req is not None and req.rejected_at is not None else "pending"
    return JoinOut(status=state, fingerprint=fp, fingerprint_display=crypto.display_fingerprint(fp), server_time=_server_time())


# --------------------------------------------------------------------------- agent auth (shared)


@dataclass(frozen=True)
class AgentDevice:
    """An authenticated agent's device, detached from any DB session."""

    id: uuid.UUID
    org_id: uuid.UUID
    room_id: uuid.UUID | None
    hostname: str


async def authenticate_agent(request: Request, max_body: int = MAX_BODY_BYTES) -> tuple[AgentDevice, bytes]:
    """For other modules' agent endpoints (e.g. classroom frame uploads): verify the
    signature of an approved device's request. Returns the device and the raw body.
    Approved means active: a device set back to pending (or retired) is refused like an unknown one.
    `max_body`: the largest body read (the whole body is signed, so it is read into memory; files uploads
    pass their bigger limit, everything else keeps the default)."""
    fp = request.headers.get("x-smp-key", "")
    if not _FINGERPRINT_RE.fullmatch(fp):
        raise _unauthorized("unknown device")
    async with db.sessionmaker()() as s:
        device = (await s.execute(select(Device).where(Device.agent_id == fp, Device.agent_public_key.is_not(None)))).scalar_one_or_none()
        if device is None or device.status != DeviceStatus.ACTIVE:  # retired, or set back to pending: not approved now
            raise _unauthorized("unknown device")
        await _check_unit(s, request, device)
        key = device.agent_public_key
        assert key is not None  # selected with agent_public_key IS NOT NULL
        found = AgentDevice(id=device.id, org_id=device.org_id, room_id=device.room_id, hostname=device.hostname)
    raw = await read_limited(request, max_body)  # only now: an unknown key never gets its body read
    await _verify(request, key, raw)
    return found, raw


# --------------------------------------------------------------------------- heartbeat


def _cut(limit: int) -> Callable[[Any], Any]:
    """A before-validator that shortens an over-long text instead of refusing it: the report it is part of is only
    for show, and must never cost the PC its heartbeat (and with it its config)."""
    def cut(v: Any) -> Any:
        return v[:limit] if isinstance(v, str) else v
    return cut


class UpdateFailedIn(BaseModel):
    """The agent update that failed to come up on the PC (agent core/update.rs, UpdateFailedReport)."""
    version: Annotated[str, BeforeValidator(_cut(32))]
    sha256: Annotated[str | None, BeforeValidator(_cut(128))] = None  # the build that failed (None: unknown)
    attempts: int = Field(default=1, ge=0)  # failures in a row
    gave_up: bool = False  # the PC doesn't try this build again
    reason: Annotated[str, BeforeValidator(_cut(500))] = ""

    def about(self, offer: dict[str, Any] | None) -> bool:
        """It is about the build `offer` names. A report about an older offer is stale: the PC tries a newly offered
        build at once (and a withdrawn offer makes it forget a build it gave up on)."""
        if offer is None or offer.get("version") != self.version:
            return False
        return self.sha256 is None or str(offer.get("sha256", "")).lower() == self.sha256.lower()


class HeartbeatIn(BaseModel):
    hostname: str | None = Field(default=None, max_length=255)
    agent_version: str | None = Field(default=None, max_length=32)
    os_name: str | None = Field(default=None, max_length=64)
    os_version: str | None = Field(default=None, max_length=64)
    user: str | None = Field(default=None, max_length=256)  # console session user, None = nobody
    config_version: str | None = None  # the version the agent already has
    wait: bool = False  # long-poll: hold the answer until the config changes
    platform: str | None = Field(default=None, max_length=32)  # e.g. "windows-x86_64": which build updates it
    # The machine's own IP (the one its system uses to reach SMP); see reported_address().
    address: str | None = Field(default=None, max_length=64)
    # What this agent can do (its capabilities' names); every 1.1.x agent sends it.
    capabilities: list[Annotated[str, Field(max_length=32)]] | None = Field(default=None, max_length=32)
    # The console user's Windows SID (Phase S step 2: matched against the directory user's
    # objectSid, directory/staff.py); None from agents that don't report it. Not stored on
    # the device: it is decided on again at every heartbeat, and the directory module keeps the
    # last one in memory for the re-check after a role change.
    user_sid: str | None = Field(default=None, max_length=256)
    # True: the console user is a local (non-domain) account in the PC's Administrators group. Absent from agents
    # that don't report it and for domain accounts; only used when the directory setting `local_admins_are_staff` is on.
    user_local_admin: bool | None = None
    # Hybrid HTTPS: which route the agent used for this request, "lan" or "public"; absent
    # while it has no LAN address. Anything else is ignored (see ROUTES), not rejected.
    route: str | None = None
    # The last agent update that failed to come up on the PC; absent when there is none (and from agents that don't
    # report it), which clears what an earlier heartbeat reported.
    update_failed: UpdateFailedIn | None = None


class HeartbeatOut(BaseModel):
    device_id: str
    config: dict[str, Any]
    config_version: str
    server_time: str


async def agent_settings(s: AsyncSession, org_id: uuid.UUID) -> AgentSettings:
    row = await s.get(ModuleSetting, (org_id, "agent"))
    return AgentSettings.model_validate(row.data if row else {})


async def rollout_settings(s: AsyncSession, org_id: uuid.UUID) -> RolloutSettings:
    row = await s.get(ModuleSetting, (org_id, ROLLOUT_KEY))
    return RolloutSettings.model_validate(row.data if row else {})


async def update_offer(settings: AgentSettings, platform: str | None, device: Device,
                       rollout: RolloutSettings) -> dict[str, Any] | None:
    """The agent build this server offers `device` for `platform`, if the school wants automatic
    updates. With a staged rollout only pilot computers get a new build; the rest get it once it
    is promoted (no "update" key: the agent then just stays on its version)."""
    # TODO(evaluate, issue #17): whatever this returns, every PC installs and runs as
    # SYSTEM within minutes; a compromised server can push anything. The staged rollout
    # below is built; still open: an admin approval of each version (audited), and on
    # the agent: signed builds, a minimum version.
    if not settings.auto_update:
        return None
    build = await run_in_threadpool(download.current_build, platform)
    if build is None or build.version is None:
        return None
    if rollout.staged_rollout and build.version != rollout.promoted_version \
            and device.id not in rollout.pilot_device_ids and device.room_id not in rollout.pilot_room_ids:
        return None
    return {"version": build.version, "size": build.size, "sha256": build.sha256, "url": build.url,
            "spread_s": settings.update_spread_s}


async def agent_config(registry, s: AsyncSession, device: Device, platform: str | None = None) -> tuple[dict[str, Any], str]:
    """Every module's section of this device's config, and its version (a hash)."""
    settings = await agent_settings(s, device.org_id)
    config: dict[str, Any] = {"agent": {"heartbeat_wait_s": get_settings().agent_longpoll_seconds}}
    if device.uninstall_requested_at is not None:  # no update offer: an update mid-uninstall would restart the service
        # Not yet while a module needs the PC first (it is leaving its domain): the flag follows once it has left.
        if not any([await m.uninstall_blocked(s, device) for m in registry]):
            config["agent"]["uninstall"] = True  # also changes the version, which wakes the agent's long poll
    elif (offer := await update_offer(settings, platform, device, await rollout_settings(s, device.org_id))) is not None:
        config["agent"]["update"] = offer
    if settings.lan_address:  # hybrid HTTPS: the agent tries this first (Phase 3); no key = public route only
        config["agent"]["routes"] = {"lan": {"host": settings.lan_address, "port": settings.lan_port}}
    org = await s.get(Organization, device.org_id)
    for m in registry:
        # A module the unit switched off looks absent, but may still tell the PC how to tidy up.
        on = org is None or module_on(registry, org, m.name)
        section = await (m.agent_config if on else m.agent_config_off)(s, device)
        if section is not None:
            config[m.name] = section
    version = hashlib.sha256(json.dumps(config, sort_keys=True, default=str).encode()).hexdigest()[:16]
    return config, version


@router.post("/heartbeat", response_model=HeartbeatOut)
async def heartbeat(request: Request):
    """Report the device's state and get its config. With wait=true and an unchanged
    config_version the answer is held until something changes or the long-poll time
    runs out. No database connection is held while waiting."""
    fp = request.headers.get("x-smp-key", "")
    if not _FINGERPRINT_RE.fullmatch(fp):
        raise _unauthorized("unknown device")
    raw = await read_limited(request, MAX_BODY_BYTES)
    body: HeartbeatIn = _json(raw, HeartbeatIn)
    mod = _module(request)
    registry, bus = request.app.state.registry, request.app.state.bus
    observed = client_ip(request)
    reported = reported_address(body.address)
    room_changed: tuple[uuid.UUID | None, uuid.UUID | None] | None = None
    staff_changed = False

    async with db.sessionmaker()() as s:
        # Locked: an admin's change of the same row (its room, how its room is chosen) waits for this heartbeat, or this
        # heartbeat for it, instead of one silently undoing the other.
        device = (await s.execute(select(Device).where(Device.agent_id == fp, Device.agent_public_key.is_not(None))
                                  .with_for_update())).scalar_one_or_none()
        if device is None or device.status != DeviceStatus.ACTIVE:
            raise _unauthorized("unknown device")
        await _check_unit(s, request, device)
        assert device.agent_public_key is not None  # selected with agent_public_key IS NOT NULL
        await _verify(request, device.agent_public_key, raw)
        device.last_seen_at = datetime.now(UTC)
        device.last_ip = reported or observed  # None when the agent can't tell its own
        device.observed_ip = observed
        device.logged_in_user = body.user or None
        device.logged_in_sid = ((body.user_sid or "").strip().upper() or None) if body.user else None
        # Phase S: is the user a staff member (directory module; skipped when it isn't installed)? Computed only
        # while Monitoring or DNS wants it for the unit.
        if (directory := registry.get("directory")) is not None:
            staff_changed = await directory.staff.update(
                s, registry, device, device.logged_in_user, body.user_sid, body.user_local_admin)
        if body.capabilities is not None:
            device.agent_capabilities = sorted(set(body.capabilities))
        route = body.route if body.route in ROUTES else None
        if device.route != route:
            device.route = route
        renamed = body.hostname is not None and body.hostname != device.hostname
        changes: dict[str, Any] = {"old_hostname": device.hostname} if renamed else {}
        for field in ("hostname", "agent_version", "os_name", "os_version"):
            if (value := getattr(body, field)) is not None:
                setattr(device, field, value)
        if device.room_mode == "network" and (reported or observed):
            room = await network_room(s, device.org_id, reported, observed)
            new_room = room.id if room else None
            if new_room != device.room_id:
                room_changed = (device.room_id, new_room)
                changes |= {"old_room_id": str(device.room_id) if device.room_id else None,
                            "room_id": str(new_room) if new_room else None}
                device.room_id = new_room
        if changes:
            # What the PC said about itself changed its name or (a "by network" laptop) its room, and with the room its
            # building and policies. Recorded like an admin's change, the agent as the one who made it.
            rooms = [r for r in (room_changed or (device.room_id,)) if r is not None]
            buildings = set((await s.execute(select(Room.building_id).where(
                Room.id.in_(rooms), Room.building_id.is_not(None)))).scalars()) if rooms else set()
            _audit(s, device.org_id, "agent.device.update", request, device,
                   {"hostname": device.hostname, **changes, "by": "heartbeat"},
                   building_ids=sorted((b for b in buildings if b is not None), key=str) or None)
        gen = mod.hub.generation_for(device.org_id, device.id)
        config, version = await agent_config(registry, s, device, body.platform)
        # Kept only while it is about the build offered now: the Devices page then says the PC stopped trying it
        # instead of showing it as about to update for ever.
        failed = body.update_failed
        update_failed = failed.model_dump(include={"version", "attempts", "gave_up", "reason"}) \
            if failed is not None and failed.about(config["agent"].get("update")) else None
        if device.update_failed != update_failed:
            device.update_failed = update_failed
        device_id, org_id = device.id, device.org_id
        await s.commit()

    if room_changed is not None:  # the laptop moved: other room, other policies (DNS, ...)
        await bus.publish(Event(subject="core.policy.changed", org_id=org_id, payload={
            "device_id": str(device_id), "old_room_id": str(room_changed[0]) if room_changed[0] else None,
            "room_id": str(room_changed[1]) if room_changed[1] else None, "reason": "device moved network",
        }))

    if staff_changed:  # the other PCs' long polls wake too; this PC's answer is already the new config
        await bus.publish(Event(subject="agent.config.changed", org_id=org_id, payload={
            "device_id": str(device_id), "reason": "staff session changed"}))

    deadline = time.monotonic() + get_settings().agent_longpoll_seconds
    while body.wait and version == body.config_version:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not await mod.hub.wait(gen, remaining, org_id, device_id):
            break
        gen = mod.hub.generation_for(org_id, device_id)
        async with db.sessionmaker()() as s:
            device = await s.get(Device, device_id)
            if device is None or device.agent_id != fp or device.status != DeviceStatus.ACTIVE:
                raise _unauthorized("unknown device")  # deleted, reset, retired or set back to pending while waiting
            config, version = await agent_config(registry, s, device, body.platform)

    return HeartbeatOut(device_id=str(device_id), config=config, config_version=version, server_time=_server_time())


@router.post("/uninstalled", status_code=204)
async def uninstalled(request: Request) -> None:
    """The agent has uninstalled itself (body ignored): the device is deleted, whether an admin asked for it (Delete)
    or the PC's owner removed the agent by hand, so the PC and SMP end the same way (Retire is how to keep a device).
    The directory module then deletes the PC's computer account if it left the domain."""
    found, _ = await authenticate_agent(request)
    async with db.sessionmaker()() as s:
        d = await s.get(Device, found.id)
        if d is None or d.status != DeviceStatus.ACTIVE:
            raise _unauthorized("unknown device")  # deleted or retired since the signature was checked
        ctx = Ctx(request, s, None, d.org_id)
        actor = ("agent", "agent")  # like every agent entry: the device is the target (a PC names itself, so not "who")
        await remove_device(ctx, d, {"by": "agent_uninstall"}, actor)


# --------------------------------------------------------------------------- admin: approvals


class JoinRequestOut(BaseModel):
    id: uuid.UUID
    hostname: str
    mac: str | None
    ip: str | None  # the machine's own address (as its agent reports), else observed_ip
    observed_ip: str | None = None  # where SMP saw the request come from (differs behind a NAT)
    os_name: str | None
    os_version: str | None
    agent_version: str | None
    fingerprint: str
    fingerprint_display: str
    created_at: datetime
    expires_at: datetime
    # An existing device this machine probably is (same MAC, or same hostname):
    # approving "as" it gives that device the new identity (reinstalled PC).
    suggested_device_id: uuid.UUID | None = None
    # ...and that device's own agent is online right now: then this request is more
    # likely another machine pretending to be it (same hostname/MAC) than a reinstall.
    suggested_device_online: bool = False
    rejected_at: datetime | None = None
    # The building the installer named, as typed, and the building it matched.
    building_hint: str | None = None
    building_id: uuid.UUID | None = None
    building_name: str | None = None


class InstallCommandOut(BaseModel):
    command: str  # for the PC, as administrator
    building_id: uuid.UUID | None  # None: no building preset (school-wide callers only)
    building_name: str | None
    server: str  # the address the command enrols the PC with: the public host name if set, else as the browser reaches it


class DownloadInfo(BaseModel):
    available: bool
    url: str  # where to download it (same origin as the UI)
    version: str | None = None
    size: int | None = None  # bytes
    sha256: str | None = None


class ApproveIn(BaseModel):
    device_id: uuid.UUID | None = None  # set: give this existing device the new identity
    room_mode: RoomMode = "fixed"
    room_id: uuid.UUID | None = None
    # Required to take over a device whose own agent is online right now (see approve()).
    replace_online: bool = False


def _scope(ctx: Ctx) -> set[uuid.UUID] | None:
    """The buildings whose machines the caller handles; None: all of them, and also the
    requests and devices that have no building (school-wide permission)."""
    return ctx.principal.buildings_with(WRITE)


def _check_request(ctx: Ctx, req: AgentJoinRequest) -> None:
    """The caller may act on this request: school-wide, or it names one of their buildings."""
    ctx.check(WRITE, building_id=req.building_id)


@router.get("/join-requests", response_model=list[JoinRequestOut])
async def list_join_requests(ctx: Ctx = Depends(require(WRITE, any_room=True))):
    """Machines waiting for approval (managers: those that named one of their buildings)."""
    return await _join_requests(ctx, rejected=False)


@router.get("/join-requests/rejected", response_model=list[JoinRequestOut])
async def list_rejected(ctx: Ctx = Depends(require(WRITE, any_room=True))):
    """Machines an admin rejected: their key can't ask again until "allow again" or
    REJECT_TTL after it last tried."""
    return await _join_requests(ctx, rejected=True)


async def _join_requests(ctx: Ctx, rejected: bool) -> list[JoinRequestOut]:
    now = datetime.now(UTC)
    state = AgentJoinRequest.rejected_at.is_not(None) if rejected else AgentJoinRequest.rejected_at.is_(None)
    stmt = ctx.select(AgentJoinRequest).where(AgentJoinRequest.expires_at > now, state)
    buildings = _scope(ctx)
    rooms = ctx.principal.rooms_with(WRITE)  # the same scope, as rooms: the devices a request may point at
    if buildings is not None:
        stmt = stmt.where(AgentJoinRequest.building_id.in_(buildings))
    names: dict[uuid.UUID | None, str] = dict(
        (await ctx.db.execute(select(Building.id, Building.name).where(Building.org_id == ctx.org_id))).all())
    out = []
    for r in (await ctx.db.execute(stmt.order_by(AgentJoinRequest.created_at))).scalars():
        match_stmt = ctx.select(Device).where(func.lower(Device.hostname) == r.hostname.lower())
        if r.mac:  # a MAC match is the better hint (hostnames get reused)
            match_stmt = ctx.select(Device).where(
                or_(func.lower(Device.hostname) == r.hostname.lower(), Device.mac == r.mac.lower())
            ).order_by((Device.mac == r.mac.lower()).desc())
        if rooms is not None:  # a manager hears nothing about devices outside their buildings
            match_stmt = match_stmt.where(Device.room_id.in_(rooms))
        match = (await ctx.db.execute(match_stmt.limit(1))).scalar_one_or_none()
        out.append(JoinRequestOut(
            id=r.id, hostname=r.hostname, mac=r.mac, ip=r.reported_ip or r.ip, observed_ip=r.ip,
            os_name=r.os_name, os_version=r.os_version,
            agent_version=r.agent_version, fingerprint=r.fingerprint, fingerprint_display=crypto.display_fingerprint(r.fingerprint),
            created_at=r.created_at, expires_at=r.expires_at, suggested_device_id=match.id if match else None,
            suggested_device_online=match is not None and _agent_online(match), rejected_at=r.rejected_at,
            building_hint=r.building_hint, building_id=r.building_id, building_name=names.get(r.building_id),
        ))
    return out


async def _locked_request(ctx: Ctx, request_id: uuid.UUID) -> AgentJoinRequest:
    """The join request, locked until the commit: an approve, a reject and an "allow again" of the same request run
    one after the other, and the later one sees what the first did (the request gone, or rejected)."""
    req = (await ctx.db.execute(ctx.select(AgentJoinRequest).where(AgentJoinRequest.id == request_id)
                                .with_for_update().execution_options(populate_existing=True))).scalar_one_or_none()
    if req is None:
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "AgentJoinRequest not found", entity="AgentJoinRequest")
    return req


@router.post("/join-requests/{request_id}/approve")
async def approve(request_id: uuid.UUID, body: ApproveIn, ctx: Ctx = Depends(require(WRITE, any_room=True))) -> dict[str, str]:
    """School-wide callers approve anything. A manager approves a request that named one
    of their buildings, into a room of their buildings (a new computer, or taking over
    one of theirs), whichever way the room is chosen."""
    req = await _locked_request(ctx, request_id)
    _check_request(ctx, req)
    if req.rejected_at is not None:  # e.g. rejected by a colleague a moment ago: "allow again" first
        raise AppError(status.HTTP_409_CONFLICT, "agent.request_rejected", "this request was rejected; allow it again first")
    if body.room_id is not None:
        await ctx.get(Room, body.room_id)
    network: Room | None = None  # "by network": the room the computer's address belongs to
    if body.room_mode == "network" and (req.reported_ip or req.ip):
        network = await network_room(ctx.db, ctx.org_id, req.reported_ip, req.ip)
    scoped = _scope(ctx) is not None
    if scoped:
        if body.room_mode == "fixed":
            if body.room_id is None:
                raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "agent.room_required",
                               "choose a room of your building for this computer")
            ctx.check(WRITE, room_id=body.room_id)
        elif network is None or not ctx.principal.can(WRITE, room_id=network.id):
            # It would land in no room, or in somebody else's: not for a manager to decide.
            raise AppError(status.HTTP_403_FORBIDDEN, "agent.room_out_of_scope",
                           "this computer's network isn't a room of your buildings; choose a room instead",
                           permission=WRITE)
    # A key belongs to one device of one unit: also a device of another unit counts.
    taken = (await ctx.db.execute(select(Device.id).where(Device.agent_id == req.fingerprint))).scalar_one_or_none()
    if taken is not None:
        raise AppError(status.HTTP_409_CONFLICT, "agent.key_in_use", "this key already belongs to a device")
    if body.device_id is not None:
        device = await ctx.get(Device, body.device_id)
        if scoped:
            ctx.check(WRITE, room_id=device.room_id)  # a computer in no room is school-level
        old_room = device.room_id
        # A request with an online PC's hostname and MAC is easy to fake (a student's
        # laptop): approving it "as" that PC would cut off the real one and let the laptop
        # be it (its room, its screen on the monitoring page). Reinstalls happen to PCs
        # whose old agent is gone, so taking over a live one needs an explicit yes.
        if _agent_online(device) and not body.replace_online:
            raise AppError(status.HTTP_409_CONFLICT, "agent.device_online",
                           f"{device.hostname} is online with its own agent; confirm replacing it",
                           hostname=device.hostname)
    else:
        device = Device(org_id=ctx.org_id, hostname=req.hostname)
        ctx.db.add(device)
        old_room = None
    device.hostname = req.hostname
    device.mac = req.mac or device.mac
    device.os_name, device.os_version, device.agent_version = req.os_name, req.os_version, req.agent_version
    device.update_failed = None  # the old agent's; the new one reports its own
    device.agent_id, device.agent_public_key = req.fingerprint, req.public_key
    device.status = DeviceStatus.ACTIVE
    device.room_mode = body.room_mode
    device.last_ip, device.observed_ip = req.reported_ip or req.ip, req.ip
    if body.room_mode == "fixed":
        device.room_id = body.room_id if body.room_id is not None else device.room_id
    elif req.reported_ip or req.ip:
        device.room_id = network.id if network else None
    await ctx.db.delete(req)
    await ctx.db.flush()
    # Its room's building (from the device itself), and the one the request named.
    building_ids = {b for b in (req.building_id, network.building_id if network else None) if b is not None}
    if device.room_id is not None and (room_building := await ctx.db.scalar(
            select(Room.building_id).where(Room.id == device.room_id))) is not None:
        building_ids.add(room_building)
    ctx.audit("agent.join.approve", device, {
        "hostname": device.hostname, "fingerprint": req.fingerprint,
        "as_existing_device": body.device_id is not None, "room_mode": body.room_mode,
        "replaced_online_agent": body.device_id is not None and body.replace_online,
    }, building_ids=sorted(building_ids) or None)
    ctx.emit("core.device.updated" if body.device_id else "core.device.created", {"id": str(device.id), "hostname": device.hostname})
    if device.room_id != old_room:
        emit_policy_changed(ctx, device_id=device.id, old_room_id=old_room, room_id=device.room_id)
    await ctx.commit()
    return {"device_id": str(device.id)}


@router.post("/join-requests/{request_id}/reject", status_code=204)
async def reject(request_id: uuid.UUID, ctx: Ctx = Depends(require(WRITE, any_room=True))):
    """No. The machine's key is remembered, so it doesn't come straight back with a new
    request, also not after an IP change. (A reinstall makes a new key: a new request.)"""
    req = await _locked_request(ctx, request_id)
    _check_request(ctx, req)
    if req.rejected_at is not None:
        return  # rejected already (by a colleague a moment ago): nothing more to do
    ctx.audit("agent.join.reject", req, {"hostname": req.hostname, "fingerprint": req.fingerprint, "ip": req.ip, "mac": req.mac})
    now = datetime.now(UTC)
    req.rejected_at, req.expires_at = now, now + REJECT_TTL
    await ctx.commit()


@router.post("/join-requests/{request_id}/allow", status_code=204)
async def allow_again(request_id: uuid.UUID, ctx: Ctx = Depends(require(WRITE, any_room=True))):
    """Forget a rejection: the machine's next request shows up as a normal one."""
    req = await _locked_request(ctx, request_id)
    _check_request(ctx, req)
    if req.rejected_at is None:
        raise AppError(status.HTTP_409_CONFLICT, "agent.not_rejected", "this request wasn't rejected")
    ctx.audit("agent.join.allow_again", req, {"hostname": req.hostname, "fingerprint": req.fingerprint, "mac": req.mac})
    await ctx.db.delete(req)
    await ctx.commit()


@router.get("/download", response_model=DownloadInfo)
async def download_info(ctx: Ctx = Depends(require(WRITE, any_room=True))):
    """What the Devices page shows next to the download link."""
    build = await run_in_threadpool(download.current_build)
    if build is None:
        return DownloadInfo(available=False, url=download.URL_PATH)
    return DownloadInfo(available=True, url=download.URL_PATH, version=build.version, size=build.size,
                        sha256=build.sha256)


@router.get("/install-command", response_model=InstallCommandOut)
async def install_command(request: Request, building_id: uuid.UUID | None = None,
                          ctx: Ctx = Depends(require(WRITE, any_room=True))):
    """The command to run on a PC (as administrator) so that its join request names the
    building. A manager gets their building (no choice needed if they have only one, and
    only their own are allowed); school-wide callers may name any building or none."""
    mine = _scope(ctx)
    if mine is not None:
        if building_id is None:
            if len(mine) != 1:
                raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "agent.building_required",
                               "choose the building the computer is in")
            (building_id,) = mine
        ctx.check(WRITE, building_id=building_id)
    building = await ctx.get(Building, building_id) if building_id is not None else None
    # The public name when the install has one (hybrid routing needs agents enrolled with it:
    # the LAN route presents it to TLS); else the address as the proxy in front passed it on.
    public = get_settings().public_hostname.strip().lower()
    port = get_settings().public_port
    server = (f"https://{public}" + (f":{port}" if port != 443 else "")) if public else str(request.base_url).rstrip("/")
    command = f"smp-agent.exe install --server {server}"
    if building is not None:
        command += f" --building {building.id}"
    return InstallCommandOut(command=command, building_id=building.id if building else None,
                             building_name=building.name if building else None, server=server)


@public.get("/downloads/{file_name}", include_in_schema=False)
async def download_agent(file_name: str):
    """The agent (/downloads/smp-agent.exe for Windows). Public on purpose: see download.py."""
    platform = download.platform_for_file(file_name)
    build = await run_in_threadpool(download.current_build, platform.name) if platform else None
    if build is None:
        raise AppError(status.HTTP_404_NOT_FOUND, "agent.no_download",
                       "this SMP server has no agent build (the Docker image builds it)")
    return FileResponse(build.path, media_type=build.platform.media_type, filename=build.platform.file,
                        headers={"Cache-Control": "no-cache", "X-Checksum-SHA256": build.sha256})


@router.post("/devices/{device_id}/reset-identity", status_code=204)
async def reset_identity(device_id: uuid.UUID, ctx: Ctx = Depends(require(WRITE, any_room=True))):
    """Forget the device's key (e.g. a stolen disk or a broken install). Its agent is
    refused from now on and has to join again; approve it as this same device. Managers:
    only computers in their buildings."""
    device = await ctx.get(Device, device_id)
    ctx.check(WRITE, room_id=device.room_id)
    ctx.audit("agent.identity.reset", device, {"hostname": device.hostname, "fingerprint": device.agent_id})
    device.agent_id = device.agent_public_key = None
    device.status = DeviceStatus.PENDING
    ctx.emit("core.device.updated", {"id": str(device.id), "hostname": device.hostname})
    await ctx.commit()


# --------------------------------------------------------------------------- staged rollout


class RolloutIn(BaseModel):
    staged_rollout: bool
    pilot_room_ids: list[uuid.UUID] = Field(default=[], max_length=1000)
    pilot_device_ids: list[uuid.UUID] = Field(default=[], max_length=1000)


class PromoteIn(BaseModel):
    version: str = Field(max_length=32)  # the build version the caller saw as current


class PilotDevice(BaseModel):
    id: uuid.UUID
    hostname: str
    room_id: uuid.UUID | None
    agent_version: str | None
    last_seen_at: datetime | None
    on_current_build: bool


class FleetVersion(BaseModel):
    agent_version: str | None
    devices: int


class RolloutOut(BaseModel):
    staged_rollout: bool
    builds: dict[str, str]  # platform -> version of the build this server has (none built: absent)
    promoted_version: str
    pilot_room_ids: list[uuid.UUID]
    pilot_device_ids: list[uuid.UUID]
    pilot_devices: list[PilotDevice]  # computers with an agent that are pilots (their room or themselves)
    fleet: list[FleetVersion]  # computers with an agent per agent version


async def _builds() -> dict[str, str]:
    found = {name: await run_in_threadpool(download.current_build, name) for name in download.PLATFORMS}
    return {name: b.version for name, b in found.items() if b is not None and b.version}


async def _rollout_out(ctx: Ctx) -> RolloutOut:
    """The status as the caller may see it: a manager only the computers of their buildings."""
    cfg, builds = await rollout_settings(ctx.db, ctx.org_id), await _builds()
    scope = ctx.principal.rooms_with(RLREAD)
    fleet = ctx.select(Device).where(Device.agent_id.is_not(None), Device.status != DeviceStatus.RETIRED)
    if scope is not None:
        fleet = fleet.where(Device.room_id.in_(scope))
    pilots = (await ctx.db.execute(fleet.where(or_(
        Device.id.in_(cfg.pilot_device_ids), Device.room_id.in_(cfg.pilot_room_ids))).order_by(Device.hostname))).scalars().all()
    versions = (await ctx.db.execute(fleet.with_only_columns(Device.agent_version, func.count()).group_by(
        Device.agent_version).order_by(Device.agent_version))).all()
    seen = {d.id for d in pilots}
    return RolloutOut(
        staged_rollout=cfg.staged_rollout, builds=builds, promoted_version=cfg.promoted_version,
        pilot_room_ids=[r for r in cfg.pilot_room_ids if scope is None or r in scope],
        pilot_device_ids=[d for d in cfg.pilot_device_ids if scope is None or d in seen],
        # the device's platform comes from its os_name (download.platform_of_os); no build for it: not current
        pilot_devices=[PilotDevice(id=d.id, hostname=d.hostname, room_id=d.room_id, agent_version=d.agent_version,
                                   last_seen_at=d.last_seen_at,
                                   on_current_build=d.agent_version is not None and d.agent_version == builds.get(download.platform_of_os(d.os_name)))
                       for d in pilots],
        fleet=[FleetVersion(agent_version=v, devices=n) for v, n in versions],
    )


async def _lock_rollout(ctx: Ctx) -> RolloutSettings:
    """The unit's rollout settings, read under a lock held until the commit: a change of the pilots and a promotion
    made at the same moment both count (neither saves over the other with what it read before)."""
    await ctx.db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _unit_lock_key(ctx.org_id, _ROLLOUT_LOCK)})
    row = (await ctx.db.execute(select(ModuleSetting).where(ModuleSetting.org_id == ctx.org_id, ModuleSetting.module == ROLLOUT_KEY)
                                .execution_options(populate_existing=True))).scalar_one_or_none()
    return RolloutSettings.model_validate(row.data if row else {})


async def _save_rollout(ctx: Ctx, new: RolloutSettings, action: str) -> None:
    row = await ctx.db.get(ModuleSetting, (ctx.org_id, ROLLOUT_KEY))
    if row is None:
        row = ModuleSetting(org_id=ctx.org_id, module=ROLLOUT_KEY)
        ctx.db.add(row)
    old = dict(row.data or {})
    row.data, row.updated_by = new.model_dump(mode="json"), ctx.principal.id
    ctx.audit(action, target_type="module", target_id="agent", details={"old": old, "new": row.data})
    ctx.emit("agent.config.changed", {"reason": "staged rollout"})  # the pilots' long polls get the offer at once
    await ctx.commit()


class DcSettingsOut(BaseModel):
    dc: bool  # the unit has a domain controller that reads the settings (its settings/ folder exists)
    applied: bool | None  # "Repair the agent at boot" as the DC applied it; None: not said (an older DC image, or not yet)


@router.get("/dc-settings", response_model=DcSettingsOut)
async def dc_settings(ctx: Ctx = Depends(require("core.settings.read"))):
    """Whether the unit's domain controller has applied the "Repair the agent at boot" setting (Settings, agent card)."""
    jobs = unit_of(await ctx.get_org()).jobs_dir
    dc, applied = await run_in_threadpool(lambda: ((jobs / "settings").is_dir(), dcsettings.read_applied(jobs)))
    return DcSettingsOut(dc=dc, applied=applied)


@router.get("/rollout", response_model=RolloutOut)
async def rollout_status(ctx: Ctx = Depends(require(RLREAD, any_room=True))):
    """Staged rollout: the builds, what is promoted, the pilot computers and the versions in the fleet."""
    return await _rollout_out(ctx)


@router.put("/rollout", response_model=RolloutOut)
async def set_rollout(body: RolloutIn, ctx: Ctx = Depends(require(RLWRITE))):
    """Staged rollout on or off, and its pilot rooms and computers (replaced as a whole)."""
    rooms, devices = set(body.pilot_room_ids), set(body.pilot_device_ids)
    for model, ids in ((Room, rooms), (Device, devices)):
        if await ctx.db.scalar(select(func.count()).where(model.org_id == ctx.org_id, model.id.in_(ids))) != len(ids):
            raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "agent.rollout_bad_target",
                           f"unknown {model.__name__.lower()} in the pilot list")
    cfg = await _lock_rollout(ctx)
    await _save_rollout(ctx, RolloutSettings(
        staged_rollout=body.staged_rollout, pilot_room_ids=sorted(rooms, key=str),
        pilot_device_ids=sorted(devices, key=str), promoted_version=cfg.promoted_version), "agent.rollout.update")
    return await _rollout_out(ctx)


@router.post("/rollout/promote", response_model=RolloutOut)
async def promote_rollout(body: PromoteIn, ctx: Ctx = Depends(require(RLWRITE))):
    """Offer a build to every computer. `version` must be a build the server has right now: a UI
    that saw an older one (a new release came meanwhile) doesn't promote what it never saw."""
    if body.version not in (await _builds()).values():
        raise AppError(status.HTTP_409_CONFLICT, "agent.rollout_stale", "the server's agent build is no longer that version")
    cfg = await _lock_rollout(ctx)
    await _save_rollout(ctx, cfg.model_copy(update={"promoted_version": body.version}), "agent.rollout.promote")
    return await _rollout_out(ctx)
