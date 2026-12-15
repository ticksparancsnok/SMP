# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Keeping the gateway's peer list right, and learning from its status.

peers.json is a pure function of the database: every render recomputes it from the peers,
their devices and the policies, so there is no separate revocation. What triggers a render:
startup, device events, policy changes, the tunnel's settings, a registration, and a timer
(policies can have schedules, so "enabled" changes with the clock). Renders are serialised
and bursts of events collapse into one. Nothing here ever raises into the caller: a failure
is logged and the next trigger tries again.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from smp.core import db
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import AuditLog, Device, DeviceStatus, Room
from smp.core.orgs import require_school, the_org
from smp.modules.tunnel import (
    allocator,
    allowed_destinations,
    destinations,
    effective_subnet,
    load_settings,
    resolve,
    tunnel_enabled,
    wg,
)
from smp.modules.tunnel.models import TunnelPeer

log = logging.getLogger(__name__)

TICK_S = 15.0  # how often the gateway's key is looked at
SYNC_S = 60.0  # handshakes are stored and the peer list re-rendered at most this often


@dataclass(frozen=True)
class Peer:
    """A peer the gateway is told about."""

    public_key: str
    address: str
    device_id: uuid.UUID
    building_ids: tuple[uuid.UUID, ...]


@dataclass
class Plan:
    """What the database says the gateway should be told about the school, and why some peers are left out."""

    doc: dict[str, Any]  # peers.json (v1) without "version"
    peers: list[Peer]
    skipped: dict[uuid.UUID, str]  # device id -> why a registered peer is not allowed (for the audit entry)
    org_id: uuid.UUID


DOCKER_SUBNET = "172.31.255.0/24"  # SMP_DOCKER_SUBNET's default (docker-compose.yml)


def reserved_networks() -> list[ipaddress.IPv4Network]:
    """The docker network the gateway is attached to, which no tunnel subnet may overlap: the gateway refuses a peer
    list with such a subnet and keeps its last one (wg/entrypoint.sh). SMP's own network (SMP_DOCKER_SUBNET;
    docker-compose.yml passes it to the server, else its default applies)."""
    try:
        net = ipaddress.ip_network(os.environ.get("SMP_DOCKER_SUBNET", "").strip() or DOCKER_SUBNET, strict=False)
    except ValueError:
        net = ipaddress.ip_network(DOCKER_SUBNET)
    return [net] if isinstance(net, ipaddress.IPv4Network) else []


def reserved_overlap(net: ipaddress.IPv4Network) -> ipaddress.IPv4Network | None:
    """The reserved network (reserved_networks) this tunnel subnet overlaps, or None."""
    return next((r for r in reserved_networks() if r.overlaps(net)), None)


async def subnet_problem(s, org_id: uuid.UUID) -> str | None:
    """"subnet_reserved" when the school's tunnel subnet overlaps a docker network of SMP's own (the gateway would
    refuse it; the status API shows it), else None."""
    return "subnet_reserved" if reserved_overlap(await effective_subnet(s, org_id)) else None


async def check_settings(body: dict[str, Any]) -> None:
    """The guard for saving the tunnel settings (`body`: what the admin sent, before defaults are filled in): a subnet
    outside the private ranges a tunnel can use (allocator.routable) is refused, and so is one that overlaps a docker
    network of SMP's own (reserved_networks), since the gateway would ignore every later peer list. A malformed subnet
    is left to the settings model's own validation."""
    raw = body.get("subnet")
    text = raw.strip() if isinstance(raw, str) else ""
    if not text:
        return
    try:
        net = allocator.parse_subnet(text)
    except ValueError:
        return
    if not allocator.routable(net):
        raise AppError(422, "tunnel.subnet_unusable",
                       f"The tunnel network {net} can't be used: it must lie in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 "
                       "or 100.64.0.0/10.", subnet=str(net))
    if (reserved := reserved_overlap(net)) is not None:
        raise AppError(422, "tunnel.subnet_reserved",
                       f"The tunnel network {net} overlaps {reserved}, a network of SMP's own containers. Choose another.",
                       subnet=str(net), other=str(reserved))


async def make_plan(s, org_id: uuid.UUID) -> Plan:
    """The school's peers.json (v1)."""
    settings = await load_settings(s, org_id)
    school = await require_school(s)
    net = await effective_subnet(s, org_id)
    rows = (await s.execute(
        select(TunnelPeer, Device, Room.building_id)
        .join(Device, Device.id == TunnelPeer.device_id)
        .outerjoin(Room, Room.id == Device.room_id)
        .where(TunnelPeer.org_id == org_id)
    )).all()
    peers: list[Peer] = []
    skipped: dict[uuid.UUID, str] = {}
    for peer, device, building_id in rows:
        if device.status != DeviceStatus.ACTIVE or device.agent_public_key is None:
            skipped[device.id] = "identity reset or computer not approved"
        elif not allocator.in_pool(net, peer.address):
            skipped[device.id] = "address outside the tunnel network"
        elif not await tunnel_enabled(s, device):
            skipped[device.id] = "tunnel switched off"
        else:
            peers.append(Peer(peer.public_key, peer.address, device.id, (building_id,) if building_id else ()))
    peers.sort(key=lambda p: int(ipaddress.IPv4Address(p.address)))
    doc = {
        "subnet": str(net),
        "gateway_address": str(allocator.gateway_address(net)),
        "port": resolve(settings, school, wg.read_status()).port,  # informational for the gateway
        "peers": [{"public_key": p.public_key, "address": p.address} for p in peers],
        "allow": destinations.rules(allowed_destinations(settings, school)),
    }
    return Plan(doc, peers, skipped, org_id)


class TunnelService:
    def __init__(self) -> None:
        self.bus: Any = None
        self._lock = asyncio.Lock()
        self._queued = False
        self._task: asyncio.Task[None] | None = None
        self._published: dict[str, Any] | None = None  # peers.json as last written (or read at the first render)
        self._known: dict[str, tuple[uuid.UUID | None, uuid.UUID | None, tuple[uuid.UUID, ...]]] | None = None  # key -> school, device, buildings
        self._gateway_key: str | None = None
        self._last_sync = 0.0

    def reset(self) -> None:
        """Forget what was rendered (tests: the database was emptied)."""
        self._published = self._known = None
        self._gateway_key = None
        self._last_sync = 0.0

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        directory = wg.shared_dir()
        if not wg.dir_present():
            log.info("tunnel: %s does not exist: no WireGuard gateway on this install, the device tunnel stays off", directory)
        else:
            self._gateway_key = wg.read_status().public_key
            await self.render()
        self._task = asyncio.create_task(self._loop(), name="tunnel-gateway-sync")

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(TICK_S)
            try:
                await self.tick()
            except Exception:
                log.exception("tunnel: periodic gateway sync failed")

    async def tick(self, *, force_sync: bool = False) -> None:
        if not wg.dir_present():
            return
        await self.check_gateway_key()
        if force_sync or time.monotonic() - self._last_sync >= SYNC_S:
            self._last_sync = time.monotonic()
            await self.sync_handshakes()
            await self.render_soon()

    # ------------------------------------------------------------------ events

    async def on_event(self, _event: Event) -> None:
        await self.render_soon()

    async def on_settings_changed(self, event: Event) -> None:
        if event.payload.get("module") == "tunnel":
            await self.render_soon()

    # ------------------------------------------------------------------ rendering

    async def render_soon(self) -> None:
        """A change happened: render once the running render (if any) is done. Several
        changes meanwhile share one render. Never raises."""
        if self._queued or not wg.dir_present():
            return
        self._queued = True
        try:
            async with self._lock:
                self._queued = False  # changes from now on need a render of their own
                await self._render_locked()
        except Exception:
            log.exception("tunnel: rendering the peer list failed")
        finally:
            self._queued = False

    async def render(self) -> bool:
        """Render now (after the caller's change was committed). True when peers.json
        changed. Never raises."""
        if not wg.dir_present():
            return False
        try:
            async with self._lock:
                return await self._render_locked()
        except Exception:
            log.exception("tunnel: rendering the peer list failed")
            return False

    async def _render_locked(self) -> bool:
        """Write peers.json (v1) for the school."""
        directory = wg.shared_dir()
        async with db.sessionmaker()() as s:
            org = await the_org(s)
            if org is None:
                return False
            plan = await make_plan(s, org.id)
            doc = plan.doc
            if self._published is None:
                self._published = await asyncio.to_thread(wg.read_peers, directory) or {}
            if self._known is None:  # first render of this process: the keys the gateway has now
                self._known = self._published_keys(self._published, org.id)
            previous = {k: v for k, v in self._published.items() if k != "version"}
            current: dict[str, tuple[uuid.UUID | None, uuid.UUID | None, tuple[uuid.UUID, ...]]] = {
                p.public_key: (org.id, p.device_id, p.building_ids) for p in plan.peers}
            self._audit_revoked(s, plan, current)
            changed = previous != doc
            if changed:
                new_doc = {"version": int(self._published.get("version") or 0) + 1, **doc}
                await asyncio.to_thread(wg.write_peers, new_doc, directory)
                self._published = new_doc
            await s.commit()  # after the write: a failed write rolls the audit entries back too
            self._known = current
        return changed

    @staticmethod
    def _published_keys(published: dict[str, Any], org_id: uuid.UUID) -> dict[str, tuple[uuid.UUID | None, uuid.UUID | None, tuple[uuid.UUID, ...]]]:
        """The keys in the published peers.json, for the audit of revocations."""
        return {p["public_key"]: (org_id, None, ()) for p in published.get("peers", []) if "public_key" in p}

    def _audit_revoked(self, s, plan: Plan, current: dict) -> None:
        """One audit entry for every key that was on the gateway's list and no longer is.
        A key replaced by a newer one of the same device is a rotation (audited when it
        was registered), not a revocation."""
        assert self._known is not None
        rotated_devices = {device_id for _, device_id, _ in current.values()}
        skipped = plan.skipped
        for key, (org_id, device_id, building_ids) in self._known.items():
            if key in current or (device_id is not None and device_id in rotated_devices) or org_id is None:
                continue
            reason = skipped.get(device_id) if device_id is not None else None
            s.add(AuditLog(
                org_id=org_id, actor_type="system", actor_name="tunnel", action="tunnel.peer.revoke",
                target_type="device" if device_id else None, target_id=str(device_id) if device_id else None,
                details={"public_key": key, "reason": reason or "computer removed or key no longer registered"},
                building_ids=list(building_ids) or None,
            ))

    # ------------------------------------------------------------------ the gateway's status

    async def check_gateway_key(self) -> None:
        """The gateway's key appeared or changed: PCs need it in their config, so wake them."""
        key = wg.read_status().public_key
        if key == self._gateway_key:
            return
        first = self._gateway_key is None
        self._gateway_key = key
        log.info("tunnel: the gateway's public key %s", "is known now" if first else "changed")
        if self.bus is not None:
            async with db.sessionmaker()() as s:
                org = await the_org(s)
            if org is not None:
                await self.bus.publish(Event(subject="agent.config.changed", org_id=org.id,
                                             payload={"reason": "tunnel gateway key changed"}))

    async def sync_handshakes(self) -> int:
        """Store the gateway's latest handshake times in tunnel_peers. Returns how many rows changed."""
        status = wg.read_status()
        if not status.peers:
            return 0
        changed = 0
        async with db.sessionmaker()() as s:
            for peer in (await s.execute(select(TunnelPeer))).scalars():
                stat = status.peers.get(peer.public_key)
                if stat is None or stat.last_handshake <= 0:
                    continue
                at = datetime.fromtimestamp(stat.last_handshake, UTC)
                if peer.last_handshake_at is None or at > peer.last_handshake_at:
                    peer.last_handshake_at = at
                    changed += 1
            if changed:
                await s.commit()
        return changed
