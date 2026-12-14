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
import itertools
import logging
import os
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from smp.core import db
from smp.core.config import get_settings
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import AuditLog, Device, DeviceStatus, Organization, Room
from smp.core.orgs import UNIT_SLUG_RE, Unit, iter_orgs
from smp.modules.tunnel import (
    allocator,
    allowed_destinations,
    destinations,
    effective_subnet,
    load_settings,
    resolve,
    tunnel_enabled,
    unit_for,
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
    registered: datetime | None = None  # when the key was first stored (the older of two units' registrations wins)


@dataclass
class Plan:
    """What the database says the gateway should be told about one unit, and why the others are left out."""

    doc: dict[str, Any]  # the unit's peers.json (v1) without "version"; empty while the unit has no tunnel
    peers: list[Peer]
    skipped: dict[uuid.UUID, str]  # device id -> why a registered peer is not allowed (for the audit entry)
    unit: Unit | None = None
    net: ipaddress.IPv4Network | None = None  # None: the unit has no tunnel subnet (several units, none of its own)
    # The unit's DC container (unit_entry): the main file's `samba-dc` for the unit configured in .env, else the
    # unit's own `samba-dc-<slug>` (cli.py plan_units, render_units_compose). Empty: not known, `samba-dc-<slug>`.
    dc_host: str = ""


# What the gateway accepts as a unit id (wg/units.sh: the rule for new units' slugs, orgs.UNIT_SLUG_RE) and as the DC's
# place in the unit's subnet (docs/tunnel-gateway.md, "Several units"): a unit made before that rule may have a longer
# slug, which is left out.
_GATEWAY_ID = UNIT_SLUG_RE
DC_OFFSETS = range(2, allocator.POOL_START_OFFSET)  # .2 to .15
_warned: set[tuple[str, str, str]] = set()  # logged once per process
_warned_clash: set[tuple[str, ...]] = set()
_warned_ids: set[str] = set()


DOCKER_SUBNET = "172.31.255.0/24"  # SMP_DOCKER_SUBNET's default (docker-compose.yml)
UNIT_NETWORK_BASE = "172.30.0.0/16"  # SMP_UNIT_NETWORK_BASE's default (cli.py UNIT_NETWORK_BASE, tools/units.sh)
_warned_reserved: set[tuple[str, str]] = set()


def reserved_networks(multi: bool) -> list[ipaddress.IPv4Network]:
    """The docker networks the gateway is attached to, which no tunnel subnet may overlap: the gateway refuses a peer
    list with such a subnet as a whole and keeps its last one (wg/entrypoint.sh, units.sh `net_clash`). SMP's own
    network (SMP_DOCKER_SUBNET) and, with several units, the range the units' networks are taken from
    (SMP_UNIT_NETWORK_BASE); docker-compose.yml passes both to the server, else their defaults apply."""
    found = []
    for name, default, wanted in (("SMP_DOCKER_SUBNET", DOCKER_SUBNET, True), ("SMP_UNIT_NETWORK_BASE", UNIT_NETWORK_BASE, multi)):
        if not wanted:
            continue
        try:
            net = ipaddress.ip_network(os.environ.get(name, "").strip() or default, strict=False)
        except ValueError:
            net = ipaddress.ip_network(default)
        if isinstance(net, ipaddress.IPv4Network):
            found.append(net)
    return found


def reserved_overlap(net: ipaddress.IPv4Network, multi: bool) -> ipaddress.IPv4Network | None:
    """The reserved network (reserved_networks) this tunnel subnet overlaps, or None."""
    return next((r for r in reserved_networks(multi) if r.overlaps(net)), None)


def overlapping(nets: dict[uuid.UUID, ipaddress.IPv4Network]) -> set[uuid.UUID]:
    """The units whose tunnel subnet overlaps another unit's."""
    clashing: set[uuid.UUID] = set()
    for (a, na), (b, nb) in itertools.combinations(nets.items(), 2):
        if na.overlaps(nb):
            clashing |= {a, b}
    return clashing


async def unit_problem(s, org_id: uuid.UUID) -> str | None:
    """Why this unit gets no tunnel although it may want one (the status API shows it): "no_subnet" (several
    units and none of its own), "subnet_overlap" (another unit's tunnel network overlaps it: peers.json is
    not updated for anyone), "subnet_reserved" (it overlaps a docker network of SMP's own, reserved_networks: the
    gateway would refuse it), "unit_id" (its slug can't be a gateway unit id). None: all fine."""
    orgs = await iter_orgs(s)
    if len(orgs) < 2:
        own = await effective_subnet(s, org_id)
        return "subnet_reserved" if own is not None and reserved_overlap(own, False) else None
    nets = {o.id: n for o in orgs if (n := await effective_subnet(s, o.id)) is not None}
    if org_id not in nets:
        return "no_subnet"
    if reserved_overlap(nets[org_id], True):
        return "subnet_reserved"
    if org_id in overlapping(nets):
        return "subnet_overlap"
    if not _GATEWAY_ID.match(next(o.slug for o in orgs if o.id == org_id)):
        return "unit_id"
    return None


async def check_settings(s, org_id: uuid.UUID, body: dict[str, Any]) -> None:
    """The guard for saving the tunnel settings (`body`: what the admin sent, before defaults are filled in).
    With several units each needs a tunnel network of its own: refuse a save without an explicit `subnet`
    (the default 10.77.0.0/16 would overlap the other units) and one that overlaps another unit's. A
    malformed subnet is left to the settings model's own validation. Any number of units: a subnet outside the private
    ranges a tunnel can use (allocator.routable) is refused, and so is one that overlaps a docker network of SMP's own
    (reserved_networks), since the gateway would ignore every later peer list."""
    orgs = await iter_orgs(s)
    multi = len(orgs) > 1
    raw = body.get("subnet")
    text = raw.strip() if isinstance(raw, str) else ""
    if not text:
        if multi:
            raise AppError(422, "tunnel.subnet_required",
                           "With several units, each needs a tunnel network of its own: enter a subnet.")
        return
    try:
        net = allocator.parse_subnet(text)
    except ValueError:
        return
    if not allocator.routable(net):
        raise AppError(422, "tunnel.subnet_unusable",
                       f"The tunnel network {net} can't be used: it must lie in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 "
                       "or 100.64.0.0/10.", subnet=str(net))
    if (reserved := reserved_overlap(net, multi)) is not None:
        raise AppError(422, "tunnel.subnet_reserved",
                       f"The tunnel network {net} overlaps {reserved}, a network of SMP's own containers. Choose another.",
                       subnet=str(net), other=str(reserved))
    if not multi:
        return
    for o in orgs:
        if o.id != org_id and (other := await effective_subnet(s, o.id)) is not None and other.overlaps(net):
            # Which unit, and its network, is not this unit's business: only that there is a clash.
            raise AppError(422, "tunnel.subnet_overlap",
                           f"The tunnel network {net} overlaps the one of another unit. Choose another.", subnet=str(net))


def env_unit(orgs: list[Organization]) -> str | None:
    """The slug of the unit configured in .env: the oldest without a domain of its own (as cli.py plan_units decides);
    its DC is the main file's `samba-dc`."""
    return next((o.slug for o in orgs if not o.ad_domain), None)


async def make_plan(s, org_id: uuid.UUID, *, multi: bool = False, env_slug: str | None = None) -> Plan:
    """One unit's part of peers.json. `multi`: the install has several units (the file is v2). `env_slug`: env_unit."""
    settings = await load_settings(s, org_id)
    unit = await unit_for(s, org_id)
    net = await effective_subnet(s, org_id)
    if net is None:
        return Plan({}, [], {}, unit, None)
    dc_host = "samba-dc" if env_slug is not None and unit.slug == env_slug else f"samba-dc-{unit.slug}"
    if multi and unit.dc_ips and not _dc_fits(net, unit.dc_ips[0]) and (unit.slug, unit.dc_ips[0], str(net)) not in _warned:
        _warned.add((unit.slug, unit.dc_ips[0], str(net)))
        log.warning("tunnel: unit %s: its DC address %s is not in its tunnel subnet %s at .2-.15: no DC route for it",
                    unit.slug, unit.dc_ips[0], net)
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
            peers.append(Peer(peer.public_key, peer.address, device.id, (building_id,) if building_id else (), peer.created_at))
    peers.sort(key=lambda p: int(ipaddress.IPv4Address(p.address)))
    doc = {
        "subnet": str(net),
        "gateway_address": str(allocator.gateway_address(net)),
        "port": resolve(settings, unit, wg.read_status()).port,  # informational for the gateway
        "peers": [{"public_key": p.public_key, "address": p.address} for p in peers],
        "allow": destinations.rules(allowed_destinations(settings, unit)),
    }
    return Plan(doc, peers, skipped, unit, net, dc_host)


def _dc_fits(net: ipaddress.IPv4Network, address: str) -> bool:
    """Is `address` where the gateway wants a unit's DC: inside the subnet at host offset .2-.15?"""
    try:
        offset = int(ipaddress.IPv4Address(address)) - int(net.network_address)
    except ValueError:
        return False
    return offset in DC_OFFSETS and ipaddress.IPv4Address(address) in net


def unit_entry(plan: Plan) -> dict[str, Any]:
    """The plan as one `units[]` member of peers.json v2 (docs/tunnel-gateway.md, "Several units")."""
    assert plan.unit is not None and plan.net is not None
    entry: dict[str, Any] = {"id": plan.unit.slug, **{k: plan.doc[k] for k in ("subnet", "gateway_address", "peers", "allow")}}
    # No samba-dc-<slug> container with an external DC; its address is still allowed (tunnel/__init__.py allowed_destinations).
    if plan.unit.dc_ips and not get_settings().external_dc and _dc_fits(plan.net, plan.unit.dc_ips[0]):
        entry["dc_ip"] = plan.unit.dc_ips[0]
        entry["dc_host"] = plan.dc_host or f"samba-dc-{plan.unit.slug}"
    from smp.modules.agentdns import unit_sinkhole  # ruff: ignore[import-outside-top-level]

    if (upstream := unit_sinkhole(plan.unit.slug)) is not None:
        entry["dns_upstream"] = upstream
    return entry


class TunnelService:
    def __init__(self) -> None:
        self.bus: Any = None
        self._lock = asyncio.Lock()
        self._queued = False
        self._task: asyncio.Task[None] | None = None
        self._published: dict[str, Any] | None = None  # peers.json as last written (or read at the first render)
        self._known: dict[str, tuple[uuid.UUID | None, uuid.UUID | None, tuple[uuid.UUID, ...]]] | None = None  # key -> unit, device, buildings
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
        """Write peers.json for every unit: one unit = the v1 file as ever, several = v2 (one `units`
        member per unit that has a tunnel subnet). Overlapping subnets: nothing is written, the gateway
        keeps its last file."""
        directory = wg.shared_dir()
        async with db.sessionmaker()() as s:
            orgs = await iter_orgs(s)
            if not orgs:
                return False
            multi = len(orgs) > 1
            env_slug = env_unit(orgs)
            plans = [await make_plan(s, org.id, multi=multi, env_slug=env_slug) for org in orgs]
            if multi and not self._v2_doc_ok(plans):
                return False
            doc = self._v2_doc(plans) if multi else plans[0].doc
            if self._published is None:
                self._published = await asyncio.to_thread(wg.read_peers, directory) or {}
            if self._known is None:  # first render of this process: the keys the gateway has now
                self._known = self._published_keys(self._published, orgs)
            previous = {k: v for k, v in self._published.items() if k != "version"}
            current: dict[str, tuple[uuid.UUID | None, uuid.UUID | None, tuple[uuid.UUID, ...]]] = {
                p.public_key: (plan.unit.org_id, p.device_id, p.building_ids)
                for plan in plans if plan.unit is not None for p in plan.peers}
            self._audit_revoked(s, plans, current)
            changed = previous != doc
            if changed:
                new_doc = {"version": int(self._published.get("version") or 0) + 1, **doc}
                await asyncio.to_thread(wg.write_peers, new_doc, directory)
                self._published = new_doc
            await s.commit()  # after the write: a failed write rolls the audit entries back too
            self._known = current
        return changed

    @staticmethod
    def _v2_doc_ok(plans: list[Plan]) -> bool:
        """False (and one log line per change) when the units' subnets overlap: the gateway would refuse the file."""
        nets = {p.unit.org_id: p.net for p in plans if p.unit is not None and p.net is not None}
        clash = sorted(p.unit.slug for p in plans if p.unit is not None and p.unit.org_id in overlapping(nets))
        if clash:
            if tuple(clash) not in _warned_clash:
                _warned_clash.add(tuple(clash))
                log.error("tunnel: the tunnel subnets of units %s overlap: peers.json is not updated until that is fixed", ", ".join(clash))
            return False
        return True

    @staticmethod
    def _v2_doc(plans: list[Plan]) -> dict[str, Any]:
        """peers.json v2 (without "version"): a `units` member for each unit that has a tunnel and a usable id."""
        entries: list[dict[str, Any]] = []
        first: dict[str, tuple[datetime, str]] = {}  # key -> (registered, unit id) of its oldest registration
        dup_keys: set[str] = set()
        for plan in plans:
            if plan.net is None or plan.unit is None:
                continue
            if (reserved := reserved_overlap(plan.net, True)) is not None:
                # The gateway would refuse the whole file for every unit: only this one goes without (unit_problem).
                if (plan.unit.slug, str(plan.net)) not in _warned_reserved:
                    _warned_reserved.add((plan.unit.slug, str(plan.net)))
                    log.error("tunnel: unit %s: its tunnel subnet %s overlaps the docker network %s: it has no tunnel "
                              "until the subnet is changed", plan.unit.slug, plan.net, reserved)
                continue
            if not _GATEWAY_ID.match(plan.unit.slug):
                if plan.unit.slug not in _warned_ids:
                    _warned_ids.add(plan.unit.slug)
                    log.error("tunnel: unit %r can't be a gateway unit id (a-z, 0-9 and '-', at most 32, not starting or "
                              "ending with '-'): it has no tunnel", plan.unit.slug)
                continue
            entries.append(unit_entry(plan))
            for peer in plan.peers:
                at = (peer.registered or datetime.max.replace(tzinfo=UTC), plan.unit.slug)
                if peer.public_key in first:
                    dup_keys.add(peer.public_key)
                    at = min(at, first[peer.public_key])
                first[peer.public_key] = at
        if dup_keys:
            # The gateway refuses a whole file with one key in two units. Registration refuses that now; a key stored
            # twice before stays with the unit that registered it first and is left out of the other.
            log.error("tunnel: %d WireGuard key(s) are registered in two units: kept only in the unit that registered "
                      "them first", len(dup_keys))
            for entry in entries:
                entry["peers"] = [p for p in entry["peers"]
                                  if p["public_key"] not in dup_keys or first[p["public_key"]][1] == entry["id"]]
        return {"port": next((p.doc["port"] for p in plans if p.net is not None), 51820), "units": entries}

    @staticmethod
    def _published_keys(published: dict[str, Any], orgs: list[Organization]) -> dict[str, tuple[uuid.UUID | None, uuid.UUID | None, tuple[uuid.UUID, ...]]]:
        """The keys in a peers.json (either version) with the unit each belongs to, for the audit of revocations."""
        by_slug = {o.slug: o.id for o in orgs}
        only = orgs[0].id if len(orgs) == 1 else None
        known: dict[str, tuple[uuid.UUID | None, uuid.UUID | None, tuple[uuid.UUID, ...]]] = {}
        for p in published.get("peers", []):
            if "public_key" in p:
                known[p["public_key"]] = (only, None, ())
        for unit in published.get("units", []):
            for p in unit.get("peers", []):
                if "public_key" in p:
                    known[p["public_key"]] = (by_slug.get(unit.get("id")), None, ())
        return known

    def _audit_revoked(self, s, plans: list[Plan], current: dict) -> None:
        """One audit entry for every key that was on the gateway's list and no longer is.
        A key replaced by a newer one of the same device is a rotation (audited when it
        was registered), not a revocation."""
        assert self._known is not None
        rotated_devices = {device_id for _, device_id, _ in current.values()}
        skipped = {device_id: why for plan in plans for device_id, why in plan.skipped.items()}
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
                orgs = await iter_orgs(s)
            for org in orgs:  # one gateway, so every unit's PCs need the new key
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
