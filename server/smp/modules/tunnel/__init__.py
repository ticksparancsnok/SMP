# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Device tunnel (Phase 4): a WireGuard tunnel from each approved PC to the school's gateway.

The gateway is a separate container; this module is the control plane:

  settings   admin-only: where the gateway can be reached (school LAN and public route),
             the tunnel network, and what tunnel PCs may reach beyond the gateway
  policy     kind "tunnel": whether the tunnel is on for an org, building, room or device
             (the usual most-specific-wins resolution; no assignment = off)
  agent      a PC whose tunnel is on gets the gateway's key and endpoints in its config,
             generates its own WireGuard key and registers it (api.py: POST /agent/register,
             a signed request) to be given its address in the tunnel network (allocator.py)
  gateway    peers.json, rendered from the database (service.py, wg.py), is how the gateway
             learns who may connect; status.json is how SMP learns the gateway's key and
             who connected. Files on a shared volume, /wg-shared in the server container.

There is no revoke step: peers.json is always rendered from the current state, listing only
peers whose device is approved (active, with an identity) and has the tunnel switched on.
Removing a device, resetting its identity, un-approving it or switching the policy off drops
the peer at the next render (which every relevant event triggers). Roadmap: D4, §9 Phase 4.

Where the endpoints and ports come from: .env owns this server's LAN address (SMP_SINKHOLE_IP) and the
school's public name (SMP_PUBLIC_HOSTNAME, or the unit's own name), the gateway its ports (status.json).
The settings of the same names are overrides: empty means automatic (`resolve()`), a value wins.

Off by default: nothing happens without a "tunnel" policy assignment, endpoints in the
settings and a gateway that has written its key to status.json.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field, ValidationError, field_validator
from pydantic_core import PydanticCustomError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.config import get_settings
from smp.core.models import Device, DeviceStatus, ModuleSetting, Organization
from smp.core.module import Module
from smp.core.orgs import Unit, host_name, unit_of
from smp.core.policy import effective_policies
from smp.modules.tunnel import allocator, destinations, wg

log = logging.getLogger(__name__)

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def _invalid(e: ValueError) -> PydanticCustomError:
    return PydanticCustomError("tunnel_setting", "{reason}", {"reason": str(e)})


def _host(value: str) -> str:
    """A host name or IP address (no scheme, port or path), or "" for "not set"."""
    value = value.strip().lower()
    if not value:
        return ""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        if not _HOSTNAME_RE.match(value):
            raise ValueError("expected a host name or an IP address, without http:// or a port") from None
        return value
    if addr.is_unspecified or addr.is_multicast:
        raise ValueError("not a usable address")
    return str(addr)


class TunnelSettings(BaseModel):
    endpoint_lan: str = Field(
        "", description="Address of the SMP server on the school network (host name or IP) where the gateway's "
        "WireGuard port is reachable. Empty: automatic, the server's LAN address from .env (SMP_SINKHOLE_IP)",
    )
    endpoint_public: str = Field(
        "", description="Public host name of the school (the WireGuard UDP port is forwarded to it, see the frp "
        "setup). Empty: automatic, the school's public host name when the install has a public route (hybrid or "
        "online); otherwise no public route, so the tunnel works inside the school only",
    )
    port: int | None = Field(
        None, ge=1, le=65535, description="WireGuard UDP port of the gateway on the school network. Empty: "
        "automatic, the port the gateway reports (SMP_WG_PORT, default 51820)",
    )
    public_port: int | None = Field(
        None, ge=1, le=65535, description="UDP port on the public route. Empty: automatic, the UDP port the frp "
        "route forwards (SMP_WG_PUBLIC_UDP_PORT), else the same as the port above",
    )
    subnet: str = Field(
        "10.77.0.0/16", description="The tunnel network. The gateway is its first address (10.77.0.1); computers "
        "get addresses from .16 up (.2-.15 are kept for the domain controller, DNS and the block page). "
        "Changing it makes every computer register again",
    )
    keepalive: int = Field(25, ge=5, le=600, description="Seconds between keep-alive packets (keeps NAT routers open)")
    allowed_destinations: list[str] = Field(
        [], max_length=256,
        description="What tunnel computers may reach besides the gateway, one per line: 'address' or 'network', "
        "or 'address,protocol,port' (e.g. 10.77.0.2,udp,53). Empty: the gateway only",
    )

    # The validators raise PydanticCustomError, not ValueError: the settings endpoint puts
    # pydantic's error list in a JSON response, and a ValueError inside it can't be serialised.
    @field_validator("endpoint_lan", "endpoint_public")
    @classmethod
    def _v_host(cls, v: str) -> str:
        try:
            return _host(v)
        except ValueError as e:
            raise _invalid(e) from None

    @field_validator("subnet")
    @classmethod
    def _v_subnet(cls, v: str) -> str:
        try:
            return str(allocator.parse_subnet(v))
        except ValueError as e:
            raise _invalid(e) from None

    @field_validator("allowed_destinations")
    @classmethod
    def _v_destinations(cls, v: list[str]) -> list[str]:
        try:
            destinations.parse_all(v)  # the first bad entry raises
        except ValueError as e:
            raise _invalid(e) from None
        return [e.strip().lower() for e in v]


DEFAULT_PORT = 51820
PUBLIC_MODES = ("hybrid", "online")  # SMP_ACCESS_MODE values that have a public route


@dataclass(frozen=True)
class Resolved:
    """The tunnel's endpoints and ports as they take effect (`resolve`), and what each is when its setting is
    empty (`auto_*`, with where it comes from: "env", "unit", "gateway", "port" or "default"; "" / None source:
    nothing). The effective `public` is "" when there is no public route."""

    lan: str
    public: str
    port: int
    public_port: int
    auto_lan: str
    auto_lan_source: str | None
    auto_public: str
    auto_public_source: str | None
    auto_port: int
    auto_port_source: str
    auto_public_port: int
    auto_public_port_source: str


def _auto_host(raw: str) -> str:
    try:
        return _host(raw)
    except ValueError:
        log.warning("tunnel: the environment gives %r as an endpoint; it is not a usable host, ignored", raw)
        return ""


def _env_port() -> int | None:
    raw = os.environ.get("SMP_WG_PORT", "").strip()
    return int(raw) if raw.isdigit() and 1 <= int(raw) <= 65535 else None


def resolve(settings: TunnelSettings, unit: Unit, gw: wg.GatewayStatus) -> Resolved:
    """The effective values: a setting that is set wins, an empty one is automatic.
      lan          SMP_SINKHOLE_IP (this server's LAN address)
      public       the unit's public host name (its own, else SMP_PUBLIC_HOSTNAME), only with SMP_ACCESS_MODE
                   hybrid or online
      port         the gateway's reported LAN port, else SMP_WG_PORT, else 51820
      public_port  with the frp route the gateway's public UDP port, else the effective `port`
    The gateway's ports are the last it wrote (even if its status has gone stale), so a PC's config does not
    change while the gateway restarts."""
    auto_lan = _auto_host(get_settings().sinkhole_ip)
    mode = os.environ.get("SMP_ACCESS_MODE", "").strip().lower()
    auto_public = _auto_host(unit.hostname) if mode in PUBLIC_MODES else ""
    ports = gw.ports
    if ports is not None and ports.lan is not None:
        auto_port, port_source = ports.lan, "gateway"
    elif (env_port := _env_port()) is not None:
        auto_port, port_source = env_port, "env"
    else:
        auto_port, port_source = DEFAULT_PORT, "default"
    port = settings.port or auto_port
    if ports is not None and ports.route == "frp" and ports.public_udp is not None:
        auto_public_port, public_port_source = ports.public_udp, "gateway"
    else:
        auto_public_port, public_port_source = port, "port"
    return Resolved(
        lan=settings.endpoint_lan or auto_lan,
        public=settings.endpoint_public or auto_public,
        port=port,
        public_port=settings.public_port or auto_public_port,
        auto_lan=auto_lan,
        auto_lan_source="env" if auto_lan else None,
        auto_public=auto_public,
        auto_public_source=("env" if unit.hostname == host_name(get_settings().public_hostname) else "unit") if auto_public else None,
        auto_port=auto_port,
        auto_port_source=port_source,
        auto_public_port=auto_public_port,
        auto_public_port_source=public_port_source,
    )


async def resolved_values(db: AsyncSession, org_id, gw: wg.GatewayStatus | None = None) -> Resolved:
    """`resolve` for one unit: its settings, its public name, and the gateway's status."""
    return resolve(await load_settings(db, org_id), await unit_for(db, org_id), gw if gw is not None else wg.read_status())


class TunnelPolicy(BaseModel):
    """Per org / building / room / device. `enabled: false` switches the tunnel off where a
    broader assignment switched it on (the most specific one wins)."""

    enabled: bool = Field(True, description="The tunnel is on for the computers this policy is assigned to")


async def load_settings(db: AsyncSession, org_id) -> TunnelSettings:
    row = await db.get(ModuleSetting, (org_id, "tunnel"))
    return TunnelSettings.model_validate(row.data if row else {})


async def unit_for(db: AsyncSession, org_id) -> Unit:
    """The unit's infrastructure facts (smp/core/orgs.py)."""
    org = await db.get(Organization, org_id)
    assert org is not None  # every caller holds a row that references it
    return unit_of(org)


async def effective_subnet(db: AsyncSession, org_id) -> ipaddress.IPv4Network | None:
    """The unit's tunnel network, or None: a unit of a multi-unit install that has no `subnet` of its own
    in its tunnel settings has no tunnel (two units must never both default to 10.77.0.0/16). With one
    unit the default applies as before."""
    row = await db.get(ModuleSetting, (org_id, "tunnel"))
    data = row.data if row else {}
    if not data.get("subnet") and (await db.scalar(select(func.count()).select_from(Organization)) or 0) > 1:
        return None
    return allocator.parse_subnet(TunnelSettings.model_validate(data).subnet)


def allowed_destinations(settings: TunnelSettings, unit: Unit) -> list[str]:
    """What tunnel PCs may reach: the admin's list plus the unit's domain controller, when it has one.
    Tunnel PCs use the first DC only (docs/domain-controller.md "Second domain controller", D-R2): a second DC lives on
    the school LAN, out of the tunnel's reach."""
    return destinations.with_domain_controller(settings.allowed_destinations, unit.dc_ips[0] if unit.dc_ips else "")


async def tunnel_enabled(db: AsyncSession, device: Device) -> bool:
    """Is the tunnel on for this device by policy? No matching assignment = off."""
    effective = await effective_policies(db, device.org_id, device=device, kinds={"tunnel"})
    if (ep := effective.get("tunnel")) is None:
        return False
    try:
        return TunnelPolicy.model_validate(ep.policy.data).enabled
    except ValidationError:
        log.warning("tunnel: policy %s has invalid data; treated as off", ep.policy.id)
        return False


class TunnelModule(Module):
    name = "tunnel"
    title = "Device tunnel"
    description = "WireGuard tunnel from approved computers to the school's gateway"
    # No permissions of its own: the status list follows who may see devices
    # (core.devices.read, scoped like the devices list); the gateway summary and the
    # settings are admin-only (core.settings.read / write).
    settings_model = TunnelSettings
    policy_model = TunnelPolicy

    def __init__(self) -> None:
        from smp.modules.tunnel.service import TunnelService

        self.service = TunnelService()

    def router(self) -> APIRouter:
        from smp.modules.tunnel.api import router

        return router

    def subscribe(self, bus) -> None:
        self.service.bus = bus
        # Everything that can change who may connect or how. Handlers never raise.
        for subject in ("core.device.*", "core.policy.changed"):
            bus.subscribe(subject, self.service.on_event)
        bus.subscribe("core.settings.changed", self.service.on_settings_changed)

    async def validate_settings(self, db: AsyncSession, org_id, body: dict[str, Any]) -> None:
        """Called by the settings endpoint with the raw request body before it is validated and stored."""
        from smp.modules.tunnel.service import check_settings

        await check_settings(db, org_id, body)

    async def startup(self) -> None:
        await self.service.start()

    async def shutdown(self) -> None:
        await self.service.stop()

    async def agent_config(self, db: AsyncSession, device: Device) -> dict[str, Any] | None:
        """The "tunnel" section: absent unless the tunnel is on for this PC, an endpoint is
        known (the settings, else .env: `resolve`) and the gateway's key is known (it writes it to status.json).
        "address" and "peer_public_key" appear once the PC has registered its key."""
        if device.status != DeviceStatus.ACTIVE or not await tunnel_enabled(db, device):
            return None
        settings = await load_settings(db, device.org_id)
        if (net := await effective_subnet(db, device.org_id)) is None:  # a unit without a subnet of its own
            return None
        unit = await unit_for(db, device.org_id)
        gw = wg.read_status()
        values = resolve(settings, unit, gw)
        endpoints = [
            {"kind": kind, "host": host, "port": port}
            for kind, host, port in (("lan", values.lan, values.port), ("public", values.public, values.public_port))
            if host
        ]
        gateway_key = gw.public_key
        if not endpoints or gateway_key is None:
            return None
        section: dict[str, Any] = {
            "enabled": True,
            "gateway_public_key": gateway_key,
            "endpoints": endpoints,
            "allowed_ips": list(dict.fromkeys([f"{allocator.gateway_address(net)}/32",
                                               *destinations.routes(allowed_destinations(settings, unit))])),
            "keepalive": settings.keepalive,
        }
        from smp.modules.tunnel.models import TunnelPeer

        peer = (await db.execute(select(TunnelPeer.address, TunnelPeer.public_key).where(TunnelPeer.device_id == device.id))).one_or_none()
        if peer is not None and allocator.in_pool(net, peer.address):  # not one left over from an older subnet
            section["address"] = peer.address
            # The key the server holds for this PC: an agent whose own key differs (a restore older
            # than a key rotation) registers again. Old agents ignore the field.
            section["peer_public_key"] = peer.public_key
        return section


from smp.modules.tunnel import models  # noqa: E402, F401  (so Alembic sees the tables)
