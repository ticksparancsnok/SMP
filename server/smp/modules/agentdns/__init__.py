# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Agent DNS everywhere (Phase 5, server side): the sinkhole's filtering follows the PC.

The agent runs a small resolver on 127.0.0.1 and sends the PC's lookups to the sinkhole
(the school's DNS server, CoreDNS in `dns-sinkhole`) by the first route that works:

  lan     the sinkhole's address on the school network, plain DNS over UDP/TCP
  tunnel  the gateway's address in the tunnel network (only for PCs whose tunnel is on)
  doh     DNS over HTTPS to this server (api.py), for PCs outside the school and on
          networks that block UDP. Same signed requests as every agent endpoint.

This module is the control plane for that:

  settings   admins and unit managers (agentdns.settings.manage): the sinkhole's LAN address and port,
             the address blocked names resolve to, and the sinkhole's DNS address inside the docker network (where
             the DoH endpoint forwards to). Each empty/0 = the deployment's environment
             (SMP_SINKHOLE_IP, SMP_DNS_PORT, SMP_DNS_UPSTREAM; core/config.py)
  internet   dns_primary / dns_secondary (settings too): the DNS servers
             the sinkhole itself forwards allowed lookups to (default 1.1.1.1), e.g. a school's own domain
             controller. They travel with the lists in the sinkhole sync (dns/api.py sync_payload).
  policy     kind "agentdns": the resolver is on for an org, building, room or device, and
             what the PC does when no route works (fail_open: its own, unfiltered DNS servers
             while no route replies; fail_closed: none, for exams). No assignment = off.
             Policy resolution (core/policy.py) lets the highest priority win first and the
             most specific target only break ties, so an assignment to a room does NOT beat
             an org assignment of a higher priority (same as the tunnel).
  extra      kind "dns" (dns module, DnsListPolicy): extra blocked domains of a building, room or device. The winning
             policy replaces broader ones (no merging). Answered in the DoH path (proxy.blocked_answer) like the
             sinkhole answers a blocked name, and added to the PC's browser list; staff unfiltered skips it. They
             also go to the agent on their own ("place_blocklist"): its resolver blocks an alias (CNAME) of one, which
             the sinkhole, not knowing them, can't.
             In its mode allow_only (exam rooms) the same policy lists the only names that resolve: an agent that reports
             the feature dns_allow_only gets them as the config key `allow_only` {"names": [...], "bookmarks": [...]}
             (never a staff PC) and enforces them itself, while `browser_blocklist` stays the school's block list for
             every agent. `bookmarks` (at most 100) are the policy's own sites and the room's quick adds, not the
             essentials: the agent puts them on the browsers' bookmarks bar while the mode lasts. The DoH relay
             enforces the names for any agent (proxy.blocked_answer with allow_only=True), and a staff PC whose
             unfiltered upstream failed gets the normal filter, not allow-only. Invalid allow_only data fails closed
             (the essentials only, no bookmarks). dns/allowed.py builds the set and holds the teachers' quick add.
  agent      the "agentdns" section of the PC's config, only while the policy is on for it,
             with the school's blocked domains for the browsers' own policies
             ("browser_blocklist": a blocked HTTPS site can't show the block page through DNS
             alone; dns/browser.py says what is in the list and how big it may be)
  doh        POST /api/v1/agentdns/agent/query (api.py, proxy.py): a signed DNS query in,
             the sinkhole's answer out
  staff      with the dns module's switch `staff_unfiltered` (Settings, DNS content filtering; D-L4) and the
             setting `unfiltered_upstream`, a PC where a staff
             member with the permission agentdns.unfiltered is logged in (device.staff_session, directory
             module) resolves through DoH only and the server forwards its queries to `unfiltered_upstream`
             (unfiltered_target). Any condition missing = filtered as for everyone (fails closed).
  state      POST /agent/state: what the agent says it is doing (api.py), shown in GET /status

Security notes for the DoH endpoint (details in proxy.py): devices are cached in memory for up
to 60 s, so a retired or switched-off PC can still resolve for up to 60 s (the events that
change this clear the cache at once); and replays of a signed DNS query are accepted by
design (the only effect is the same public DNS answer; the replay guard of the other agent
endpoints is too heavy for a lookup per click). The signature and clock-skew checks stay.
Query names are logged at DEBUG only and nothing is written to the database per query.

Roadmap: D8, O3, section 9 Phase 5. The DNS lists themselves stay global (the `dns` module);
this module only moves the PC's lookups to them.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import os
import re
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator
from pydantic_core import PydanticCustomError
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db as database
from smp.core.config import get_settings
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import AuditLog, Device, DeviceStatus, ModuleSetting, Organization, Policy, PolicyAssignment, Room
from smp.core.module import Module, Permission
from smp.core.orgs import iter_orgs, module_on, unit_of
from smp.core.policy import effective_policies
from smp.core.roles import TEACHER, UNIT_MANAGER
from smp.modules.dns import DnsListPolicy
from smp.modules.dns.allowed import CAPABILITY as ALLOW_ONLY_CAPABILITY
from smp.modules.dns.allowed import allowed_and_bookmarks, is_allow_only
from smp.modules.dns.browser import BROWSER_LIST_MAX, BrowserList, browser_blocklist, merge_extra
from smp.modules.dns.domains import is_public_suffix, normalize_domain

log = logging.getLogger(__name__)

KIND = "agentdns"
UNFILTERED = "agentdns.unfiltered"
SETTINGS_MANAGE = "agentdns.settings.manage"
DOH_PATH = "/api/v1/agentdns/agent/query"
# What a unit's own sinkhole (`dns-sinkhole-<slug>`, unit_sinkhole) answers for a blocked name: the unit
# generator sets that container's SINKHOLE_IP to this. Hosted units have no school-network route and so no
# block page; 0.0.0.0 fails at once in browsers, and is the address the agent rewrites to anyway.
UNIT_BLOCK_IP = "0.0.0.0"
BLOCK_TTL = 10  # seconds: the TTL the sinkhole gives blocked names (schoolfilter.go, blockTTL); the agent caches them as long
DEFAULT_DNS_PORT = 53
BROWSER_LIST_TTL = 300  # seconds: safety net for a list change that sent no event; events clear it at once

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$")


def _invalid(setting: str, reason: str) -> PydanticCustomError:
    # PydanticCustomError, not ValueError: the settings endpoint puts pydantic's error list in
    # a JSON response, and a ValueError inside it can't be serialised (a 500).
    return PydanticCustomError("agentdns_setting", "{reason}", {"reason": reason, "setting": setting})


def parse_ipv4(value: str, *, allow_unspecified: bool = False) -> str:
    """An IPv4 literal as a normalised string, or ValueError saying what is wrong."""
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        raise ValueError("expected an IPv4 address such as 192.168.1.10 (not a host name or a port)") from None
    if addr.is_multicast or addr == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError("not a usable address")
    if addr.is_unspecified and not allow_unspecified:
        raise ValueError("not a usable address")
    return str(addr)


def parse_dns_server(value: str) -> tuple[str, int]:
    """A DNS server literal as (ip, port): `a.b.c.d[:port]`, `[v6][:port]` or a bare `v6` (port default 53).
    ValueError saying what is wrong. Never a name: the filter could answer the lookup of it."""
    v = value.strip()
    host, port = v, None
    if v.startswith("["):
        host, sep, rest = v[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError("expected an address such as 192.168.1.10, 192.168.1.10:53 or [2001:db8::1]:53")
        port = rest[1:] if rest else None
    elif v.count(":") == 1:  # more than one colon is a bare IPv6 address
        host, _, port = v.partition(":")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("expected an IPv4 or IPv6 address such as 192.168.1.10 or [2001:db8::1]:53 (not a host name)") from None
    if v.startswith("[") and ip.version != 6:
        raise ValueError("brackets are for IPv6 addresses only")
    if "%" in host:
        raise ValueError("an IPv6 address with a zone (%name) is not supported")
    if ip.is_multicast or ip.is_unspecified or ip == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError("not a usable address")
    if port is None:
        return str(ip), DEFAULT_DNS_PORT
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("the port must be 1-65535")
    return str(ip), int(port)


def parse_dns_target(value: str) -> tuple[str, int]:
    """parse_dns_server, or else a host name with an optional port (`resolver.school.local[:53]`, default 53),
    which the server resolves itself when it forwards (proxy.py `_address`). ValueError saying what is wrong."""
    try:
        return parse_dns_server(value)
    except ValueError as ip_error:
        v = value.strip().lower()
        host, sep, port = v.rpartition(":") if v.count(":") == 1 else (v, "", "")
        if not (_HOSTNAME_RE.match(host) and not re.fullmatch(r"[0-9.]+", host)):  # an address-looking name is a bad address
            raise ValueError("expected an IP address or a host name, with an optional port, e.g. 192.168.1.10, "
                             "resolver.school.local:53 or [2001:db8::1]:53") from ip_error
        if sep and (not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535):
            raise ValueError("the port must be 1-65535") from None
        return host, int(port) if sep else DEFAULT_DNS_PORT


def _dns_server(setting: str, v: str, *, loopback: bool = True, names: bool = False) -> str:
    """The DNS server setting as `ip:port` / `[v6]:port` (`name:port` with `names`); empty stays empty.
    `loopback=False` refuses 127.0.0.1 and ::1 (the sinkhole would ask itself)."""
    if not v.strip():
        return ""
    try:
        ip, port = (parse_dns_target if names else parse_dns_server)(v)
    except ValueError as e:
        raise _invalid(setting, str(e)) from None
    if not loopback and ipaddress.ip_address(ip).is_loopback:  # (only IP-only settings: names=False)
        raise _invalid(setting, "not a usable address: the sinkhole would ask itself")
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def parse_host_port(value: str) -> tuple[str, int]:
    """"host:port" (a host name or IPv4 address, a port 1-65535) as a tuple, or ValueError."""
    host, sep, port = value.strip().lower().rpartition(":")
    if not sep or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("expected host:port, e.g. dns-sinkhole:1053")
    if re.fullmatch(r"[0-9.]+", host):  # looks like an address: it must be a valid one
        return parse_ipv4(host), int(port)
    if not _HOSTNAME_RE.match(host):
        raise ValueError("expected a host name or an IPv4 address before the port")
    return host, int(port)


class AgentDnsSettings(BaseModel):
    lan_address: str = Field(
        "", description="The DNS server's (sinkhole's) address on the school network, an IPv4 address, which computers "
        "in the school ask directly. Empty: the server's SMP_SINKHOLE_IP setting. If both are empty, computers have "
        "no school-network route and use the tunnel or DNS over HTTPS",
    )
    lan_port: int = Field(
        0, ge=0, le=65535, description="Its port on the school network. 0: the server's SMP_DNS_PORT setting (53)",
    )
    block_ip: str = Field(
        "", description="The address blocked names resolve to (where the block page is served), an IPv4 address. "
        "Empty: the school-network address above",
    )
    upstream: str = Field(
        "", description="host:port of the sinkhole's DNS inside the docker network, where DNS over HTTPS queries are "
        "forwarded. Empty: the server's SMP_DNS_UPSTREAM setting (dns-sinkhole:1053)",
    )

    @field_validator("lan_address")
    @classmethod
    def _v_lan_address(cls, v: str) -> str:
        if not v.strip():
            return ""
        try:
            addr = parse_ipv4(v)
        except ValueError as e:
            raise _invalid("lan_address", str(e)) from None
        if ipaddress.IPv4Address(addr).is_loopback or ipaddress.IPv4Address(addr).is_link_local:
            raise _invalid("lan_address", "not a usable address for computers on the school network")
        return addr

    @field_validator("block_ip")
    @classmethod
    def _v_block_ip(cls, v: str) -> str:
        if not v.strip():
            return ""
        try:
            return parse_ipv4(v, allow_unspecified=True)  # 0.0.0.0 is a fine "blocked" answer
        except ValueError as e:
            raise _invalid("block_ip", str(e)) from None

    @field_validator("upstream")
    @classmethod
    def _v_upstream(cls, v: str) -> str:
        if not v.strip():
            return ""
        try:
            host, port = parse_host_port(v)
        except ValueError as e:
            raise _invalid("upstream", str(e)) from None
        return f"{host}:{port}"

    unfiltered_upstream: str = Field(
        "", description="DNS server (IPv4 or IPv6 address, [ipv6]:port, or a host name; default port 53) that queries of "
        "computers with a staff member logged in are forwarded to instead of the sinkhole, when the policy lets staff skip "
        "the filter. A host name is resolved by this server itself (not through the sinkhole). The intended value is the "
        "host's own resolver. Empty: the feature is off and everybody is filtered",
    )

    @field_validator("unfiltered_upstream")
    @classmethod
    def _v_unfiltered_upstream(cls, v: str) -> str:
        return _dns_server("unfiltered_upstream", v, names=True)

    dns_primary: str = Field(
        "", description="Internet DNS server (IPv4 or IPv6 address, [ipv6]:port, default port 53) the sinkhole forwards "
        "every allowed lookup to, e.g. the school's own domain controller. Empty: 1.1.1.1",
    )
    dns_secondary: str = Field(
        "", description="Used when the primary does not answer. Needs a primary. Empty: none",
    )

    @field_validator("dns_primary", "dns_secondary")
    @classmethod
    def _v_internet_dns(cls, v: str, info) -> str:
        return _dns_server(info.field_name, v, loopback=False)

    @model_validator(mode="after")
    def _v_secondary_needs_primary(self) -> AgentDnsSettings:
        if self.dns_secondary and not self.dns_primary:
            raise _invalid("dns_secondary", "set the primary DNS server first")
        return self

    def internet_dns(self) -> list[str]:
        """What the sinkhole forwards to, in order (`ip:port`); empty = its built-in default."""
        return [x for x in (self.dns_primary, self.dns_secondary) if x]


class AgentDnsPolicy(BaseModel):
    """Per org / building / room / device. `enabled: false` switches the resolver off where a
    broader assignment of the same or a lower priority switched it on."""

    enabled: bool = Field(True, description="The agent resolves this computer's DNS through the school's sinkhole")
    failure_mode: Literal["fail_open", "fail_closed"] = Field(
        "fail_open",
        description="When no route to the sinkhole works: fail_open gives the computer its own, unfiltered DNS servers "
        "back while no route replies, so the internet still works; fail_closed never does (no internet until a route "
        "works), for exams. Neither keeps a second DNS server behind the agent's resolver",
    )
    stop_port_holders: bool = Field(
        True,
        description="When the agent can't take its DNS port because a signed-in user's program holds it (a way to keep "
        "the filter off), stop that program. Never while a staff member is signed in (their lookups aren't filtered "
        "anyway). Off: the program is only named in the computer's DNS status, and the agent keeps trying. Services "
        "are never stopped",
    )
    # `staff_unfiltered` used to be here; it is the dns module's unit-wide setting now (D-L4, migration 0028).
    # Old policy data that still has it is ignored.


def unit_sinkhole(slug: str) -> str | None:
    """host:port of the unit's own sinkhole container (`dns-sinkhole-<slug>`, same DNS port as the
    environment's), or None while the unit has none: it has one exactly when its token file exists
    (modules/dns/api.py `_unit_token`, which the DNS sync uses to decide the same)."""
    from smp.modules.dns.api import _unit_token  # ruff: ignore[import-outside-top-level]

    if _unit_token(slug) is None:
        return None
    try:
        port = parse_host_port(get_settings().dns_upstream)[1]
    except ValueError:
        port = 1053
    return f"dns-sinkhole-{slug}:{port}"


async def load_settings(db: AsyncSession, org_id) -> AgentDnsSettings:
    """The unit's settings as they take effect: a unit with a sinkhole of its own (unit_sinkhole) and no
    `upstream` of its own gets that one in `upstream`, so every reader (DoH forwarding) follows it. With several
    units an `upstream` other than the unit's own sinkhole (saved before check_settings refused it) is ignored."""
    row = await db.get(ModuleSetting, (org_id, KIND))
    settings = AgentDnsSettings.model_validate(row.data if row else {})
    org = await db.get(Organization, org_id)
    if org is None:
        return settings
    if settings.upstream and _several_units(await db.scalar(select(func.count()).select_from(Organization))) \
            and not _own_upstream(org.slug, settings.upstream):
        log.warning("agentdns: unit %s: upstream %s is not the unit's own sinkhole; ignored", org.slug, settings.upstream)
        settings.upstream = ""
    if not settings.upstream:
        settings.upstream = unit_sinkhole(org.slug) or ""
    return settings


def _several_units(count: int | None) -> bool:
    return (count or 0) > 1


def _own_upstream(slug: str, upstream: str) -> bool:
    """Is `upstream` (host:port) the unit's own sinkhole container (`dns-sinkhole-<slug>`, any port)?"""
    try:
        host, _ = parse_host_port(upstream)
    except ValueError:
        return False
    return host == f"dns-sinkhole-{slug}"


DOCKER_SUBNET = "172.31.255.0/24"  # SMP_DOCKER_SUBNET's default (docker-compose.yml)
UNIT_NETWORK_BASE = "172.30.0.0/16"  # SMP_UNIT_NETWORK_BASE's default (cli.py, tools/units.sh)


def _internal_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """SMP's own docker networks: the main one and the range the units' networks are taken from."""
    nets = []
    for name, default in (("SMP_DOCKER_SUBNET", DOCKER_SUBNET), ("SMP_UNIT_NETWORK_BASE", UNIT_NETWORK_BASE)):
        try:
            nets.append(ipaddress.ip_network(os.environ.get(name, "").strip() or default, strict=False))
        except ValueError:
            nets.append(ipaddress.ip_network(default))
    return nets


async def check_settings(db: AsyncSession, org_id, body: dict[str, Any]) -> None:
    """The guard for saving the settings (`body`: the stored settings with what was sent on top) when the server has
    several units: one unit's DNS traffic must not be pointed at another unit's services. `upstream` may only be the
    unit's own sinkhole; `unfiltered_upstream` must be an address (a name could be another unit's container), and not
    one in SMP's docker networks or another unit's domain controller. A malformed value is left to the settings
    model. One unit: no limits (whoever manages its settings runs the whole server's units anyway)."""
    orgs = await iter_orgs(db)
    if len(orgs) < 2:
        return
    own = next((o for o in orgs if o.id == org_id), None)
    if own is None:
        return
    upstream = body.get("upstream")
    if isinstance(upstream, str) and upstream.strip():
        try:
            parse_host_port(upstream)
        except ValueError:
            pass  # the model says what is wrong
        else:
            if not _own_upstream(own.slug, upstream):
                raise AppError(422, "agentdns.upstream_not_own",
                               f"With several units, the DNS over HTTPS upstream can only be this unit's own sinkhole "
                               f"(dns-sinkhole-{own.slug}); leave it empty for that.", setting="upstream")
    unfiltered = body.get("unfiltered_upstream")
    if isinstance(unfiltered, str) and unfiltered.strip():
        try:
            host, _ = parse_dns_target(unfiltered)
        except ValueError:
            return  # the model says what is wrong
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        other_dcs = {o.dc_ip for o in orgs if o.id != org_id and o.dc_ip}
        if ip is None or ip.is_loopback or ip.is_link_local or ip.is_unspecified \
                or any(ip in net for net in _internal_networks()) or str(ip) in other_dcs:
            raise AppError(422, "agentdns.unfiltered_upstream_internal",
                           "With several units, the unfiltered DNS server must be the address of a resolver outside "
                           "SMP (not a name, and not an address of SMP's own containers).",
                           setting="unfiltered_upstream")


async def effective_policy(db: AsyncSession, device: Device) -> AgentDnsPolicy | None:
    """The agentdns policy that applies to this device, or None (no assignment, or invalid data = off)."""
    effective = await effective_policies(db, device.org_id, device=device, kinds={KIND})
    if (ep := effective.get(KIND)) is None:
        return None
    try:
        return AgentDnsPolicy.model_validate(ep.policy.data)
    except ValidationError:
        log.warning("agentdns: policy %s has invalid data; treated as off", ep.policy.id)
        return None


async def agentdns_enabled(db: AsyncSession, device: Device) -> AgentDnsPolicy | None:
    """The policy if the resolver is on for this device, else None."""
    policy = await effective_policy(db, device)
    return policy if policy is not None and policy.enabled else None


@dataclass(frozen=True)
class DnsFilter:
    """What the winning `dns` policy of a device asks for: extra blocked names, or (allow_only mode) the only names
    that resolve. `blocked` is empty in allow_only mode."""

    blocked: frozenset[str] = frozenset()
    allowed: frozenset[str] | None = None  # None: not in allow_only mode
    bookmarks: tuple[str, ...] = ()  # allow_only: the sites for the browsers' bookmarks bar (not the essentials)


async def extra_filter(db: AsyncSession, device: Device) -> DnsFilter:
    """The extra filter of this device's winning `dns` policy (building / room / device list; a more specific one
    replaces the broader, no merging). Empty: none, or the dns module is off for the unit. Invalid data in block mode
    keeps its valid domains (fail open for the rest, as the sinkhole is when its list is unreadable). Invalid data in
    allow_only mode fails closed: the essentials only."""
    effective = await effective_policies(db, device.org_id, device=device, kinds={"dns"})
    if (ep := effective.get("dns")) is None:
        return DnsFilter()
    try:
        policy = DnsListPolicy.model_validate(ep.policy.data)
    except ValidationError:
        if is_allow_only(ep.policy.data):
            log.warning("agentdns: dns policy %s has invalid data; allowing the essentials only", ep.policy.id)
            return DnsFilter(allowed=(await allowed_and_bookmarks(db, device, None))[0])
        # Saved before a rule refused some of its names (e.g. an all-digit last label): the rest still apply.
        raw = (ep.policy.data or {}).get("blocked")
        kept = frozenset(d for x in raw if isinstance(x, str) and (d := normalize_domain(x)) and not is_public_suffix(d)) \
            if isinstance(raw, list) else frozenset()
        log.warning("agentdns: dns policy %s has invalid data; %d valid domain(s) of it used", ep.policy.id, len(kept))
        return DnsFilter(blocked=kept)
    if policy.mode == "allow_only":
        allowed, bookmarks = await allowed_and_bookmarks(db, device, policy.allowed)
        return DnsFilter(allowed=allowed, bookmarks=bookmarks)
    return DnsFilter(blocked=frozenset(policy.blocked))


def lan_route(settings: AgentDnsSettings) -> tuple[str, int] | None:
    """The sinkhole's address on the school network: the setting, else the environment, else none."""
    env = get_settings()
    host = settings.lan_address
    if not host:
        try:
            host = parse_ipv4(env.sinkhole_ip) if env.sinkhole_ip.strip() else ""
        except ValueError:
            log.warning("agentdns: SMP_SINKHOLE_IP %r is not a usable IPv4 address; ignored", env.sinkhole_ip)
            host = ""
    if not host:
        return None
    return host, settings.lan_port or env.dns_port or DEFAULT_DNS_PORT


def upstream_of(settings: AgentDnsSettings) -> tuple[str, int]:
    """Where the DoH endpoint forwards queries: the setting (load_settings: the unit's own sinkhole when
    it has one), else the environment."""
    return parse_host_port(settings.upstream or get_settings().dns_upstream)


async def _tunnel_gateway(db: AsyncSession, device: Device) -> str | None:
    """The gateway's address in the tunnel network if the tunnel is on for this device. The tunnel
    module's own helpers decide; a build or an install without the module simply has no such route."""
    enabled = get_settings().enabled_module_names()
    if enabled is not None and "tunnel" not in enabled:
        return None
    try:
        from smp.modules.tunnel import allocator, effective_subnet, tunnel_enabled
    except ImportError:
        return None
    if not await tunnel_enabled(db, device):
        return None
    if (net := await effective_subnet(db, device.org_id)) is None:  # several units, none of its own for this one
        return None
    return str(allocator.gateway_address(net))


async def unfiltered_target(db: AsyncSession, registry, device: Device, settings: AgentDnsSettings) -> tuple[str, int] | None:
    """Where this PC's queries go unfiltered, or None (filtered). Every condition must hold: the dns module's
    switch `staff_unfiltered` (D-L4), the setting `unfiltered_upstream`, a staff session (the directory module sets device.staff_session from the user's SID and keeps
    device -> SID in memory) and the permission of that user. An unknown user, a restart before the next
    heartbeat, or a missing directory module all mean None. Independent of Monitoring (the classroom module)."""
    if not (settings.unfiltered_upstream and device.staff_session) or registry is None:
        return None
    switch = await db.get(ModuleSetting, (device.org_id, "dns"))
    if not (switch and (switch.data or {}).get("staff_unfiltered") is True):  # fails closed: off unless set
        return None
    if (directory := registry.get("directory")) is None:
        return None
    # A local administrator counted as staff by the directory setting local_admins_are_staff has no SMP user behind
    # them: the staff flag is the whole decision.
    if device.id not in directory.staff.local_admins:
        if (session := directory.staff.domain_sessions.get(device.id)) is None:
            return None
        from smp.core.context import principal_for_user  # ruff: ignore[import-outside-top-level]
        from smp.modules.directory import lookup  # ruff: ignore[import-outside-top-level]

        user = await lookup.user_by_sid(db, device.org_id, session[1])
        if user is None or user.disabled or not (await principal_for_user(db, user, registry)).can(UNFILTERED):
            return None
    try:
        return parse_dns_target(settings.unfiltered_upstream)
    except ValueError:
        return None


class BrowserListCache:
    """The browser block list per school. Computing it reads up to ~1000 rows, and every agent's config
    asks for it (all of them again after each change), so it is kept until a change of the DNS lists
    (an event, see AgentDnsModule.subscribe) or BROWSER_LIST_TTL."""

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._generation: dict[uuid.UUID, int] = {}
        self._cached: dict[uuid.UUID, tuple[int, float, BrowserList]] = {}
        self._locks: dict[uuid.UUID, asyncio.Lock] = {}
        self._boot = uuid.uuid4().hex[:8]  # a restart starts new versions, so no old one can come back
        self._epoch = 0

    def version(self, org_id: uuid.UUID) -> str:
        """Changes whenever the school's lists change (every invalidate); the agents drop their DNS cache on it.
        shortcut: memory only, so a restart changes it once for everybody (each agent drops its cache once)."""
        return f"{self._boot}.{self._epoch}.{self._generation.get(org_id, 0)}"

    def invalidate(self, org_id: uuid.UUID | None = None) -> None:
        if org_id is None:
            self._epoch += 1
            self._generation.clear()
            self._cached.clear()
            return
        self._generation[org_id] = self._generation.get(org_id, 0) + 1
        self._cached.pop(org_id, None)

    def _fresh(self, org_id: uuid.UUID) -> BrowserList | None:
        hit = self._cached.get(org_id)
        if hit is not None and hit[0] == self._generation.get(org_id, 0) and hit[1] > self._clock():
            return hit[2]
        return None

    async def get(self, org_id: uuid.UUID) -> BrowserList:
        if (hit := self._fresh(org_id)) is not None:
            return hit
        async with self._locks.setdefault(org_id, asyncio.Lock()):  # one computation per school at a time
            if (hit := self._fresh(org_id)) is not None:
                return hit
            generation = self._generation.get(org_id, 0)
            async with database.sessionmaker()() as s:
                result = await browser_blocklist(s, org_id, BROWSER_LIST_MAX)
            if result.truncated:
                log.warning("agentdns: school %s: the DNS block list is too long for the browsers' policies "
                            "(max %d); sending the hand-added entries only", org_id, BROWSER_LIST_MAX)
            self._cached[org_id] = (generation, self._clock() + BROWSER_LIST_TTL, result)
            return result


class AgentDnsModule(Module):
    name = KIND
    feature = "dns"
    requires = ("dns",)
    title = "Agent DNS"
    description = "Site blocking that follows the computer: the agent's DNS resolver, its routes to the sinkhole"
    # The status list follows who may see devices (core.devices.read, scoped like the devices list); the
    # settings are for admins (core.settings.read / write) and unit managers (SETTINGS_MANAGE) of their own unit.
    # UNFILTERED is a property of the user logged in at a PC, not a power to use (like
    # directory.staff_session): see unfiltered_target.
    permissions = (
        Permission(UNFILTERED, "Skip the school's DNS filtering while logged in at a shared computer", (TEACHER,),
                   org_wide=True),
        Permission(SETTINGS_MANAGE, "Change the Agent DNS settings of the unit (DNS servers, sinkhole address)", (UNIT_MANAGER,)),
    )
    settings_permission = SETTINGS_MANAGE
    settings_model = AgentDnsSettings
    policy_model = AgentDnsPolicy

    async def validate_settings(self, db: AsyncSession, org_id: uuid.UUID, body: dict[str, Any]) -> None:
        await check_settings(db, org_id, body)

    def __init__(self) -> None:
        from smp.modules.agentdns.proxy import DohProxy

        self.proxy = DohProxy(self)
        self.browser_lists = BrowserListCache()
        # device id -> what its agent last reported (api.py POST /agent/state), newest last. Memory only: the
        # agent re-sends every 10 minutes, and GET /status says "awaiting_report" until one could have come after a
        # restart (a table for it would be written 10-minutely by every PC for a value that is stale within minutes).
        # shortcut: not cleared when a device is deleted, only bounded
        # (api.MAX_REPORTS, the biggest unit's oldest dropped); give it a core.device.deleted handler if that ever matters.
        self.reports: dict[uuid.UUID, Any] = {}
        self.started = time.monotonic()  # for DeviceDns.awaiting_report
        # Devices resolving unfiltered now -> their org, for the audit entry when that changes (_note_unfiltered).
        # shortcut: lost on restart, so a PC already unfiltered is audited as switching on once more, and a role change
        # wakes nobody for it until its agent heartbeats again (seconds: the long poll breaks and the agent retries
        # after 1 s, doubling up to 30 s). Staff are not filtered meanwhile: that reads device.staff_session (a column).
        self._unfiltered: dict[uuid.UUID, uuid.UUID] = {}
        self._purger: asyncio.Task[None] | None = None  # startup: purge_unfiltered_history once a day

    def router(self) -> APIRouter:
        from smp.modules.agentdns.api import router

        return router

    def subscribe(self, bus) -> None:
        # Whatever can change a PC's right to resolve (the proxy remembers it for a minute).
        # The same events wake the agents' config (AgentModule.WAKE_ON).
        # agent.config.changed: a staff session started or ended (published after the commit).
        for subject in ("core.policy.changed", "core.settings.changed", "core.device.*", "core.room.*", "core.building.*",
                        "agent.config.changed", "core.modules.changed"):
            bus.subscribe(subject, self.proxy.on_event)

        async def user_changed(event: Event) -> None:
            # A role change can take the permission from a logged-in teacher without ending the staff session
            # (the directory module wakes the agents only when that flag changes): forget the cached devices and wake the
            # agents, so that a PC that was unfiltered gets its filtered config.
            await self.proxy.on_event(event)
            if event.org_id in self._unfiltered.values():  # nobody in this school to take it from: wake nobody
                await bus.publish(Event(subject="agent.config.changed", org_id=event.org_id, payload={"reason": "user changed"}))

        for subject in ("core.user.updated", "core.user.deleted"):
            bus.subscribe(subject, user_changed)

        async def lists_changed(event: Event) -> None:
            # The block list the browsers get changed: forget the computed one, then wake the agents
            # (in this order, so that they ask again after it is gone).
            self.browser_lists.invalidate(event.org_id)
            await bus.publish(Event(subject="agent.config.changed", org_id=event.org_id,
                                    payload={"reason": "DNS lists changed"}))

        for subject in ("dns.blocklist.updated", "dns.allowlist.updated"):
            bus.subscribe(subject, lists_changed)

        bus.subscribe("core.modules.changed", self._modules_changed)

    async def _modules_changed(self, event: Event) -> None:
        """DNS switched off for a unit: forget what this module keeps in memory for it (the PCs' resolvers are
        switched off by their next config, and nothing reads these any more). The proxy's cache is cleared in on_event."""
        if (event.payload or {}).get("feature") != self.feature or event.org_id is None:
            return
        async with database.sessionmaker()() as s:
            org = await s.get(Organization, event.org_id)
            if org is None or self.registry is None or module_on(self.registry, org, self.name):
                return
            off = [d for d, o in self._unfiltered.items() if o == event.org_id]
            # The unfiltered periods end here: close them in the audit log like a logoff would.
            for device in (await s.execute(select(Device).where(Device.id.in_(off)))).scalars() if off else ():
                await self._note_unfiltered(s, device, False)
        for device_id in off:
            self._unfiltered.pop(device_id, None)  # also those whose device row is gone
        for device_id in [d for d, r in self.reports.items() if r.org_id == event.org_id]:
            del self.reports[device_id]
        self.browser_lists.invalidate(event.org_id)

    async def startup(self) -> None:
        """Timed Agent DNS assignments made before check_assignment refused them stay: say once where they would break
        domain logons. Starts the daily purge of old unfiltered periods (purge_unfiltered_history)."""
        self._purger = asyncio.create_task(self._purge_loop(), name="agentdns-unfiltered-purge")
        try:
            async with database.sessionmaker()() as s:
                for org in await iter_orgs(s):
                    if await self._refuses(s, org.id, "domainjoin") and await self._refuses(s, org.id, KIND):
                        log.warning("agentdns: unit %s joins computers to the domain, but an Agent DNS assignment has a "
                                    "schedule or an end date: outside it domain users can't log on (assign Agent DNS "
                                    "without a schedule)", org.slug)
        except Exception:  # noqa: BLE001 - only a hint; never stops the start
            log.debug("agentdns: checking the timed assignments failed", exc_info=True)

    PURGE_INTERVAL = 24 * 3600.0

    async def _purge_loop(self) -> None:
        while True:
            try:
                await purge_unfiltered_history()
            except Exception:  # noqa: BLE001 - try again tomorrow
                log.exception("agentdns: purging old unfiltered periods failed")
            await asyncio.sleep(self.PURGE_INTERVAL)

    async def shutdown(self) -> None:
        task, self._purger = self._purger, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _refuses(self, db: AsyncSession, org_id: uuid.UUID, kind: str) -> bool:
        """Would check_assignment refuse a (timed, for Agent DNS) assignment of this kind now?"""
        try:
            await self.check_assignment(db, org_id, kind, schedule_id=uuid.UUID(int=0), ends_at=None)
        except AppError:
            return True
        return False

    async def check_assignment(self, db: AsyncSession, org_id: uuid.UUID, kind: str, *,
                               schedule_id: uuid.UUID | None, ends_at: datetime | None) -> None:
        """No Agent DNS assignment with a schedule or an end date while computers join the domain (either way round).
        A joined PC needs the agent's resolver for the AD zone (ad_rule): whenever such an assignment stops applying,
        the agent hands Windows back to the network's DNS server, which has no AD zone, so domain users can't log on
        and group policies fail until it applies again."""
        timed = schedule_id is not None or (ends_at is not None and ends_at > datetime.now(UTC))
        if not ((kind == KIND and timed) or kind == "domainjoin"):
            return
        org = await db.get(Organization, org_id)
        if org is None or self.registry is None or not module_on(self.registry, org, "domainjoin"):
            return
        assigned = (select(PolicyAssignment.id).join(Policy, Policy.id == PolicyAssignment.policy_id)
                    .where(PolicyAssignment.org_id == org_id).limit(1))
        if kind == KIND:  # timed: refused while a Domain join policy is assigned
            conflict = await db.scalar(assigned.where(Policy.kind == "domainjoin")) is not None
        else:  # Domain join: refused while an Agent DNS assignment is timed
            conflict = await db.scalar(assigned.where(
                Policy.kind == KIND,
                or_(PolicyAssignment.schedule_id.is_not(None), PolicyAssignment.ends_at > func.now()),
            )) is not None
        if conflict:
            raise AppError(
                422, "agentdns.timed_with_domain_join",
                "Agent DNS assignments can't have a schedule or an end date while computers join the domain: whenever "
                "such an assignment stops applying, the computers lose the domain's names and domain users can't log on. "
                "Assign Agent DNS without a schedule and an end date.",
            )

    async def agent_config(self, db: AsyncSession, device: Device) -> dict[str, Any] | None:
        """The "agentdns" section: absent unless the policy switches the resolver on for this PC.
        The same state gives the same section (the agent module hashes the config)."""
        if device.status != DeviceStatus.ACTIVE or (policy := await agentdns_enabled(db, device)) is None:
            await self._note_unfiltered(db, device, False)
            return None
        settings = await load_settings(db, device.org_id)
        unfiltered = await unfiltered_target(db, self.registry, device, settings) is not None
        await self._note_unfiltered(db, device, unfiltered)
        section: dict[str, Any] = {"enabled": True, "failure_mode": policy.failure_mode}
        # A staff member's PC isn't filtered, so there is nothing to protect by closing their programs.
        if policy.stop_port_holders and not unfiltered:
            section["stop_port_holders"] = True  # additive: old agents ignore it (and stop nothing)
        lan = lan_route(settings)
        # A staff PC resolves through DoH only (the server forwards it, proxy.py), not by the sinkhole's own routes.
        if lan is not None and not unfiltered:
            section["lan"] = {"host": lan[0], "port": lan[1]}
        gateway = await _tunnel_gateway(db, device)
        if not unfiltered and gateway is not None:
            section["tunnel"] = {"host": gateway, "port": DEFAULT_DNS_PORT}
        section["doh"] = {"path": DOH_PATH}
        org = await db.get(Organization, device.org_id)
        own_sinkhole = org is not None and unit_sinkhole(org.slug) is not None
        section["block_ip"] = settings.block_ip or (UNIT_BLOCK_IP if own_sinkhole else lan[0] if lan is not None else "")
        section["block_ttl"] = BLOCK_TTL
        section["lists_version"] = self.browser_lists.version(device.org_id)  # additive: old agents ignore it
        if org is not None and (rule := ad_rule(org, tunnel=gateway is not None)) is not None:
            section["rules"] = [rule]
        # The browsers' block list is the school list too: a staff PC goes without it (D-L3). The agent clears its
        # browser policy when the field is missing, and it comes back with the next config after the logoff.
        browser = await self.browser_lists.get(device.org_id)
        entries, truncated = list(browser.entries), browser.truncated
        flt = await extra_filter(db, device) if not unfiltered else DnsFilter()
        if extra := flt.blocked:
            # The place's own domains come first (the browsers cut at 1000), one entry per host (merge_extra: the agent
            # refuses a list naming a host twice), and the version changes with them so the agent drops its DNS cache
            # when a list of this PC changes.
            entries, cut = merge_extra(extra, entries, BROWSER_LIST_MAX)
            truncated = truncated or cut
            # The place's own names on their own too: the sinkhole doesn't know them, so the agent blocks their aliases
            # (a CNAME to one) itself. Additive: old agents ignore it.
            section["place_blocklist"], _ = merge_extra(extra, [], BROWSER_LIST_MAX)
            section["lists_version"] += "." + hashlib.sha256("\n".join(sorted(extra)).encode()).hexdigest()[:8]
        if flt.allowed is not None and ALLOW_ONLY_CAPABILITY in (device.agent_capabilities or []):
            # Only for agents that can enforce it (an older one would ignore the key and keep the normal list). The
            # school's block list stays as it was; the version changes with the names, so the agent drops its DNS cache.
            names = sorted(flt.allowed)
            section["allow_only"] = {"names": names, "bookmarks": list(flt.bookmarks)}
            digest = hashlib.sha256(("\n".join(names) + "\n--\n" + "\n".join(flt.bookmarks)).encode()).hexdigest()
            section["lists_version"] += ".a" + digest[:8]
        if entries and not unfiltered:
            section["browser_blocklist"] = entries
        if truncated and not unfiltered:
            section["browser_blocklist_truncated"] = True
        if unfiltered:  # keys only these PCs get: everybody else's config is as it was
            section["unfiltered"] = True
            section["session_user"] = device.logged_in_user
        return section

    async def _note_unfiltered(self, db: AsyncSession, device: Device, now: bool) -> None:
        """One audit entry when a PC switches to or from unfiltered; nothing per query."""
        if now == (device.id in self._unfiltered):
            return
        if now:
            self._unfiltered[device.id] = device.org_id
        else:
            self._unfiltered.pop(device.id, None)
        building_id = await db.scalar(select(Room.building_id).where(Room.id == device.room_id)) if device.room_id else None
        # Its own session: this runs while a heartbeat builds the config, and a long poll's second pass never commits.
        async with database.sessionmaker()() as s:
            s.add(AuditLog(
                org_id=device.org_id, actor_type="system", actor_name=KIND,
                action="agentdns.unfiltered.start" if now else "agentdns.unfiltered.stop",
                target_type="device", target_id=str(device.id), building_ids=[building_id] if building_id else None,
                details={"hostname": device.hostname, "user": device.logged_in_user},
            ))
            await s.commit()


async def purge_unfiltered_history(now: datetime | None = None) -> int:
    """Delete the unfiltered start/stop entries (a history of when staff were logged in on which PC) older than the
    unit's "Audit log retention (days)" core setting (365 days unless set). Returns the number of entries deleted."""
    now = now or datetime.now(UTC)
    deleted = 0
    async with database.sessionmaker()() as s:
        for org_id in [org.id for org in await iter_orgs(s)]:  # ids first: the commit below expires the rows
            core = await s.scalar(select(ModuleSetting.data).where(ModuleSetting.org_id == org_id,
                                                                   ModuleSetting.module == "core"))
            days = (core or {}).get("audit_retention_days")
            if not isinstance(days, int) or isinstance(days, bool) or days < 30:
                days = 365
            await s.execute(text("SET LOCAL smp.audit_purge = 'on'"))  # the audit log's own retention escape hatch
            result = await s.execute(delete(AuditLog).where(
                AuditLog.org_id == org_id, AuditLog.action.in_((f"{UNFILTERED}.start", f"{UNFILTERED}.stop")),
                AuditLog.at < now - timedelta(days=days)))
            deleted += result.rowcount or 0  # type: ignore[attr-defined]
            await s.commit()
    if deleted:
        log.info("agentdns: deleted %d unfiltered period entries older than the audit retention", deleted)
    return deleted


AD_MAX_SERVERS = 4  # the agent's MAX_RULE_SERVERS: a rule with more fails its config check


def ad_rule(org: Organization, tunnel: bool = False) -> dict[str, Any] | None:
    """Names under the unit's AD domain go to its domain controllers (Phase 6), never to the sinkhole.
    Off unless the domain and at least one DC address are valid. Every valid DC is listed, in order: the
    agent tries the next when one does not answer (the replicas are the school LAN's failover, see
    docs/domain-controller.md "Second domain controller"); at most AD_MAX_SERVERS. A PC with the tunnel on (`tunnel`)
    gets the first DC only: the tunnel routes no other, and off the school LAN it must not ask a replica's LAN address
    on whatever network it is on."""
    unit = unit_of(org)
    domain = unit.ad_domain.strip().lower().rstrip(".")
    servers: list[str] = []
    for raw in unit.dc_ips[:1] if tunnel else unit.dc_ips:
        try:
            ip = parse_ipv4(raw)
        except ValueError:
            continue
        if not ipaddress.IPv4Address(ip).is_loopback and ip not in servers:
            servers.append(ip)
    if len(servers) > AD_MAX_SERVERS:
        log.warning("agentdns: unit %s: %d DC addresses, the PCs get the first %d", unit.slug, len(servers), AD_MAX_SERVERS)
        servers = servers[:AD_MAX_SERVERS]
    if "." not in domain or not _HOSTNAME_RE.match(domain) or not servers:
        if domain and unit.dc_ips:  # both set, but not usable (else the feature is simply off)
            log.warning("agentdns: unit %s: the AD domain %r / DC address(es) %r are not usable; no rule for the domain",
                        unit.slug, unit.ad_domain, unit.dc_ips)
        return None
    return {"zone": domain, "servers": servers}
