# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Units (schools): which one a request belongs to, and each one's own facts.

Several units (= `Organization` rows) can share one SMP stack, one host name each
(a.smp.tools, b.smp.tools; docs/hosting.md "Several schools on one stack"). This is the one place that
decides, so no caller reads `default_org` or the install-wide domain settings itself:

  * `resolve_org(db, host)`: the unit of a request's Host header.
      - a unit whose `hostname` equals the host (port stripped, case-insensitive) wins;
      - no match and exactly ONE unit exists: that unit (a single-unit install answers on any
        name: its LAN address, localhost, ...);
      - no match and several units exist: None. Callers answer 404 `core.unknown_unit`
        (`require_org` does), never a silent default. With no unit at all: None too.
  * `iter_orgs(db)` for the background loops that work through every unit.
  * `unit_of(org)`: the unit's host name, domain, DC addresses and the folders it shares with
    its DC. Every column is optional and falls back to today's install-wide settings
    (SMP_PUBLIC_HOSTNAME, SMP_AD_DOMAIN, SMP_DC_IP, SMP_AD_SHARE_DIR, SMP_AD_JOBS_DIR), so a
    single-unit install behaves exactly as before.

No cache: the organizations table has a handful of rows, and a cache would only answer wrongly
right after `smp unit add`.
"""

from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import status
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.config import get_settings
from smp.core.errors import AppError
from smp.core.models import Organization

if TYPE_CHECKING:
    from smp.core.module import ModuleRegistry

# The folders the server shares with the DC (a volume each); modules/directory/ldapconn.py and
# modules/domainjoin/dcqueue.py read the same variables for a single-unit install.
SHARE_DIR_ENV, DEFAULT_SHARE_DIR = "SMP_AD_SHARE_DIR", "/dc-share"
JOBS_DIR_ENV, DEFAULT_JOBS_DIR = "SMP_AD_JOBS_DIR", "/dc-jobs"

# A new unit's slug (smp unit add, smp bootstrap): it becomes the tunnel gateway's unit id (wg/units.sh checks the same
# pattern), part of docker service, volume and network names (cli.py render_units_compose, tools/units.sh) and a folder
# name (secrets/units/<slug>/, the DC's share). A unit made before this rule keeps its slug; the places that use one
# still check what they can take (cli.py _COMPOSE_SLUG_RE, dns/api.py UNIT_SLUG_RE).
UNIT_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
UNIT_SLUG_RULE = "1 to 32 lower-case letters, digits and '-' (not at the start or the end)"

_PATH_UNSAFE = re.compile(r"[^a-z0-9._-]+")


def unknown_unit() -> AppError:
    """No unit answers on this host name (the same everywhere, D-M11)."""
    return AppError(status.HTTP_404_NOT_FOUND, "core.unknown_unit", "no school is served on this host name")


def host_name(host: str | None) -> str:
    """A Host header as a bare lower-case name: no port, no brackets, no trailing dot."""
    h = (host or "").strip().lower()
    if h.startswith("["):  # [::1]:8000
        h = h[1:].split("]", 1)[0]
    elif h.count(":") == 1:  # name:port (a bare IPv6 address has several colons)
        h = h.split(":", 1)[0]
    return h.rstrip(".")


def match_org(orgs: list[Organization], host: str | None) -> Organization | None:
    """`resolve_org`'s rules on an already loaded list of units."""
    name = host_name(host)
    if name:
        for o in orgs:
            if o.hostname and o.hostname.lower() == name:
                return o
    return orgs[0] if len(orgs) == 1 else None


async def iter_orgs(db: AsyncSession) -> list[Organization]:
    """Every unit, oldest first (for the background loops)."""
    return list((await db.execute(select(Organization).order_by(Organization.created_at, Organization.slug))).scalars())


def fill_net_indexes(indexes: list[int | None]) -> list[int]:
    """The units' network numbers (`Organization.unit_net_index`, given oldest first) with each missing one filled in,
    in that order, with the lowest number no unit has. Units whose numbers are all missing get 0, 1, 2... in order,
    the numbering of the releases that kept no number (their position), so an install upgraded from one keeps its
    networks. A gap that a removed unit left is the next new unit's."""
    taken = {i for i in indexes if i is not None}
    out: list[int] = []
    free = 0
    for i in indexes:
        if i is None:
            while free in taken:
                free += 1
            i = free
            taken.add(i)
        out.append(i)
    return out


# Any constant will do: it serialises the commands that number the units (assign_unit_net_indexes).
_NET_INDEX_LOCK = 0x534D_5000_6E65_7400


async def assign_unit_net_indexes(db: AsyncSession) -> list[Organization]:
    """Store a network number for every unit that has none (`fill_net_indexes`'s rule), so it never changes after:
    `smp unit add` and `smp bootstrap` call it for the unit they make, `smp unit compose` before it writes the networks
    (a unit made by another path, or an older release, gets its number there at the latest). The caller commits.
    Returns every unit, oldest first. The lock makes a second command that numbers units wait for this one's commit,
    which then sees the number taken here (otherwise both could pick the same free one)."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _NET_INDEX_LOCK})
    # Read again after the lock (populate_existing): a unit loaded before it may have been numbered meanwhile.
    orgs = list((await db.execute(select(Organization).order_by(Organization.created_at, Organization.slug)
                                  .execution_options(populate_existing=True))).scalars())
    for o, i in zip(orgs, fill_net_indexes([o.unit_net_index for o in orgs]), strict=True):
        if o.unit_net_index is None:
            o.unit_net_index = i
    await db.flush()
    return orgs


async def resolve_org(db: AsyncSession, host: str | None) -> Organization | None:
    """The unit a request for `host` belongs to; None if there is none (see the module docstring)."""
    return match_org(await iter_orgs(db), host)


async def require_org(db: AsyncSession, host: str | None, *, none_exist: Exception) -> Organization:
    """`resolve_org`, or an error: `none_exist` (raised) when no unit is set up at all (each caller has its
    own answer for that), 404 `core.unknown_unit` when there are several and none is this host's."""
    orgs = await iter_orgs(db)
    if (org := match_org(orgs, host)) is not None:
        return org
    raise unknown_unit() if orgs else none_exist


def module_on(registry: ModuleRegistry, org: Organization, name: str) -> bool:
    """Is the module in the registry (SMP_ENABLED_MODULES, the instance ceiling) and not switched off by the
    unit? The one test behind every per-unit gate; usable outside a request (loops, event handlers)."""
    return registry.get(name) is not None and name not in (org.disabled_modules or ())


def feature_enabled(registry: ModuleRegistry, org: Organization, feature: str) -> bool:
    """A feature is on while none of its modules is in the unit's disabled list."""
    return not any(m.name in (org.disabled_modules or ()) for m in registry.feature_modules(feature))


def set_feature(registry: ModuleRegistry, org: Organization, feature: str, enabled: bool) -> None:
    """Switch every module of a feature (the column is reassigned, not mutated, so the change is saved)."""
    names = {m.name for m in registry.feature_modules(feature)}
    current = set(org.disabled_modules or ())
    org.disabled_modules = sorted(current - names if enabled else current | names)


def missing_requirements(registry: ModuleRegistry, org: Organization, feature: str) -> list[str]:
    """Modules the feature needs that are absent or switched off (those of the feature itself come on with it)."""
    own = {m.name for m in registry.feature_modules(feature)}
    return sorted({r for m in registry.feature_modules(feature) for r in m.requires if r not in own and not module_on(registry, org, r)})


async def required_by(registry: ModuleRegistry, db: AsyncSession, org: Organization, feature: str) -> list[str]:
    """Other features that are on and usable and need a module of this one (so it can't be switched off).
    A feature that is on but unavailable (no domain controller...) doesn't count: it isn't running."""
    mine = {m.name for m in registry.feature_modules(feature)}
    out = []
    for other in dict.fromkeys(m.feature for m in registry if m.feature and m.feature != feature):
        mods = registry.feature_modules(other)
        if not feature_enabled(registry, org, other) or not any(r in mine for m in mods for r in m.requires):
            continue
        if missing_requirements(registry, org, other):
            continue
        if any([await m.feature_available(db, org) for m in mods]):
            continue
        out.append(other)
    return sorted(out)


@dataclass(frozen=True, slots=True)
class Unit:
    """One unit's infrastructure facts (empty string / list: not set)."""

    org_id: uuid.UUID
    slug: str
    hostname: str
    ad_domain: str
    ad_netbios: str
    dc_ips: list[str]
    # The folders shared with this unit's DC. A unit with its own domain (the ad_domain column)
    # has a sibling of each, suffixed by its slug (/dc-share-<slug>: a mount nested inside the
    # read-only /dc-share can't be created); the install-wide folders are the single unit's.
    share_dir: Path
    jobs_dir: Path


def _folder_name(slug: str) -> str:
    return _PATH_UNSAFE.sub("-", slug.lower()).strip(".-") or "unit"


def unit_of(org: Organization) -> Unit:
    """The unit's facts: its columns, else the install-wide settings (second DC: single-unit only)."""
    settings = get_settings()
    own_domain = bool(org.ad_domain)
    if org.dc_ip:
        dcs = [org.dc_ip]
    else:
        dcs = [ip for ip in (settings.dc_ip.strip(), *(r.strip() for r in settings.dc2_ip.split(","))) if ip]
    share = Path(os.environ.get(SHARE_DIR_ENV) or DEFAULT_SHARE_DIR)
    jobs = Path(os.environ.get(JOBS_DIR_ENV) or DEFAULT_JOBS_DIR)
    if own_domain:
        name = _folder_name(org.slug)
        share, jobs = share.with_name(f"{share.name}-{name}"), jobs.with_name(f"{jobs.name}-{name}")
    return Unit(
        org_id=org.id,
        slug=org.slug,
        hostname=org.hostname or host_name(settings.public_hostname),
        ad_domain=org.ad_domain or settings.ad_domain,
        ad_netbios=org.ad_netbios or "",
        dc_ips=dcs,
        share_dir=share,
        jobs_dir=jobs,
    )
