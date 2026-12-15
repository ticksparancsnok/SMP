# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The school (the one `Organization` row) and its facts.

SMP is one school per stack. `the_org(db)` / `require_org(db)` return that row (the oldest, if a
leftover second one exists); no caller looks at the Host header or reads `default_org` itself.
`the_school(db)` / `require_school(db)` give the school's host name, domain
and DC addresses, all taken from the install-wide settings (SMP_PUBLIC_HOSTNAME, SMP_AD_DOMAIN,
SMP_DC_IP, SMP_DC2_IP, SMP_AD_SHARE_DIR, SMP_AD_JOBS_DIR).
"""

from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.config import get_settings
from smp.core.models import Organization

if TYPE_CHECKING:
    from smp.core.module import ModuleRegistry

# The folders the server shares with the DC (a volume each); modules/directory/ldapconn.py and
# modules/domainjoin/dcqueue.py read the same variables.
SHARE_DIR_ENV, DEFAULT_SHARE_DIR = "SMP_AD_SHARE_DIR", "/dc-share"
JOBS_DIR_ENV, DEFAULT_JOBS_DIR = "SMP_AD_JOBS_DIR", "/dc-jobs"

# A new school's slug (smp bootstrap; SMP_DEFAULT_ORG). A slug made before this rule is kept.
SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
SLUG_RULE = "1 to 32 lower-case letters, digits and '-' (not at the start or the end)"


def host_name(host: str | None) -> str:
    """A Host header as a bare lower-case name: no port, no brackets, no trailing dot."""
    h = (host or "").strip().lower()
    if h.startswith("["):  # [::1]:8000
        h = h[1:].split("]", 1)[0]
    elif h.count(":") == 1:  # name:port (a bare IPv6 address has several colons)
        h = h.split(":", 1)[0]
    return h.rstrip(".")


async def the_org(db: AsyncSession) -> Organization | None:
    """The school: the oldest organization row; None before the bootstrap."""
    return (await db.execute(select(Organization).order_by(Organization.created_at, Organization.slug).limit(1))).scalar_one_or_none()


async def require_org(db: AsyncSession, *, none_exist: Exception | None = None) -> Organization:
    """`the_org`, or `none_exist` (raised; default 503 "not bootstrapped") when the school isn't set up yet."""
    if (org := await the_org(db)) is None:
        raise none_exist or HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "not bootstrapped")
    return org


def module_on(registry: ModuleRegistry, org: Organization, name: str) -> bool:
    """Is the module in the registry (SMP_ENABLED_MODULES, the instance ceiling) and not switched off by the
    school? The one test behind every per-school gate; usable outside a request (loops, event handlers)."""
    return registry.get(name) is not None and name not in (org.disabled_modules or ())


def feature_enabled(registry: ModuleRegistry, org: Organization, feature: str) -> bool:
    """A feature is on while none of its modules is in the school's disabled list."""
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
class School:
    """The school's infrastructure facts (empty string / list: not set)."""

    org_id: uuid.UUID
    slug: str
    hostname: str
    ad_domain: str
    dc_ips: list[str]
    # The folders shared with the DC.
    share_dir: Path
    jobs_dir: Path


async def the_school(db: AsyncSession) -> School | None:
    """The school's facts (org id and slug from its row, the rest from the settings: DC addresses are SMP_DC_IP,
    then the SMP_DC2_IP replica list); None before the bootstrap."""
    if (org := await the_org(db)) is None:
        return None
    settings = get_settings()
    return School(
        org_id=org.id,
        slug=org.slug,
        hostname=host_name(settings.public_hostname),
        ad_domain=settings.ad_domain,
        dc_ips=[ip for ip in (settings.dc_ip.strip(), *(r.strip() for r in settings.dc2_ip.split(","))) if ip],
        share_dir=Path(os.environ.get(SHARE_DIR_ENV) or DEFAULT_SHARE_DIR),
        jobs_dir=Path(os.environ.get(JOBS_DIR_ENV) or DEFAULT_JOBS_DIR),
    )


async def require_school(db: AsyncSession, *, none_exist: Exception | None = None) -> School:
    """`the_school`, or `none_exist` (raised; default 503 "not bootstrapped") when the school isn't set up yet."""
    if (school := await the_school(db)) is None:
        raise none_exist or HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "not bootstrapped")
    return school
