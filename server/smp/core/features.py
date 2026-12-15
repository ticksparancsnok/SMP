# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Per-school feature switches: the checks before a switch (shared by the web route and `smp modules`) and the
watcher that announces switches made from another process (the CLI) on the event bus."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any

from fastapi import status
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db
from smp.core.errors import AppError
from smp.core.events import Event, EventBus
from smp.core.orgs import feature_enabled, missing_requirements, required_by, the_org

if TYPE_CHECKING:
    from smp.core.models import Organization
    from smp.core.module import ModuleRegistry

log = logging.getLogger(__name__)

WATCH_S = 5.0  # how often the watcher reads the school's switches
CHANGED = "core.modules.changed"

# What the watcher saw last: feature -> on. The web route updates it when it announces a switch itself.
_seen: dict[str, bool] = {}


async def check_toggle(registry: ModuleRegistry, session: AsyncSession, org: Organization, feature: str, enabled: bool) -> dict[str, Any]:
    """Every check before the school's feature is switched; raises AppError to refuse. Returns what the modules'
    `toggle_check` hooks report (`details`: the Domain warning counts). Changes nothing."""
    mods = registry.feature_modules(feature)
    if not mods:
        raise AppError(status.HTTP_404_NOT_FOUND, "module.unknown_feature", f"no such feature: {feature}", feature=feature)
    if enabled:
        if missing := missing_requirements(registry, org, feature):
            raise AppError(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "module.requires", f"{feature} needs {', '.join(missing)}",
                feature=feature, requires=missing,
            )
        for m in mods:
            if reason := await m.feature_available(session, org):
                raise AppError(status.HTTP_409_CONFLICT, "module.unavailable", reason, feature=feature)
    elif rb := await required_by(registry, session, org, feature):
        raise AppError(
            status.HTTP_409_CONFLICT, "module.required_by", f"{feature} is needed by {', '.join(rb)}",
            feature=feature, required_by=rb,
        )
    details: dict[str, Any] = {}
    for m in mods:
        details.update(await m.toggle_check(session, org, enabled))
    return details


def note_switch(feature: str, enabled: bool) -> None:
    """The web route announced this switch: the watcher must not announce it again."""
    _seen[feature] = enabled


async def scan(registry: ModuleRegistry, bus: EventBus, *, first: bool = False) -> int:
    """One pass: publish `core.modules.changed` for each feature whose state differs from the last pass
    (none on the `first` pass, which only records). Returns how many it published."""
    features = dict.fromkeys(m.feature for m in registry if m.feature)
    async with db.sessionmaker()() as s:
        org = await the_org(s)
    sent = 0
    if org is not None:
        for f in features:
            now = feature_enabled(registry, org, f)
            if _seen.get(f, now) != now and not first:
                await bus.publish(Event(subject=CHANGED, org_id=org.id, payload={"org_id": str(org.id), "feature": f}))
                sent += 1
            _seen[f] = now
    return sent


async def watch(registry: ModuleRegistry, bus: EventBus) -> None:
    """Forever (until cancelled): the CLI switches a feature in another process and can't use this process's bus."""
    _seen.clear()
    first = True
    while True:
        try:
            await scan(registry, bus, first=first)
            first = False
        except Exception:  # noqa: BLE001 - a missed pass is made up for by the next
            log.exception("modules: watching the school switches failed")
        await asyncio.sleep(WATCH_S)
