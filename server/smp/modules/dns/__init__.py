# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""DNS sinkhole control-plane module."""

import asyncio
import logging
from typing import Literal

from pydantic import BaseModel, Field

from smp.core.errors import AppError
from smp.core.module import EventSubject, Module, Permission, UiRoute, Widget
from smp.core.roles import UNIT_MANAGER

log = logging.getLogger(__name__)


class DnsSettings(BaseModel):
    block_page_language: Literal["hu", "en"] = Field(
        "hu",
        description="Language of the page shown for a blocked site (visitors can still switch it there)",
    )
    staff_unfiltered: bool = Field(
        False,
        description="Staff members (permission agentdns.unfiltered) logged in at a computer with agent DNS resolve "
        "unfiltered, through the Agent DNS setting unfiltered_upstream (empty there = off). Unit-wide (D-L4)",
    )


class DnsPolicy(BaseModel):
    """Policy schema exposed to the shared policy framework."""

    blocked_domains: list[str] = []
    blocked_categories: list[str] = []
    include_subdomains: bool = True
    whitelist_mode: bool = False
    force_safe_search: bool = False
    sinkhole_ipv4: str = "127.0.0.1"


class DnsModule(Module):
    name = "dns"
    feature = "dns"
    title = "DNS content filtering"
    description = "Hosts blocklist and allowlist, DNS sinkhole synchronization and import"
    permissions = (
        # DNS lists are school-wide: org_wide, so teachers (and above) keep using them from
        # any scope. The admin wildcard covers admins.
        Permission("dns.blocklist.read", "View the DNS blocklist and allowlist", ("teacher",), org_wide=True),
        Permission("dns.blocklist.write", "Edit the DNS blocklist and allowlist", ("teacher",), org_wide=True),
        Permission("dns.review.manage", "Manage the DNS AI review queue", ("admin", "teacher")),
        Permission("dns.settings.manage", "Change the DNS settings of the unit (block page language)", (UNIT_MANAGER,)),
    )
    settings_permission = "dns.settings.manage"
    ui_routes = (UiRoute("/dns", "Site blocker", "🌐", "dns.blocklist.read", "services"),)
    policy_model = DnsPolicy
    settings_model = DnsSettings
    events = (
        EventSubject("dns.blocklist.updated", "The DNS blocklist changed"),
        EventSubject("dns.allowlist.updated", "The DNS allowlist changed"),
        EventSubject("dns.policy.sync", "A DNS policy is waiting to be synchronized"),
        EventSubject("dns.domain.unclassified", "An unknown domain is waiting to be classified"),
    )

    def __init__(self) -> None:
        from smp.modules.dns.imports import ImportJobs

        self.imports = ImportJobs()  # hosts-file imports in progress (imports.py)

    def router(self):
        from smp.modules.dns.api import router

        return router

    def subscribe(self, bus) -> None:
        async def settings_changed(event) -> None:
            # The block page language and the internet DNS servers (agentdns) travel with the lists: send them again.
            module = (event.payload or {}).get("module")
            if module not in (self.name, "agentdns") or event.org_id is None:
                return
            from smp.modules.dns import api

            # Any other agentdns setting (addresses of the PCs' routes) does not concern the sinkhole: no 15 MB push for it.
            if module == "agentdns" and not await api.upstreams_changed(event.org_id):
                return
            try:
                await api.sync_org(event.org_id)
            except Exception as e:  # noqa: BLE001 - saved anyway; the next sync carries it
                log.warning("DNS settings changed, but the sinkhole couldn't be updated yet: %s", e)

        bus.subscribe("core.settings.changed", settings_changed)

        async def modules_changed(event) -> None:
            # DNS switched off: the sinkhole gets empty lists (sync_payload); on again: the real ones.
            if (event.payload or {}).get("feature") != self.feature or event.org_id is None:
                return
            from smp.modules.dns import api

            try:
                await api.sync_org(event.org_id)
            except Exception as e:  # noqa: BLE001 - the switch is saved; the next sync carries it
                log.warning("DNS switched, but the sinkhole couldn't be updated yet: %s", e)

        bus.subscribe("core.modules.changed", modules_changed)

    # A sinkhole that started with a blocklist.json it couldn't load filters nothing until it gets a sync.
    HEAL_INTERVAL = 60.0

    async def startup(self) -> None:
        from smp.modules.dns import api

        async def loop() -> None:
            while True:
                await asyncio.sleep(self.HEAL_INTERVAL)
                try:
                    await api.heal_sinkholes(self.registry)
                except Exception:  # noqa: BLE001 - keep checking whatever happens
                    log.exception("DNS sinkhole check")

        self._healer = asyncio.get_running_loop().create_task(loop())

    async def shutdown(self) -> None:
        healer = getattr(self, "_healer", None)
        if healer is not None:
            healer.cancel()

    async def toggle_check(self, db, org, enabled: bool) -> dict:
        """Switching DNS on is refused while the unit's sinkhole doesn't answer (PCs set to fail closed would lose DNS).
        Fail closed: any trouble probing counts as no answer. Switching off needs nothing."""
        if not enabled:
            return {}
        from smp.modules.dns import api

        try:
            answers = await api.sinkhole_answers(await api.sinkhole_target(db, org.id))
        except Exception:  # noqa: BLE001
            answers = False
        if not answers:
            raise AppError(409, "dns.sinkhole_unreachable", "the DNS sinkhole of this unit doesn't answer, so DNS filtering can't be switched on")
        return {}

    async def dashboard(self, ctx) -> list[Widget]:
        if not ctx.principal.can("dns.blocklist.read"):
            return []
        from sqlalchemy import func, select

        from smp.modules.dns.models import DnsBlocklistEntry

        count = await ctx.db.scalar(
            select(func.count()).where(DnsBlocklistEntry.org_id == ctx.org_id)
        )
        return [
            Widget(
                id="dns.blocklist",
                title="Blocked domains",
                value=count or 0,
                hint="DNS blocklist entries",
                icon="🌐",
                link="/dns",
                order=60,
            )
        ]


# Import models at package import time so Alembic sees the DNS tables.
from smp.modules.dns import models  # noqa: E402, F401
