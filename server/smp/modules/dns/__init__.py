# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""DNS sinkhole control-plane module."""

import asyncio
import logging
from typing import Literal

from pydantic import BaseModel, Field, field_validator
from pydantic_core import PydanticCustomError

from smp.core.errors import AppError
from smp.core.module import EventSubject, Module, Permission, UiRoute, Widget
from smp.core.roles import UNIT_MANAGER
from smp.modules.dns.domains import is_public_suffix, normalize_domain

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


MAX_EXTRA_BLOCKED = 500  # per policy; the browsers take 1000 entries in all (browser.BROWSER_LIST_MAX), the unit's own list comes after
MAX_ALLOWED = 5000  # the agent's cap on the names of an allow-only config (agent: capabilities/dns/config.rs); the sum with the school's
# allowlist, the essentials and the quick adds is cut to it (allowed.py)


class DnsListPolicy(BaseModel):
    """DNS lists of a building, room or device, in one of two modes. `block` (the default): extra blocked domains on
    top of the unit's block list (which stays as it is). `allow_only`: only `allowed` resolves, plus the school's
    allowlist, the essentials of Windows (essentials.py), the unit's own host name and AD domain, and the sites teachers
    quick-added for the room (allowed.py); `blocked` is ignored. Each domain covers itself and its subdomains, like a
    unit list entry with "include subdomains". Applied on the computers whose agent resolves through the server
    (agentdns: the policy of that kind must be on for them too); allow_only reaches the agent's resolver only if it
    reports the feature dns_allow_only, older agents get the normal filter on the LAN (the DoH relay enforces it for
    everybody). Several assignments do not add up: the winning policy of a computer (core/policy.py) is the whole
    list, so a room's list replaces the building's. Staff sessions resolving unfiltered skip it."""

    mode: Literal["block", "allow_only"] = Field(
        "block",
        description="block: the domains in 'blocked' are blocked. allow_only: only 'allowed', the school's allowlist "
        "and the essentials of Windows resolve (exam mode); 'blocked' is ignored",
    )
    blocked: list[str] = Field(
        default_factory=list,
        max_length=MAX_EXTRA_BLOCKED,
        description="Domains blocked on top of the school's list (each with its subdomains)",
    )
    allowed: list[str] = Field(
        default_factory=list,
        max_length=MAX_ALLOWED,
        description="Domains that resolve in allow_only mode (each with its subdomains), besides the school's allowlist "
        "and the essentials",
    )

    @field_validator("blocked", "allowed")
    @classmethod
    def _v_domains(cls, v: list[str]) -> list[str]:
        out: dict[str, None] = {}  # normalised, without duplicates, in the order given
        for raw in v:
            domain = normalize_domain(raw)
            if domain is None or is_public_suffix(domain):
                raise PydanticCustomError("dns_domain", "'{domain}' is not a usable domain name", {"domain": raw})
            out[domain] = None
        return list(out)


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
        Permission("dns.settings.manage", "Change the DNS settings of the unit (block page language)", (UNIT_MANAGER,)),
        Permission("dns.room_allow", "Allow a site for a room during an allow-only DNS window", ("teacher",), room_scoped=True),
    )
    settings_permission = "dns.settings.manage"
    ui_routes = (UiRoute("/dns", "Site blocker", "🌐", "dns.blocklist.read", "services"),)
    settings_model = DnsSettings
    policy_model = DnsListPolicy
    events = (
        EventSubject("dns.blocklist.updated", "The DNS blocklist changed"),
        EventSubject("dns.allowlist.updated", "The DNS allowlist changed"),
        EventSubject("dns.policy.sync", "A DNS policy is waiting to be synchronized"),
        EventSubject("dns.domain.unclassified", "An unknown domain is waiting to be classified"),
    )

    def __init__(self) -> None:
        from smp.modules.dns.imports import ImportJobs

        self.imports = ImportJobs()  # hosts-file imports in progress (imports.py)
        self._resync: asyncio.Task[None] | None = None

    async def _resync_loop(self) -> None:
        """A failed push (the sinkhole was down), a sinkhole that restarted empty and a server restart all end
        with the sinkhole holding the right lists within a minute, without anybody editing a list."""
        from smp.modules.dns import api

        while True:
            await asyncio.sleep(api.RESYNC_S)
            try:
                await api.resync_all()
            except Exception:
                log.exception("dns: periodic sinkhole resync failed")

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

        async def user_deleted(event) -> None:
            payload = event.payload or {}
            if event.org_id is not None and payload.get("id") and payload.get("username"):
                await self.forget_user_name(event.org_id, payload["username"], payload["id"])

        bus.subscribe("core.user.deleted", user_deleted)

    @staticmethod
    async def forget_user_name(org_id, username: str, user_id: str) -> None:
        """A deleted user's name in "added by" (also "imported by: <name>") becomes a pseudonym (deleted_user_name):
        the entries stay, an import stays one batch, and the person is no longer named."""
        from sqlalchemy import func, update

        from smp.core import db as database
        from smp.core.usernames import deleted_user_name
        from smp.modules.dns.imports import IMPORTED_BY
        from smp.modules.dns.models import DnsAllowlistEntry, DnsBlocklistEntry

        label, name = deleted_user_name(user_id), username.lower()
        try:
            async with database.sessionmaker()() as s:
                for model in (DnsBlocklistEntry, DnsAllowlistEntry):
                    for old, new in ((name, label), (IMPORTED_BY + name, IMPORTED_BY + label)):
                        await s.execute(update(model).where(model.org_id == org_id, func.lower(model.added_by) == old)
                                        .values(added_by=new).execution_options(synchronize_session=False))
                await s.commit()
        except Exception:  # noqa: BLE001 - a handler never raises; the names stay until the next deletion of that name
            log.exception("dns: could not replace a deleted user's name in the lists")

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
        self._resync = asyncio.create_task(self._resync_loop(), name="dns-sinkhole-resync")

    async def shutdown(self) -> None:
        tasks = [t for t in (getattr(self, "_healer", None), self._resync) if t is not None]
        self._resync = None
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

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
