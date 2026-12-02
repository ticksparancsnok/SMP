# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Offline domain join through the agent (Phase 9): approved PCs join the school's Windows domain
without anyone touching them.

  policy     kind "domainjoin": whether approved PCs join, for an org, building, room or device
             (the usual most-specific-wins resolution; no assignment = off), and the nightly time
             a PC reboots at when someone stays logged on (P9-1, P9-2)
  service    for each approved PC the policy applies to and agentdns applies to (without its resolver the
             PC can't find the domain; until then the state shown is needs_agent_dns): check its name is a NetBIOS name (P9-3),
             ask the domain controller (dcqueue.py: a file queue, the DC runs `net offlinejoin
             provision` with the PC's room OU) for an offline-join blob, keep it encrypted, wake
             the agent. Failures are retried with a growing delay (service.py)
  agent      the "domainjoin" section of its config (while the policy is on, the PC is approved
             and the directory is ready), and two signed endpoints (api.py): fetch the blob, and
             report how the join went. The agent joins in memory and reboots at a safe moment
  people     a status list scoped like the Devices list, and a retry for managers
             (permission domainjoin.manage)

The computer account itself is the directory module's: it adopts the account the DC made and moves
it when the PC changes room. A rename of the PC after joining is ignored (Windows keeps the account).
Repairing a broken trust comes later (P9-4): a broken trust is only detected and shown.
Roadmap: section 9 Phase 9, section 14.2.

Nothing happens unless a domain is configured, the DC is ready and a "domainjoin" policy is assigned.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.config import get_settings
from smp.core.models import Device, DeviceStatus, Organization
from smp.core.module import EventSubject, Module, Permission
from smp.core.orgs import unit_of
from smp.core.policy import effective_policies
from smp.modules.directory import ldapconn

log = logging.getLogger(__name__)

KIND = "domainjoin"
MANAGE = "domainjoin.manage"
NAME_HELP = "rename the PC to 15 characters or less (letters, digits, hyphens)"
_NETBIOS_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$")


def valid_netbios_name(name: str) -> bool:
    """P9-3: 1-15 of letters, digits and hyphens, no hyphen at either end, not only digits."""
    return _NETBIOS_RE.fullmatch(name) is not None and not name.isdigit()


class DomainJoinPolicy(BaseModel):
    """Per org / building / room / device. `enabled: false` switches joining off where a broader
    assignment switched it on (the most specific one wins)."""

    enabled: bool = Field(True, description="Approved computers this policy is assigned to join the school's domain")
    nightly_reboot: str = Field(
        "02:00", pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$",
        description="The time (HH:MM) a joined computer reboots at when someone stays logged on during the day; "
        "then only if every session is locked or idle. A computer nobody is logged on to reboots at once",
    )


async def domainjoin_policy(db: AsyncSession, device: Device) -> DomainJoinPolicy | None:
    """The policy that applies to this device, or None when joining is off for it (no matching assignment included)."""
    effective = await effective_policies(db, device.org_id, device=device, kinds={KIND})
    if (ep := effective.get(KIND)) is None:
        return None
    try:
        policy = DomainJoinPolicy.model_validate(ep.policy.data)
    except ValidationError:
        log.warning("domainjoin: policy %s has invalid data; treated as off", ep.policy.id)
        return None
    return policy if policy.enabled else None


async def agentdns_applies(db: AsyncSession, device: Device) -> bool:
    """Does the agent's DNS resolver run on this PC? Without it Windows asks the LAN sinkhole, which has no AD
    zone, so a domain user could not log on: joining waits for it. Without the agentdns module (not built or
    not enabled here) it never applies."""
    enabled = get_settings().enabled_module_names()
    if enabled is not None and "agentdns" not in enabled:
        return False
    try:
        from smp.modules.agentdns import agentdns_enabled
    except ImportError:
        return False
    return await agentdns_enabled(db, device) is not None


def initial_state(device: Device) -> str:
    """What the join is before the service has looked at the PC (no row yet): decided by its name alone."""
    from smp.modules.domainjoin.models import INVALID_NAME, REQUESTED

    return REQUESTED if valid_netbios_name(device.hostname) else INVALID_NAME


class DomainJoinModule(Module):
    name = "domainjoin"
    title = "Domain join"
    description = "Joins approved computers to the school's Windows domain through their agents"
    # Building-level (neither room_scoped nor org_wide): a manager of one building acts on that
    # building's computers only. Reading the status needs core.devices.read, as the Devices list.
    # The roadmap (14.2) calls it domain.join.manage, but the registry requires a module's
    # permissions to start with the module's name, which the config section and policy kind fix.
    permissions = (
        Permission(MANAGE, "Retry the domain join of computers", ("manager",)),
    )
    policy_model = DomainJoinPolicy
    events = (
        EventSubject("domainjoin.provisioned", "The domain controller made a computer's account and join file (payload: device_id, computer_dn)"),
        EventSubject("domainjoin.state_changed", "A computer reported a new join state (payload: device_id, state, old_state)"),
    )

    def __init__(self) -> None:
        from smp.modules.domainjoin.service import DomainJoinService

        self.service = DomainJoinService()

    def router(self) -> APIRouter:
        from smp.modules.domainjoin.api import router

        return router

    def subscribe(self, bus) -> None:
        self.service.bus = bus
        # Handlers never raise. A room change needs no new join (the directory module moves the account).
        for subject in ("core.device.*", "core.policy.changed"):
            bus.subscribe(subject, self.service.on_event)
        bus.subscribe("core.settings.changed", self.service.on_settings_changed)

    async def startup(self) -> None:
        await self.service.start()

    async def shutdown(self) -> None:
        await self.service.stop()

    async def agent_config(self, db: AsyncSession, device: Device) -> dict[str, Any] | None:
        """The "domainjoin" section: absent unless the policy is on for this PC, it is approved and the
        directory is ready. Pure function of the database (configs are hashed): the same state gives the
        same section. "blob": a provisioned blob waits to be fetched."""
        if device.status != DeviceStatus.ACTIVE or device.agent_public_key is None:
            return None
        org = await db.get(Organization, device.org_id)  # the PC's own unit: its domain, its DC's files
        if org is None or (info := ldapconn.readiness(unit_of(org)).info) is None:
            return None
        if (policy := await domainjoin_policy(db, device)) is None:
            return None
        from smp.modules.domainjoin.models import NEEDS_AGENT_DNS, NOT_JOINED, DomainJoin

        row = (await db.execute(select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one_or_none()
        state = row.state if row is not None else initial_state(device)
        blob = row is not None and row.blob_enc is not None
        if state in NOT_JOINED and not await agentdns_applies(db, device):
            # A deployed agent only logs `state` and joins when `blob` is true, so it simply waits.
            state, blob = NEEDS_AGENT_DNS, False
        return {
            "enabled": True,
            "domain": info.domain,
            "netbios": info.netbios or info.domain.split(".")[0].upper(),
            "state": state,
            "blob": blob,
            "reboot": {"nightly": policy.nightly_reboot},
        }


from smp.modules.domainjoin import models  # noqa: E402, F401  (so Alembic sees the tables)
