# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Offline domain join through the agent: approved PCs join the school's Windows domain
without anyone touching them.

  policy     kind "domainjoin": whether approved PCs join, for an org, building, room or device
             (the usual most-specific-wins resolution; no assignment = off), and the nightly time
             a PC reboots at when someone stays logged on
  service    for each approved PC the policy applies to and agentdns applies to (without its resolver the
             PC can't find the domain; until then the state shown is needs_agent_dns): check its name is a NetBIOS name,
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
A broken trust (the agent reports `trust_broken`) is repaired on a person's order (api.py `/repair`): the PC is told to
leave, then joins again with its account (`DomainJoin.repairing` keeps the leave wanted until it has left; service.py).
See docs/domainjoin.md.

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
from smp.core.errors import AppError
from smp.core.models import Device, DeviceStatus, Organization
from smp.core.module import EventSubject, Module, Permission
from smp.core.orgs import School, the_school
from smp.core.policy import effective_policies
from smp.modules.directory import ldapconn
from smp.modules.domainjoin import dcqueue
from smp.modules.domainjoin import models as m
from smp.modules.domainjoin.models import DomainJoin

log = logging.getLogger(__name__)

KIND = "domainjoin"
MANAGE = "domainjoin.manage"
NAME_HELP = "rename the PC to 15 characters or less (letters, digits, hyphens)"
NAME_TAKEN = ("another computer already has a domain account with this name: rename this PC, or, if the other computer is gone (a replacement or reimaged PC), retire the old device and retry")
# The domain controller refused: an account under this name exists, and nothing shows it is this PC's (service.py).
NAME_TAKEN_DC = ("the domain already has a computer account with this name that was not made for this PC: rename this PC; or, if it "
                 "belonged to a retired device this PC replaces, press Retry join; if no device in SMP has it (made by hand, or "
                 "left over), delete it on the domain controller (samba-tool computer delete <name>) and press Retry join")
_NETBIOS_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$")


def valid_netbios_name(name: str) -> bool:
    """1-15 of letters, digits and hyphens, no hyphen at either end, not only digits."""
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


async def domainjoin_policy(db: AsyncSession, device: Device, *, even_if_off: bool = False) -> DomainJoinPolicy | None:
    """The policy that applies to this device, or None when joining is off for it (no matching assignment included).
    `even_if_off`: look as if the Domain module were switched on for the school."""
    effective = await effective_policies(
        db, device.org_id, device=device, kinds={KIND}, even_if_off=frozenset({KIND}) if even_if_off else frozenset()
    )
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


def ext_netbios(school: School) -> str | None:
    """With joins to an external domain: the NetBIOS name the helper read from the AD (<jobs>/ext-info.json), else None."""
    if not get_settings().external_join or (info := dcqueue.ext_info(school)) is None:
        return None
    return info["netbios"].strip()


def initial_state(device: Device) -> str:
    """What the join is before the service has looked at the PC (no row yet): decided by its name alone."""
    return m.REQUESTED if valid_netbios_name(device.hostname) else m.INVALID_NAME


# --------------------------------------------------------------------------- leaving the domain


def domain_off(org: Organization) -> bool:
    """Did the school switch the Domain feature off? (Read from the column: the module is in the registry whenever this
    code runs, so this is what core.orgs.module_on would answer.)"""
    return KIND in (org.disabled_modules or ())


def hand_joined(row: DomainJoin) -> bool:
    """A PC in the external domain that SMP never joined (no join file was ever delivered: someone joined it by hand, or its
    device row was deleted and enrolled again). Not SMP's to unjoin: SMP never makes it leave, and the row stays `joined`.
    Samba mode and an external DC without joins are unchanged (the first never has such a row, the second has no leave)."""
    return row.state in m.JOINED_TO_OURS and get_settings().external_join and row.delivered_at is None


def leave_wanted_for(org: Organization, device: Device, row: DomainJoin | None = None) -> bool:
    """Must the PC leave: it is being retired, its school has Domain off, or (given its row) its trust is being repaired."""
    return (device.status == DeviceStatus.ACTIVE and device.agent_public_key is not None
            and (device.retiring_at is not None or domain_off(org) or (row is not None and row.repairing)))


async def leave_wanted(db: AsyncSession, device: Device, row: DomainJoin | None = None) -> bool:
    """Must this PC leave the domain: it is approved (a retired or unapproved PC can't be told anything) and it is
    being retired (`retiring_at`), its school has Domain off, or its trust is being repaired (`row.repairing`).
    The one place that decides."""
    if device.status != DeviceStatus.ACTIVE or device.agent_public_key is None:
        return False
    org = await db.get(Organization, device.org_id)
    return org is not None and leave_wanted_for(org, device, row)


def begin_leave(row: DomainJoin) -> bool:
    """Move a row towards "left". True: the PC is (or may be) joined to our domain and must unjoin; False: it is
    done already, because the PC never joined (the blob is dropped) or has left."""
    if row.state in m.LEAVE_IN_PROGRESS:
        return True
    if row.state == m.LEFT:
        return False
    if hand_joined(row):
        return False
    row.last_error, row.attempts, row.next_attempt_at = None, 0, None
    if row.state in m.JOINED_TO_OURS:
        row.state = m.LEAVING
        return True
    # Not joined (requested, provisioning, ready, failed, invalid_name, unsupported_edition, joined_other_domain):
    # nothing to unjoin. A request still with the DC finds the row moved on and drops its result (service.py).
    row.state, row.blob_enc, row.blob_created_at = m.LEFT, None, None
    return False


def cancel_leave(row: DomainJoin) -> None:
    """Leave is no longer wanted. A PC that left joins again through the normal path, reusing its account; one that never
    unjoined is still joined and must NOT be provisioned again (reuse would reset the machine password of an account in
    use). One that unjoined and waits for its restart stays as it is until it reports `left`: a new blob before the
    restart would be an offline join on top of an unjoin that has not happened yet (agent_config keeps telling it to leave)."""
    if row.state == m.LEFT:
        row.state, row.reuse, row.attempts, row.next_attempt_at, row.last_error = m.REQUESTED, True, 0, None, None
    elif row.state in (m.LEAVING, m.LEAVE_FAILED):
        row.state, row.last_error = m.JOINED, None


async def start_leave(db: AsyncSession, device: Device) -> bool:
    """Tell a device to leave the domain (phase 6 calls this on retire). Returns True when the PC must really unjoin
    (the caller then waits for it to report `left`), False when it is done at once (no row, never joined, or left).
    Only changes the session: the caller commits, and wakes the agent (core.device.updated does)."""
    row = (await db.execute(select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one_or_none()
    return row is not None and begin_leave(row)


async def needs_leave(db: AsyncSession, device: Device) -> bool:
    """Is the PC joined to our domain, or on its way out of it (so a retire has to wait for it)?"""
    row = (await db.execute(select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one_or_none()
    return row is not None and row.state in m.NEEDS_LEAVE and not hand_joined(row)


class DomainJoinModule(Module):
    name = "domainjoin"
    feature = "domain"
    requires = ("directory", "agentdns")  # agentdns: only the PC agent's resolver knows the AD zone
    # A PC that is leaving the domain must still be able to report, and the Devices page must still see the leave
    # (Domain off is when PCs leave). /status is read-only and needs core.devices.read; /retry-leave needs core.devices.write.
    always_open = ("/agent/report", "/status", "/retry-leave")
    title = "Domain join"
    description = "Joins approved computers to the school's Windows domain through their agents"
    # Building-level (neither room_scoped nor org_wide): a manager of one building acts on that
    # building's computers only. Reading the status needs core.devices.read, as the Devices list.
    # It is not called domain.join.manage: the registry requires a module's permissions to
    # start with the module's name, which the config section and policy kind fix.
    permissions = (
        Permission(MANAGE, "Retry the domain join and repair the domain trust of computers", ("manager",)),
    )
    policy_model = DomainJoinPolicy
    events = (
        EventSubject("domainjoin.provisioned", "The domain controller made a computer's account and join file (payload: device_id, computer_dn)"),
        EventSubject("domainjoin.state_changed", "A computer reported a new join state (payload: device_id, state, old_state)"),
    )

    def __init__(self) -> None:
        from smp.modules.domainjoin.service import DomainJoinService

        self.service = DomainJoinService()

    async def device_retiring(self, db: AsyncSession, device: Device) -> bool:
        return await start_leave(db, device)

    async def uninstall_blocked(self, db: AsyncSession, device: Device) -> bool:
        """The agent uninstalls once the PC has left the domain (and restarted: `left`), not while it is leaving."""
        if "domain_leave" not in (device.agent_capabilities or []):
            return False  # too old to leave: it stays joined whatever is asked, so nothing to wait for
        row = (await db.execute(select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one_or_none()
        if row is None or row.state not in m.NEEDS_LEAVE or hand_joined(row):
            return False
        org = await db.get(Organization, device.org_id)
        return org is not None and leave_wanted_for(org, device, row)

    def router(self) -> APIRouter:
        from smp.modules.domainjoin.api import router

        return router

    def subscribe(self, bus) -> None:
        self.service.bus = bus
        # Handlers never raise. A room change needs no new join (the directory module moves the account).
        for subject in ("core.device.*", "core.policy.changed"):
            bus.subscribe(subject, self.service.on_event)
        bus.subscribe("core.settings.changed", self.service.on_settings_changed)
        bus.subscribe("core.modules.changed", self.service.on_modules_changed)

    async def startup(self) -> None:
        await self.service.start()

    async def shutdown(self) -> None:
        await self.service.stop()

    async def agent_config(self, db: AsyncSession, device: Device) -> dict[str, Any] | None:
        """The "domainjoin" section: absent unless the policy is on for this PC, it is approved and the
        directory is ready. Pure function of the database (configs are hashed): the same state gives the
        same section. "blob": a provisioned blob waits to be fetched. A PC being retired gets the leave section instead."""
        if device.status != DeviceStatus.ACTIVE or device.agent_public_key is None:
            return None
        org = await db.get(Organization, device.org_id)
        school = await the_school(db)  # its domain, its DC's files
        if org is None or school is None:
            return None
        row = (await db.execute(select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one_or_none()
        if leave_wanted_for(org, device, row) or (row is not None and row.state == m.LEFT_PENDING_REBOOT):
            # (the second: a leave that was cancelled after the PC unjoined: it still has to report `left` first)
            return await self._leave_section(db, device, org, school, row)
        if (info := ldapconn.readiness(school).info) is None:
            return None
        if (policy := await domainjoin_policy(db, device)) is None:
            return None
        state = row.state if row is not None else initial_state(device)
        blob = row is not None and row.blob_enc is not None
        if state in m.NOT_JOINED and not await agentdns_applies(db, device):
            # A deployed agent only logs `state` and joins when `blob` is true, so it simply waits.
            state, blob = m.NEEDS_AGENT_DNS, False
        # A leave that is no longer wanted: show what the row becomes at the next pass (service.py), so the section
        # does not change twice. (A PC that never unjoined is still joined; one that left joins again.)
        state = {m.LEFT: m.REQUESTED, m.LEAVING: m.JOINED, m.LEAVE_FAILED: m.JOINED}.get(state, state)
        return {
            "enabled": True,
            "domain": info.domain,
            "netbios": ext_netbios(school) or info.netbios or info.domain.split(".")[0].upper(),
            "state": state,
            "blob": blob,
            "reboot": {"nightly": policy.nightly_reboot},
        }

    async def agent_config_off(self, db: AsyncSession, device: Device) -> dict[str, Any] | None:
        """The school has Domain off: a PC that is (or may be) joined is told to leave; the rest gets nothing."""
        org = await db.get(Organization, device.org_id)
        school = await the_school(db)
        row = (await db.execute(select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one_or_none()
        if org is None or school is None or not leave_wanted_for(org, device, row):
            return None
        return await self._leave_section(db, device, org, school, row)

    @staticmethod
    async def _leave_section(db: AsyncSession, device: Device, org: Organization, school: School, row: DomainJoin | None) -> dict[str, Any] | None:
        """`leave: true`, no blob. Needs neither a ready DC nor the policy: the unjoin is local-only. The agent only has
        to know which domain it is to leave (a PC joined to another domain is left alone)."""
        if row is None or row.state not in m.NEEDS_LEAVE or hand_joined(row):
            return None  # nothing to leave: left already, never joined (the next pass settles those rows as left), or not joined by SMP
        info = ldapconn.readiness(school).info
        domain = info.domain if info else school.ad_domain or row.reported_domain
        if not domain:
            return None
        netbios = ext_netbios(school) or (info.netbios if info else None) or domain.split(".")[0].upper()
        nightly = policy.nightly_reboot if (policy := await domainjoin_policy(db, device)) else DomainJoinPolicy().nightly_reboot
        section: dict[str, Any] = {
            "enabled": True, "domain": domain, "netbios": netbios, "state": row.state, "blob": False, "leave": True,
            "reboot": {"nightly": nightly},
        }
        if row.leave_retry > 0:  # only after a retry press: the sections (and hashes) of untouched PCs stay as they were
            section["retry"] = row.leave_retry
        return section

    async def feature_available(self, db: AsyncSession, org: Organization) -> str | None:
        if get_settings().external_dc and not get_settings().external_join:
            # By default the external domain's own admins join the PCs. Locked both ways: "off" would make PCs that were
            # joined to that domain by hand leave it. The UI tells this case apart by the word "external".
            return "the PCs are joined to the external domain controller by its own admins"
        if ldapconn.readiness(await the_school(db)).state == "not_configured":
            return "no domain controller"
        return None

    async def toggle_check(self, db: AsyncSession, org: Organization, enabled: bool) -> dict[str, Any]:
        """Refused while the feature is unavailable, except "off" without a domain controller while PCs are joined by
        SMP: a school whose DC files disappeared must still be able to make them leave (the unjoin is local on the PC).
        With an external DC "off" stays refused. Otherwise: how many PCs the switch will move."""
        reason = await self.feature_available(db, org)
        rows = (await db.execute(select(DomainJoin, Device).join(
            Device, Device.id == DomainJoin.device_id).where(
            DomainJoin.org_id == org.id, Device.status == DeviceStatus.ACTIVE))).all()
        leave = [device for row, device in rows if row.state in m.JOINED_TO_OURS and not hand_joined(row)]
        if reason and (enabled or (get_settings().external_dc and not get_settings().external_join) or not leave):
            raise AppError(409, "module.unavailable", reason, feature=self.feature)
        # A PC that is too old to leave stays joined: not counted in will_leave.
        too_old = sum(1 for d in leave if "domain_leave" not in (d.agent_capabilities or []))
        will_join = 0
        again = [d for row, d in rows if row.state in (m.LEFT, m.LEFT_PENDING_REBOOT) and d.retiring_at is None]
        if again:
            # Only the PCs the policy targets are provisioned again; look as if Domain were already on.
            will_join = sum([await domainjoin_policy(db, d, even_if_off=True) is not None for d in again])
        return {"domain": {"will_join": will_join, "will_leave": len(leave) - too_old, "too_old": too_old}}


from smp.modules.domainjoin import models  # noqa: E402, F401  (so Alembic sees the tables)
