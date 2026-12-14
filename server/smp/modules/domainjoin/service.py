# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Getting a blob for every approved PC the "domainjoin" policy applies to.

One pass (run_once) looks at all approved PCs: a PC with a join already underway or done is left
alone (no policy lookup for it); a PC without one gets its name checked and, when it passes, a
request to the domain controller (dcqueue.py). The result is stored encrypted, the agent is woken.
What triggers a pass: device and policy events, the directory's settings, and a timer (retries
whose delay is over). Passes are serialised and bursts of events collapse into one. Nothing here
ever raises into the caller: a failure is logged and the next trigger tries again.

Each school (unit, core/orgs.py) has its own DC and its own queue folder: a pass works through every unit side by
side, with each request going to its own unit's queue, and a unit whose DC is down or silent does not hold the others up.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select

from smp.core import db
from smp.core.config import get_settings
from smp.core.events import Event
from smp.core.models import AuditLog, Device, DeviceStatus, Organization, Policy, PolicyAssignment, Room
from smp.core.orgs import Unit, iter_orgs, unit_of
from smp.core.security import encrypt_secret
from smp.modules.directory import ldapconn
from smp.modules.directory.ldapconn import DirectoryError
from smp.modules.domainjoin import (
    KIND,
    NAME_HELP,
    NAME_TAKEN,
    NAME_TAKEN_DC,
    agentdns_applies,
    begin_leave,
    cancel_leave,
    dcqueue,
    domain_off,
    domainjoin_policy,
    leave_wanted_for,
    valid_netbios_name,
)
from smp.modules.domainjoin import models as m
from smp.modules.domainjoin.models import DomainJoin

log = logging.getLogger(__name__)

TICK_S = 30.0  # retries whose delay is over, timeouts, the 24 hours of a blob
BLOB_TTL = timedelta(hours=24)  # a blob nobody fetched is thrown away (and made again)
BACKOFF_S = (60, 300, 1800)  # after the 1st, 2nd, 3rd failed try; then hourly
BACKOFF_LAST_S = 3600
BATCH = 20  # requests with the DC at the same time
ERROR_MAX = 500

# Rows a pass leaves alone: the next step belongs to the PC, a person or the timer.
# A row that is leaving or has left is never provisioned: _sync_leaves turns it back (rejoin) when the leave is cancelled.
_HANDS_OFF = {m.READY, m.JOINED_PENDING_REBOOT, m.JOINED, m.UNSUPPORTED_EDITION, m.JOINED_OTHER_DOMAIN, m.TRUST_BROKEN,
              m.LEAVING, m.LEFT_PENDING_REBOOT, m.LEFT, m.LEAVE_FAILED}


def backoff_s(attempts: int) -> int:
    return BACKOFF_S[attempts - 1] if 1 <= attempts <= len(BACKOFF_S) else BACKOFF_LAST_S


def now() -> datetime:
    return datetime.now(UTC)


async def computer_ou(s, device: Device) -> str:
    """The DN of the OU the PC's account goes in (the directory module makes it when it is missing).
    Imported late: the directory module owns it. With an external domain: the one flat OU of SMP_EXT_DC_COMPUTERS_OU
    (nothing is made there; the helper's account goes in it)."""
    if get_settings().external_join:
        return get_settings().ext_dc_computers_ou.strip()
    from smp.modules.directory.lookup import computer_ou_dn

    return await computer_ou_dn(s, device)


async def building_ids_of(s, device: Device) -> list[uuid.UUID] | None:
    """The buildings an audit entry about this device is about (None: an entry for admins and unit managers)."""
    if device.room_id is None:
        return None
    building_id = await s.scalar(select(Room.building_id).where(Room.id == device.room_id))
    return [building_id] if building_id else None


def audit(s, device: Device, action: str, details: dict[str, Any], building_ids: list[uuid.UUID] | None) -> None:
    """A system entry about the device (no request is behind it)."""
    s.add(AuditLog(
        org_id=device.org_id, actor_type="system", actor_name="domainjoin", action=action,
        target_type="device", target_id=str(device.id), details=details, building_ids=building_ids,
    ))


class DomainJoinService:
    def __init__(self) -> None:
        self.bus: Any = None
        self._lock = asyncio.Lock()
        self._queued = False
        self._task: asyncio.Task[None] | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._inflight: set[str] = set()  # DC request ids being waited for
        self._names: set[tuple[uuid.UUID, str]] = set()  # (org, NAME) being provisioned right now: one PC per name

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        self._task = asyncio.create_task(self._loop(), name="domainjoin-tick")
        self.kick_background()

    async def stop(self) -> None:
        tasks = [t for t in (self._task, *self._tasks) if t is not None]
        self._task = None
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(TICK_S)
            await self.kick()

    def kick_background(self) -> None:
        """Run a pass without making the caller wait for it (a request may take a minute)."""
        task = asyncio.create_task(self.kick())
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def idle(self) -> None:
        """Wait for the passes started by kick_background (tests)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
            # a task that has finished stays in the set until its discard callback runs on the next loop pass;
            # gather() over finished tasks returns without yielding, so yield here or this loop never ends
            await asyncio.sleep(0)

    # ------------------------------------------------------------------ events

    async def on_event(self, _event: Event) -> None:
        await self.kick()

    async def on_settings_changed(self, event: Event) -> None:
        if event.payload.get("module") == "directory":
            await self.kick()

    async def on_modules_changed(self, event: Event) -> None:
        if event.payload.get("feature") == "domain":
            await self.kick()

    async def kick(self) -> None:
        """A change happened: do a pass once the running one (if any) is done. Several changes
        meanwhile share one pass. Never raises."""
        if self._queued:
            return
        self._queued = True
        try:
            async with self._lock:
                self._queued = False  # changes from now on need a pass of their own
                await self.run_once()
        except asyncio.CancelledError:
            self._queued = False
            raise
        except Exception:
            log.exception("domainjoin: a pass failed")

    # ------------------------------------------------------------------ one pass

    async def run_once(self) -> None:
        """A pass over every unit, side by side: each has its own DC and queue, so one that is down (its requests wait
        up to a minute) must not hold the others up."""
        if not await self._anything_to_do():
            return
        async with db.sessionmaker()() as s:
            units = [(o.id, unit_of(o)) for o in await iter_orgs(s)]
        results = await asyncio.gather(*(self._run_unit(org_id, unit) for org_id, unit in units), return_exceptions=True)
        for (org_id, _), r in zip(units, results, strict=True):
            if isinstance(r, asyncio.CancelledError):
                raise r
            if isinstance(r, BaseException):
                log.error("domainjoin: the pass for unit %s failed", org_id, exc_info=r)

    async def _run_unit(self, org_id: uuid.UUID, unit: Unit) -> None:
        # Housekeeping (blobs nobody fetched, restart leftovers) is the same whether or not the DC is there. A unit
        # without a domain has nothing to provision: it gets that and no more.
        await self._housekeeping(org_id, unit)
        if await self._sync_leaves(org_id):
            return  # Domain is off for this unit: nothing is provisioned, PCs leave
        settings = get_settings()
        if settings.external_dc and not settings.external_join:
            return  # an external domain controller is read only for SMP: no computer accounts, no join blobs
        # (an external DC with joins: the helper container answers the queue, and its ext-info.json shows it has read the AD)
        if not dcqueue.dir_present(unit) or ldapconn.readiness(unit).info is None or (
                settings.external_join and dcqueue.ext_info(unit) is None):
            return  # no domain controller (yet): nothing to ask
        todo = await self._plan(org_id)
        for i in range(0, len(todo), BATCH):
            outcomes = await asyncio.gather(*(self._provision(d, unit) for d in todo[i:i + BATCH]))
            if outcomes.count("timeout") == len(outcomes):
                # The DC answers none of them: asking for the rest now would only wait for as long.
                log.warning("domainjoin: the domain controller of %s did not answer; the others wait for the next pass", unit.slug)
                break

    async def _sync_leaves(self, org_id: uuid.UUID) -> bool:
        """Bring every row in line with whether its PC must leave the domain (Domain off, or the device is being retired):
        PCs that must leave are started on it; PCs that no longer must are turned back (rejoin). Returns True when the
        unit has Domain off."""
        woken: list[uuid.UUID] = []
        async with db.sessionmaker()() as s:
            org = await s.get(Organization, org_id)
            if org is None:
                return False
            rows = (await s.execute(select(DomainJoin, Device).join(Device, Device.id == DomainJoin.device_id).where(
                DomainJoin.org_id == org_id, Device.status == DeviceStatus.ACTIVE, Device.agent_public_key.is_not(None))
                # locked: a PC's report that lands meanwhile waits, so it isn't overwritten with a stale state
                .with_for_update(of=DomainJoin))).all()
            for row, device in rows:
                before = row.state
                if row.repairing and (device.retiring_at is not None or domain_off(org)
                                      or row.state not in (*m.LEAVE_IN_PROGRESS, m.LEFT)):
                    row.repairing = False  # a retire or Domain off wins over a repair; a row that moved on has nothing to repair
                if row.repairing and row.state == m.LEFT:
                    # The repair's second half: the PC is in a workgroup; join again with its account (the trust is new).
                    row.repairing, row.state, row.reuse, row.attempts, row.next_attempt_at, row.last_error = (
                        False, m.REQUESTED, True, 0, None, None)
                elif leave_wanted_for(org, device, row):
                    # Domain off leaves a PC that never joined as it is (Domain on carries on from that state instead of
                    # provisioning it again from `left`); only a retire settles it as left.
                    if device.retiring_at is not None or row.state in m.NEEDS_LEAVE:
                        begin_leave(row)
                else:
                    cancel_leave(row)
                if row.state != before:
                    woken.append(device.id)
            await s.commit()
            off = domain_off(org)
        if self.bus is not None:  # the PC's section changed (its state is in it)
            for device_id in woken:
                await self.bus.publish(Event(subject="agent.config.changed", org_id=org_id, payload={
                    "device_id": str(device_id), "reason": "domain leave state changed"}))
        return off

    @staticmethod
    async def _anything_to_do() -> bool:
        """Is there a join, or a domainjoin policy, at all? Most installs have neither, and every device
        event starts a pass: one single-table statement each (so it can't deadlock with a TRUNCATE in the
        tests), no more."""
        for stmt in (select(DomainJoin.id).limit(1), select(Policy.id).where(Policy.kind == KIND).limit(1)):
            async with db.sessionmaker()() as s:
                if await s.scalar(stmt) is not None:
                    return True
        return False

    async def _housekeeping(self, org_id: uuid.UUID, unit: Unit) -> None:
        """Requests a restart interrupted, blobs nobody fetched in time, results nobody waits for."""
        async with db.sessionmaker()() as s:
            # A pass is serialised, so a row still "provisioning" is left over from a stopped server.
            rows = (await s.execute(select(DomainJoin, Device).join(Device, Device.id == DomainJoin.device_id).where(
                DomainJoin.org_id == org_id, DomainJoin.state == m.PROVISIONING))).all()
            for row, _device in rows:
                row.state, row.reuse, row.next_attempt_at = m.REQUESTED, True, None
            cutoff = now() - BLOB_TTL
            expired = (await s.execute(select(DomainJoin, Device).join(Device, Device.id == DomainJoin.device_id).where(
                DomainJoin.org_id == org_id, DomainJoin.blob_enc.is_not(None), DomainJoin.blob_created_at < cutoff))).all()
            for row, device in expired:
                row.blob_enc = row.blob_created_at = None
                if row.state in (m.READY, m.FAILED):  # fetched or not, the PC did not get through in a day: start again
                    row.state, row.reuse, row.attempts, row.next_attempt_at = m.REQUESTED, True, 0, None
                audit(s, device, "domainjoin.expired", {"hostname": device.hostname, "machine_name": row.machine_name},
                      await building_ids_of(s, device))
            await s.commit()
        await dcqueue.sweep_results(self._inflight, unit=unit)

    async def _plan(self, org_id: uuid.UUID) -> list[uuid.UUID]:
        """Make rows for the PCs that need one and return the devices to ask the DC about."""
        todo: list[uuid.UUID] = []
        async with db.sessionmaker()() as s:
            if await s.scalar(select(PolicyAssignment.id).join(Policy, Policy.id == PolicyAssignment.policy_id).where(
                    PolicyAssignment.org_id == org_id, Policy.kind == KIND).limit(1)) is None:
                return todo  # nobody assigned a policy yet (the usual case): skip the lookup per PC
            devices = (await s.execute(select(Device).where(
                Device.org_id == org_id, Device.status == DeviceStatus.ACTIVE, Device.agent_public_key.is_not(None),
                Device.retiring_at.is_(None)))).scalars().all()  # a PC being retired is never joined
            rows = {r.device_id: r for r in (await s.execute(select(DomainJoin).where(DomainJoin.org_id == org_id))).scalars()}
            t = now()
            for device in devices:
                row = rows.get(device.id)
                if row is not None:
                    if row.state in _HANDS_OFF or row.state == m.PROVISIONING:
                        continue
                    if row.state == m.FAILED and row.blob_enc is not None:
                        continue  # the PC has the blob and failed with it; it retries, or the blob expires
                    if row.state == m.INVALID_NAME and row.machine_name == device.hostname:
                        continue  # until the PC is renamed or a person presses retry
                    if row.state in (m.REQUESTED, m.FAILED) and row.next_attempt_at is not None and row.next_attempt_at > t:
                        continue
                if await domainjoin_policy(s, device) is None:
                    continue
                if "domain" not in (device.agent_capabilities or []):
                    continue  # the agent hasn't reported its capabilities yet (no heartbeat since approval)
                if not valid_netbios_name(device.hostname):
                    self._set_invalid_name(s, device, row, await building_ids_of(s, device))
                    continue
                if not await agentdns_applies(s, device):
                    continue  # not stored: the join goes on by itself once the agentdns policy is assigned (core.policy.changed)
                if row is None:
                    s.add(DomainJoin(org_id=org_id, device_id=device.id, state=m.REQUESTED, machine_name=device.hostname))
                elif row.state == m.INVALID_NAME:  # renamed since
                    row.state, row.machine_name, row.last_error, row.attempts, row.next_attempt_at = (
                        m.REQUESTED, device.hostname, None, 0, None)
                todo.append(device.id)
            await s.commit()
        return todo

    @staticmethod
    def _set_invalid_name(s, device: Device, row: DomainJoin | None, building_ids) -> None:
        if row is None:
            row = DomainJoin(org_id=device.org_id, device_id=device.id)
            s.add(row)
        row.state, row.machine_name, row.last_error = m.INVALID_NAME, device.hostname, NAME_HELP
        row.blob_enc = row.blob_created_at = None
        audit(s, device, "domainjoin.invalid_name", {"hostname": device.hostname}, building_ids)

    @staticmethod
    async def _name_holder(s, device: Device) -> uuid.UUID | None:
        """Another PC of the unit that holds the domain account named like `device` now, or is being given it: its account
        is in use (or about to be), so it must never be reset and handed to `device` (a PC renamed to another's name).
        A PC that left the domain, or was retired (a dead PC, retired at once with force: it never leaves by itself), no
        longer holds its account: a replacement PC with its name may take it over. That retire is the manager's way out
        of NAME_TAKEN, and only someone who may retire the old PC can take it.
        An account is matched by its own name (the CN of `computer_dn`), not by `machine_name`: a PC refused here keeps the
        name it asked for in `machine_name`, and must not lock the real holder out of its own account."""
        name = device.hostname.upper()  # a NetBIOS name (checked before): no LIKE wildcards, nothing to escape in a DN
        return await s.scalar(select(DomainJoin.device_id).join(Device, Device.id == DomainJoin.device_id).where(
            DomainJoin.org_id == device.org_id, DomainJoin.device_id != device.id, Device.status != DeviceStatus.RETIRED,
            or_((DomainJoin.state == m.PROVISIONING) & (func.upper(DomainJoin.machine_name) == name),
                (DomainJoin.state != m.LEFT) & func.upper(DomainJoin.computer_dn).like(f"CN={name},%")),
        ).limit(1))

    @staticmethod
    def _expected_sid(row: DomainJoin, name: str) -> str | None:
        """The SID of this PC's own account when that account is the one named `name` (the DC then refuses to reuse an
        account under that name with another SID). None when the PC has none yet, or its account has another name."""
        if row.computer_sid is None or row.computer_dn is None:
            return None
        return row.computer_sid if row.computer_dn.split(",", 1)[0].upper() == f"CN={name}".upper() else None

    async def _provision(self, device_id: uuid.UUID, unit: Unit | None = None) -> str:
        """Ask the DC (the queue) of `unit` for one PC's blob. Returns "ok", "failed" or "timeout". Never raises."""
        claimed: tuple[uuid.UUID, str] | None = None
        try:
            async with db.sessionmaker()() as s:
                device = await s.get(Device, device_id)
                row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == device_id))).scalar_one_or_none()
                if device is None or row is None or row.state not in (m.REQUESTED, m.FAILED) or row.blob_enc is not None:
                    return "failed"
                if not valid_netbios_name(device.hostname):  # renamed since the plan
                    self._set_invalid_name(s, device, row, await building_ids_of(s, device))
                    await s.commit()
                    return "failed"
                # One PC per name at a time (no await between the check and the claim), then: is it another PC's?
                key = (device.org_id, device.hostname.upper())
                if key in self._names:
                    return "failed"  # another PC is being joined under this name right now: the next pass decides
                self._names.add(key)
                claimed = key
                holder = await self._name_holder(s, device)
                if holder is not None:
                    row.state, row.machine_name, row.last_error = m.INVALID_NAME, device.hostname, NAME_TAKEN
                    row.blob_enc = row.blob_created_at = None
                    audit(s, device, "domainjoin.name_taken", {"hostname": device.hostname, "holder_device_id": str(holder)},
                          await building_ids_of(s, device))
                    await s.commit()
                    return "failed"
                name, reuse, expect_sid = device.hostname, row.reuse, self._expected_sid(row, device.hostname)
                row.state, row.machine_name = m.PROVISIONING, name
                row.attempts += 1
                await s.commit()
                try:
                    ou_dn = await computer_ou(s, device)
                # The stored error is shown to whoever may see the computer: our own words and the error's code, not the
                # directory's text (it can carry LDAP details and DNs); that goes to the server log.
                except DirectoryError as e:  # not configured, DC not ready, sync off...: not ready, nothing was asked
                    log.info("domainjoin: no OU for %s yet: %s", name, e)
                    await self._requeue(device_id, f"the domain directory is not ready ({e.code})")
                    return "timeout"
                except Exception as e:  # noqa: BLE001  (a bug or an unexpected refusal: a failure, tried again later)
                    log.warning("domainjoin: no OU for %s: %s", name, e)
                    await self._failed(device_id, "the domain's OU for the computer is not available (see the server log)", reuse)
                    return "failed"
            try:
                # owner: the DC tags an account it makes with it, so this PC (and no other) can get it again
                # when the answer is lost (a timeout) and the server never learnt the account's SID.
                result = await dcqueue.run_job(name, ou_dn, reuse, self._inflight, unit, expect_sid=expect_sid,
                                               owner=str(device_id))
            except dcqueue.JobTimeout as e:
                await self._failed(device_id, str(e), True)  # it may have made the account anyway
                return "timeout"
            except dcqueue.JobUnavailable as e:  # the DC is not up: nothing was asked, so this try doesn't count
                await self._requeue(device_id, str(e))
                return "timeout"
            except dcqueue.JobFailed as e:
                if e.code == dcqueue.NAME_TAKEN:
                    await self._taken_on_dc(device_id, str(e))
                else:
                    await self._failed(device_id, str(e), reuse)
                return "failed"
            await self._stored(device_id, ou_dn, result)
            return "ok"
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("domainjoin: provisioning %s failed", device_id)
            try:
                await self._failed(device_id, "unexpected error, see the server log", True)
            except Exception:
                log.exception("domainjoin: could not record the failure for %s", device_id)
            return "failed"
        finally:
            if claimed is not None:
                self._names.discard(claimed)

    async def _requeue(self, device_id: uuid.UUID, reason: str) -> None:
        async with db.sessionmaker()() as s:
            row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == device_id))).scalar_one_or_none()
            if row is None or row.state != m.PROVISIONING:  # (moved on meanwhile: the PC is leaving)
                return
            row.state, row.last_error = m.REQUESTED, reason[:ERROR_MAX]
            row.attempts = max(row.attempts - 1, 0)
            row.next_attempt_at = now() + timedelta(seconds=BACKOFF_S[0])
            await s.commit()

    async def _failed(self, device_id: uuid.UUID, error: str, reuse: bool) -> None:
        async with db.sessionmaker()() as s:
            device = await s.get(Device, device_id)
            row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == device_id))).scalar_one_or_none()
            if device is None or row is None or row.state != m.PROVISIONING:
                return
            row.state, row.last_error, row.reuse = m.FAILED, error[:ERROR_MAX], reuse
            row.next_attempt_at = now() + timedelta(seconds=backoff_s(row.attempts))
            if row.attempts == 1:  # the first failure of a series; the rest is in the status and the log
                audit(s, device, "domainjoin.failed", {"hostname": device.hostname, "stage": "provisioning", "error": row.last_error},
                      await building_ids_of(s, device))
            await s.commit()

    async def _taken_on_dc(self, device_id: uuid.UUID, error: str) -> None:
        """The DC has an account under the PC's name that nothing shows is this PC's (a retired or deleted PC's leftover,
        one made by hand, or one made before the DC tagged its accounts and whose SID was never recorded here). It was
        not touched. Like NAME_TAKEN, it waits for a rename or a person (Retry join: api.py, which can hand a retired
        device's account over)."""
        async with db.sessionmaker()() as s:
            device = await s.get(Device, device_id)
            row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == device_id))).scalar_one_or_none()
            if device is None or row is None or row.state != m.PROVISIONING:
                return
            row.state, row.last_error, row.next_attempt_at = m.INVALID_NAME, NAME_TAKEN_DC, None
            row.blob_enc = row.blob_created_at = None
            audit(s, device, "domainjoin.name_taken", {"hostname": device.hostname, "by": "domain_controller",
                                                       "error": error[:ERROR_MAX]}, await building_ids_of(s, device))
            await s.commit()

    async def _stored(self, device_id: uuid.UUID, ou_dn: str, result: dcqueue.JobResult) -> None:
        async with db.sessionmaker()() as s:
            device = await s.get(Device, device_id)
            row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == device_id))).scalar_one_or_none()
            if device is None or row is None or row.state != m.PROVISIONING:
                return  # removed meanwhile, or the PC started to leave: the account stays (a rejoin reuses it), the blob is dropped
            row.state, row.machine_name = m.READY, result.machine_name
            if result.dn is not None and result.sid is not None:  # (a DC that could not read the account back says why)
                row.computer_dn, row.computer_sid = result.dn, result.sid
            row.blob_enc, row.blob_created_at, row.delivered_at = encrypt_secret(result.savefile_b64), now(), None
            row.last_error, row.attempts, row.next_attempt_at, row.reuse = None, 0, None, False
            details = {"hostname": device.hostname, "machine_name": result.machine_name, "ou": ou_dn}
            if result.warning:  # the join file is good; e.g. the account could not be moved to its room
                log.warning("domainjoin: %s: the domain controller says: %s", result.machine_name, result.warning)
                details["warning"] = result.warning
            audit(s, device, "domainjoin.provisioned", details, await building_ids_of(s, device))
            org_id, computer_dn = device.org_id, row.computer_dn
            await s.commit()
        if self.bus is not None:
            # The directory module adopts the new account at once (and wakes the agent, below).
            await self.bus.publish(Event(subject="domainjoin.provisioned", org_id=org_id, payload={
                "device_id": str(device_id), "computer_dn": computer_dn}))
            await self.bus.publish(Event(subject="agent.config.changed", org_id=org_id, payload={
                "device_id": str(device_id), "reason": "domain join blob ready"}))
