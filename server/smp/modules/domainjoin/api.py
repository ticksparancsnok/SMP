# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Domain join endpoints (mounted at /api/v1/domainjoin).

For agents (signed requests, like every agent endpoint):
    POST /agent/blob     the PC's offline-join blob (404 domainjoin.no_blob when there is none)
    POST /agent/report   how the join went on the PC

For people:
    GET  /status                 per computer: is joining on, where it is, the last error (Devices page)
    POST /devices/{id}/retry     clear a failed or refused join and try again now (domainjoin.manage)
    POST /devices/{id}/repair    repair a broken trust: the PC leaves the domain and joins again (domainjoin.manage)
    POST /devices/{id}/retry-leave   ask a PC whose leave failed to try again (core.devices.write: open while Domain is off)
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import delete, func, select

from smp.core import db
from smp.core.config import get_settings
from smp.core.context import Ctx, require
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import Device, DeviceStatus, Organization, Policy, PolicyAssignment
from smp.core.security import decrypt_secret
from smp.modules.agent.api import _audit, authenticate_agent
from smp.modules.directory.models import KIND_COMPUTER, DirectoryObject
from smp.modules.domainjoin import (
    KIND,
    MANAGE,
    NAME_HELP,
    NAME_TAKEN,
    NAME_TAKEN_DC,
    DomainJoinModule,
    agentdns_applies,
    domainjoin_policy,
    hand_joined,
    initial_state,
    leave_wanted,
    leave_wanted_for,
    start_leave,
    valid_netbios_name,
)
from smp.modules.domainjoin import models as m
from smp.modules.domainjoin.models import DomainJoin
from smp.modules.domainjoin.service import ERROR_MAX, DomainJoinService, building_ids_of

router = APIRouter()

# Who may read the per-computer status: whoever may see the computer in the Devices list, and only
# those computers (same filter as there, and as the tunnel's status). It shows nothing beyond what
# that page and the readable policies imply, so no permission of its own.
READ_DEVICES = "core.devices.read"


def _service(request: Request) -> DomainJoinService:
    return request.app.state.registry.get("domainjoin").service


async def _enabled_device(s, found) -> Device:
    """The agent's device, if it is approved and the policy is on for it (else 403 domainjoin.not_enabled)."""
    device = await s.get(Device, found.id)
    if (device is None or device.org_id != found.org_id or device.status != DeviceStatus.ACTIVE
            or device.agent_public_key is None or await domainjoin_policy(s, device) is None):
        raise AppError(status.HTTP_403_FORBIDDEN, "domainjoin.not_enabled", "joining the domain is not enabled for this computer")
    return device


async def _reporting_device(s, found) -> Device:
    """The agent's device for a report: approved (ACTIVE with a key). Not the school's Domain switch: a PC that is leaving
    must be heard while the feature is off. (The policy is checked by the caller, which knows the state reported.)"""
    device = await s.get(Device, found.id)
    if device is None or device.org_id != found.org_id or device.status != DeviceStatus.ACTIVE or device.agent_public_key is None:
        raise AppError(status.HTTP_403_FORBIDDEN, "domainjoin.not_enabled", "joining the domain is not enabled for this computer")
    return device


# --------------------------------------------------------------------------- agents: blob


@router.post("/agent/blob", include_in_schema=False)
async def blob(request: Request) -> JSONResponse:
    """The blob of a PC whose join is provisioned (a signed request). It stays available until the PC
    reports that it joined, so a PC that crashed halfway can fetch it again. Each fetch is audited."""
    found, _raw = await authenticate_agent(request)
    async with db.sessionmaker()() as s:
        device = await _enabled_device(s, found)
        row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one_or_none()
        plain = decrypt_secret(row.blob_enc) if row is not None and row.blob_enc is not None else None
        if row is not None and row.blob_enc is not None and plain is None:
            # Unreadable (the server key changed): make a new one.
            row.blob_enc = row.blob_created_at = None
            row.state, row.reuse, row.next_attempt_at = m.REQUESTED, True, None
            await s.commit()
            _service(request).kick_background()
        if row is None or plain is None:
            raise AppError(status.HTTP_404_NOT_FOUND, "domainjoin.no_blob", "no join file is waiting for this computer")
        # Every delivery is recorded (the blob holds the computer account's password): the first one, and any
        # fetch after it (a PC that crashed halfway, or someone with its key).
        again = row.delivered_at is not None
        if not again:
            row.delivered_at = datetime.now(UTC)
        _audit(s, found.org_id, "domainjoin.delivered", request, device,
               {"hostname": device.hostname, "machine_name": row.machine_name, **({"again": True} if again else {})},
               building_ids=await building_ids_of(s, device))
        await s.commit()
        return JSONResponse({"machine_name": row.machine_name, "savefile_b64": plain}, headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------- agents: report


class ReportIn(BaseModel):
    state: Literal["unsupported_edition", "invalid_name", "joined_other_domain", "joined_pending_reboot", "joined",
                   "trust_broken", "failed", "left_pending_reboot", "left", "leave_failed"]
    domain: str | None = Field(None, max_length=255)  # the domain the PC is joined to now, if any
    edition: str | None = Field(None, max_length=64)  # Windows edition, e.g. "Professional"
    error: str | None = Field(None, max_length=ERROR_MAX)


class ReportOut(BaseModel):
    state: str


@router.post("/agent/report", response_model=ReportOut, include_in_schema=False)
async def report(request: Request) -> ReportOut:
    """How the join went on the PC (a signed request). Everything is stored; a change of state is audited.
    The blob is deleted once the PC has joined, and when it can't use it (it stays after a failure: the
    PC may try again). A PC that reports `left` while its device is being retired is retired now.
    A PC that reports `failed` while it was in our domain here is not in it (reinstalled from an image and
    approved as the same device, or taken out by hand): it is given new join data at once, with its account."""
    found, raw = await authenticate_agent(request)
    try:
        body = ReportIn.model_validate_json(raw or b"{}")
    except ValidationError as e:
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "domainjoin.bad_request", "invalid body") from e
    async with db.sessionmaker()() as s:
        device = await _reporting_device(s, found)
        row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one_or_none()
        wanted = await leave_wanted(s, device, row)
        repairing = row is not None and row.repairing
        # The policy is needed for a join report only: a leave is heard without it, and a PC that must leave is heard
        # whatever it says (a stale `joined` is turned back into `leaving` below).
        if not wanted and body.state not in (m.LEFT_PENDING_REBOOT, m.LEFT, m.LEAVE_FAILED) and await domainjoin_policy(s, device) is None:
            raise AppError(status.HTTP_403_FORBIDDEN, "domainjoin.not_enabled", "joining the domain is not enabled for this computer")
        if row is None:
            row = DomainJoin(org_id=device.org_id, device_id=device.id, state=m.REQUESTED, machine_name=device.hostname)
            s.add(row)
        old_state, old_error = row.state, row.last_error
        row.state = body.state
        row.last_error = (body.error or None) if body.state not in (m.JOINED, m.JOINED_PENDING_REBOOT, m.LEFT, m.LEFT_PENDING_REBOOT) else None
        row.reported_at, row.reported_domain, row.edition = datetime.now(UTC), body.domain, body.edition
        if body.state != m.FAILED:  # a failed PC may try again with the blob; in every other state it has no use
            row.blob_enc = row.blob_created_at = None
        if body.state in (m.JOINED, m.JOINED_PENDING_REBOOT):
            row.attempts, row.next_attempt_at = 0, None
        rejoin = body.state == m.FAILED and old_state in m.JOINED_TO_OURS and row.blob_enc is None and not wanted
        if rejoin:  # the next pass asks the DC again, to reuse the PC's account (its SID stays in the row)
            row.reuse, row.attempts, row.next_attempt_at = True, 0, None
        if wanted and body.state in m.JOINED_TO_OURS:
            await start_leave(s, device)  # a stale report must not undo the order to leave
        # An uninstall that waited for the leave keeps the device active: the agent still has to hear "uninstall"
        # (retired, it would get 401); /uninstalled deletes the device, and the directory module its account.
        retired = wanted and body.state == m.LEFT and device.retiring_at is not None and device.uninstall_requested_at is None
        if retired:  # the retire waited for this: the PC is out of the domain, the account stays
            device.status, device.retiring_at = DeviceStatus.RETIRED, None
            _audit(s, found.org_id, "core.device.retire", request, device,
                   {"hostname": device.hostname, "reason": "left the domain"}, building_ids=await building_ids_of(s, device))
        changed = (old_state, old_error) != (row.state, row.last_error)
        if changed:
            details = {"hostname": device.hostname, "domain": body.domain, "edition": body.edition, "error": row.last_error}
            if body.state == m.FAILED:
                details["stage"] = "agent"
            _audit(s, found.org_id, f"domainjoin.{body.state}", request, device, details, building_ids=await building_ids_of(s, device))
        await s.commit()
        state = row.state
        event = {"id": str(device.id), "hostname": device.hostname, "room_id": str(device.room_id) if device.room_id else None}
    if changed and old_state != state:  # the PC's own config shows the state; the directory module follows it
        bus = request.app.state.bus
        await bus.publish(Event(subject="domainjoin.state_changed", org_id=found.org_id, payload={
            "device_id": str(found.id), "state": state, "old_state": old_state}))
        await bus.publish(Event(subject="agent.config.changed", org_id=found.org_id, payload={
            "device_id": str(found.id), "reason": "domain join state changed"}))
    if retired:
        await request.app.state.bus.publish(Event(subject="core.device.updated", org_id=found.org_id, payload=event))
    if state in (m.LEFT, m.LEFT_PENDING_REBOOT, m.LEAVE_FAILED) and (not wanted or repairing):
        _service(request).kick_background()  # the leave was cancelled meanwhile (the PC joins again), or a repair goes on to the join
    elif rejoin:
        _service(request).kick_background()
    return ReportOut(state=state)


# --------------------------------------------------------------------------- status


class DeviceJoin(BaseModel):
    device_id: uuid.UUID
    enabled: bool  # joining is on for it by policy
    # None: not on, or not approved yet and nothing happened. Otherwise one of requested, provisioning, ready,
    # joined_pending_reboot, joined, leaving, left_pending_reboot, left, leave_failed, unsupported_edition, invalid_name, joined_other_domain, trust_broken, failed,
    # needs_agent_dns (not joined yet, and agentdns does not apply to it: nothing is provisioned) and external_dc
    # (not joined yet, and the domain is an external DC: SMP provisions nothing; or joined by hand: SMP never unjoins it).
    state: str | None = None
    machine_name: str | None = None
    error: str | None = None  # why it failed or was refused (the UI translates the state; this is the detail)
    attempts: int = 0
    next_attempt_at: datetime | None = None  # when a failed request is tried again
    blob_waiting: bool = False  # the join file is made and the PC has not reported success yet
    delivered_at: datetime | None = None  # the PC fetched the join file
    reported_at: datetime | None = None  # the PC's last report
    domain: str | None = None  # the domain the PC says it is joined to
    edition: str | None = None  # its Windows edition, as it reported
    # It has to leave the domain (Domain off, or being retired), is joined or on its way out, and its agent has no
    # "domain_leave" capability: it is too old and stays joined.
    leave_unsupported: bool = False
    # Rename the PC: its name is that of another PC's domain account. A dead or replaced PC frees it once retired.
    name_taken: bool = False
    # Its agent reports the "domain_leave" capability (it can leave a domain). False: it stays joined whatever is asked,
    # so a retire never finishes by itself and the UI offers Force retire at once.
    leave_capable: bool = True
    repairing: bool = False  # its broken trust is being repaired: it leaves the domain, then joins again


async def _entry(s, device: Device, row: DomainJoin | None, enabled: bool, org: Organization) -> DeviceJoin:
    state = row.state if row is not None else (initial_state(device) if enabled and device.status == DeviceStatus.ACTIVE else None)
    if row is not None and hand_joined(row):
        state = "external_dc"  # shown only: SMP did not join this PC and never unjoins it
    elif enabled and state in m.NOT_JOINED and get_settings().external_dc and not get_settings().external_join:
        state = "external_dc"  # shown only: SMP provisions no joins with an external domain controller
    elif enabled and state in m.NOT_JOINED and not await agentdns_applies(s, device):
        state = m.NEEDS_AGENT_DNS  # shown only, like external_dc
    capable = "domain_leave" in (device.agent_capabilities or [])
    if row is None:
        return DeviceJoin(device_id=device.id, enabled=enabled, state=state, leave_capable=capable,
                          error=NAME_HELP if state == m.INVALID_NAME else None)
    unsupported = row.state in m.NEEDS_LEAVE and not hand_joined(row) and leave_wanted_for(org, device, row) and not capable
    return DeviceJoin(
        device_id=device.id, enabled=enabled, state=state, machine_name=row.machine_name or None, error=row.last_error,
        leave_unsupported=unsupported, leave_capable=capable, repairing=row.repairing,
        name_taken=state == m.INVALID_NAME and row.last_error in (NAME_TAKEN, NAME_TAKEN_DC),
        attempts=row.attempts, next_attempt_at=row.next_attempt_at, blob_waiting=row.blob_enc is not None,
        delivered_at=row.delivered_at, reported_at=row.reported_at, domain=row.reported_domain, edition=row.edition,
    )


# How many computers one status request may name (the Devices page asks for the rows it shows, in chunks).
STATUS_IDS_MAX = 200


@router.get("/status", response_model=list[DeviceJoin])
async def join_status(
    ctx: Ctx = Depends(require(READ_DEVICES, any_room=True)),
    device_id: list[uuid.UUID] = Query(
        default=[], max_length=STATUS_IDS_MAX, description="only these computers (repeat the parameter); none: every one"
    ),
) -> list[DeviceJoin]:
    stmt = ctx.select(Device).order_by(Device.hostname)
    if (rooms := ctx.principal.rooms_with(READ_DEVICES)) is not None:  # as in the Devices list
        stmt = stmt.where(Device.room_id.in_(rooms))
    if device_id:
        stmt = stmt.where(Device.id.in_(device_id))
    devices = list((await ctx.db.execute(stmt)).scalars())
    join_rows = ctx.select(DomainJoin)
    if device_id:
        join_rows = join_rows.where(DomainJoin.device_id.in_(device_id))
    rows = {r.device_id: r for r in (await ctx.db.execute(join_rows)).scalars()}
    # Nobody assigned a domainjoin policy yet (the usual case): off for all, without a lookup per computer.
    any_policy = await ctx.db.scalar(
        select(PolicyAssignment.id).join(Policy, Policy.id == PolicyAssignment.policy_id)
        .where(PolicyAssignment.org_id == ctx.org_id, Policy.kind == KIND).limit(1)
    ) is not None
    org = await ctx.get_org()

    async def enabled(d: Device) -> bool:
        # A retired computer joins nothing: no policy is looked up for it (its row still shows where it was left).
        return any_policy and d.status != DeviceStatus.RETIRED and await domainjoin_policy(ctx.db, d) is not None

    out = [await _entry(ctx.db, d, rows.get(d.id), await enabled(d), org) for d in devices]
    for entry, d in zip(out, devices, strict=True):
        # The raw error text (the DC's or Windows' message, with DNs) only for who manages the PC; a reader of its
        # room (a teacher) sees the state, and the fixed hints.
        if entry.error and entry.error not in (NAME_HELP, NAME_TAKEN, NAME_TAKEN_DC) and not ctx.principal.can(
            "core.devices.write", d.room_id
        ):
            entry.error = None
    return out


# --------------------------------------------------------------------------- retry

# What a retry may start over from. Not a joined PC (nothing to do), not a request with the DC, and not
# a broken trust (a new blob would not repair it: Windows refuses an offline join on a joined PC; /repair does it).
RETRYABLE = {m.REQUESTED, m.READY, m.FAILED, m.INVALID_NAME, m.UNSUPPORTED_EDITION, m.JOINED_OTHER_DOMAIN}


@router.post("/devices/{device_id}/retry", response_model=DeviceJoin)
async def retry(device_id: uuid.UUID, ctx: Ctx = Depends(require(MANAGE, any_room=True))) -> DeviceJoin:
    """Try the join of this computer again now: forgets the failure and the backoff, and asks the domain
    controller again (the account is reused when it exists). Needs the permission for the computer's room."""
    device = await ctx.get(Device, device_id)
    if not ctx.principal.can(MANAGE, room_id=device.room_id):
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "Device not found", entity="Device")  # don't leak it
    if device.status != DeviceStatus.ACTIVE or device.agent_public_key is None or await domainjoin_policy(ctx.db, device) is None:
        raise AppError(status.HTTP_409_CONFLICT, "domainjoin.not_enabled", "joining the domain is not enabled for this computer")
    row = (await ctx.db.execute(ctx.select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one_or_none()
    if row is not None and row.state not in RETRYABLE:
        raise AppError(status.HTTP_409_CONFLICT, "domainjoin.not_retryable", f"a computer that is {row.state} cannot be retried",
                       state=row.state)
    old_state = row.state if row is not None else None
    if row is None:
        row = DomainJoin(org_id=ctx.org_id, device_id=device.id)
        ctx.db.add(row)
    details: dict[str, str | None] = {"hostname": device.hostname, "from": old_state}
    if old_state == m.INVALID_NAME and row.last_error in (NAME_TAKEN, NAME_TAKEN_DC) and valid_netbios_name(device.hostname):
        if (old := await _retired_holder(ctx, device, row)) is not None:
            row.computer_dn, row.computer_sid = old.computer_dn, old.computer_sid
            details["takes_over"] = str(old.device_id)
            # The account is this PC's now: the retired device lets go of it, in this module and in the directory's
            # mapping (else that device, deleted later, would have the directory sync disable the account in use).
            old.computer_dn, old.computer_sid = None, None
            await ctx.db.execute(delete(DirectoryObject).where(
                DirectoryObject.org_id == device.org_id, DirectoryObject.kind == KIND_COMPUTER,
                DirectoryObject.smp_key == str(old.device_id)))
    row.machine_name, row.blob_enc, row.blob_created_at, row.delivered_at = device.hostname, None, None, None
    row.attempts, row.next_attempt_at, row.reuse = 0, None, True
    if valid_netbios_name(device.hostname):
        row.state, row.last_error = m.REQUESTED, None
    else:
        row.state, row.last_error = m.INVALID_NAME, NAME_HELP
    details["to"] = row.state
    ctx.audit("domainjoin.retry", device, details)
    await ctx.commit()
    _service_of(ctx).kick_background()
    return await _entry(ctx.db, device, row, True, await ctx.get_org())


async def _retired_holder(ctx: Ctx, device: Device, row: DomainJoin) -> DomainJoin | None:
    """The join of a RETIRED device whose domain account has this PC's name, when the person retrying may manage that
    device too: the PC replaces it (or is it, reimaged), and gets its account. Its SID goes into this row, so the DC
    reuses the account: without it the DC never hands an account it did not make for this PC (NAME_TAKEN_DC). Taking it
    over needs both a retire and this retry, by someone allowed both: a PC renamed to a retired PC's name gets nothing.
    None when this PC already has an account under the name, or there is no such device."""
    if DomainJoinService._expected_sid(row, device.hostname) is not None:
        return None
    name = device.hostname.upper()  # a NetBIOS name (checked by the caller): no LIKE wildcards
    found = (await ctx.db.execute(
        ctx.select(DomainJoin, Device).join(Device, Device.id == DomainJoin.device_id).where(
            DomainJoin.device_id != device.id, Device.status == DeviceStatus.RETIRED, DomainJoin.computer_sid.is_not(None),
            func.upper(DomainJoin.computer_dn).like(f"CN={name},%"))
        .order_by(DomainJoin.updated_at.desc()).limit(1))).first()
    if found is None or not ctx.principal.can(MANAGE, room_id=found[1].room_id):
        return None
    return found[0]


@router.post("/devices/{device_id}/repair", response_model=DeviceJoin)
async def repair(device_id: uuid.UUID, ctx: Ctx = Depends(require(MANAGE, any_room=True))) -> DeviceJoin:
    """Repair the broken trust of a computer (`trust_broken`): it is told to leave the domain (the account is kept), and
    once it has left (service.py) it joins again, reusing the account. Two restarts, and domain logons fail until it is
    back. Needs the permission for the computer's room, like Retry join."""
    device = await ctx.get(Device, device_id)
    if not ctx.principal.can(MANAGE, room_id=device.room_id):
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "Device not found", entity="Device")  # don't leak it
    row = (await ctx.db.execute(ctx.select(DomainJoin).where(DomainJoin.device_id == device.id).with_for_update())).scalar_one_or_none()
    if (row is None or row.state != m.TRUST_BROKEN or device.status != DeviceStatus.ACTIVE or device.agent_public_key is None
            or device.retiring_at is not None or "domain_leave" not in (device.agent_capabilities or [])  # too old to leave
            or hand_joined(row) or await domainjoin_policy(ctx.db, device) is None):
        raise AppError(status.HTTP_409_CONFLICT, "domainjoin.not_repairable",
                       f"a computer that is {row.state if row else 'not joined'} cannot be repaired", state=row.state if row else None)
    row.repairing, row.state, row.reuse = True, m.LEAVING, True
    row.last_error, row.attempts, row.next_attempt_at = None, 0, None
    ctx.audit("domainjoin.repair", device, {"hostname": device.hostname})
    ctx.emit("agent.config.changed", {"device_id": str(device.id), "reason": "domain trust repair"})
    await ctx.commit()
    _service_of(ctx).kick_background()
    return await _entry(ctx.db, device, row, True, await ctx.get_org())


@router.post("/devices/{device_id}/retry-leave", response_model=DeviceJoin)
async def retry_leave(device_id: uuid.UUID, ctx: Ctx = Depends(require("core.devices.write", any_room=True))) -> DeviceJoin:
    """A PC whose leave failed (`leave_failed`) is told to leave again: the row is `leaving` again, without the error, and
    the agent is woken. Not the join retry: that one needs the policy and `domainjoin.manage`, both gone while Domain is
    off, which is when most leaves happen; whoever may retire the computer may retry its leave. The agent paces its own
    attempts (its back-off grows to 30 minutes), but the press bumps `leave_retry` in its leave section, which makes it
    try at once."""
    device = await ctx.get(Device, device_id)
    ctx.check("core.devices.write", device.room_id)
    org = await ctx.get_org()
    row = (await ctx.db.execute(ctx.select(DomainJoin).where(DomainJoin.device_id == device.id).with_for_update())).scalar_one_or_none()
    if row is None or row.state != m.LEAVE_FAILED or not leave_wanted_for(org, device, row):
        raise AppError(status.HTTP_409_CONFLICT, "domainjoin.not_retryable",
                       f"a computer that is {row.state if row else 'not joined'} cannot retry leaving", state=row.state if row else None)
    row.state, row.last_error, row.attempts, row.next_attempt_at = m.LEAVING, None, 0, None
    row.leave_retry += 1  # the agent sees the counter change and tries at once, even if it never saw `leave_failed`
    ctx.audit("domainjoin.retry_leave", device, {"hostname": device.hostname})
    ctx.emit("agent.config.changed", {"device_id": str(device.id), "reason": "domain leave retried"})
    await ctx.commit()
    return await _entry(ctx.db, device, row, await domainjoin_policy(ctx.db, device) is not None, org)


def _service_of(ctx: Ctx) -> DomainJoinService:
    module = ctx.registry.get("domainjoin")
    assert isinstance(module, DomainJoinModule)  # these routes are this module's own
    return module.service
