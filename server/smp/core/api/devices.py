# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Device registry.

Devices normally appear through agent enrolment (agent module). Admins can also
pre-register devices here, e.g. to pin a known MAC/hostname to a room before the
agent is installed.
"""

import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response, status
from pydantic import BaseModel, BeforeValidator, Field, IPvAnyAddress, field_validator
from sqlalchemy import func, or_, select

from smp.core.api import ORMModel, Page
from smp.core.context import Ctx, require
from smp.core.dashboard import ONLINE_WINDOW
from smp.core.db import utcnow
from smp.core.errors import AppError
from smp.core.inputs import LIKE_ESCAPE, MAX_OFFSET, NAME_MAX, FreeText, clean_name, contains_pattern, not_null
from smp.core.models import Device, DeviceStatus, Room, TargetType
from smp.core.orgs import module_on
from smp.core.policy import effective_policies, emit_policy_changed, remove_assignments_for

router = APIRouter(prefix="/devices", tags=["devices"])

_MAC_RE = re.compile(r"^[0-9a-f]{12}$")


def normalise_mac(v: str | None) -> str | None:
    if v is None:
        return None
    raw = re.sub(r"[^0-9a-fA-F]", "", v).lower()
    if not _MAC_RE.match(raw):
        raise ValueError("invalid MAC address")
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2))


DeviceName = Annotated[str, BeforeValidator(clean_name), Field(max_length=NAME_MAX)]  # typed by an admin (the column holds 255)


class DeviceCreate(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    display_name: DeviceName = ""
    mac: str | None = None
    room_id: uuid.UUID | None = None
    notes: FreeText = ""

    v_mac = field_validator("mac")(normalise_mac)


class DeviceUpdate(BaseModel):
    """Only what is sent changes. null is accepted only where a device can have nothing (mac, room_id)."""

    display_name: DeviceName | None = None
    mac: str | None = None
    room_id: uuid.UUID | None = None
    # "fixed": room_id as set here; "network": the agent's current subnet decides
    room_mode: Literal["fixed", "network"] | None = None
    notes: FreeText | None = None
    status: DeviceStatus | None = None

    v_mac = field_validator("mac")(normalise_mac)
    v_null = field_validator("display_name", "room_mode", "notes", "status", mode="before")(not_null)


class UpdateFailedOut(BaseModel):
    """The agent update that failed to come up on the PC, as its agent reports it; only while SMP still offers that
    build. gave_up: the PC stopped trying it (until another build is offered, or the offer is withdrawn and made
    again)."""
    version: str
    attempts: int
    gave_up: bool
    reason: str


class DeviceOut(ORMModel):
    id: uuid.UUID
    hostname: str
    display_name: str
    mac: str | None
    last_ip: str | None  # its own address (reported by its agent)
    observed_ip: str | None = None  # where SMP sees its agent's requests come from (differs behind a NAT)
    room_id: uuid.UUID | None
    status: str
    retiring_at: datetime | None = None  # set while a retire waits for a module (the PC leaving the domain); status stays active
    uninstall_requested_at: datetime | None = None  # set while its agent is asked to uninstall itself; the device is then deleted
    agent_capabilities: list[str] | None = None  # what its agent reports it can do (None: no heartbeat since approval)
    agent_id: str | None  # the agent key's SHA-256 fingerprint (null: no enrolled agent)
    agent_version: str | None
    os_name: str | None
    os_version: str | None
    last_seen_at: datetime | None
    room_mode: str
    logged_in_user: str | None
    staff_session: bool = False  # a staff member is logged in: lock, monitoring, remote control are off
    route: str | None = None  # how its agent reaches the server: "lan" / "public" (None: unknown); only meaningful while online
    update_failed: UpdateFailedOut | None = None  # the offered agent update failed on it (see UpdateFailedOut)
    notes: str


def _check_write_in(ctx: Ctx, room_id: uuid.UUID | None) -> None:
    """The caller may write devices of this room (None: a device in no room, which only
    an org-wide grant reaches). Checked before the room is looked up, so a manager
    can't tell another building's room from a missing one."""
    if room_id is None:
        ctx.check("core.devices.write")
    else:
        ctx.check("core.devices.write", room_id=room_id)


def _event(d: Device) -> dict:
    return {"id": str(d.id), "hostname": d.hostname, "room_id": str(d.room_id) if d.room_id else None}


def _online(d: Device) -> bool:
    """Active and heard from lately, as the home page counts it."""
    return d.status == DeviceStatus.ACTIVE and d.last_seen_at is not None and d.last_seen_at >= utcnow() - ONLINE_WINDOW


def _out(ctx: Ctx, d: Device) -> DeviceOut:
    """The device as the caller may see it. Who may only read it (a teacher of its room) sees what it is doing now,
    not where it has been: its addresses (a take-home laptop's home address) only whoever manages it sees, and the
    logged-on user only while the PC is online."""
    out = DeviceOut.model_validate(d)
    if not ctx.principal.can("core.devices.write", d.room_id):
        out.update_failed = None  # the agent's upkeep is its manager's business (like the update offer it is about)
        out.last_ip = out.observed_ip = None
        if not _online(d):
            out.logged_in_user = None
    return out


@router.get("", response_model=Page[DeviceOut])
async def list_devices(
    ctx: Ctx = Depends(require("core.devices.read", any_room=True)),
    room_id: uuid.UUID | None = None,
    unassigned: bool = False,
    ip: IPvAnyAddress | None = None,
    q: str | None = None,
    device_status: DeviceStatus | None = Query(None, alias="status"),
    online: bool = False,
    limit: int = Query(200, ge=1, le=2000),
    offset: int = Query(0, ge=0, le=MAX_OFFSET),
):
    stmt = ctx.select(Device)
    allowed = ctx.principal.rooms_with("core.devices.read")
    if allowed is not None:
        stmt = stmt.where(Device.room_id.in_(allowed))
    if room_id:
        stmt = stmt.where(Device.room_id == room_id)
    if unassigned:
        stmt = stmt.where(Device.room_id.is_(None))
    if ip:  # its own address, or the one SMP sees (a NAT router: every PC behind it)
        stmt = stmt.where(or_(Device.last_ip == str(ip), Device.observed_ip == str(ip)))
        # Only among the devices whose addresses the caller sees (_out): a reader can't look a PC up by its address.
        if (writable := ctx.principal.rooms_with("core.devices.write")) is not None:
            stmt = stmt.where(Device.room_id.in_(writable))
    if q:
        like = contains_pattern(q)
        stmt = stmt.where(or_(Device.hostname.ilike(like, escape=LIKE_ESCAPE), Device.display_name.ilike(like, escape=LIKE_ESCAPE), Device.mac.ilike(like, escape=LIKE_ESCAPE)))
    if device_status:
        stmt = stmt.where(Device.status == device_status)
    if online:  # active and heard from lately, as the home page counts them
        stmt = stmt.where(Device.status == DeviceStatus.ACTIVE, Device.last_seen_at >= utcnow() - ONLINE_WINDOW)
    total = await ctx.db.scalar(stmt.with_only_columns(func.count()).order_by(None))
    # Hostnames repeat (a reinstalled or retired PC, a manual entry): the id makes the order total, so pages
    # neither skip nor repeat devices.
    rows = await ctx.db.execute(stmt.order_by(Device.hostname, Device.id).limit(limit).offset(offset))
    return Page(items=[_out(ctx, d) for d in rows.scalars()], total=total or 0)


@router.post("", response_model=DeviceOut, status_code=201)
async def create_device(body: DeviceCreate, ctx: Ctx = Depends(require("core.devices.write", any_room=True))):
    _check_write_in(ctx, body.room_id)
    if body.room_id:
        await ctx.get(Room, body.room_id)
    d = Device(org_id=ctx.org_id, status=DeviceStatus.PENDING, **body.model_dump())
    ctx.db.add(d)
    await ctx.db.flush()
    ctx.audit("core.device.create", d, body.model_dump(mode="json"))
    ctx.emit("core.device.created", _event(d))
    await ctx.commit()
    return d


@router.get("/{device_id}", response_model=DeviceOut)
async def get_device(device_id: uuid.UUID, ctx: Ctx = Depends(require("core.devices.read", any_room=True))):
    d = await ctx.get(Device, device_id)
    ctx.check("core.devices.read", d.room_id)
    return _out(ctx, d)


@router.patch("/{device_id}", response_model=DeviceOut)
async def update_device(
    device_id: uuid.UUID, body: DeviceUpdate, ctx: Ctx = Depends(require("core.devices.write", any_room=True))
):
    d = await ctx.get(Device, device_id)
    _check_write_in(ctx, d.room_id)  # where it is now
    changes = body.model_dump(exclude_unset=True)
    if "room_id" in changes and changes["room_id"] != d.room_id:
        _check_write_in(ctx, changes["room_id"])  # and where it goes
    if changes.get("room_id"):
        await ctx.get(Room, changes["room_id"])
    if "status" in changes and (changes["status"] == DeviceStatus.RETIRED or d.status == DeviceStatus.RETIRED):
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "core.device.use_retire_actions",
            "use POST /devices/{id}/retire to retire a device and POST /devices/{id}/reactivate to bring it back",
        )
    if d.retiring_at is not None and changes.get("status", d.status) != d.status:
        # Refused, not cleared: clearing would silently cancel a leave that is under way (the PC would rejoin).
        raise AppError(status.HTTP_409_CONFLICT, "core.device.retiring", "this device is being retired: cancel the retire first")
    old_room = d.room_id
    for k, v in changes.items():
        setattr(d, k, v)
    details = body.model_dump(mode="json", exclude_unset=True)
    audit_buildings = None  # None: the building of its room, as ctx.audit finds it
    if d.room_id != old_room:
        # A move is about both rooms: the managers of the building it leaves see it go, too.
        details["old_room_id"] = str(old_room) if old_room else None
        rooms = [r for r in (old_room, d.room_id) if r is not None]
        found = (await ctx.db.execute(select(Room.building_id).where(Room.id.in_(rooms), Room.building_id.is_not(None)))).scalars()
        audit_buildings = sorted({b for b in found if b is not None}) or None
    ctx.audit("core.device.update", d, details, building_ids=audit_buildings)
    ctx.emit("core.device.updated", _event(d))
    if d.room_id != old_room:  # now gets the other room's policies
        emit_policy_changed(ctx, device_id=d.id, old_room_id=old_room, room_id=d.room_id)
    await ctx.commit()
    return d


async def _ask_retiring(ctx: Ctx, d: Device) -> bool:
    """Ask every module that is on whether the device must stay (Module.device_retiring: the PC leaves the domain first).
    True: something waits; the caller sets `retiring_at`."""
    org = await ctx.get_org()
    waiting = False
    async with ctx.db.begin_nested():  # all or nothing: a hook that raises leaves no earlier hook's change behind
        for mod in ctx.registry:  # every on module is asked, so each one starts what it must
            if module_on(ctx.registry, org, mod.name) and await mod.device_retiring(ctx.db, d):
                waiting = True
    return waiting


@router.post("/{device_id}/retire", response_model=DeviceOut)
async def retire_device(
    device_id: uuid.UUID, force: bool = False, ctx: Ctx = Depends(require("core.devices.write", any_room=True))
):
    """Retire an active device. A module may ask the retire to wait (Module.device_retiring: the PC leaves the
    domain first): the device then stays active with `retiring_at` set and is retired when that module finishes.
    `force` retires at once, without waiting."""
    d = await ctx.get(Device, device_id)
    _check_write_in(ctx, d.room_id)
    if d.status != DeviceStatus.ACTIVE:
        raise AppError(status.HTTP_409_CONFLICT, "core.device.not_active", "only an active device can be retired", status=d.status)
    waiting = not force and await _ask_retiring(ctx, d)
    if waiting:
        d.retiring_at = datetime.now(UTC)
    else:
        d.status, d.retiring_at = DeviceStatus.RETIRED, None
    ctx.audit("core.device.retire", d, {"hostname": d.hostname, "waiting": waiting, "force": force})
    ctx.emit("core.device.updated", _event(d))
    await ctx.commit()
    return d


@router.post("/{device_id}/cancel-retire", response_model=DeviceOut)
async def cancel_retire(device_id: uuid.UUID, ctx: Ctx = Depends(require("core.devices.write", any_room=True))):
    """Stop a retire that is still waiting (a PC that already left the domain joins it again)."""
    d = await ctx.get(Device, device_id)
    _check_write_in(ctx, d.room_id)
    if d.retiring_at is None:
        raise AppError(status.HTTP_409_CONFLICT, "core.device.not_retiring", "this device is not being retired")
    d.retiring_at = d.uninstall_requested_at = None  # an uninstall that waited for the leave is cancelled with it
    ctx.audit("core.device.retire_cancel", d, {"hostname": d.hostname})
    ctx.emit("core.device.updated", _event(d))
    await ctx.commit()
    return d


@router.post("/{device_id}/reactivate", response_model=DeviceOut)
async def reactivate_device(device_id: uuid.UUID, ctx: Ctx = Depends(require("core.devices.write", any_room=True))):
    """Bring a retired device back: its agent resumes with its old key, and modules turn it back on (a domain PC rejoins)."""
    d = await ctx.get(Device, device_id)
    _check_write_in(ctx, d.room_id)
    if d.status != DeviceStatus.RETIRED:
        raise AppError(status.HTTP_409_CONFLICT, "core.device.not_retired", "only a retired device can be reactivated", status=d.status)
    d.status, d.retiring_at, d.uninstall_requested_at = DeviceStatus.ACTIVE, None, None
    ctx.audit("core.device.reactivate", d, {"hostname": d.hostname})
    ctx.emit("core.device.updated", _event(d))
    await ctx.commit()
    return d


async def remove_device(ctx: Ctx, d: Device, details: dict | None = None, actor: tuple[str, str] | None = None) -> None:
    """Delete a device with its assignments, audited and announced (shared with the agent's "I was uninstalled")."""
    for mod in ctx.registry:  # while the device's rows still exist (the directory notes the PC left the domain)
        await mod.device_removing(ctx.db, d)
    removed = await remove_assignments_for(ctx, TargetType.DEVICE, d.id)
    ctx.audit("core.device.delete", d, {"hostname": d.hostname, "removed_assignments": removed, **(details or {})}, actor=actor)
    ctx.emit("core.device.deleted", _event(d))
    emit_policy_changed(ctx, device_id=d.id)
    await ctx.db.delete(d)
    await ctx.commit()


@router.delete("/{device_id}", status_code=204, response_model=None, responses={202: {"model": DeviceOut}})
async def delete_device(
    device_id: uuid.UUID, response: Response, ctx: Ctx = Depends(require("core.devices.write", any_room=True)),
) -> DeviceOut | None:
    """Delete a device. An active device whose agent reports the "uninstall" capability is wiped first (202, the
    device): the PC leaves the domain if SMP joined it, its agent uninstalls itself and removes its files, and the
    agent's confirmation deletes the device. Meanwhile it stays, with `uninstall_requested_at` set. A PC that SMP
    joined to its domain leaves it first (`retiring_at` is set meanwhile: the agent is told to uninstall once it has
    left, see Module.uninstall_blocked). Everything else (an old agent, a retired device) is deleted at once (204),
    and so is a device whose uninstall is already pending: the way out when the PC never comes back.
    (Retire keeps the agent installed.)"""
    d = await ctx.get(Device, device_id)
    _check_write_in(ctx, d.room_id)
    if d.status != DeviceStatus.ACTIVE or "uninstall" not in (d.agent_capabilities or []) or d.uninstall_requested_at is not None:
        await remove_device(ctx, d)
        return None
    d.uninstall_requested_at = datetime.now(UTC)
    # The agent that can't leave uninstalls at once; the audit says which way it went.
    leaving = "domain_leave" in (d.agent_capabilities or []) and await _ask_retiring(ctx, d)
    if leaving:
        d.retiring_at = d.retiring_at or d.uninstall_requested_at
    ctx.audit("core.device.uninstall_request", d, {"hostname": d.hostname, "leaving_domain": leaving})
    ctx.emit("core.device.updated", _event(d))  # wakes the PC's long-polling heartbeat
    await ctx.commit()
    response.status_code = status.HTTP_202_ACCEPTED
    return DeviceOut.model_validate(d)


@router.get("/{device_id}/effective-policies")
async def device_effective_policies(
    device_id: uuid.UUID, ctx: Ctx = Depends(require("core.devices.read", any_room=True))
) -> dict[str, dict]:
    """What applies to this device right now, per policy kind, and why."""
    d = await ctx.get(Device, device_id)
    ctx.check("core.devices.read", d.room_id)
    result = await effective_policies(ctx.db, ctx.org_id, device=d)
    return {kind: ep.as_dict() for kind, ep in result.items()}
