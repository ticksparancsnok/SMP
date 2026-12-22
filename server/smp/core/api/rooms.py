# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import ipaddress
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import column, func, select, table

from smp.core.api import ORMModel
from smp.core.context import Ctx, require
from smp.core.errors import AppError
from smp.core.inputs import FreeText, Name, not_null
from smp.core.models import Building, Device, RoleAssignment, Room, TargetType
from smp.core.policy import emit_policy_changed, remove_assignments_for

router = APIRouter(prefix="/rooms", tags=["rooms"])

# The software module's assignments (its table; core doesn't import module models). The table exists whether
# or not the module is on, so a room with software assigned is never deleted from under it.
_SOFTWARE_ASSIGNMENTS = table("software_assignments", column("room_id"))


def _normalise_subnets(v: list[str] | None) -> list[str] | None:
    if v is None:
        return v
    return [str(ipaddress.ip_network(s, strict=False)) for s in v]


MAX_SUBNETS = 256


class RoomLayout(BaseModel):
    """The prebuilt seating plan of a room (the Monitoring page starts from it): `rows` x `cols` cells, and
    `positions` maps device id -> (row, col), 0-based."""

    rows: int = Field(4, ge=1, le=20)
    cols: int = Field(6, ge=1, le=20)
    positions: dict[uuid.UUID, tuple[int, int]] = {}


class RoomIn(BaseModel):
    name: Name
    building_id: uuid.UUID | None = None
    description: FreeText = ""
    subnets: list[str] = Field([], max_length=MAX_SUBNETS)
    layout: RoomLayout | None = None

    v_subnets = field_validator("subnets")(_normalise_subnets)


class RoomUpdate(BaseModel):
    """Only what is sent changes; null only for building_id."""

    name: Name | None = None
    building_id: uuid.UUID | None = None  # null moves the room out of its building
    description: FreeText | None = None
    subnets: list[str] | None = Field(None, max_length=MAX_SUBNETS)
    layout: RoomLayout | None = None  # null clears the prebuilt seating plan

    v_subnets = field_validator("subnets")(_normalise_subnets)
    v_null = field_validator("name", "description", "subnets", mode="before")(not_null)


class RoomOut(ORMModel):
    id: uuid.UUID
    name: str
    building_id: uuid.UUID | None
    building: str  # the building's name, "" if none (read-only: set building_id)
    description: str
    subnets: list[str]
    layout: RoomLayout | None = None  # the prebuilt seating plan, if any
    device_count: int = 0


def _out(room: Room, count: int = 0) -> RoomOut:
    b = room.building
    return RoomOut(
        id=room.id,
        name=room.name,
        building_id=b.id if b else None,
        building=b.name if b else "",
        description=room.description,
        subnets=room.subnets,
        layout=RoomLayout.model_validate(room.layout) if room.layout else None,
        device_count=count,
    )


async def _building(ctx: Ctx, building_id: uuid.UUID | None) -> Building | None:
    """The building (of this org) a request names, or 404; None for no building."""
    return await ctx.get(Building, building_id) if building_id is not None else None


def _check_subnets(ctx: Ctx) -> None:
    """Subnets map IP addresses to rooms school-wide (devices whose room follows the
    network, DNS, agents without a room): a broad subnet on one room would pull other
    buildings' machines into it. So only an org-wide grant (school managers, admins)
    may set them; building managers manage their rooms without them."""
    if not ctx.principal.can("core.rooms.write"):  # type: ignore[union-attr]
        raise AppError(
            status.HTTP_403_FORBIDDEN, "rooms.subnets_unit_only", "only unit-level roles may set a room's subnets"
        )


def _check_write_in(ctx: Ctx, building_id: uuid.UUID | None) -> None:
    """The caller may write rooms in this building (None: rooms in no building, which
    only an org-wide grant reaches). Checked before the building is looked up, so a
    manager can't tell another building's id from a missing one."""
    if building_id is None:
        ctx.check("core.rooms.write")
    else:
        ctx.check("core.rooms.write", building_id=building_id)


async def _check_name_free(ctx: Ctx, name: str, building: Building | None, own_id: uuid.UUID | None = None) -> None:
    """A room's name is unique within its building (two buildings may each have a "Lab 1"; the rooms in no building
    are unique among themselves). Checked here for a clear answer; the database's constraint stays the backstop for
    two requests at the same moment. Not told: which room has it (it may be one the caller can't see)."""
    stmt = select(Room.id).where(
        Room.org_id == ctx.org_id,
        Room.name == name,
        Room.building_id == building.id if building is not None else Room.building_id.is_(None),
    )
    if own_id is not None:
        stmt = stmt.where(Room.id != own_id)
    if await ctx.db.scalar(stmt) is not None:
        raise AppError(
            status.HTTP_409_CONFLICT,
            "rooms.name_taken",
            f"a room named {name!r} already exists in {'that building' if building else 'no building'}",
            name=name,
            building=building.name if building else "",
        )


async def _layout_json(ctx: Ctx, room_id: uuid.UUID | None, layout: RoomLayout | None) -> dict | None:
    """The layout as stored, after checking that its computers are in the room (a new room has none) and sit on
    distinct cells of the grid."""
    if layout is None:
        return None
    in_room: set[uuid.UUID] = set()
    if room_id is not None:
        in_room = set((await ctx.db.execute(select(Device.id).where(Device.org_id == ctx.org_id, Device.room_id == room_id))).scalars())
    seen: set[tuple[int, int]] = set()
    for device_id, (r, c) in layout.positions.items():
        if device_id not in in_room:
            raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "rooms.bad_layout", "a placed computer isn't in this room")
        if not (0 <= r < layout.rows and 0 <= c < layout.cols) or (r, c) in seen:
            raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "rooms.bad_layout", "positions must be distinct cells of the grid")
        seen.add((r, c))
    return {"rows": layout.rows, "cols": layout.cols, "positions": {str(k): list(v) for k, v in layout.positions.items()}}


def _layout_audit(stored: dict | None) -> dict | None:
    """What the audit entry says about a layout: its size and how many computers are placed, not the whole plan."""
    return None if stored is None else {"rows": stored["rows"], "cols": stored["cols"], "placed": len(stored["positions"])}


async def _device_count(ctx: Ctx, room_id: uuid.UUID) -> int:
    return (await ctx.db.scalar(select(func.count()).where(Device.room_id == room_id))) or 0


def _event(r: Room) -> dict:
    return {"id": str(r.id), "name": r.name}


@router.get("", response_model=list[RoomOut])
async def list_rooms(ctx: Ctx = Depends(require("core.rooms.read", any_room=True))):
    counts = (
        select(Device.room_id, func.count().label("n"))
        .where(Device.org_id == ctx.org_id)
        .group_by(Device.room_id)
        .subquery()
    )
    stmt = ctx.select(Room, func.coalesce(counts.c.n, 0)).outerjoin(counts, counts.c.room_id == Room.id).order_by(Room.name)
    allowed = ctx.principal.rooms_with("core.rooms.read")
    if allowed is not None:
        stmt = stmt.where(Room.id.in_(allowed))
    return [_out(r, n) for r, n in (await ctx.db.execute(stmt)).all()]


@router.post("", response_model=RoomOut, status_code=201)
async def create_room(body: RoomIn, ctx: Ctx = Depends(require("core.rooms.write", any_room=True))):
    _check_write_in(ctx, body.building_id)
    if body.subnets:
        _check_subnets(ctx)
    building = await _building(ctx, body.building_id)
    await _check_name_free(ctx, body.name, building)
    layout = await _layout_json(ctx, None, body.layout)
    room = Room(org_id=ctx.org_id, building=building, layout=layout, **body.model_dump(exclude={"building_id", "layout"}))
    ctx.db.add(room)
    await ctx.db.flush()
    ctx.audit("core.room.create", room, body.model_dump(mode="json", exclude={"layout"}) | {"layout": _layout_audit(layout)})
    ctx.emit("core.room.created", _event(room))
    await ctx.commit()
    return _out(room)


@router.get("/{room_id}", response_model=RoomOut)
async def get_room(room_id: uuid.UUID, ctx: Ctx = Depends(require("core.rooms.read", any_room=True))):
    room = await ctx.get(Room, room_id)
    ctx.check("core.rooms.read", room.id)
    return _out(room, await _device_count(ctx, room.id))


@router.patch("/{room_id}", response_model=RoomOut)
async def update_room(
    room_id: uuid.UUID, body: RoomUpdate, ctx: Ctx = Depends(require("core.rooms.write", any_room=True))
):
    room = await ctx.get(Room, room_id)
    ctx.check("core.rooms.write", room_id=room.id)  # the room's current building
    changes = body.model_dump(exclude_unset=True)
    if "subnets" in changes and changes["subnets"] is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "subnets cannot be null")
    stored = None
    if "layout" in changes:  # checked and stored as JSON; the audit entry gets its size only
        stored = await _layout_json(ctx, room.id, body.layout)
        changes["layout"] = _layout_audit(stored)
    subnets_changed = "subnets" in changes and changes["subnets"] != room.subnets
    if subnets_changed:
        _check_subnets(ctx)
    audit_buildings = None  # None: the room's building, as ctx.audit finds it
    moved = False
    if "building_id" in changes:
        old_id = room.building_id
        if changes["building_id"] != old_id:
            _check_write_in(ctx, changes["building_id"])  # the destination, too
        new = await _building(ctx, changes.pop("building_id"))
        moved = (new.id if new else None) != old_id
        if moved or "name" in changes:  # before the room changes (a query would flush it)
            await _check_name_free(ctx, changes.get("name", room.name), new, own_id=room.id)
        room.building, room.building_id = new, new.id if new else None
        changes["building_id"] = str(new.id) if new else None  # JSON for the audit entry
        audit_buildings = [i for i in (old_id, room.building_id) if i is not None] or None
    elif "name" in changes:
        await _check_name_free(ctx, changes["name"], room.building, own_id=room.id)
    for k, v in changes.items():
        if k not in ("building_id", "layout"):
            setattr(room, k, v)
    if "layout" in changes:
        room.layout = stored
    ctx.audit("core.room.update", room, changes, building_ids=audit_buildings)
    ctx.emit("core.room.updated", _event(room))
    if subnets_changed or moved:  # IP -> room mapping changed, or the room's building-level policies
        emit_policy_changed(ctx, room_id=room.id)
    await ctx.commit()
    return _out(room, await _device_count(ctx, room.id))


@router.delete("/{room_id}", status_code=204)
async def delete_room(room_id: uuid.UUID, ctx: Ctx = Depends(require("core.rooms.write", any_room=True))):
    room = await ctx.get(Room, room_id)
    ctx.check("core.rooms.write", room_id=room.id)
    # Roles and software given for this room would go with it (ON DELETE CASCADE) without a trace: a teacher
    # whose only role it was would be left with none (and lose her domain account). So the delete is refused
    # until they are removed.
    roles = (await ctx.db.scalar(select(func.count()).where(RoleAssignment.room_id == room.id))) or 0
    software = (await ctx.db.scalar(select(func.count()).where(_SOFTWARE_ASSIGNMENTS.c.room_id == room.id))) or 0
    if roles or software:
        raise AppError(
            409,
            "rooms.in_use",
            "roles or software are still assigned for this room: remove them first",
            roles=roles,
            software=software,
        )
    removed = await remove_assignments_for(ctx, TargetType.ROOM, room.id)
    ctx.audit("core.room.delete", room, {"name": room.name, "removed_assignments": removed})
    ctx.emit("core.room.deleted", _event(room))
    emit_policy_changed(ctx, room_id=room.id)  # its devices and subnets lose the room's policies
    await ctx.db.delete(room)
    await ctx.commit()
