# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, IPvAnyAddress, ValidationError, field_validator, model_validator
from sqlalchemy import ColumnElement, case, func, or_, select

from smp.core.api import ORMModel
from smp.core.api.users import group_visible
from smp.core.context import Ctx, get_ctx, require
from smp.core.db import utcnow
from smp.core.errors import AppError
from smp.core.inputs import FreeText, Name, UtcDatetime, check_timezone, not_null, zone_name
from smp.core.lessons import MODULE as TIMETABLE
from smp.core.lessons import lessons_on
from smp.core.models import (
    Building,
    Device,
    Group,
    GroupMember,
    Policy,
    PolicyAssignment,
    Room,
    Schedule,
    TargetType,
    User,
)
from smp.core.policy import (
    TARGET_MODELS,
    assignment_buildings,
    assignment_scope,
    effective_policies,
    emit_policy_changed,
    group_within,
    lesson_matches,
    resolve_ip,
    user_within,
    validate_windows,
)

router = APIRouter(tags=["policies"])

MAX_WINDOWS = 200  # time windows of one schedule (a week of lessons is about 50)


# --------------------------------------------------------------------------- schemas


class PolicyIn(BaseModel):
    kind: str = Field(max_length=64)
    name: Name
    description: FreeText = ""
    data: dict[str, Any] = {}
    building_id: uuid.UUID | None = None  # owner; None = school-wide (school level edits it)


class PolicyUpdate(BaseModel):
    """Only what is sent changes; null only for building_id."""

    name: Name | None = None
    description: FreeText | None = None
    data: dict[str, Any] | None = None
    building_id: uuid.UUID | None = None  # owner; send null to make it school-wide

    v_null = field_validator("name", "description", "data", mode="before")(not_null)


class PolicyOut(ORMModel):
    id: uuid.UUID
    building_id: uuid.UUID | None
    kind: str
    name: str
    description: str
    data: dict[str, Any]
    updated_at: datetime


class ScheduleIn(BaseModel):
    name: Name
    timezone: str | None = None  # left out: the school's time zone (new), or the schedule's own (replace)
    windows: list[dict[str, Any]] = Field([], max_length=MAX_WINDOWS)
    building_id: uuid.UUID | None = None  # owner; None = school-wide (school level edits it)

    @field_validator("windows")
    @classmethod
    def _windows(cls, v):
        validate_windows(v)
        return v

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v):
        return v if v is None else check_timezone(v)  # ValueError (422) for an unknown zone


class ScheduleOut(ORMModel):
    id: uuid.UUID
    building_id: uuid.UUID | None
    name: str
    timezone: str
    windows: list[dict[str, Any]]


class AssignmentIn(BaseModel):
    policy_id: uuid.UUID
    target_type: TargetType
    target_id: uuid.UUID | None = None
    schedule_id: uuid.UUID | None = None
    # Only while the timetable has a lesson on in the computer's room (a group or user target: while they have one),
    # and with lesson_group_id only a lesson of that class: such a policy follows the class from room to room.
    during_lessons: bool = False
    lesson_group_id: uuid.UUID | None = None
    priority: int = Field(0, ge=-1000, le=1000)
    starts_at: UtcDatetime | None = None
    ends_at: UtcDatetime | None = None
    enabled: bool = True
    label: str = Field("", max_length=100)  # PolicyAssignment.label is a String(100)

    @model_validator(mode="after")
    def _target(self):
        if (self.target_type == TargetType.ORG) != (self.target_id is None):
            raise ValueError("target_id is required unless target_type is 'org' (and must be empty then)")
        if self.starts_at and self.ends_at and self.ends_at <= self.starts_at:
            raise ValueError("ends_at must be after starts_at")
        if self.lesson_group_id and not self.during_lessons:
            raise ValueError("lesson_group_id needs during_lessons")
        if self.lesson_group_id and self.target_type in (TargetType.GROUP, TargetType.USER):
            raise ValueError("lesson_group_id is for targets with computers, not for a group or a user")
        return self


class AssignmentOut(ORMModel):
    id: uuid.UUID
    policy_id: uuid.UUID
    target_type: str
    target_id: uuid.UUID | None
    schedule_id: uuid.UUID | None
    during_lessons: bool
    lesson_group_id: uuid.UUID | None
    priority: int
    starts_at: datetime | None
    ends_at: datetime | None
    enabled: bool
    label: str
    created_by: uuid.UUID | None
    # Display name of the target (room/group name, hostname, "Name (username)"); None
    # for the whole school or when the target no longer exists. Filled by the list.
    target_name: str | None = None
    lesson_group_name: str | None = None  # likewise
    # during_lessons: is such a lesson on right now (for a building or the school: in any of its rooms)? Else None.
    lesson_on: bool | None = None


# --------------------------------------------------------------------------- policies


def _validate_policy_data(ctx: Ctx, kind: str, data: dict[str, Any]) -> dict[str, Any]:
    model = ctx.registry.policy_model(kind)
    if model is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"no enabled module defines policies of kind {kind!r}")
    try:
        return model.model_validate(data).model_dump(mode="json")
    except ValidationError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, e.errors(include_url=False)) from e


async def _require_kind_on(ctx: Ctx, kind: str) -> None:
    """Policies of a module the school switched off can be neither made nor changed (their rows are kept)."""
    if not await ctx.module_on(kind):
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "module.disabled", f"module {kind!r} is switched off for this school", module=kind
        )


def _deny(perm: str) -> AppError:
    return AppError(status.HTTP_403_FORBIDDEN, "permission.missing", f"missing permission {perm}", permission=perm)


def _check_kind_perm(ctx: Ctx, kind: str) -> None:
    """Some kinds (registry: SYSTEM-level writes) need an extra school-wide permission for every write and (un)assign."""
    if (module := ctx.registry.get(kind)) is not None and module.policy_permission:
        ctx.check(module.policy_permission)


async def _check_owner(ctx: Ctx, building_id: uuid.UUID | None) -> None:
    """May the caller write policies/schedules owned by this building (None = school-wide,
    which needs the org-wide grant)? A building that doesn't exist is a 404."""
    ctx.check("core.policies.write", building_id=building_id)
    if building_id is not None:
        await ctx.get(Building, building_id)


def _used_elsewhere() -> AppError:
    return AppError(
        status.HTTP_403_FORBIDDEN, "core.policy.used_elsewhere",
        "it is also assigned outside your buildings: only the school level can change it",
    )


async def _check_not_used_elsewhere(ctx: Ctx, used_by: ColumnElement[bool]) -> None:
    """A building's policy or schedule that the school level also assigned outside that building (the whole school,
    another building's room): changing it would change those places too, so only the school level may."""
    p = ctx.principal
    assert p is not None
    mine = p.buildings_with("core.policies.write")
    if mine is None:
        return
    for a in (await ctx.db.execute(select(PolicyAssignment).where(PolicyAssignment.org_id == ctx.org_id, used_by))).scalars():
        kind = TargetType(a.target_type)
        if kind in (TargetType.GROUP, TargetType.USER) and a.target_id is not None:
            if await _within_managed(ctx, kind, a.target_id):  # entirely: a school-wide role counts as outside
                continue
            raise _used_elsewhere()
        target = None if kind == TargetType.ORG or a.target_id is None else await ctx.db.get(TARGET_MODELS[kind], a.target_id)
        if kind != TargetType.ORG and target is None:
            continue  # its target was deleted: it applies nowhere
        buildings = await assignment_buildings(ctx.db, kind, target)
        if not buildings or not set(buildings) <= mine:
            raise _used_elsewhere()


def _readable_buildings(ctx: Ctx) -> set[uuid.UUID] | None:
    """Buildings whose own policies/schedules the caller may read; None = all."""
    assert ctx.principal is not None
    return ctx.principal.buildings_with("core.policies.read")


def _readable_owner(ctx: Ctx, model: type[Policy] | type[Schedule]) -> ColumnElement[bool] | None:
    """Policies/schedules the caller may list: all with an org-wide read, else the
    school-wide ones (a manager assigns those) and those owned by their buildings."""
    buildings = _readable_buildings(ctx)
    if buildings is None:
        return None
    return or_(model.building_id.is_(None), model.building_id.in_(list(buildings)))


def _may_use(ctx: Ctx, owner_id: uuid.UUID | None) -> bool:
    """May the caller put a policy/schedule with this owner into an assignment? Anyone
    with an org-wide assign grant may; the rest only school-wide ones and their own
    buildings' (a room teacher only school-wide ones)."""
    p = ctx.principal
    assert p is not None
    return p.can("core.policies.assign") or owner_id is None or owner_id in p.scope_building_ids


@router.get("/policies", response_model=list[PolicyOut])
async def list_policies(kind: str | None = None, ctx: Ctx = Depends(require("core.policies.read", any_room=True))):
    stmt = ctx.select(Policy).order_by(Policy.kind, Policy.name)
    if off := (await ctx.get_org()).disabled_modules:
        stmt = stmt.where(Policy.kind.not_in(off))
    if (visible := _readable_owner(ctx, Policy)) is not None:
        stmt = stmt.where(visible)
    if kind:
        stmt = stmt.where(Policy.kind == kind)
    return list((await ctx.db.execute(stmt)).scalars())


@router.post("/policies", response_model=PolicyOut, status_code=201)
async def create_policy(body: PolicyIn, ctx: Ctx = Depends(require("core.policies.write", any_room=True))):
    await _check_owner(ctx, body.building_id)
    _check_kind_perm(ctx, body.kind)
    data = _validate_policy_data(ctx, body.kind, body.data)
    await _require_kind_on(ctx, body.kind)
    p = Policy(
        org_id=ctx.org_id,
        building_id=body.building_id,
        kind=body.kind,
        name=body.name,
        description=body.description,
        data=data,
    )
    ctx.db.add(p)
    await ctx.db.flush()
    ctx.audit(
        "core.policy.create",
        p,
        {"kind": p.kind, "name": p.name, "data": data, "building_id": _str_or_none(p.building_id)},
    )
    await ctx.commit()
    return p


@router.get("/policies/{policy_id}", response_model=PolicyOut)
async def get_policy(policy_id: uuid.UUID, ctx: Ctx = Depends(require("core.policies.read", any_room=True))):
    p = await ctx.get(Policy, policy_id)
    buildings = _readable_buildings(ctx)
    if buildings is not None and p.building_id is not None and p.building_id not in buildings:
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "Policy not found", entity="Policy")
    return p


@router.patch("/policies/{policy_id}", response_model=PolicyOut)
async def update_policy(
    policy_id: uuid.UUID, body: PolicyUpdate, ctx: Ctx = Depends(require("core.policies.write", any_room=True))
):
    p = await ctx.get(Policy, policy_id)
    _check_kind_perm(ctx, p.kind)
    await _require_kind_on(ctx, p.kind)
    changes = body.model_dump(exclude_unset=True)
    old_owner = p.building_id
    await _check_owner(ctx, old_owner)
    if "building_id" in changes and changes["building_id"] != old_owner:
        await _check_owner(ctx, changes["building_id"])  # moving it needs both ends
    await _check_not_used_elsewhere(ctx, PolicyAssignment.policy_id == p.id)
    if changes.get("data") is not None:
        changes["data"] = _validate_policy_data(ctx, p.kind, changes["data"])
    old = {k: (_str_or_none(getattr(p, k)) if k == "building_id" else getattr(p, k)) for k in changes}
    for k, v in changes.items():
        if v is not None or k == "building_id":
            setattr(p, k, v)
    owners = [b for b in {old_owner, p.building_id} if b is not None]
    ctx.audit(
        "core.policy.update",
        p,
        {**{k: (_str_or_none(v) if k == "building_id" else v) for k, v in changes.items()}, "old": old},
        building_ids=owners or None,
    )
    emit_policy_changed(ctx, policy_id=p.id, kind=p.kind)
    await ctx.commit()
    return p


@router.delete("/policies/{policy_id}", status_code=204)
async def delete_policy(policy_id: uuid.UUID, ctx: Ctx = Depends(require("core.policies.write", any_room=True))):
    p = await ctx.get(Policy, policy_id)
    await _check_owner(ctx, p.building_id)
    _check_kind_perm(ctx, p.kind)
    await _check_not_used_elsewhere(ctx, PolicyAssignment.policy_id == p.id)
    # Its assignments go with it. Each is removed and audited here (not left to the database's cascade),
    # with the buildings of its target, so the managers of the rooms it applied to see that it is gone.
    assignments = (
        await ctx.db.execute(select(PolicyAssignment).where(PolicyAssignment.org_id == ctx.org_id,
                                                            PolicyAssignment.policy_id == p.id))
    ).scalars().all()
    for a in assignments:
        target: Any = None
        if a.target_type != TargetType.ORG and a.target_id is not None:
            target = await ctx.db.get(TARGET_MODELS[TargetType(a.target_type)], a.target_id)
            if target is not None and target.org_id != ctx.org_id:
                target = None
        ctx.audit(
            "core.policy.unassign",
            a,
            {"policy_id": str(p.id), "policy_name": p.name, "kind": p.kind, "target_type": a.target_type,
             "target_id": _str_or_none(a.target_id), "reason": "policy deleted"},
            building_ids=await assignment_buildings(ctx.db, TargetType(a.target_type), target),
        )
        await ctx.db.delete(a)
    ctx.audit("core.policy.delete", p, {"kind": p.kind, "name": p.name, "removed_assignments": len(assignments)})
    emit_policy_changed(ctx, policy_id=p.id, kind=p.kind)
    await ctx.db.delete(p)
    await ctx.commit()


def _str_or_none(v: Any) -> str | None:
    return str(v) if v is not None else None


# --------------------------------------------------------------------------- schedules


@router.get("/schedules", response_model=list[ScheduleOut])
async def list_schedules(ctx: Ctx = Depends(require("core.policies.read", any_room=True))):
    stmt = ctx.select(Schedule).order_by(Schedule.name)
    if (visible := _readable_owner(ctx, Schedule)) is not None:
        stmt = stmt.where(visible)
    return list((await ctx.db.execute(stmt)).scalars())


@router.post("/schedules", response_model=ScheduleOut, status_code=201)
async def create_schedule(body: ScheduleIn, ctx: Ctx = Depends(require("core.policies.write", any_room=True))):
    await _check_owner(ctx, body.building_id)
    s = Schedule(org_id=ctx.org_id, **body.model_dump(exclude={"timezone"}),
                 timezone=body.timezone or zone_name((await ctx.get_org()).timezone))
    ctx.db.add(s)
    await ctx.db.flush()
    ctx.audit("core.schedule.create", s, {**body.model_dump(mode="json"), "timezone": s.timezone})
    await ctx.commit()
    return s


@router.put("/schedules/{schedule_id}", response_model=ScheduleOut)
async def replace_schedule(
    schedule_id: uuid.UUID, body: ScheduleIn, ctx: Ctx = Depends(require("core.policies.write", any_room=True))
):
    s = await ctx.get(Schedule, schedule_id)
    old_owner = s.building_id
    # A body without building_id keeps the current owner (an old client must not turn a
    # building's schedule into a school-wide one by accident); an explicit null does.
    values = body.model_dump(exclude={"building_id"} if "building_id" not in body.model_fields_set else set())
    if values.get("timezone") is None:
        values.pop("timezone", None)  # left out: it keeps its own
    new_owner = values.get("building_id", old_owner)
    await _check_owner(ctx, old_owner)
    if new_owner != old_owner:
        await _check_owner(ctx, new_owner)
    await _check_not_used_elsewhere(ctx, PolicyAssignment.schedule_id == s.id)
    # Its times decide when the policies assigned with it apply, so their kinds' extra permission counts here too.
    kinds = await ctx.db.scalars(
        select(Policy.kind).join(PolicyAssignment, PolicyAssignment.policy_id == Policy.id)
        .where(PolicyAssignment.org_id == ctx.org_id, PolicyAssignment.schedule_id == s.id).distinct()
    )
    for kind in kinds:
        _check_kind_perm(ctx, kind)
    for k, v in values.items():
        setattr(s, k, v)
    owners = [b for b in {old_owner, new_owner} if b is not None]
    ctx.audit("core.schedule.update", s, {**body.model_dump(mode="json"), "timezone": s.timezone}, building_ids=owners or None)
    emit_policy_changed(ctx, schedule_id=s.id)
    await ctx.commit()
    return s


@router.delete("/schedules/{schedule_id}", status_code=204)
async def delete_schedule(
    schedule_id: uuid.UUID, ctx: Ctx = Depends(require("core.policies.write", any_room=True))
):
    s = await ctx.get(Schedule, schedule_id)
    await _check_owner(ctx, s.building_id)
    # The FK is ON DELETE SET NULL, which would silently turn "only during lessons"
    # into "always". Make the admin remove or change those assignments first.
    in_use = await ctx.db.scalar(
        select(func.count()).where(PolicyAssignment.org_id == ctx.org_id, PolicyAssignment.schedule_id == s.id)
    )
    if in_use:
        raise AppError(
            status.HTTP_409_CONFLICT,
            "policies.schedule_in_use",
            f"schedule is used by {in_use} policy assignment(s); remove those first",
            count=in_use,
        )
    ctx.audit("core.schedule.delete", s, {"name": s.name})
    emit_policy_changed(ctx, schedule_id=s.id)
    await ctx.db.delete(s)
    await ctx.commit()


# --------------------------------------------------------------------------- assignments


async def _assigner(ctx: Ctx = Depends(get_ctx)) -> Ctx:
    """Gate for the assignment endpoints: some assign grant (rooms) or a policy-write
    grant (buildings). The target decides in _check_assign."""
    p = ctx.principal
    assert p is not None
    if not (p.can_anywhere("core.policies.assign") or p.can_anywhere("core.policies.write")):
        raise _deny("core.policies.assign")
    return ctx


async def _check_assign(
    ctx: Ctx, target_type: TargetType, target_id: uuid.UUID | None, *, allow_missing: bool = False
) -> Any:
    """May the caller assign policies to / remove them from this target? Returns the
    target object (None for the org or a vanished target).

      org            only an org-wide assign grant
      room, device   assign for that room (teachers: their rooms; managers: the rooms of
                     their buildings); a device in no room: org-wide grant only
      building       org-wide assign, or core.policies.write for that building
      group, user    org-wide assign, or core.policies.write where the group lies in
                     buildings the caller manages entirely (>= 1), or the user's roles
                     all lie in such buildings (>= 1)

    allow_missing: when removing an assignment whose target no longer exists, don't
    404; only an org-wide grant may remove it."""
    obj: Any = None
    if target_type != TargetType.ORG and target_id is not None:
        model = TARGET_MODELS[target_type]
        obj = await ctx.db.get(model, target_id)
        if obj is None or obj.org_id != ctx.org_id:
            obj = None
            if not allow_missing:
                raise AppError(status.HTTP_404_NOT_FOUND, "not_found", f"{model.__name__} not found", entity=model.__name__)
    p = ctx.principal
    assert p is not None
    if p.can("core.policies.assign"):
        return obj
    if target_type == TargetType.ROOM:
        ctx.check("core.policies.assign", obj.id if obj else None)
    elif target_type == TargetType.DEVICE:
        ctx.check("core.policies.assign", obj.room_id if obj else None)
    elif target_type == TargetType.BUILDING and obj is not None:
        ctx.check("core.policies.write", building_id=obj.id)
    elif target_type in (TargetType.GROUP, TargetType.USER) and obj is not None:
        if not await _within_managed(ctx, target_type, obj.id):
            raise _deny("core.policies.write")
    else:
        raise _deny("core.policies.assign")
    return obj


async def _within_managed(ctx: Ctx, target_type: TargetType, target_id: uuid.UUID) -> bool:
    """Does this group/user lie entirely in buildings where the caller may write policies?"""
    assert ctx.principal is not None
    buildings = ctx.principal.buildings_with("core.policies.write")
    if buildings is None:  # an org-wide write grant
        return True
    within = group_within if target_type == TargetType.GROUP else user_within
    return bool(await ctx.db.scalar(select(within(target_id, buildings))))


def _check_usable(ctx: Ctx, policy: Policy, schedule: Schedule | None) -> None:
    """The caller may only assign what they could see: school-wide policies/schedules
    and those of their own buildings (see _may_use)."""
    if not _may_use(ctx, policy.building_id) or (schedule is not None and not _may_use(ctx, schedule.building_id)):
        raise _deny("core.policies.assign")


@router.get("/policy-assignments", response_model=list[AssignmentOut])
async def list_assignments(
    ctx: Ctx = Depends(require("core.policies.read", any_room=True)),
    policy_id: uuid.UUID | None = None,
    target_type: TargetType | None = None,
    target_id: uuid.UUID | None = None,
):
    stmt = ctx.select(PolicyAssignment).order_by(PolicyAssignment.created_at)
    assert ctx.principal is not None
    if (in_scope := assignment_scope(ctx.principal)) is not None:
        stmt = stmt.where(in_scope)
    if policy_id:
        stmt = stmt.where(PolicyAssignment.policy_id == policy_id)
    if target_type:
        stmt = stmt.where(PolicyAssignment.target_type == target_type)
    if target_id:
        stmt = stmt.where(PolicyAssignment.target_id == target_id)
    rows = list((await ctx.db.execute(stmt)).scalars())
    names = await _target_names(ctx, rows)
    on = await _lesson_on(ctx, [a for a in rows if a.during_lessons])
    return [
        AssignmentOut.model_validate(a).model_copy(update={
            "target_name": names.get((a.target_type, a.target_id)),
            "lesson_group_name": names.get((TargetType.GROUP.value, a.lesson_group_id)),
            "lesson_on": on.get(a.id),
        })
        for a in rows
    ]


async def _lesson_on(ctx: Ctx, rows: list[PolicyAssignment]) -> dict[uuid.UUID, bool]:
    """For each "during lessons" assignment: is a lesson it waits for on right now, somewhere in its target?"""
    if not rows:
        return {}
    lessons = await lessons_on(ctx.db, ctx.org_id, utcnow())
    if not lessons:
        return dict.fromkeys((a.id for a in rows), False)
    targets = {tt: {a.target_id for a in rows if a.target_type == tt} for tt in TargetType}
    in_use = {x.room_id for x in lessons if x.room_id is not None}
    building_of = {r: b for r, b in await ctx.db.execute(select(Room.id, Room.building_id).where(Room.id.in_(in_use)))}
    devices = await ctx.db.execute(select(Device.id, Device.room_id).where(Device.id.in_(targets[TargetType.DEVICE])))
    room_of: dict[uuid.UUID | None, uuid.UUID | None] = {d: r for d, r in devices}
    groups_of: dict[uuid.UUID | None, set[uuid.UUID]] = {}
    for u, g in await ctx.db.execute(
        select(GroupMember.user_id, GroupMember.group_id).where(GroupMember.user_id.in_(targets[TargetType.USER]))
    ):
        groups_of.setdefault(u, set()).add(g)

    def rooms(a: PolicyAssignment) -> set[uuid.UUID]:
        if a.target_type == TargetType.ORG:
            return in_use
        if a.target_type == TargetType.BUILDING:
            return {r for r in in_use if building_of.get(r) == a.target_id}
        room = a.target_id if a.target_type == TargetType.ROOM else room_of.get(a.target_id)
        return {room} if room else set()

    return {
        a.id: lesson_matches(a, lessons, rooms=rooms(a), user_id=a.target_id, user_groups=groups_of.get(a.target_id, ())) for a in rows
    }


async def _target_names(ctx: Ctx, rows: list[PolicyAssignment]) -> dict[tuple[str, uuid.UUID | None], str]:
    """Names of the assignments' targets, one query per target type, so the UI can show
    them without downloading every device and user of the school. Only names the caller
    could read from the matching list endpoint (/rooms, /devices, /groups, /users)."""
    wanted: dict[TargetType, set[uuid.UUID]] = {}
    for a in rows:
        if a.target_id is not None and a.target_type != TargetType.ORG:
            wanted.setdefault(TargetType(a.target_type), set()).add(a.target_id)
        if a.lesson_group_id is not None:
            wanted.setdefault(TargetType.GROUP, set()).add(a.lesson_group_id)
    p = ctx.principal
    assert p is not None
    names: dict[tuple[str, uuid.UUID | None], str] = {}
    for tt, ids in wanted.items():
        if tt == TargetType.BUILDING:
            if not p.can_anywhere("core.buildings.read"):
                continue
            stmt = select(Building.id, Building.name).where(Building.org_id == ctx.org_id, Building.id.in_(ids))
            if (allowed_b := p.buildings_with("core.buildings.read")) is not None:
                stmt = stmt.where(Building.id.in_(list(allowed_b)))
        elif tt == TargetType.ROOM:
            if not p.can_anywhere("core.rooms.read"):
                continue
            stmt = select(Room.id, Room.name).where(Room.org_id == ctx.org_id, Room.id.in_(ids))
            if (allowed := p.rooms_with("core.rooms.read")) is not None:
                stmt = stmt.where(Room.id.in_(allowed))
        elif tt == TargetType.DEVICE:
            if not p.can_anywhere("core.devices.read"):
                continue
            stmt = select(Device.id, Device.hostname).where(Device.org_id == ctx.org_id, Device.id.in_(ids))
            if (allowed := p.rooms_with("core.devices.read")) is not None:
                stmt = stmt.where(Device.room_id.in_(allowed))
        elif tt == TargetType.GROUP:
            if not p.can_anywhere("core.groups.read"):
                continue
            stmt = select(Group.id, Group.name).where(Group.org_id == ctx.org_id, Group.id.in_(ids))
            if (allowed_b := p.buildings_with("core.groups.read")) is not None:
                stmt = stmt.where(group_within(Group.id, allowed_b))
        else:  # USER
            if not p.can_anywhere("core.users.read"):
                continue
            stmt = select(
                User.id,
                case(
                    (User.display_name.in_(["", User.username]), User.username),
                    else_=User.display_name + " (" + User.username + ")",
                ),
            ).where(User.org_id == ctx.org_id, User.id.in_(ids))
            if (allowed_b := p.buildings_with("core.users.read")) is not None:
                stmt = stmt.where(user_within(User.id, allowed_b))
        for tid, name in await ctx.db.execute(stmt):
            names[(tt.value, tid)] = name
    return names


# The modules' policies are applied per computer, from its room and building: nothing looks up who is logged in. An
# assignment of these kinds to a group or a user would be shown, and win in /policies-resolve for that user, without
# ever reaching a computer, so it is refused. Assignments saved before stay (listed, and removable) but do nothing.
# A new module whose policy is read per computer belongs here too.
COMPUTER_KINDS = frozenset({"dns", "agentdns", "classroom", "tunnel", "domainjoin", "registry"})
_NOT_APPLIED_TARGETS = (TargetType.GROUP, TargetType.USER)


@router.post("/policy-assignments", response_model=AssignmentOut, status_code=201)
async def create_assignment(body: AssignmentIn, ctx: Ctx = Depends(_assigner)):
    target = await _check_assign(ctx, body.target_type, body.target_id)
    policy = await ctx.get(Policy, body.policy_id)
    schedule = await ctx.get(Schedule, body.schedule_id) if body.schedule_id else None
    _check_usable(ctx, policy, schedule)
    _check_kind_perm(ctx, policy.kind)
    if body.target_type in _NOT_APPLIED_TARGETS and policy.kind in COMPUTER_KINDS:
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "core.policy.target_not_applied",
            f"{policy.kind} policies apply to computers: assign them to the school, a building, a room or a computer, "
            f"not to a {body.target_type.value}", kind=policy.kind, target_type=body.target_type.value,
        )
    if body.during_lessons:
        await _require_kind_on(ctx, TIMETABLE)
    if body.lesson_group_id and not group_visible(ctx.principal, await ctx.get(Group, body.lesson_group_id)):
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "Group not found", entity="Group")
    for module in ctx.registry:  # e.g. agentdns refuses a schedule while computers join the domain
        await module.check_assignment(ctx.db, ctx.org_id, policy.kind, schedule_id=body.schedule_id, ends_at=body.ends_at,
                                      during_lessons=body.during_lessons)
    assert ctx.principal is not None
    a = PolicyAssignment(org_id=ctx.org_id, created_by=ctx.principal.id, **body.model_dump())
    ctx.db.add(a)
    await ctx.db.flush()
    ctx.audit(
        "core.policy.assign",
        a,
        {**body.model_dump(mode="json"), "policy_name": policy.name, "kind": policy.kind},
        building_ids=await assignment_buildings(ctx.db, body.target_type, target),
    )
    emit_policy_changed(ctx, assignment_id=a.id, kind=policy.kind, target_type=a.target_type, target_id=a.target_id)
    await ctx.commit()
    return a


@router.delete("/policy-assignments/{assignment_id}", status_code=204)
async def delete_assignment(assignment_id: uuid.UUID, ctx: Ctx = Depends(_assigner)):
    a = await ctx.get(PolicyAssignment, assignment_id)
    target = await _check_assign(ctx, TargetType(a.target_type), a.target_id, allow_missing=True)
    schedule = await ctx.db.get(Schedule, a.schedule_id) if a.schedule_id else None
    _check_usable(ctx, a.policy, schedule)
    _check_kind_perm(ctx, a.policy.kind)
    ctx.audit(
        "core.policy.unassign",
        a,
        {"policy_id": str(a.policy_id), "policy_name": a.policy.name, "kind": a.policy.kind, "target_type": a.target_type,
         "target_id": _str_or_none(a.target_id), "label": a.label},
        building_ids=await assignment_buildings(ctx.db, TargetType(a.target_type), target),
    )
    emit_policy_changed(ctx, assignment_id=a.id, kind=a.policy.kind, target_type=a.target_type, target_id=a.target_id)
    await ctx.db.delete(a)
    await ctx.commit()


# --------------------------------------------------------------------------- resolution


@router.get("/policies-resolve")
async def resolve(
    ctx: Ctx = Depends(require("core.policies.read", any_room=True)),
    ip: IPvAnyAddress | None = None,
    device_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    kind: list[str] | None = Query(None),
    at: UtcDatetime | None = None,
) -> dict[str, Any]:
    """Debug/inspection endpoint: what applies to this IP / device / user at `at` (default now).
    A building- or room-scoped reader may ask about devices/IPs in their rooms and users
    of their buildings (the same rule as listing assignments) only."""
    assert ctx.principal is not None
    device = room = None
    if device_id:
        device = await ctx.get(Device, device_id)
    elif ip:
        device, room = await resolve_ip(ctx.db, ctx.org_id, str(ip))
    room_id = room.id if room else (device.room_id if device else None)
    if device is not None or room_id is not None:
        ctx.check("core.policies.read", room_id=room_id)  # a device without a room: org-wide readers only
    if user_id is not None and (buildings := ctx.principal.buildings_with("core.policies.read")) is not None:
        if not await ctx.db.scalar(select(user_within(user_id, buildings))):
            raise AppError(status.HTTP_403_FORBIDDEN, "permission.missing", "missing permission core.policies.read", permission="core.policies.read")
    result = await effective_policies(
        ctx.db, ctx.org_id, device=device, room_id=room_id, user_id=user_id, kinds=set(kind) if kind else None, at=at
    )
    return {
        "device_id": str(device.id) if device else None,
        "room_id": str(room_id) if room_id else None,
        "policies": {k: ep.as_dict() for k, ep in result.items()},
    }
