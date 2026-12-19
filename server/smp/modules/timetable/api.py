# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Timetable routes.

Who sees a lesson: a reader of the whole school every one; a reader of some buildings the lessons of those buildings'
classes and rooms, and the ones they teach themselves. Who edits it: whoever may edit the timetable in every building
of the class and in the room's building (a school-wide class, and a room in no building: the school level). Policies
follow the timetable, so nobody may put a lesson, or a class, where they couldn't assign a policy.
"""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date, timedelta
from itertools import pairwise
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import delete, or_, select

from smp.core import roles as role_table
from smp.core.api import ORMModel
from smp.core.api.users import users_in_buildings, visible_user_buildings
from smp.core.context import Ctx, require
from smp.core.errors import AppError
from smp.core.inputs import Name
from smp.core.models import Group, GroupBuilding, RoleAssignment, Room, User
from smp.core.policy import emit_policy_changed
from smp.modules.timetable.models import Bell, DayOff, Lesson, LessonChange
from smp.modules.timetable.service import (
    Letter,
    Occurrence,
    Period,
    days_off,
    fits,
    load_bells,
    load_settings,
    lock_bells,
    monday_of,
    occurrences,
    place,
    runs_on,
    week_letter,
)

router = APIRouter()  # mounted at /api/v1/timetable

READ = "timetable.lessons.read"
WRITE = "timetable.lessons.write"
CALENDAR = "timetable.calendar.manage"

MAX_DAYS_OFF = 366  # the longest single entry
MAX_PERIOD = 20  # the highest number of a period in the bell plan

Day = Annotated[date, Field(ge=date(2000, 1, 1), le=date(2100, 12, 31))]
ClockTime = Annotated[str, Field(pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$")]  # "08:05": compared as text
Week = Literal["every", "A", "B"]


# --------------------------------------------------------------------------- schemas


class LessonIn(BaseModel):
    group_id: uuid.UUID
    subject: Name
    teacher_id: uuid.UUID | None = None
    room_id: uuid.UUID | None = None
    weekday: int = Field(ge=0, le=6)  # 0 = Monday
    week: Week = "every"
    start_time: ClockTime
    end_time: ClockTime

    @model_validator(mode="after")
    def _times(self):
        if self.end_time <= self.start_time:
            raise ValueError("end_time must be after start_time")
        return self


class LessonOut(BaseModel):
    id: uuid.UUID
    group_id: uuid.UUID
    group_name: str
    subject: str
    teacher_id: uuid.UUID | None
    teacher_name: str | None
    room_id: uuid.UUID | None
    room_name: str | None
    weekday: int
    week: Week
    start_time: str
    end_time: str
    can_write: bool


class LessonOverlapOut(BaseModel):
    """Another lesson at the same time with the same room, teacher or class (allowed: classes split and join)."""

    same: list[Literal["room", "teacher", "group"]]
    lesson: LessonOut


class LessonSavedOut(BaseModel):
    lesson: LessonOut
    overlaps: list[LessonOverlapOut]  # only those the caller may see


class LessonChangeIn(BaseModel):
    """What is different on this date; a room or teacher left out (or null) is the usual one."""

    cancelled: bool = False
    room_id: uuid.UUID | None = None
    teacher_id: uuid.UUID | None = None
    note: str = Field("", max_length=200)

    @model_validator(mode="after")
    def _something(self):
        if not (self.cancelled or self.room_id or self.teacher_id or self.note.strip()):
            raise ValueError("nothing is different: delete the change instead")
        return self


class HeldLessonOut(BaseModel):
    """A lesson on one date, as it is held: with the change of that date, if any, applied to the room and teacher."""

    day: date
    cancelled: bool
    changed: bool
    note: str
    room_id: uuid.UUID | None
    room_name: str | None
    teacher_id: uuid.UUID | None
    teacher_name: str | None
    lesson: LessonOut  # the weekly one


class TimetableDay(BaseModel):
    day: date
    off: str | None  # the name of the day without school


class TimetableWeekOut(BaseModel):
    letter: Letter
    days: list[TimetableDay]  # Monday to Sunday
    entries: list[HeldLessonOut]


class DayOffIn(BaseModel):
    name: Name
    first_day: Day
    last_day: Day

    @model_validator(mode="after")
    def _order(self):
        if self.last_day < self.first_day:
            raise ValueError("last_day must not be before first_day")
        if (self.last_day - self.first_day).days >= MAX_DAYS_OFF:
            raise ValueError("at most a year at once")
        return self


class DayOffOut(ORMModel):
    id: uuid.UUID
    name: str
    first_day: date
    last_day: date


class BellPeriod(ORMModel):
    """One period of the bell plan."""

    number: int = Field(ge=0, le=MAX_PERIOD)
    start_time: ClockTime
    end_time: ClockTime


class BellsIn(BaseModel):
    """The whole bell plan; an empty one removes it. dry_run: only say what would happen to the lessons."""

    bells: list[BellPeriod] = Field(max_length=MAX_PERIOD + 1)
    dry_run: bool = False


class LessonMovedOut(BaseModel):
    """A lesson (with its old times) that gets new times from the bell plan."""

    lesson: LessonOut
    start_time: str
    end_time: str


class BellsSavedOut(BaseModel):
    bells: list[BellPeriod]
    moved: list[LessonMovedOut]
    unplaced: list[LessonOut]  # lessons outside every period; while there are any, the plan can't be saved


# --------------------------------------------------------------------------- names and scopes


@dataclass
class _Places:
    """The classes, rooms and teachers of some lessons: their names, and the buildings that decide who sees them."""

    groups: dict[uuid.UUID, str] = field(default_factory=dict)
    group_buildings: dict[uuid.UUID, set[uuid.UUID]] = field(default_factory=dict)
    rooms: dict[uuid.UUID, tuple[str, uuid.UUID | None]] = field(default_factory=dict)
    users: dict[uuid.UUID, str] = field(default_factory=dict)

    @classmethod
    async def load(cls, ctx: Ctx, items: list[Occurrence]) -> _Places:
        p = cls()
        lessons = [o.lesson for o in items]
        rooms = {x.room_id for x in lessons} | {o.room_id for o in items}
        users = {x.teacher_id for x in lessons} | {o.teacher_id for o in items}
        groups = {x.group_id for x in lessons}
        db, org = ctx.db, ctx.org_id
        for gid, name in await db.execute(select(Group.id, Group.name).where(Group.org_id == org, Group.id.in_(groups))):
            p.groups[gid] = name
            p.group_buildings[gid] = set()
        for gid, bid in await db.execute(
            select(GroupBuilding.group_id, GroupBuilding.building_id).where(GroupBuilding.group_id.in_(p.groups))
        ):
            p.group_buildings[gid].add(bid)
        for rid, name, building in await db.execute(
            select(Room.id, Room.name, Room.building_id).where(Room.org_id == org, Room.id.in_(rooms - {None}))
        ):
            p.rooms[rid] = (name, building)
        for uid, username, display in await db.execute(
            select(User.id, User.username, User.display_name).where(User.org_id == org, User.id.in_(users - {None}))
        ):
            p.users[uid] = display or username
        return p

    def room_name(self, room_id: uuid.UUID | None) -> str | None:
        return self.rooms[room_id][0] if room_id in self.rooms else None

    def user_name(self, user_id: uuid.UUID | None) -> str | None:
        return self.users.get(user_id) if user_id else None

    def visible(self, ctx: Ctx, o: Occurrence) -> bool:
        mine = ctx.principal.buildings_with(READ)
        if mine is None or ctx.principal.id in (o.teacher_id, o.lesson.teacher_id):
            return True
        rooms = {self.rooms[r][1] for r in (o.room_id, o.lesson.room_id) if r in self.rooms}
        return bool(mine & (rooms | self.group_buildings.get(o.lesson.group_id, set())))

    def writable(self, ctx: Ctx, lesson: Lesson) -> bool:
        mine = ctx.principal.buildings_with(WRITE)
        if mine is None:
            return True
        buildings: set[uuid.UUID | None] = set(self.group_buildings.get(lesson.group_id, set()))
        if not buildings:  # a school-wide class
            return False
        if lesson.room_id in self.rooms:
            buildings.add(self.rooms[lesson.room_id][1])
        return buildings <= mine

    def buildings(self, o: Occurrence) -> set[uuid.UUID]:
        """The buildings an audit entry about this lesson is for."""
        rooms = {self.rooms[r][1] for r in (o.room_id, o.lesson.room_id) if r in self.rooms}
        return {b for b in rooms if b is not None} | self.group_buildings.get(o.lesson.group_id, set())

    def lesson_out(self, ctx: Ctx, x: Lesson) -> LessonOut:
        return LessonOut(
            id=x.id, group_id=x.group_id, group_name=self.groups.get(x.group_id, ""), subject=x.subject,
            teacher_id=x.teacher_id, teacher_name=self.user_name(x.teacher_id),
            room_id=x.room_id, room_name=self.room_name(x.room_id),
            weekday=x.weekday, week=x.week, start_time=x.start_time, end_time=x.end_time,  # type: ignore[arg-type]
            can_write=self.writable(ctx, x),
        )

    def entry_out(self, ctx: Ctx, o: Occurrence) -> HeldLessonOut:
        return HeldLessonOut(
            day=o.day, cancelled=o.cancelled, changed=o.change is not None, note=o.change.note if o.change else "",
            room_id=o.room_id, room_name=self.room_name(o.room_id),
            teacher_id=o.teacher_id, teacher_name=self.user_name(o.teacher_id), lesson=self.lesson_out(ctx, o.lesson),
        )


def _usual(lesson: Lesson) -> Occurrence:
    """The weekly lesson, without the changes of any date."""
    return Occurrence(date.min, lesson, None)


def _out_of_scope() -> AppError:
    return AppError(status.HTTP_403_FORBIDDEN, "timetable.out_of_scope", "that class or room is outside the buildings you manage")


async def _load(ctx: Ctx, lesson_id: uuid.UUID) -> tuple[Lesson, _Places]:
    """A lesson the caller may edit: 404 when they can't see it, 403 when they may only see it."""
    lesson = await ctx.get(Lesson, lesson_id)
    places = await _Places.load(ctx, [_usual(lesson)])
    if not places.visible(ctx, _usual(lesson)):
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "Lesson not found", entity="Lesson")
    if not places.writable(ctx, lesson):
        raise _out_of_scope()
    return lesson, places


async def _check_teacher(ctx: Ctx, user_id: uuid.UUID | None) -> None:
    """Only someone with a teacher's role, and whom the caller may see, can be put in the timetable."""
    if user_id is None:
        return
    teacher_roles = [r for r in role_table.ROLE_DEFS if "teacher" in role_table.with_inherited(r)]
    stmt = select(User.id).where(
        User.org_id == ctx.org_id, User.id == user_id, User.roles.any(RoleAssignment.role.in_(teacher_roles))
    )
    if (seen := visible_user_buildings(ctx.principal)) is not None:
        stmt = stmt.where(or_(users_in_buildings(seen), User.id == ctx.principal.id))
    if await ctx.db.scalar(stmt) is None:
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "timetable.not_a_teacher", "not a teacher (or an unknown user)")


async def _check_room(ctx: Ctx, room_id: uuid.UUID | None) -> None:
    if room_id is None:
        return
    room = await ctx.get(Room, room_id)
    mine = ctx.principal.buildings_with(WRITE)
    if mine is not None and room.building_id not in mine:
        raise _out_of_scope()


def _audit_details(lesson: Lesson, places: _Places) -> dict[str, str | int | None]:
    return {
        "group": places.groups.get(lesson.group_id), "subject": lesson.subject, "teacher": places.user_name(lesson.teacher_id),
        "room": places.room_name(lesson.room_id), "weekday": lesson.weekday, "week": lesson.week,
        "time": f"{lesson.start_time}-{lesson.end_time}",
    }


# --------------------------------------------------------------------------- the weekly lessons


@router.get("/week", response_model=TimetableWeekOut)
async def week(
    day: Day,
    group_id: uuid.UUID | None = None,
    room_id: uuid.UUID | None = None,
    teacher_id: uuid.UUID | None = None,
    ctx: Ctx = Depends(require(READ, any_room=True)),
):
    """The week `day` is in, as its lessons are held: A/B weeks, days without school and the changes of single dates
    applied. With a room or a teacher: also the lessons that only a change brings there, or takes away."""
    settings = await load_settings(ctx.db, ctx.org_id)
    monday = monday_of(day)
    days = [monday + timedelta(days=n) for n in range(7)]
    found = await occurrences(
        ctx.db, ctx.org_id, days[0], days[-1], settings, *([Lesson.group_id == group_id] if group_id else [])
    )
    if room_id:
        found = [o for o in found if room_id in (o.room_id, o.lesson.room_id)]
    if teacher_id:
        found = [o for o in found if teacher_id in (o.teacher_id, o.lesson.teacher_id)]
    places = await _Places.load(ctx, found)
    off = await days_off(ctx.db, ctx.org_id, days[0], days[-1])
    return TimetableWeekOut(
        letter=week_letter(day, settings),
        days=[TimetableDay(day=d, off=off.get(d)) for d in days],
        entries=[places.entry_out(ctx, o) for o in found if places.visible(ctx, o)],
    )


async def _save(ctx: Ctx, lesson: Lesson, body: LessonIn, before: set[uuid.UUID]) -> LessonSavedOut:
    """Store `body` in the lesson (new, or one the caller may edit); `before`: the buildings it was about."""
    old = None if lesson.id is None else _audit_details(lesson, await _Places.load(ctx, [_usual(lesson)]))
    await ctx.get(Group, body.group_id)  # 404
    if (lesson.id is None or body.room_id != lesson.room_id) and body.room_id is not None:
        await _check_room(ctx, body.room_id)
    if lesson.id is None or body.teacher_id != lesson.teacher_id:  # a teacher who lost the role may stay in an old lesson
        await _check_teacher(ctx, body.teacher_id)
    await lock_bells(ctx.db, ctx.org_id)
    if not fits(await load_bells(ctx.db, ctx.org_id), (body.start_time, body.end_time)):
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "timetable.not_in_bells",
                       "a lesson must start and end with a period of the bell plan")
    for k, v in body.model_dump().items():
        setattr(lesson, k, v)
    places = await _Places.load(ctx, [_usual(lesson)])
    if not places.writable(ctx, lesson):
        raise _out_of_scope()
    ctx.db.add(lesson)
    await ctx.db.flush()
    details = _audit_details(lesson, places)
    ctx.audit(
        "timetable.lesson.update" if old else "timetable.lesson.create", lesson, {**details, "old": old} if old else details,
        building_ids=sorted(before | places.buildings(_usual(lesson))) or None,
    )
    emit_policy_changed(ctx, lesson_id=lesson.id)
    overlaps = await _overlaps(ctx, lesson)
    out = LessonSavedOut(lesson=places.lesson_out(ctx, lesson), overlaps=overlaps)
    await ctx.commit()
    return out


async def _overlaps(ctx: Ctx, lesson: Lesson) -> list[LessonOverlapOut]:
    same = [Lesson.group_id == lesson.group_id]
    if lesson.room_id:
        same.append(Lesson.room_id == lesson.room_id)
    if lesson.teacher_id:
        same.append(Lesson.teacher_id == lesson.teacher_id)
    stmt = ctx.select(Lesson).where(
        Lesson.id != lesson.id, Lesson.weekday == lesson.weekday, Lesson.start_time < lesson.end_time,
        Lesson.end_time > lesson.start_time, or_(*same),
    )
    if lesson.week != "every":
        stmt = stmt.where(Lesson.week.in_(("every", lesson.week)))
    others = [_usual(x) for x in await ctx.db.scalars(stmt.order_by(Lesson.start_time, Lesson.id))]
    places = await _Places.load(ctx, others)
    out = []
    for o in others:
        if places.visible(ctx, o):
            x = o.lesson
            shared: list[Literal["room", "teacher", "group"]] = []
            if x.room_id and x.room_id == lesson.room_id:
                shared.append("room")
            if x.teacher_id and x.teacher_id == lesson.teacher_id:
                shared.append("teacher")
            if x.group_id == lesson.group_id:
                shared.append("group")
            out.append(LessonOverlapOut(same=shared, lesson=places.lesson_out(ctx, x)))
    return out


@router.post("/lessons", response_model=LessonSavedOut, status_code=201)
async def create_lesson(body: LessonIn, ctx: Ctx = Depends(require(WRITE, any_room=True))):
    return await _save(ctx, Lesson(org_id=ctx.org_id), body, set())


@router.put("/lessons/{lesson_id}", response_model=LessonSavedOut)
async def replace_lesson(lesson_id: uuid.UUID, body: LessonIn, ctx: Ctx = Depends(require(WRITE, any_room=True))):
    lesson, places = await _load(ctx, lesson_id)
    return await _save(ctx, lesson, body, places.buildings(_usual(lesson)))


@router.delete("/lessons/{lesson_id}", status_code=204)
async def delete_lesson(lesson_id: uuid.UUID, ctx: Ctx = Depends(require(WRITE, any_room=True))):
    lesson, places = await _load(ctx, lesson_id)
    ctx.audit("timetable.lesson.delete", lesson, _audit_details(lesson, places),
              building_ids=sorted(places.buildings(_usual(lesson))) or None)
    emit_policy_changed(ctx, lesson_id=lesson.id)
    await ctx.db.delete(lesson)
    await ctx.commit()


# --------------------------------------------------------------------------- changes of single dates


async def _change_of(ctx: Ctx, lesson: Lesson, day: date) -> LessonChange | None:
    return await ctx.db.scalar(ctx.select(LessonChange).where(LessonChange.lesson_id == lesson.id, LessonChange.day == day))


@router.put("/lessons/{lesson_id}/changes/{day}", response_model=HeldLessonOut)
async def set_change(lesson_id: uuid.UUID, day: Day, body: LessonChangeIn, ctx: Ctx = Depends(require(WRITE, any_room=True))):
    """Cancel the lesson on this date, or hold it in another room or with a substitute teacher."""
    lesson, _ = await _load(ctx, lesson_id)
    if not runs_on(lesson, day, await load_settings(ctx.db, ctx.org_id)):
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "timetable.not_that_day", "the lesson is not held on that date")
    change = await _change_of(ctx, lesson, day)
    if change is None or body.room_id != change.room_id:
        await _check_room(ctx, body.room_id)
    if change is None or body.teacher_id != change.teacher_id:
        await _check_teacher(ctx, body.teacher_id)
    before = (await _Places.load(ctx, [o := Occurrence(day, lesson, change)])).buildings(o)
    if change is None:
        change = LessonChange(org_id=ctx.org_id, lesson_id=lesson.id, day=day)
        ctx.db.add(change)
    for k, v in body.model_dump().items():
        setattr(change, k, v)
    await ctx.db.flush()  # two at the same moment: the second one is a 409
    now = Occurrence(day, lesson, change)
    places = await _Places.load(ctx, [now])
    ctx.audit(
        "timetable.change.set", lesson,
        {
            **_audit_details(lesson, places), "day": day.isoformat(), "cancelled": body.cancelled, "note": body.note,
            "new_room": places.room_name(body.room_id), "new_teacher": places.user_name(body.teacher_id),
        },
        building_ids=sorted(before | places.buildings(now)) or None,
    )
    emit_policy_changed(ctx, lesson_id=lesson.id)
    out = places.entry_out(ctx, now)
    await ctx.commit()
    return out


@router.delete("/lessons/{lesson_id}/changes/{day}", status_code=204)
async def delete_change(lesson_id: uuid.UUID, day: Day, ctx: Ctx = Depends(require(WRITE, any_room=True))):
    """Back to the weekly timetable on this date."""
    lesson, _ = await _load(ctx, lesson_id)
    change = await _change_of(ctx, lesson, day)
    if change is None:
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "LessonChange not found", entity="LessonChange")
    places = await _Places.load(ctx, [o := Occurrence(day, lesson, change)])
    ctx.audit("timetable.change.delete", lesson, {**_audit_details(lesson, places), "day": day.isoformat()},
              building_ids=sorted(places.buildings(o)) or None)
    emit_policy_changed(ctx, lesson_id=lesson.id)
    await ctx.db.delete(change)
    await ctx.commit()


# --------------------------------------------------------------------------- the bell plan


def _check_bells(bells: Sequence[Period]) -> None:
    """The periods, sorted by number, must follow each other in the day."""

    def refuse(code: str, message: str, **params: Any) -> AppError:
        return AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, code, message, **params)

    for b in bells:
        if b.end_time <= b.start_time:
            raise refuse("timetable.period_ends_early", f"period {b.number} must end after it starts", number=b.number)
    for a, b in pairwise(bells):
        if a.number == b.number:
            raise refuse("timetable.period_twice", f"period {b.number} is there twice", number=b.number)
        if b.start_time < a.end_time:
            raise refuse("timetable.periods_overlap", f"period {b.number} starts before period {a.number} ends",
                         number=b.number, previous=a.number)


@router.get("/bells", response_model=list[BellPeriod])
async def get_bells(ctx: Ctx = Depends(require(READ, any_room=True))):
    """The periods of the bell plan, in order; none: the school has no plan, lessons have any times."""
    return await load_bells(ctx.db, ctx.org_id)


@router.put("/bells", response_model=BellsSavedOut)
async def replace_bells(body: BellsIn, ctx: Ctx = Depends(require(CALENDAR))):
    """Replace the bell plan and move every lesson to it: a lesson keeps its periods when their times change. Refused
    while a lesson is outside every period."""
    body.bells.sort(key=lambda b: b.number)
    _check_bells(body.bells)
    await lock_bells(ctx.db, ctx.org_id, change=True)
    old = await load_bells(ctx.db, ctx.org_id)
    lessons = list(await ctx.db.scalars(ctx.select(Lesson).order_by(Lesson.weekday, Lesson.start_time, Lesson.subject, Lesson.id)))
    places = await _Places.load(ctx, [_usual(x) for x in lessons])
    moved: list[tuple[Lesson, LessonMovedOut]] = []
    unplaced: list[LessonOut] = []
    for x in lessons:
        times = place((x.start_time, x.end_time), old, body.bells)
        if times is None:
            unplaced.append(places.lesson_out(ctx, x))
        elif times != (x.start_time, x.end_time):
            moved.append((x, LessonMovedOut(lesson=places.lesson_out(ctx, x), start_time=times[0], end_time=times[1])))
    out = BellsSavedOut(bells=body.bells, moved=[m for _, m in moved], unplaced=unplaced)
    if body.dry_run:
        return out
    if unplaced:
        raise AppError(status.HTTP_409_CONFLICT, "timetable.outside_bells",
                       f"{len(unplaced)} lessons are outside every period of this plan", count=len(unplaced))

    def plan(bells: Sequence[Period]) -> list[str]:
        return [f"{b.number}: {b.start_time}-{b.end_time}" for b in bells]

    ctx.audit("timetable.bells.update", None, {"old": plan(old), "new": plan(body.bells), "moved_lessons": len(moved)})
    await ctx.db.execute(delete(Bell).where(Bell.org_id == ctx.org_id))
    ctx.db.add_all([Bell(org_id=ctx.org_id, **b.model_dump()) for b in body.bells])
    for x, m in moved:
        x.start_time, x.end_time = m.start_time, m.end_time
    emit_policy_changed(ctx, moved_lessons=len(moved))
    await ctx.commit()
    return out


# --------------------------------------------------------------------------- days without school


@router.get("/days-off", response_model=list[DayOffOut])
async def list_days_off(ctx: Ctx = Depends(require(READ, any_room=True))):
    return list(await ctx.db.scalars(ctx.select(DayOff).order_by(DayOff.first_day, DayOff.name)))


@router.post("/days-off", response_model=DayOffOut, status_code=201)
async def create_day_off(body: DayOffIn, ctx: Ctx = Depends(require(CALENDAR))):
    d = DayOff(org_id=ctx.org_id, **body.model_dump())
    ctx.db.add(d)
    await ctx.db.flush()
    ctx.audit("timetable.day_off.create", d, body.model_dump(mode="json"))
    emit_policy_changed(ctx, day_off_id=d.id)
    await ctx.commit()
    return d


@router.delete("/days-off/{day_off_id}", status_code=204)
async def delete_day_off(day_off_id: uuid.UUID, ctx: Ctx = Depends(require(CALENDAR))):
    d = await ctx.get(DayOff, day_off_id)
    ctx.audit("timetable.day_off.delete", d, {"name": d.name, "first_day": d.first_day.isoformat(), "last_day": d.last_day.isoformat()})
    emit_policy_changed(ctx, day_off_id=d.id)
    await ctx.db.delete(d)
    await ctx.commit()
