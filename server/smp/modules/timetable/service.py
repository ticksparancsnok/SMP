# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Which lessons are held on given days: the weekly timetable, minus the weeks a lesson has off (A/B) and the days
without school, with the changes of single dates applied."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any, Literal, Protocol

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.inputs import zone_or_utc
from smp.core.lessons import LessonOn
from smp.core.models import ModuleSetting, Organization
from smp.modules.timetable import TimetableSettings
from smp.modules.timetable.models import Bell, DayOff, Lesson, LessonChange

Letter = Literal["A", "B"]


async def load_settings(db: AsyncSession, org_id: uuid.UUID) -> TimetableSettings:
    row = await db.get(ModuleSetting, (org_id, "timetable"))
    return TimetableSettings.model_validate(row.data if row else {})


def monday_of(day: date) -> date:
    return day - timedelta(days=day.weekday())


def week_letter(day: date, settings: TimetableSettings) -> Letter:
    """Is `day` in an A or in a B week? They alternate, through holidays and new years too."""
    weeks = (monday_of(day) - monday_of(settings.a_week)).days // 7
    return "A" if weeks % 2 == 0 else "B"


def runs_on(lesson: Lesson, day: date, settings: TimetableSettings) -> bool:
    """Does the weekly timetable have this lesson on that day? (Days without school are not looked at.)"""
    return lesson.weekday == day.weekday() and lesson.week in ("every", week_letter(day, settings))


@dataclass(frozen=True, slots=True)
class Occurrence:
    """A lesson on one date. `change` is what is different that day."""

    day: date
    lesson: Lesson
    change: LessonChange | None

    @property
    def cancelled(self) -> bool:
        return self.change is not None and self.change.cancelled

    @property
    def room_id(self) -> uuid.UUID | None:
        return (self.change.room_id if self.change else None) or self.lesson.room_id

    @property
    def teacher_id(self) -> uuid.UUID | None:
        return (self.change.teacher_id if self.change else None) or self.lesson.teacher_id


async def days_off(db: AsyncSession, org_id: uuid.UUID, first: date, last: date) -> dict[date, str]:
    """The days without school from `first` to `last`, with their names."""
    rows = await db.scalars(
        select(DayOff).where(DayOff.org_id == org_id, DayOff.first_day <= last, DayOff.last_day >= first).order_by(DayOff.first_day)
    )
    off: dict[date, str] = {}
    for d in rows:
        day = max(d.first_day, first)
        while day <= min(d.last_day, last):
            off.setdefault(day, d.name)
            day += timedelta(days=1)
    return off


async def occurrences(
    db: AsyncSession, org_id: uuid.UUID, first: date, last: date, settings: TimetableSettings, *where: Any
) -> list[Occurrence]:
    """Every lesson from `first` to `last`, by day and time, the cancelled ones included; none on days without school.
    `where`: more conditions on Lesson."""
    off = await days_off(db, org_id, first, last)
    days = [d for n in range((last - first).days + 1) if (d := first + timedelta(days=n)) not in off]
    if not days:
        return []
    lessons = list(await db.scalars(
        select(Lesson)
        .where(Lesson.org_id == org_id, Lesson.weekday.in_({d.weekday() for d in days}), *where)
        .order_by(Lesson.start_time, Lesson.end_time, Lesson.subject, Lesson.id)
    ))
    if not lessons:
        return []
    changes = {
        (c.lesson_id, c.day): c
        for c in await db.scalars(select(LessonChange).where(LessonChange.org_id == org_id, LessonChange.day.in_(days)))
    }
    return [
        Occurrence(day, lesson, changes.get((lesson.id, day))) for day in days for lesson in lessons if runs_on(lesson, day, settings)
    ]


async def lessons_on(db: AsyncSession, org: Organization, at: datetime) -> list[LessonOn]:
    """The lessons being held at `at`, in the school's time zone."""
    local = at.astimezone(zone_or_utc(org.timezone))
    now = local.strftime("%H:%M")  # times are stored zero-padded, so they compare as text
    found = await occurrences(
        db, org.id, local.date(), local.date(), await load_settings(db, org.id), Lesson.start_time <= now, Lesson.end_time > now
    )
    return [LessonOn(o.lesson.group_id, o.room_id, o.teacher_id) for o in found if not o.cancelled]


# --------------------------------------------------------------------------- the bell plan

_TAG = 0x5454424C  # "TTBL": which advisory lock of the school this is (see smp.core.group_names)


async def lock_bells(db: AsyncSession, org_id: uuid.UUID, *, change: bool = False) -> None:
    """Hold the bell plan as it is until the commit. Whoever saves a lesson takes it shared, whoever changes the plan
    alone: no lesson can slip in with the times of the old plan."""
    key = int.from_bytes(org_id.bytes[:8], "big", signed=True) ^ _TAG
    await db.execute(text(f"SELECT pg_advisory_xact_lock{'' if change else '_shared'}(:k)"), {"k": key})


async def load_bells(db: AsyncSession, org_id: uuid.UUID) -> list[Bell]:
    return list(await db.scalars(select(Bell).where(Bell.org_id == org_id).order_by(Bell.number)))


class Period(Protocol):
    """A period of a plan: stored (Bell), or as it came in a request."""

    number: int
    start_time: str
    end_time: str


Times = tuple[str, str]


def fits(bells: Sequence[Period], times: Times) -> bool:
    """Do these times start with a period and end with one? (Any do without a plan.)"""
    return not bells or (times[0] in {b.start_time for b in bells} and times[1] in {b.end_time for b in bells})


def _minutes(clock: str) -> int:
    return int(clock[:2]) * 60 + int(clock[3:])


def place(times: Times, old: Sequence[Period], new: Sequence[Period]) -> Times | None:
    """Where a lesson goes when the bell plan `old` becomes `new`. It keeps its periods, by number. Without them (there
    was no plan, or a period of it is gone) it keeps its times if they fit, else it gets the periods it covers at least
    half of, else the one it shares the most time with. None: it shares no time with any period."""
    if not new:
        return times
    first = next((b.number for b in old if b.start_time == times[0]), None)
    last = next((b.number for b in old if b.end_time == times[1]), None)
    by_number = {b.number: b for b in new}
    if first in by_number and last in by_number:
        return by_number[first].start_time, by_number[last].end_time
    if fits(new, times):
        return times
    start, end = _minutes(times[0]), _minutes(times[1])
    shared = {b.number: min(end, _minutes(b.end_time)) - max(start, _minutes(b.start_time)) for b in new}
    covered = [b for b in new if shared[b.number] * 2 >= _minutes(b.end_time) - _minutes(b.start_time)]
    if not covered:
        best = max(new, key=lambda b: shared[b.number])
        if shared[best.number] <= 0:
            return None
        covered = [best]
    return covered[0].start_time, covered[-1].end_time
