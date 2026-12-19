# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import uuid
from datetime import date

from sqlalchemy import Boolean, Date, ForeignKey, Integer, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from smp.core.db import Base, OrgScoped, Timestamps, UUIDPk


class Lesson(UUIDPk, Timestamps, OrgScoped, Base):
    """One lesson of the weekly timetable: a class (any group) at a weekday and time, with its usual teacher and room.
    Times are "HH:MM" in the school's time zone."""

    __tablename__ = "timetable_lessons"

    group_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("groups.id", ondelete="CASCADE"), index=True)
    # A deleted teacher or room leaves the lesson in the timetable, without one.
    teacher_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), index=True)
    room_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("rooms.id", ondelete="SET NULL"), index=True)
    subject: Mapped[str] = mapped_column(String(200))
    weekday: Mapped[int] = mapped_column(Integer)  # 0 = Monday
    week: Mapped[str] = mapped_column(String(8), default="every")  # every | A | B
    start_time: Mapped[str] = mapped_column(String(5))
    end_time: Mapped[str] = mapped_column(String(5))


class LessonChange(UUIDPk, Timestamps, OrgScoped, Base):
    """What is different about a lesson on one date: cancelled, in another room, with a substitute teacher."""

    __tablename__ = "timetable_changes"
    __table_args__ = (UniqueConstraint("lesson_id", "day"),)

    lesson_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("timetable_lessons.id", ondelete="CASCADE"))
    day: Mapped[date] = mapped_column(Date, index=True)
    cancelled: Mapped[bool] = mapped_column(Boolean, default=False)
    room_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("rooms.id", ondelete="SET NULL"))  # None: the usual
    teacher_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"))  # None: the usual
    note: Mapped[str] = mapped_column(String(200), default="")


class DayOff(UUIDPk, Timestamps, OrgScoped, Base):
    """Days without school (a holiday, a break): no lesson is held from first_day to last_day, both included."""

    __tablename__ = "timetable_days_off"

    name: Mapped[str] = mapped_column(String(200))
    first_day: Mapped[date] = mapped_column(Date)
    last_day: Mapped[date] = mapped_column(Date)


class Bell(UUIDPk, Timestamps, OrgScoped, Base):
    """One period of the school's bell plan ("3rd lesson, 9:55 to 10:40"). No rows: no plan, lessons have any times.
    With a plan every lesson runs from the start of a period to the end of the same or a later one."""

    __tablename__ = "timetable_bells"
    __table_args__ = (UniqueConstraint("org_id", "number"),)

    number: Mapped[int] = mapped_column(Integer)  # 0 is usual too: the lesson before the first
    start_time: Mapped[str] = mapped_column(String(5))
    end_time: Mapped[str] = mapped_column(String(5))
