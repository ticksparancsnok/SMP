# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The timetable: which class has a lesson in which room, when, and with whom.

    timetable/
      __init__.py  manifest (this file): permissions, the settings (which week is an A week)
      models.py    the weekly lessons, the changes of single dates, the days without school, the bell plan
      service.py   which lessons are held on given days, or right now; how lessons fit the bell plan
      api.py       the routes

A class is a group (Groups page): its members and class teachers live there, the timetable only says what it does
when. Policies follow the timetable live: an assignment "during lessons" (PolicyAssignment.during_lessons) applies
while a lesson is on in the computer's room, optionally only a lesson of one class. `service.lessons_on` answers that
for smp.core.lessons. The timetable gives nobody access to anything: who may watch a room stays with the roles.
"""

from datetime import date

from fastapi import APIRouter
from pydantic import BaseModel, Field

from smp.core import lessons
from smp.core.module import Module, Permission, UiRoute


class TimetableSettings(BaseModel):
    # A fixed Monday by default, so there is always an A and a B week; the Timetable page swaps them.
    a_week: date = Field(
        date(2026, 8, 31), ge=date(2000, 1, 1), le=date(2100, 12, 31),
        description="Any day of an A week; A and B weeks alternate from there",
    )


class TimetableModule(Module):
    name = lessons.MODULE
    feature = lessons.MODULE
    title = "Timetable"
    description = "Lessons of the classes: room, teacher, time. Policies can follow it"

    permissions = (
        Permission("timetable.lessons.read", "See the timetable", ("teacher",)),
        Permission("timetable.lessons.write", "Edit the timetable and the changes of single days", ("manager",)),
        Permission("timetable.calendar.manage", "Set the bell plan, the days without school and the A/B weeks", ("unit_manager",)),
    )
    ui_routes = (UiRoute("/timetable", "Timetable", "📅", "timetable.lessons.read", "services"),)
    settings_model = TimetableSettings
    settings_permission = "timetable.calendar.manage"

    def router(self) -> APIRouter:
        from smp.modules.timetable.api import router

        return router

    async def startup(self) -> None:
        from smp.modules.timetable.service import lessons_on

        # Never taken back: it keeps no state, and another app in this process (the tests start some) still needs it.
        lessons.set_source(lessons_on)


# Import models at package import time so Alembic sees the tables.
from smp.modules.timetable import models  # noqa: E402, F401
