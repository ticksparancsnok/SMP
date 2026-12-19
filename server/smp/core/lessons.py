# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Which lessons are on: what a policy assignment with `during_lessons` asks (smp/core/policy.py).

Core knows no module, so the timetable module hands in the function that answers (`set_source`) when the server
starts. Without it, or while the school has the module switched off, no lesson is ever on, and the assignments that
wait for one don't apply.
"""

import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.models import Organization

MODULE = "timetable"


@dataclass(frozen=True, slots=True)
class LessonOn:
    """A lesson being held, with the day's changes applied (another room, a substitute teacher)."""

    group_id: uuid.UUID
    room_id: uuid.UUID | None
    teacher_id: uuid.UUID | None


LessonSource = Callable[[AsyncSession, Organization, datetime], Awaitable[Sequence[LessonOn]]]
_source: LessonSource | None = None  # one for the process


def set_source(source: LessonSource) -> None:
    global _source
    _source = source


async def lessons_on(db: AsyncSession, org_id: uuid.UUID, at: datetime) -> Sequence[LessonOn]:
    """The school's lessons being held at `at`."""
    org = await db.get(Organization, org_id)
    if _source is None or org is None or MODULE in (org.disabled_modules or ()):
        return ()
    return await _source(db, org, at)
