# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Staff sessions on shared PCs (Phase S, docs/plans/domain-tunnel-roadmap.md).

While a staff member (a user with `classroom.staff_session`) is logged in at a PC, the
screen lock, screen monitoring and remote control are off for that PC. The heartbeat
(modules/agent/api.py) asks ClassroomModule.update_staff_session() on every presence
report; that asks decide() below and stores the answer in `device.staff_session`.

The whole thing is off until an admin sets the classroom module setting
`staff_exemption`. While it is off, nothing here has any effect: the flag is never set,
and the readers below ignore a stale flag.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.models import Device


async def decide(db: AsyncSession, registry, device: Device, user_name: str | None, user_sid: str | None) -> bool:
    """Is the user now logged in at `device` a staff member? Called only while the
    setting `staff_exemption` is on and a user is logged in.

    Step 1 (today): always False. No local Windows account counts as staff (roadmap O8),
    and a bare local account name is never matched against SMP usernames (it is
    spoofable, roadmap section 6 / 11).
    Step 2 (with the domain, phases 7 and 9): match the agent's `user_sid` against the
    objectSid stored on an SMP user, then ask that user's principal for
    `classroom.staff_session`. The core.user.updated re-check of the devices where the
    user is logged in comes with it (nothing to re-check while this is constant).
    """
    return False


def is_staff(device: Device, exemption_enabled: bool) -> bool:
    """The device's staff flag as the classroom features must treat it: ignored while the
    setting is off, so switching the setting off takes effect at once, not only after
    every PC reported again."""
    return exemption_enabled and device.staff_session


async def device_in_staff_session(db: AsyncSession, org_id: uuid.UUID, device_id: uuid.UUID) -> bool:
    """is_staff() for a device known only by id (the agents' frame uploads)."""
    from smp.modules.classroom import staff_exemption_enabled

    flag = await db.scalar(select(Device.staff_session).where(Device.id == device_id, Device.org_id == org_id))
    return bool(flag) and await staff_exemption_enabled(db, org_id)
