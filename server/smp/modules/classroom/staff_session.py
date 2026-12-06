# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Staff sessions on shared PCs, the classroom side (Phase S, docs/plans/domain-tunnel-roadmap.md).

While a staff member (a user with `directory.staff_session`) is logged in at a PC, the screen lock, screen
monitoring and remote control are off for that PC. Who is staff is decided by the directory module
(modules/directory/staff.py), which stores the answer in `device.staff_session` at every heartbeat while this
module's setting `staff_exemption` is on (or another consumer, agentdns, wants it).

Offline-proof: the server decides, but a PC the server can't reach when a teacher logs on keeps the old config.
So while the exemption is on the classroom config also carries `staff_group_sid`, the objectSid of the directory's
SMP-Staff group (directory/staff.py), and the agent (core/session_guard.rs) checks by itself whether the console
user's token holds it; the group is exactly the users with `directory.staff_session` (directory/desired.py).

The whole thing is off until an admin sets the classroom module setting `staff_exemption`. While it is off, the
readers below ignore the flag, whoever else has it set.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.models import Device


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
