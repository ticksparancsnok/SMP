# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Staff sessions on shared PCs (Phase S, docs/plans/domain-tunnel-roadmap.md).

While a staff member (a user with `classroom.staff_session`) is logged in at a PC, the
screen lock, screen monitoring and remote control are off for that PC. The heartbeat
(modules/agent/api.py) asks ClassroomModule.update_staff_session() on every presence
report; that asks decide() below and stores the answer in `device.staff_session`.

Offline-proof (step 2): the server decides, but a PC the server can't reach when a teacher
logs on keeps the old config. So while the exemption is on the classroom config also carries
`staff_group_sid`, the objectSid of the directory's SMP-Staff group (staff_group_sid() below),
and the agent (core/session_guard.rs) checks by itself whether the console user's token holds
it; the group is exactly the users with `classroom.staff_session` (directory/desired.py).

The whole thing is off until an admin sets the classroom module setting
`staff_exemption`. While it is off, nothing here has any effect: the flag is never set,
and the readers below ignore a stale flag.
"""

from __future__ import annotations

import logging
import re
import uuid
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.config import get_settings
from smp.core.models import Device

if TYPE_CHECKING:
    from smp.core.models import User

log = logging.getLogger(__name__)
STAFF_PERMISSION = "classroom.staff_session"
# A user of a Windows domain: S-1-5-21-<three domain numbers>-<RID>. The SID of a local
# account is S-1-5-21-<the PC's numbers>-<RID> and looks the same; it is told apart only by
# not matching any user's objectSid.
DOMAIN_USER_SID_RE = re.compile(r"S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}")


def is_domain_sid(sid: str | None) -> bool:
    """Does `sid` have the shape of a domain user's SID (the only kind that is ever looked up)?"""
    return bool(sid) and DOMAIN_USER_SID_RE.fullmatch(sid or "") is not None


async def _user_by_sid(db: AsyncSession, org_id: uuid.UUID, sid: str) -> User | None:
    """The SMP user whose domain account has this objectSid, from the directory module. Without
    the module (not built, not enabled in this install, or no domain) there is nobody to find,
    the same way agentdns treats a missing tunnel module."""
    enabled = get_settings().enabled_module_names()
    if enabled is not None and "directory" not in enabled:
        return None
    try:
        from smp.modules.directory.lookup import user_by_sid
    except ImportError:
        return None
    return await user_by_sid(db, org_id, sid)


async def staff_group_sid(db: AsyncSession, org_id: uuid.UUID) -> str | None:
    """The objectSid of the SMP-Staff group for the agents' offline check; None without the directory
    module, a domain or a synced group. Read from the mapping table, so an unreachable domain controller
    changes nothing; any failure means "no key", never a failed config."""
    enabled = get_settings().enabled_module_names()
    if enabled is not None and "directory" not in enabled:
        return None
    try:
        from smp.modules.directory.lookup import staff_group_sid as lookup

        return await lookup(db, org_id)
    except Exception:  # noqa: BLE001 - the config of every agent hangs on this
        log.warning("couldn't read the SMP-Staff group's SID", exc_info=True)
        return None


async def decide(db: AsyncSession, registry, device: Device, user_name: str | None, user_sid: str | None) -> bool:
    """Is the user now logged in at `device` a staff member? Called only while the
    setting `staff_exemption` is on and a user is logged in.

    Step 2: the agent's `user_sid`, if it is a domain user's SID, is matched against the
    objectSid of an SMP user (modules/directory/lookup.py); that user is staff when their
    principal has `classroom.staff_session` (any teacher-or-higher assignment anywhere, O7).
    Everything else is False: a local account, an unknown SID, a missing SID (an agent
    from before Phase S), a disabled user, a PC without a domain. `user_name` is never
    matched against SMP usernames: a bare account name is spoofable (roadmap section 6 / 11).
    """
    return await staff_for_sid(db, registry, device.org_id, user_sid)


async def staff_for_sid(db: AsyncSession, registry, org_id: uuid.UUID, user_sid: str | None) -> bool:
    """decide() for a SID alone (the re-check after a role change has no heartbeat to ask)."""
    if not is_domain_sid(user_sid):
        return False
    assert user_sid is not None
    user = await _user_by_sid(db, org_id, user_sid)
    if user is None or user.disabled:
        return False
    from smp.core.context import principal_for_user

    return (await principal_for_user(db, user, registry)).can(STAFF_PERMISSION)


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
