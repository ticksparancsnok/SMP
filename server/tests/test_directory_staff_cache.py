# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""staff.py's per-school memory: the wanted() answer is cached until the school's settings or modules change, and the domain sessions
are kept only while a consumer wants them."""

from __future__ import annotations

import uuid

from sqlalchemy import select

from smp.core import db
from smp.core.events import Event
from smp.core.models import Device
from smp.modules.directory import staff
from tests.test_classroom import setup_room
from tests.test_staff_session import set_exemption

SID = "S-1-5-21-11-22-33-1105"


async def test_wanted_is_cached_until_the_school_changes(app, admin):
    room, (pc,) = await setup_room(app, admin, n=1)
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Device.org_id))).scalars().first()
    assert org_id is not None
    registry = app.state.registry
    await set_exemption(admin, True)
    await app.state.bus.drain()
    async with db.sessionmaker()() as s:
        assert await staff.wanted(s, registry, org_id) is True
    assert org_id in staff._wanted_cache
    await set_exemption(admin, False)  # core.settings.changed forgets the answer
    await app.state.bus.drain()
    assert org_id not in staff._wanted_cache
    async with db.sessionmaker()() as s:
        assert await staff.wanted(s, registry, org_id) is False


async def test_sessions_are_dropped_when_no_consumer_wants_them_any_more(app, admin):
    room, (pc,) = await setup_room(app, admin, n=1)
    async with db.sessionmaker()() as s:
        device = (await s.execute(select(Device))).scalars().first()
    assert device is not None
    tracker = app.state.registry.get("directory").staff
    await set_exemption(admin, True)
    await app.state.bus.drain()
    tracker.domain_sessions[device.id] = (device.org_id, SID)
    other = uuid.uuid4()
    tracker.domain_sessions[other] = (uuid.uuid4(), SID)  # another school's PC
    await app.state.bus.publish(Event(subject="core.modules.changed", org_id=device.org_id, payload={"feature": "monitoring"}))
    await app.state.bus.drain()
    assert device.id in tracker.domain_sessions  # still wanted
    await set_exemption(admin, False)
    await app.state.bus.drain()
    assert device.id not in tracker.domain_sessions and other in tracker.domain_sessions
    tracker.domain_sessions.pop(other, None)
