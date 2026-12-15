# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Staff sessions, step 2: the classroom config carries the objectSid of the SMP-Staff group (the agent's offline check)."""

import uuid

from sqlalchemy import select

from smp.core import db
from smp.core.models import Device
from smp.modules.directory import lookup
from smp.modules.directory.models import KIND_ROLEGROUP, DirectoryObject
from tests.test_classroom import setup_room
from tests.test_staff_session import config_of, set_exemption

GROUP_SID = "S-1-5-21-11-22-33-1105"


async def add_staff_group(org_id: uuid.UUID) -> None:
    lookup._staff_group_sids.clear()  # the cache outlives a test's database
    async with db.sessionmaker()() as s:
        s.add(DirectoryObject(org_id=org_id, kind=KIND_ROLEGROUP, smp_key="staff", object_guid=str(uuid.uuid4()),
                              object_sid=GROUP_SID, sam_account_name="SMP-Staff"))
        await s.commit()


async def test_sid_present_only_with_exemption_and_a_known_group(app, admin):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    await pc.heartbeat(user="tanar1")
    lookup._staff_group_sids.clear()
    assert "staff_group_sid" not in await config_of(app, pc)  # no domain / group yet: no key

    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Device.org_id))).scalars().first()
    assert org_id is not None
    await add_staff_group(org_id)
    assert (await config_of(app, pc))["staff_group_sid"] == GROUP_SID

    await set_exemption(admin, False)
    assert "staff_group_sid" not in await config_of(app, pc)  # the exemption is off: nothing new in the config


async def test_directory_failure_does_not_break_the_config(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    await pc.heartbeat(user="tanar1")

    async def broken(db, org_id):
        raise RuntimeError("directory is down")

    monkeypatch.setattr(lookup, "staff_group_sid", broken)
    cfg = await config_of(app, pc)
    assert cfg["session_user"] == "tanar1" and "staff_group_sid" not in cfg
