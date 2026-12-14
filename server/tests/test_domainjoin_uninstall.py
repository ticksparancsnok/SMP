# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# ruff: noqa: F811  (the imported `dc` fixture is asked for by name, as in test_domainjoin)
"""Issue #27: Delete + "also uninstall the agent" of a PC that SMP joined to its domain: the PC leaves first, the agent
is told to uninstall once the PC reported `left`, and /uninstalled deletes the device. Everything else is as before."""

import uuid

from sqlalchemy import select

from smp.core import db
from smp.core.models import Device, DeviceStatus
from tests.test_domainjoin import REPORT, audits, dc, pc, settle, stored_row, switch  # noqa: F401
from tests.test_domainjoin_leave import joined_pc

DEVICES = "/api/v1/devices"
UNINSTALLED = "/api/v1/agent/uninstalled"
CAPS = ("domain", "domain_leave", "uninstall")


async def device_of(device_id: str) -> Device | None:
    async with db.sessionmaker()() as s:
        return await s.get(Device, uuid.UUID(device_id))


async def agent_section(agent) -> dict:
    return (await agent.heartbeat()).json()["config"]["agent"]


async def test_a_joined_pc_leaves_the_domain_before_its_agent_is_told_to_uninstall(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "UNLEAVE1", CAPS)

    r = await admin.delete(f"{DEVICES}/{device_id}")
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "active" and r.json()["retiring_at"] and r.json()["uninstall_requested_at"]
    await settle(app)
    assert (await stored_row(device_id)).state == "leaving"
    hb = (await agent.heartbeat()).json()["config"]
    assert hb["domainjoin"]["leave"] is True and "uninstall" not in hb["agent"]

    assert (await agent.post(REPORT, {"state": "left_pending_reboot"})).status_code == 200
    assert "uninstall" not in await agent_section(agent)  # not before the restart

    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    await settle(app)  # the leave pass must neither retire nor cancel it
    d = await device_of(device_id)
    assert d is not None
    assert d.status == DeviceStatus.ACTIVE and d.retiring_at is not None and d.uninstall_requested_at is not None
    assert (await stored_row(device_id)).state == "left"
    assert (await agent_section(agent))["uninstall"] is True  # the agent is still served (no 401)
    assert await audits("core.device.retire") == []

    assert (await agent.post(UNINSTALLED, {})).status_code == 204
    assert await device_of(device_id) is None
    [entry] = await audits("core.device.delete")
    assert entry.details["by"] == "agent_uninstall"


async def test_the_uninstall_waits_while_the_leave_goes_on_and_a_second_delete_removes_it_at_once(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "UNLEAVE2", CAPS)
    assert (await admin.delete(f"{DEVICES}/{device_id}")).status_code == 202
    assert (await agent.post(REPORT, {"state": "leave_failed", "error": "boom"})).status_code == 200
    assert "uninstall" not in await agent_section(agent)
    # a second Delete removes it at once: the way out when the leave never finishes
    assert (await admin.delete(f"{DEVICES}/{device_id}")).status_code == 204
    assert await device_of(device_id) is None


async def test_cancel_retire_cancels_the_uninstall_too_and_the_pc_joins_again(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "UNLEAVE3", CAPS)
    assert (await admin.delete(f"{DEVICES}/{device_id}")).status_code == 202
    assert (await agent.post(REPORT, {"state": "left_pending_reboot"})).status_code == 200
    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200

    r = await admin.post(f"{DEVICES}/{device_id}/cancel-retire")
    assert r.status_code == 200 and r.json()["retiring_at"] is None and r.json()["uninstall_requested_at"] is None
    assert "uninstall" not in await agent_section(agent)
    await settle(app)
    assert (await stored_row(device_id)).state in ("requested", "provisioning", "ready")  # rejoins, reusing its account


async def test_an_agent_that_cannot_leave_or_a_pc_that_never_joined_uninstalls_at_once(app, admin, dc):
    await switch(admin, "org")
    old, old_id = await joined_pc(app, admin, "UNLEAVE4", ("domain", "uninstall"))  # joined, but no domain_leave
    r = await admin.delete(f"{DEVICES}/{old_id}")
    assert r.status_code == 202 and r.json()["retiring_at"] is None
    assert (await agent_section(old))["uninstall"] is True
    assert (await old.post(UNINSTALLED, {})).status_code == 204 and await device_of(old_id) is None

    fresh, fresh_id = await pc(app, admin, hostname="UNLEAVE5")  # a row, but the PC never joined
    await settle(app)
    assert (await fresh.heartbeat(capabilities=list(CAPS))).status_code == 200
    assert (await stored_row(fresh_id)).state == "ready"
    r = await admin.delete(f"{DEVICES}/{fresh_id}")
    assert r.status_code == 202 and r.json()["retiring_at"] is None
    assert (await agent_section(fresh))["uninstall"] is True


async def test_a_pc_in_another_domain_uninstalls_at_once(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await pc(app, admin, hostname="UNLEAVE6")
    await settle(app)
    assert (await agent.heartbeat(capabilities=list(CAPS))).status_code == 200
    assert (await agent.post(REPORT, {"state": "joined_other_domain", "domain": "other.test"})).status_code == 200
    r = await admin.delete(f"{DEVICES}/{device_id}")
    assert r.status_code == 202 and r.json()["retiring_at"] is None
    assert (await agent_section(agent))["uninstall"] is True


async def test_the_account_is_marked_for_deletion_when_the_device_goes_right_after_left(app, admin, dc):
    """No directory sync between the `left` report and the removal: the mark is made from the join row at removal time."""
    from smp.modules.directory.models import KIND_COMPUTER, DirectoryObject

    await switch(admin, "org")
    left_agent, left_id = await joined_pc(app, admin, "UNLEAVE7", CAPS)
    stays_agent, stays_id = await joined_pc(app, admin, "UNLEAVE8", CAPS)
    async with db.sessionmaker()() as s:
        for device_id in (left_id, stays_id):
            d = await s.get(Device, uuid.UUID(device_id))
            assert d is not None
            s.add(DirectoryObject(org_id=d.org_id, kind=KIND_COMPUTER, smp_key=device_id, object_guid=str(uuid.uuid4()), data={"buildings": []}))
        await s.commit()

    assert (await admin.delete(f"{DEVICES}/{left_id}")).status_code == 202
    assert (await left_agent.post(REPORT, {"state": "left_pending_reboot"})).status_code == 200
    assert (await left_agent.post(REPORT, {"state": "left"})).status_code == 200
    assert (await left_agent.post(UNINSTALLED, {})).status_code == 204  # at once

    assert (await admin.delete(f"{DEVICES}/{stays_id}")).status_code == 202  # still joined: leaving
    assert (await admin.delete(f"{DEVICES}/{stays_id}")).status_code == 204  # removed before it left

    async with db.sessionmaker()() as s:
        rows = {r.smp_key: r.data for r in (await s.execute(select(DirectoryObject))).scalars()}
    assert rows[left_id] == {"buildings": [], "left": True}
    assert rows[stays_id] == {"buildings": []}  # disabled and purged after the retention, as before


async def test_a_self_uninstall_before_the_restart_still_marks_the_account_and_announces_the_deletion(app, admin, dc):
    """The user removed the agent on a domain PC (nobody asked in SMP): it unjoined (`left_pending_reboot`) and was
    wiped before it restarted. The device goes like a Delete, the directory is woken and deletes the account."""
    from smp.core.events import Event
    from smp.modules.directory.models import KIND_COMPUTER, DirectoryObject

    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "UNLEAVE9", CAPS)
    async with db.sessionmaker()() as s:
        d = await s.get(Device, uuid.UUID(device_id))
        assert d is not None
        s.add(DirectoryObject(org_id=d.org_id, kind=KIND_COMPUTER, smp_key=device_id, object_guid=str(uuid.uuid4()), data={"buildings": []}))
        await s.commit()
    seen: list[Event] = []

    async def collect(e: Event) -> None:
        seen.append(e)

    app.state.bus.subscribe("core.device.deleted", collect)  # what the directory's sync listens for ("core.device.*")
    assert (await agent.post(REPORT, {"state": "left_pending_reboot"})).status_code == 200
    assert (await agent.post(UNINSTALLED, {})).status_code == 204
    await app.state.bus.drain()

    assert await device_of(device_id) is None
    assert [e.payload["id"] for e in seen] == [device_id]
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DirectoryObject).where(DirectoryObject.smp_key == device_id))).scalar_one()
    assert row.data == {"buildings": [], "left": True}
    [entry] = await audits("core.device.delete")
    assert entry.details["by"] == "agent_uninstall"
