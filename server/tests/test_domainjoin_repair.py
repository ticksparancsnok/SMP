# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# ruff: noqa: F811  (the imported `dc` fixture is asked for by name, as in test_domainjoin)
"""Domain trust repair (P9-4): a `trust_broken` PC is told to leave, then joins again reusing its account."""

from sqlalchemy import select

from smp.core import db
from smp.core.models import Device, DeviceStatus
from tests.conftest import login_scoped, make_building
from tests.test_domainjoin import (  # noqa: F401
    REPORT,
    audits,
    dc,
    pc,
    section,
    section_of,
    settle,
    status_of,
    stored_row,
    switch,
)
from tests.test_domainjoin_leave import LEAVE_SECTION, domain, joined_pc, set_retiring


def repair_url(device_id: str) -> str:
    return f"/api/v1/domainjoin/devices/{device_id}/repair"


async def broken_pc(app, admin, hostname):
    agent, device_id = await joined_pc(app, admin, hostname)
    assert (await agent.post(REPORT, {"state": "trust_broken", "domain": "ad.test"})).status_code == 200
    assert (await stored_row(device_id)).state == "trust_broken"
    return agent, device_id


async def test_repair_only_from_trust_broken_and_scoped(app, admin, dc):
    await switch(admin, "org")
    ba, (a1,) = await make_building("A", ["A1"])
    bb, (b1,) = await make_building("B", ["B1"])
    agent_a, in_a = await pc(app, admin, a1, hostname="REP-A")
    _, in_b = await pc(app, admin, b1, hostname="REP-B")
    await settle(app)
    assert (await admin.post(repair_url(in_a))).status_code == 409  # ready: nothing to repair
    assert (await admin.post(repair_url(in_a))).json()["code"] == "domainjoin.not_repairable"
    assert (await agent_a.heartbeat(capabilities=["domain", "domain_leave"])).status_code == 200
    assert (await agent_a.post(REPORT, {"state": "joined"})).status_code == 200
    assert (await admin.post(repair_url(in_a))).status_code == 409  # joined
    assert (await agent_a.post(REPORT, {"state": "trust_broken"})).status_code == 200
    assert (await agent_a.heartbeat(capabilities=["domain"])).status_code == 200  # too old to leave
    assert (await admin.post(repair_url(in_a))).json()["code"] == "domainjoin.not_repairable"
    assert (await agent_a.heartbeat(capabilities=["domain", "domain_leave"])).status_code == 200

    async with login_scoped(app, "mgr-a", [{"role": "manager", "building_id": ba}]) as mgr:
        assert (await mgr.post(repair_url(in_b))).status_code == 404  # another building's
        r = await mgr.post(repair_url(in_a))
        assert r.status_code == 200, r.text
        assert r.json()["state"] == "leaving" and r.json()["repairing"] is True
    async with login_scoped(app, "teach-a", [{"role": "teacher", "room_id": a1}]) as teacher:
        assert (await teacher.post(repair_url(in_a))).status_code == 403

    entry = (await audits("domainjoin.repair"))[0]
    assert entry.actor_type == "user" and entry.target_id == in_a and entry.building_ids is not None
    assert (await status_of(admin))[in_a]["repairing"] is True
    assert (await admin.post(repair_url(in_a))).status_code == 409  # leaving now


async def test_a_repair_leaves_then_joins_again_with_the_account(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await broken_pc(app, admin, "REP1")
    assert len(dc.seen) == 1
    assert (await admin.post(repair_url(device_id))).status_code == 200
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "leaving" and row.repairing and row.reuse
    assert await section(app, agent) == {**LEAVE_SECTION, "state": "leaving"}
    assert (await agent.post(REPORT, {"state": "joined"})).status_code == 200  # stale: the leave stands
    assert (await stored_row(device_id)).state == "leaving"

    assert (await agent.post(REPORT, {"state": "left_pending_reboot", "domain": "ad.test"})).status_code == 200
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "left_pending_reboot" and row.repairing and len(dc.seen) == 1  # no blob before the restart
    assert (await section_of(app, agent))["leave"] is True

    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "ready" and not row.repairing and row.blob_enc is not None
    assert len(dc.seen) == 2 and dc.seen[1]["reuse"] is True and dc.seen[1]["machine_name"] == "REP1"
    s = await section_of(app, agent)
    assert s["state"] == "ready" and s["blob"] is True and "leave" not in s
    assert (await agent.post(REPORT, {"state": "joined_pending_reboot", "domain": "ad.test"})).status_code == 200
    assert (await stored_row(device_id)).state == "joined_pending_reboot"
    assert (await device_of(device_id)).status == DeviceStatus.ACTIVE  # nothing retired it


async def device_of(device_id: str) -> Device:
    import uuid
    async with db.sessionmaker()() as s:
        return (await s.execute(select(Device).where(Device.id == uuid.UUID(device_id)))).scalar_one()


async def test_a_retire_during_a_repair_still_retires(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await broken_pc(app, admin, "REP2")
    assert (await admin.post(repair_url(device_id))).status_code == 200
    await settle(app)
    await set_retiring(app, device_id)
    row = await stored_row(device_id)
    assert row.state == "leaving" and not row.repairing
    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    await settle(app)
    assert (await device_of(device_id)).status == DeviceStatus.RETIRED
    assert (await stored_row(device_id)).state == "left" and len(dc.seen) == 1  # not joined again


async def test_domain_off_during_a_repair_leaves_the_pc_out(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await broken_pc(app, admin, "REP3")
    assert (await admin.post(repair_url(device_id))).status_code == 200
    assert (await agent.post(REPORT, {"state": "left_pending_reboot"})).status_code == 200
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "left_pending_reboot" and not row.repairing
    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    await settle(app)
    assert (await stored_row(device_id)).state == "left" and len(dc.seen) == 1  # Domain is off: nothing is provisioned
    assert (await device_of(device_id)).status == DeviceStatus.ACTIVE


async def test_a_failed_leave_during_a_repair_can_be_retried(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await broken_pc(app, admin, "REP4")
    assert (await admin.post(repair_url(device_id))).status_code == 200
    assert (await agent.post(REPORT, {"state": "leave_failed", "error": "ERROR_ACCESS_DENIED"})).status_code == 200
    row = await stored_row(device_id)
    assert row.state == "leave_failed" and row.repairing
    r = await admin.post(f"/api/v1/domainjoin/devices/{device_id}/retry-leave")
    assert r.status_code == 200 and r.json()["state"] == "leaving" and r.json()["repairing"] is True
