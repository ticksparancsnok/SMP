# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# ruff: noqa: F811  (the imported `dc` fixture is asked for by name, as in test_domainjoin)
"""Retire, cancel-retire and reactivate of a device (POST /devices/{id}/retire ...): at once when no module wants
to wait, otherwise `retiring_at` until the PC has left the domain; PATCH no longer retires."""

import asyncio
import uuid

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.models import Device, DeviceStatus, Organization, RoleAssignment, User
from smp.core.roles import ADMIN
from smp.core.security import hash_password
from tests.conftest import login_as
from tests.test_domainjoin import REPORT, audits, dc, pc, row_of, section, settle, stored_row, switch  # noqa: F401
from tests.test_domainjoin_leave import FEATURE, LEAVE_SECTION, device_of, joined_pc
from tests.test_multiunit import B_HOST, B_PW, at, login

DEVICES = "/api/v1/devices"


async def retire(admin, device_id: str, **q):
    return await admin.post(f"{DEVICES}/{device_id}/retire", params=q)


async def test_a_pc_without_a_domain_row_is_retired_at_once(app, admin, dc):
    agent, device_id = await pc(app, admin, hostname="RET1")
    assert await row_of(device_id) is None
    r = await retire(admin, device_id)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "retired" and r.json()["retiring_at"] is None
    [entry] = await audits("core.device.retire")
    assert entry.details == {"hostname": "RET1", "waiting": False, "force": False}
    assert (await agent.heartbeat()).status_code == 401
    assert (await retire(admin, device_id)).json()["code"] == "core.device.not_active"  # already retired: 409


async def test_a_waiting_heartbeat_ends_with_401_when_the_device_is_retired(app, admin, dc):
    agent, device_id = await pc(app, admin, hostname="RET9")
    assert (await agent.heartbeat()).status_code == 200  # learns the version
    waiting = asyncio.create_task(agent.heartbeat(wait=True))
    await asyncio.sleep(0.2)
    assert not waiting.done()
    assert (await retire(admin, device_id)).json()["status"] == "retired"
    assert (await asyncio.wait_for(waiting, 5)).status_code == 401  # not served until its long poll ran out


async def test_a_domain_pc_waits_for_the_leave_and_a_cancelled_retire_rejoins(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "RET2")
    r = await retire(admin, device_id)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "active" and r.json()["retiring_at"] is not None
    assert (await stored_row(device_id)).state == "leaving"
    await settle(app)
    assert (await section(app, agent)) == {**LEAVE_SECTION, "state": "leaving"}
    assert (await agent.heartbeat()).status_code == 200  # still served meanwhile
    [entry] = await audits("core.device.retire")
    assert entry.details == {"hostname": "RET2", "waiting": True, "force": False}

    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    d = await device_of(device_id)
    assert d.status == DeviceStatus.RETIRED and d.retiring_at is None
    assert (await stored_row(device_id)).state == "left"
    assert (await admin.post(f"{DEVICES}/{device_id}/cancel-retire")).json()["code"] == "core.device.not_retiring"

    # reactivate: the old key works again and the PC rejoins (reusing its account)
    r = await admin.post(f"{DEVICES}/{device_id}/reactivate")
    assert r.status_code == 200 and r.json()["status"] == "active", r.text
    assert len(await audits("core.device.reactivate")) == 1
    await settle(app)
    assert (await agent.heartbeat()).status_code == 200
    assert (await stored_row(device_id)).state in ("requested", "provisioning", "ready")
    assert (await admin.post(f"{DEVICES}/{device_id}/reactivate")).json()["code"] == "core.device.not_retired"

    # a second retire, cancelled while the PC is still joined: back to joined, nothing lost
    await agent.post(REPORT, {"state": "joined", "domain": "ad.test"})
    await settle(app)
    assert (await retire(admin, device_id)).json()["retiring_at"] is not None
    r = await admin.post(f"{DEVICES}/{device_id}/cancel-retire")
    assert r.status_code == 200 and r.json()["retiring_at"] is None and r.json()["status"] == "active"
    await settle(app)
    assert (await stored_row(device_id)).state == "joined"
    assert len(await audits("core.device.retire_cancel")) == 1


async def test_force_retires_at_once_and_reactivate_turns_the_domain_back_on(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "RET3")
    assert (await retire(admin, device_id)).json()["retiring_at"] is not None  # waiting ...
    r = await retire(admin, device_id, force="true")  # ... then forced
    assert r.status_code == 200 and r.json()["status"] == "retired" and r.json()["retiring_at"] is None
    assert (await audits("core.device.retire"))[-1].details == {"hostname": "RET3", "waiting": False, "force": True}
    assert (await stored_row(device_id)).state == "leaving"  # the domain row stays
    await settle(app)
    assert (await agent.heartbeat()).status_code == 401

    assert (await admin.post(f"{DEVICES}/{device_id}/reactivate")).status_code == 200
    await settle(app)
    assert (await agent.heartbeat()).status_code == 200
    assert (await stored_row(device_id)).state == "joined"  # it never left: no new join


async def test_domain_off_for_the_unit_retires_at_once(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "RET4")
    assert (await admin.put(FEATURE, json={"enabled": False})).status_code == 200
    await settle(app)
    r = await retire(admin, device_id)
    assert r.status_code == 200 and r.json()["status"] == "retired"
    assert (await audits("core.device.retire"))[-1].details["waiting"] is False


async def test_patch_cannot_retire_or_change_a_retired_device(app, admin, dc):
    _, device_id = await pc(app, admin, hostname="RET5")
    url = f"{DEVICES}/{device_id}"
    r = await admin.patch(url, json={"status": "retired"})
    assert r.status_code == 422 and r.json()["code"] == "core.device.use_retire_actions", r.text
    assert (await device_of(device_id)).status == DeviceStatus.ACTIVE
    assert (await admin.patch(url, json={"notes": "x"})).status_code == 200  # other fields still work
    assert (await admin.patch(url, json={"status": "pending"})).status_code == 200  # other statuses as before
    assert (await admin.patch(url, json={"status": "active"})).status_code == 200
    assert (await retire(admin, device_id)).status_code == 200
    r = await admin.patch(url, json={"status": "active"})
    assert r.status_code == 422 and r.json()["code"] == "core.device.use_retire_actions"
    assert (await admin.patch(url, json={"notes": "still fine"})).status_code == 200
    assert (await device_of(device_id)).status == DeviceStatus.RETIRED


async def test_a_status_change_is_refused_while_the_device_is_retiring(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "RET10")
    assert (await retire(admin, device_id)).json()["retiring_at"] is not None
    url = f"{DEVICES}/{device_id}"
    r = await admin.patch(url, json={"status": "pending"})
    assert r.status_code == 409 and r.json()["code"] == "core.device.retiring", r.text
    d = await device_of(device_id)
    assert d.status == DeviceStatus.ACTIVE and d.retiring_at is not None  # nothing changed, the leave goes on
    assert (await stored_row(device_id)).state == "leaving"
    assert (await admin.patch(url, json={"status": "active", "notes": "same status"})).status_code == 200  # no change of status
    assert (await admin.patch(url, json={"notes": "other fields"})).status_code == 200
    assert (await admin.post(f"{DEVICES}/{device_id}/cancel-retire")).status_code == 200
    assert (await admin.patch(url, json={"status": "pending"})).status_code == 200


async def test_force_retire_works_on_an_active_device_that_is_not_retiring(app, admin, dc):
    """For a PC that can't leave (agent too old, offline): no Retire first."""
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "RET11", ("domain",))  # no domain_leave: too old
    r = await retire(admin, device_id, force="true")
    assert r.status_code == 200 and r.json()["status"] == "retired" and r.json()["retiring_at"] is None
    assert (await audits("core.device.retire"))[-1].details == {"hostname": "RET11", "waiting": False, "force": True}
    assert (await stored_row(device_id)).state == "joined"  # nothing was asked of the PC


async def test_a_retire_hook_that_raises_leaves_no_partial_effects(app, admin, dc, monkeypatch):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "RET12")
    module = app.state.registry.get("domainjoin")
    real = type(module).device_retiring

    async def then_fails(self, db_, device):  # asks the PC to leave (a change in the session), then a later hook's failure
        await real(self, db_, device)
        raise RuntimeError("boom")

    monkeypatch.setattr(type(module), "device_retiring", then_fails)
    with pytest.raises(RuntimeError):
        await retire(admin, device_id)
    monkeypatch.setattr(type(module), "device_retiring", real)
    d = await device_of(device_id)
    assert d.status == DeviceStatus.ACTIVE and d.retiring_at is None
    assert (await stored_row(device_id)).state == "joined"  # the row's change was rolled back with the retire
    assert await audits("core.device.retire") == []


async def test_a_pending_device_cannot_be_retired(app, admin):
    r = await admin.post(DEVICES, json={"hostname": "PRE1"})
    assert r.status_code == 201
    r = await retire(admin, r.json()["id"])
    assert r.status_code == 409 and r.json()["code"] == "core.device.not_active"


async def test_retire_needs_the_write_permission(app, admin, dc):
    _, device_id = await pc(app, admin, hostname="RET6")
    async with login_as(app, admin, "ret.teacher", [{"role": "teacher"}]) as teacher:
        for path in ("retire", "cancel-retire", "reactivate"):
            r = await teacher.post(f"{DEVICES}/{device_id}/{path}")
            assert r.status_code == 403, (path, r.text)
    assert (await device_of(device_id)).status == DeviceStatus.ACTIVE


async def test_another_unit_cannot_retire_it(app, admin, dc):
    _, device_id = await pc(app, admin, hostname="RET7")
    async with db.sessionmaker()() as s:
        b = Organization(slug="b", name="School B", hostname=B_HOST)
        s.add(b)
        await s.flush()
        s.add(User(org_id=b.id, username="admin", password_hash=hash_password(B_PW),
                   roles=[RoleAssignment(org_id=b.id, role=ADMIN)]))
        await s.commit()
    async with at(app, B_HOST) as b_admin:
        assert (await login(b_admin, "admin", B_PW)).status_code == 200
        for path in ("retire", "cancel-retire", "reactivate"):
            assert (await b_admin.post(f"{DEVICES}/{device_id}/{path}")).status_code == 404, path
    async with db.sessionmaker()() as s:
        d = (await s.execute(select(Device).where(Device.id == uuid.UUID(device_id)))).scalar_one()
        assert d.status == DeviceStatus.ACTIVE and d.retiring_at is None


async def test_force_retire_of_an_online_pc_whose_agent_cannot_leave_is_accepted_at_once(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "RET12", ("domain",))  # no domain_leave: the UI offers Force directly
    assert (await agent.heartbeat()).status_code == 200  # online
    r = await retire(admin, device_id, force="true")  # no plain Retire first
    assert r.status_code == 200 and r.json()["status"] == "retired" and r.json()["retiring_at"] is None
    assert (await audits("core.device.retire"))[-1].details == {"hostname": "RET12", "waiting": False, "force": True}
