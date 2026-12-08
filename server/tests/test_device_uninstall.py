# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Uninstalling the agent (issue #27): DELETE /devices/{id}?uninstall_agent=true asks the PC's agent to uninstall
itself (config agent.uninstall), POST /agent/uninstalled then deletes the device; an agent uninstalled by hand
(nobody asked) retires it."""

import asyncio
import itertools
import uuid

from sqlalchemy import select

from smp.core import db
from smp.core.models import AuditLog, Device, DeviceStatus
from tests.conftest import login_scoped, make_building
from tests.test_agent import FakeAgent, approve

DEVICES = "/api/v1/devices"
UNINSTALLED = "/api/v1/agent/uninstalled"
_n = itertools.count(1)


async def pc(app, admin, capable: bool = True, room_id: str | None = None) -> tuple[FakeAgent, str]:
    n = next(_n)
    agent = FakeAgent(app, hostname=f"UNI-PC{n:02}", mac=f"aa:bb:cc:1e:00:{n:02x}", ip=f"10.22.0.{n}")
    await agent.join()
    device_id = await approve(admin, agent, room_mode="fixed", **({"room_id": room_id} if room_id else {}))
    assert (await agent.heartbeat(capabilities=["uninstall"] if capable else ["domain"])).status_code == 200
    return agent, device_id


async def stored(device_id: str) -> Device | None:
    async with db.sessionmaker()() as s:
        return await s.get(Device, uuid.UUID(device_id))


async def audits(action: str) -> list[AuditLog]:
    async with db.sessionmaker()() as s:
        return list((await s.execute(select(AuditLog).where(AuditLog.action == action))).scalars())


async def test_the_capability_is_exposed(app, admin):
    _, device_id = await pc(app, admin)
    d = (await admin.get(f"{DEVICES}/{device_id}")).json()
    assert d["agent_capabilities"] == ["uninstall"] and d["uninstall_requested_at"] is None


async def test_an_uninstall_request_wakes_the_agent_and_its_confirmation_deletes_the_device(app, admin):
    agent, device_id = await pc(app, admin)
    first = (await agent.heartbeat()).json()
    assert "uninstall" not in first["config"]["agent"]
    waiting = asyncio.create_task(agent.heartbeat(wait=True))
    await asyncio.sleep(0.2)
    assert not waiting.done()

    r = await admin.delete(f"{DEVICES}/{device_id}", params={"uninstall_agent": "true"})
    assert r.status_code == 202, r.text
    assert r.json()["uninstall_requested_at"] and r.json()["status"] == "active"
    woken = (await asyncio.wait_for(waiting, 5)).json()  # not served only after its long poll ran out
    assert woken["config"]["agent"]["uninstall"] is True and woken["config_version"] != first["config_version"]
    assert len(await audits("core.device.uninstall_request")) == 1
    assert (await admin.delete(f"{DEVICES}/{device_id}", params={"uninstall_agent": "true"})).status_code == 202  # asking again is fine
    assert len(await audits("core.device.uninstall_request")) == 1

    assert (await agent.post(UNINSTALLED, {"version": "9", "extra": 1})).status_code == 204
    assert await stored(device_id) is None
    [entry] = await audits("core.device.delete")
    assert entry.details["by"] == "agent_uninstall" and entry.actor_type == "agent"
    assert (await agent.heartbeat()).status_code == 401
    assert (await agent.post(UNINSTALLED, {})).status_code == 401  # unknown now


async def test_an_agent_uninstalled_by_hand_retires_its_device(app, admin):
    agent, device_id = await pc(app, admin)
    assert (await agent.post(UNINSTALLED, {})).status_code == 204
    d = await stored(device_id)
    assert d is not None and d.status == DeviceStatus.RETIRED and d.retiring_at is None
    [entry] = await audits("core.device.retire")
    assert entry.details == {"hostname": agent.hostname, "by": "agent_uninstall"} and entry.actor_type == "agent"
    assert (await admin.get(f"{DEVICES}/{device_id}")).json()["status"] == "retired"  # kept, history and all
    assert (await agent.heartbeat()).status_code == 401
    assert (await agent.post(UNINSTALLED, {})).status_code == 401  # a retired device is not heard


async def test_uninstalled_needs_a_known_signed_agent(app, admin):
    agent, device_id = await pc(app, admin)
    stranger = FakeAgent(app, hostname="NOBODY", mac="aa:bb:cc:1e:ff:01", ip="10.22.9.1")
    assert (await stranger.post(UNINSTALLED, {})).status_code == 401
    forged = {**agent.headers(UNINSTALLED, b"{}"), "x-smp-signature": FakeAgent(app).headers(UNINSTALLED, b"{}")["x-smp-signature"]}
    assert (await agent.post(UNINSTALLED, {}, headers=forged)).status_code == 401
    assert (await stored(device_id)).status == DeviceStatus.ACTIVE  # type: ignore[union-attr]


async def test_an_old_agent_cannot_be_asked_and_a_plain_delete_still_deletes(app, admin):
    _, old_id = await pc(app, admin, capable=False)
    r = await admin.delete(f"{DEVICES}/{old_id}", params={"uninstall_agent": "true"})
    assert r.status_code == 409 and r.json()["code"] == "core.device.uninstall_unsupported"
    assert (await stored(old_id)).uninstall_requested_at is None  # type: ignore[union-attr]
    assert (await admin.delete(f"{DEVICES}/{old_id}")).status_code == 204
    assert await stored(old_id) is None

    # a pending request is no obstacle to a plain delete (the PC never came back)
    _, pending_id = await pc(app, admin)
    assert (await admin.delete(f"{DEVICES}/{pending_id}", params={"uninstall_agent": "true"})).status_code == 202
    assert (await admin.delete(f"{DEVICES}/{pending_id}")).status_code == 204
    assert await stored(pending_id) is None


async def test_only_an_active_device_can_be_asked(app, admin):
    agent, device_id = await pc(app, admin)
    assert (await admin.post(f"{DEVICES}/{device_id}/retire")).status_code == 200
    r = await admin.delete(f"{DEVICES}/{device_id}", params={"uninstall_agent": "true"})
    assert r.status_code == 409 and r.json()["code"] == "core.device.not_active"


async def test_a_manager_asks_only_for_their_buildings_pcs(app, admin):
    b1, (r1,) = await make_building("UniMain", ["U1"])
    _, (r2,) = await make_building("UniAnnex", ["U2"])
    mine_agent, mine = await pc(app, admin, room_id=r1)
    _, other = await pc(app, admin, room_id=r2)
    async with login_scoped(app, "manager.uni", [{"role": "manager", "building_id": b1}]) as manager:
        r = await manager.delete(f"{DEVICES}/{other}", params={"uninstall_agent": "true"})
        assert r.status_code in (403, 404)
        assert (await stored(other)).uninstall_requested_at is None  # type: ignore[union-attr]
        assert (await manager.delete(f"{DEVICES}/{mine}", params={"uninstall_agent": "true"})).status_code == 202
        assert (await mine_agent.heartbeat()).json()["config"]["agent"]["uninstall"] is True
