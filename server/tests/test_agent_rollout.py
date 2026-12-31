# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Staged rollout of agent updates: who is offered the build, promoting, permissions, scoping."""

import asyncio
import itertools
import uuid

import pytest

from smp.core.config import get_settings
from tests.conftest import login_as, login_scoped, make_building
from tests.test_agent import FakeAgent, approve

ROLLOUT = "/api/v1/agent/rollout"
_n = itertools.count(1)


async def pc(app, admin, room_id: str | None) -> tuple[FakeAgent, str]:
    n = next(_n)
    agent = FakeAgent(app, hostname=f"ROLL-PC{n:03d}", mac=f"aa:bb:cc:07:{n >> 8:02x}:{n & 255:02x}")
    await agent.join()
    return agent, await approve(admin, agent, room_mode="fixed", room_id=room_id)


async def offered(agent: FakeAgent) -> bool:
    agent.config_version = None
    return "update" in (await agent.heartbeat()).json()["config"]["agent"]


@pytest.fixture
def version(monkeypatch, tmp_path) -> str:
    """A build on the server, with a version no other test has promoted."""
    monkeypatch.setattr(get_settings(), "agent_download_dir", str(tmp_path))
    (tmp_path / "smp-agent.exe").write_bytes(b"MZ" + b"\x90" * 100)
    v = f"7.{next(_n)}.0 A"
    (tmp_path / "smp-agent.version").write_text(v + "\n")
    return v


async def put(client, staged: bool, rooms=(), devices=()):
    return await client.put(ROLLOUT, json={"staged_rollout": staged, "pilot_room_ids": list(rooms), "pilot_device_ids": list(devices)})


async def test_staged_rollout_offers_pilots_first_then_everybody(app, admin, version):
    pilot_room = (await admin.post("/api/v1/rooms", json={"name": f"Pilot {next(_n)}"})).json()["id"]
    other_room = (await admin.post("/api/v1/rooms", json={"name": f"Other {next(_n)}"})).json()["id"]
    in_room, _ = await pc(app, admin, pilot_room)
    single, single_id = await pc(app, admin, other_room)
    rest, _ = await pc(app, admin, other_room)

    assert (await put(admin, False, [pilot_room], [single_id])).status_code == 200  # off: targets don't matter
    assert [await offered(a) for a in (in_room, single, rest)] == [True, True, True]

    hub = app.state.registry.get("agent").hub
    gen = hub.generation
    assert (await put(admin, True, [pilot_room], [single_id])).status_code == 200
    await asyncio.sleep(0.05)  # event handlers run as tasks
    assert hub.generation > gen  # waiting agents are woken
    assert [await offered(a) for a in (in_room, single, rest)] == [True, True, False]

    assert (await admin.post(f"{ROLLOUT}/promote", json={"version": version})).status_code == 200
    assert [await offered(a) for a in (in_room, single, rest)] == [True, True, True]


async def test_promote_refuses_a_version_the_caller_did_not_see(app, admin, version):
    r = await admin.post(f"{ROLLOUT}/promote", json={"version": "0.0.1 old"})
    assert r.status_code == 409 and r.json()["code"] == "agent.rollout_stale"
    assert (await admin.get(ROLLOUT)).json()["promoted_version"] != "0.0.1 old"
    r = await admin.post(f"{ROLLOUT}/promote", json={"version": version})
    assert r.status_code == 200 and r.json()["promoted_version"] == version
    actions = {e["action"] for e in (await admin.get("/api/v1/audit", params={"action": "agent.rollout."})).json()}
    assert "agent.rollout.promote" in actions


async def test_only_rollout_managers_change_it_and_managers_read(app, admin, version):
    b1, (room,) = await make_building(f"Roll {next(_n)}", ["R1"])
    async with login_scoped(app, f"roll.mgr{next(_n)}", [{"role": "manager", "building_id": b1}]) as mgr:
        assert (await mgr.get(ROLLOUT)).status_code == 200
        assert (await put(mgr, True)).status_code == 403
        assert (await mgr.post(f"{ROLLOUT}/promote", json={"version": version})).status_code == 403
    async with login_as(app, admin, f"roll.teacher{next(_n)}", [{"role": "teacher"}]) as teacher:
        assert (await teacher.get(ROLLOUT)).status_code == 403
    async with login_as(app, admin, f"roll.um{next(_n)}", [{"role": "unit_manager"}]) as um:
        assert (await put(um, False, [room])).status_code == 200
        # Targets of another school or nothing at all are refused.
        assert (await put(um, False, [str(uuid.uuid4())])).status_code == 422
        assert (await put(um, False, [], [str(uuid.uuid4())])).status_code == 422
    # Not through the generic settings endpoint either: it is no module's settings.
    assert (await admin.get("/api/v1/modules/agent_rollout/settings")).status_code == 404
    await put(admin, False)


async def test_a_deleted_pilot_room_does_not_block_saving(app, admin, version):
    _, (kept, gone) = await make_building(f"Roll {next(_n)}", ["R1", "R2"])
    assert (await put(admin, True, [kept, gone])).status_code == 200
    assert (await admin.delete(f"/api/v1/rooms/{gone}")).status_code == 204
    shown = (await admin.get(ROLLOUT)).json()
    assert shown["pilot_room_ids"] == [str(kept)]
    assert (await put(admin, False, shown["pilot_room_ids"])).status_code == 200


async def test_a_building_manager_sees_only_their_buildings_computers(app, admin, version):
    b1, (r1,) = await make_building(f"Roll A {next(_n)}", ["A1"])
    b2, (r2,) = await make_building(f"Roll B {next(_n)}", ["B1"])
    mine, mine_id = await pc(app, admin, r1)
    _, theirs_id = await pc(app, admin, r2)
    _, loose_id = await pc(app, admin, None)
    assert (await put(admin, True, [r1, r2], [loose_id])).status_code == 200
    try:
        async with login_scoped(app, f"roll.scoped{next(_n)}", [{"role": "manager", "building_id": b1}]) as mgr:
            seen = (await mgr.get(ROLLOUT)).json()
        assert [d["id"] for d in seen["pilot_devices"]] == [mine_id]
        assert seen["pilot_room_ids"] == [r1] and seen["pilot_device_ids"] == []
        assert sum(v["devices"] for v in seen["fleet"]) == 1
        everything = (await admin.get(ROLLOUT)).json()
        assert {mine_id, theirs_id, loose_id} <= {d["id"] for d in everything["pilot_devices"]}
    finally:
        await put(admin, False)


async def test_on_current_build_compares_with_the_build_of_the_devices_own_platform(app, admin, version, tmp_path):
    from smp.core import db
    from smp.core.models import Device

    (tmp_path / "smp-agent-linux-x86_64").write_bytes(b"\x7fELF" + b"\x00" * 100)
    linux_version = f"8.{next(_n)}.0 A"
    (tmp_path / "smp-agent-linux-x86_64.version").write_text(linux_version + "\n")
    _, win_id = await pc(app, admin, None)
    _, lin_id = await pc(app, admin, None)
    _, stale_id = await pc(app, admin, None)
    _, none_id = await pc(app, admin, None)
    async with db.sessionmaker()() as s:
        for dev_id, os_name, agent_version in ((win_id, "Windows 11 Pro", version), (lin_id, "Ubuntu 24.04", linux_version),
                                               (stale_id, "Ubuntu 24.04", version), (none_id, "Windows 10 Pro", None)):
            device = await s.get(Device, uuid.UUID(dev_id))
            assert device is not None
            device.os_name, device.agent_version = os_name, agent_version
        await s.commit()
    assert (await put(admin, True, [], [win_id, lin_id, stale_id, none_id])).status_code == 200
    try:
        seen = {d["id"]: d["on_current_build"] for d in (await admin.get(ROLLOUT)).json()["pilot_devices"]}
        # the Windows build's version on a Linux PC is not current for it, and a PC without a version never is
        assert (seen[win_id], seen[lin_id], seen[stale_id], seen[none_id]) == (True, True, False, False)
    finally:
        await put(admin, False)
