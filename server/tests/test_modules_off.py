# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""What the modules do while a unit has them switched off (Phase 4): the DNS sinkhole gets empty lists, DNS can't come
back while the sinkhole is silent, the DoH relay turns the unit's PCs away, Monitoring closes its live sessions, and the
directory ignores domain events."""

import asyncio
import json
import uuid
from typing import TypedDict

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.config import get_settings
from smp.core.events import Event
from smp.core.models import Organization
from smp.modules.directory.service import DirectoryService, service
from smp.modules.dns import api as dns_api
from tests.test_agentdns import FakeDns, doh, make_query, ready
from tests.test_classroom import session
from tests.test_modules_toggle import toggle
from tests.test_remote import WsClient, cookie_of, setup

BLOCK = "/api/v1/dns/blocklist"


class SinkholeState(TypedDict):
    up: bool | str
    pushed: list[dict]


@pytest.fixture
async def sinkhole(app, monkeypatch):
    """A sinkhole that takes every push (the parsed bodies are kept) and answers its status; `up` switches that off."""
    state: SinkholeState = {"up": True, "pushed": []}

    async def push(payload, target=None):
        state["pushed"].append(json.loads(payload.body))

    async def answers(target):
        if state["up"] == "raises":
            raise RuntimeError("probe broke")
        return bool(state["up"])

    monkeypatch.setattr(dns_api, "push_to_sinkhole", push)
    monkeypatch.setattr(dns_api, "sinkhole_answers", answers)
    yield state
    await app.state.bus.drain()


async def test_dns_off_sends_an_empty_list_and_on_the_real_one(app, org, admin, sinkhole):
    assert (await admin.post(BLOCK, json={"domain": "games.example"})).status_code == 201
    assert (await admin.post("/api/v1/dns/allowlist", json={"domain": "ok.example"})).status_code == 201
    assert [e["domain"] for e in sinkhole["pushed"][-1]["entries"]] == ["games.example"]
    assert [e["domain"] for e in sinkhole["pushed"][-1]["allowlist"]] == ["ok.example"]

    assert (await toggle(admin, "dns", False)).status_code == 200
    await app.state.bus.drain()
    assert sinkhole["pushed"][-1]["entries"] == [] and sinkhole["pushed"][-1]["allowlist"] == []  # a plain forwarder now
    assert "blockPageLanguage" in sinkhole["pushed"][-1]
    async with db.sessionmaker()() as s:  # the CLI's `smp dns-sync` builds the same payload
        payload = await dns_api.sync_payload(s, org.id)
    assert (payload.entries, payload.allowlist) == (0, 0)

    assert (await toggle(admin, "dns", True)).status_code == 200
    await app.state.bus.drain()
    assert [e["domain"] for e in sinkhole["pushed"][-1]["entries"]] == ["games.example"]  # the data was kept
    assert [e["domain"] for e in sinkhole["pushed"][-1]["allowlist"]] == ["ok.example"]


async def test_dns_on_is_refused_while_the_sinkhole_is_silent(app, org, admin, sinkhole):
    sinkhole["up"] = "raises"  # switching off needs no answer
    assert (await toggle(admin, "dns", False)).status_code == 200
    for up in (False, "raises"):  # silent, or the probe itself fails: both refuse (fail closed)
        sinkhole["up"] = up
        r = await toggle(admin, "dns", True)
        assert r.status_code == 409 and r.json()["code"] == "dns.sinkhole_unreachable", r.text
        async with db.sessionmaker()() as s:
            disabled = await s.scalar(select(Organization.disabled_modules))
            assert disabled is not None and "dns" in disabled and "agentdns" in disabled  # still off
    assert (await toggle(admin, "dns", True, dry_run=True)).status_code == 409  # a dry run asks the same question
    sinkhole["up"] = True
    assert (await toggle(admin, "dns", True)).status_code == 200


async def test_the_real_probe_fails_closed_without_a_sinkhole(app, org, admin, monkeypatch):
    """No fake: the sinkhole of the test install doesn't exist, so DNS can't come back on."""
    async def no_push(payload, target=None):
        return None

    monkeypatch.setattr(dns_api, "push_to_sinkhole", no_push)
    monkeypatch.setattr(get_settings(), "dns_sinkhole_url", "http://127.0.0.1:9")
    assert (await toggle(admin, "dns", False)).status_code == 200
    r = await toggle(admin, "dns", True)
    assert r.status_code == 409 and r.json()["code"] == "dns.sinkhole_unreachable"
    await app.state.bus.drain()


async def test_doh_relay_turns_a_device_of_an_off_unit_away(app, org, admin, sinkhole):
    fake = await FakeDns().start()
    proxy = app.state.registry.get("agentdns").proxy
    proxy._devices.clear()
    proxy._units.clear()
    try:
        agent, _ = await ready(app, admin, fake)
        assert (await doh(agent, make_query())).status_code == 200
        assert proxy._devices  # remembered for 60 s

        assert (await toggle(admin, "dns", False)).status_code == 200
        await app.state.bus.drain()
        assert not proxy._devices  # the cache went with the switch, not 60 s later
        r = await doh(agent, make_query())
        assert r.status_code == 404 and r.json()["code"] == "module.disabled"
        assert len(fake.udp) == 1  # nothing more reached the sinkhole

        assert (await toggle(admin, "dns", True)).status_code == 200
        await app.state.bus.drain()
        assert (await doh(agent, make_query())).status_code == 200
    finally:
        fake.stop()


async def test_monitoring_off_closes_the_live_sessions(app, org, admin):
    room, (pc,), (device_id,) = await setup(app, admin)
    building = (await admin.post("/api/v1/buildings", json={"name": "Main"})).json()
    assert (await admin.patch(f"/api/v1/rooms/{room['id']}", json={"building_id": building["id"]})).status_code == 200
    mod = app.state.registry.get("classroom")
    assert (await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})).status_code == 200
    room_id = uuid.UUID(room["id"])
    assert mod.watches.is_watched(room_id)
    ws = await WsClient(app, f"/api/v1/classroom/devices/{device_id}/remote", cookie_of(admin)).connect()
    assert (await ws.json())["type"] == "ready"
    assert uuid.UUID(device_id) in mod.remote.controllers()

    assert (await toggle(admin, "monitoring", False)).status_code == 200
    assert await ws.close_code() == (4000, "classroom.remote_monitoring_switched_off")
    assert not mod.watches.is_watched(room_id) and uuid.UUID(device_id) not in mod.remote.controllers()
    config = (await pc.heartbeat()).json()["config"]
    assert "classroom" not in config  # the PC drops its capture, lock and control with its config section
    stops = [e for e in (await admin.get("/api/v1/audit", params={"action": "classroom."})).json()
             if e["action"] in ("classroom.watch.stop", "classroom.remote.stop")]
    assert {e["action"] for e in stops} == {"classroom.watch.stop", "classroom.remote.stop"}
    assert [e["building_ids"] for e in stops] == [[building["id"]]] * 2  # their building's manager sees them


async def test_monitoring_off_drops_the_saved_locks(app, org, admin):
    room, (pc,), (device_id,) = await setup(app, admin)
    lock = await admin.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"device_ids": [device_id]})
    assert lock.json()["locked"] == [device_id]
    assert "lock" in (await pc.heartbeat()).json()["config"]["classroom"]

    assert (await toggle(admin, "monitoring", False)).status_code == 200
    for _ in range(50):  # the locks are dropped by the core.modules.changed handler, just after the answer
        unlocks = (await admin.get("/api/v1/audit", params={"action": "classroom.unlock"})).json()
        if unlocks:
            break
        await asyncio.sleep(0.05)
    assert [e["details"] for e in unlocks] == [{"count": 1, "reason": "monitoring switched off"}]

    # on again: the lock went with the switch, so the PC is not locked again (D-L2)
    assert (await toggle(admin, "monitoring", True)).status_code == 200
    assert "lock" not in (await pc.heartbeat()).json()["config"]["classroom"]
    assert (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"][0]["locked"] is False


async def test_directory_ignores_domain_events_of_a_unit_with_domain_off(app, org, monkeypatch):
    scheduled: list[uuid.UUID] = []

    async def ready_(org_id):
        return True

    monkeypatch.setattr(DirectoryService, "_ready", staticmethod(ready_))
    monkeypatch.setattr(service, "schedule", lambda org_id, bus=None: scheduled.append(org_id))
    monkeypatch.setattr(service, "registry", app.state.registry)

    async def publish_all() -> None:
        for subject in ("core.device.updated", "domainjoin.state.changed"):
            await service.on_event(Event(subject=subject, org_id=org.id, payload={}))

    await publish_all()
    assert scheduled == [org.id, org.id]  # domain on: the account follows the device

    async with db.sessionmaker()() as s:
        unit = await s.get(Organization, org.id)
        assert unit is not None
        unit.disabled_modules = ["domainjoin"]
        await s.commit()
    scheduled.clear()
    await publish_all()
    assert scheduled == []  # same as an install without the module
    await service.on_event(Event(subject="core.user.updated", org_id=org.id, payload={}))
    assert scheduled == [org.id]  # users still sync: the directory itself stays on

    async with db.sessionmaker()() as s:
        unit = await s.get(Organization, org.id)
        assert unit is not None
        unit.disabled_modules = []
        await s.commit()
