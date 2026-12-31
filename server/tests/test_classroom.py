# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Classroom monitoring: who may watch what, when PCs send frames, layouts, audit."""

import asyncio
import time
import uuid
from datetime import timedelta

import httpx
import pytest

from smp.core.config import get_settings
from smp.modules.classroom.watch import FrameStore, WatchRegistry
from tests.conftest import login_as
from tests.test_agent import FakeAgent, approve


@pytest.fixture(autouse=True)
def _no_staff_exemption(monkeypatch):
    """These tests are about locking and monitoring; staff sessions (on by default) are tests/test_staff_session.py's."""
    async def off(db, org_id) -> bool:
        return False

    monkeypatch.setattr("smp.modules.classroom.staff_exemption_enabled", off)
    monkeypatch.setattr("smp.modules.classroom.api.staff_exemption_enabled", off)

JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 200  # starts like a JPEG; content doesn't matter here


async def put_frame(agent: FakeAgent, kind: str = "thumb", body: bytes = JPEG, size: str = "480x270",
                    unchanged: bool = False) -> httpx.Response:
    path = "/api/v1/classroom/frames"
    headers = agent.headers(path, body)
    headers = {**headers, "content-type": "image/jpeg", "x-smp-frame-kind": kind, "x-smp-frame-size": size,
               "x-smp-screen-size": "1920x1080"}
    if unchanged:
        headers["x-smp-frame-unchanged"] = "1"
    # agent.headers() signs POST; frames are PUT
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    from smp.modules.agent.crypto import signed_message
    from tests.test_agent import b64url

    der = agent.key.sign(signed_message("PUT", path, headers["x-smp-time"], body), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    headers["x-smp-signature"] = b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    transport = httpx.ASGITransport(app=agent.app, client=(agent.ip, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        return await c.put(path, content=body, headers=headers)


async def setup_room(app, admin, name="Lab A", n=2):
    room = (await admin.post("/api/v1/rooms", json={"name": name})).json()
    agents = []
    for i in range(n):
        a = FakeAgent(app, hostname=f"{name.replace(' ', '')}-PC{i + 1}", mac=f"aa:bb:cc:{len(name):02x}:00:{i:02x}")
        await a.join()
        await approve(admin, a, room_mode="fixed", room_id=room["id"])
        await a.heartbeat(user=f"diak{i + 1}", capabilities=["classroom", "lock"])  # a current agent: it can lock
        agents.append(a)
    return room, agents


def session() -> str:
    return uuid.uuid4().hex


# --------------------------------------------------------------------------- the core flow


async def test_frames_flow_only_while_watched(app, admin):
    room, (pc1, pc2) = await setup_room(app, admin)
    screen = (await pc1.heartbeat()).json()["config"]["classroom"]
    assert screen == {"active": False}  # nobody watches: no frames, no traffic
    assert (await put_frame(pc1)).status_code == 409

    async with login_as(app, admin, "teacher.a", [{"role": "teacher", "room_id": room["id"]}]) as t:
        view = (await t.get(f"/api/v1/classroom/rooms/{room['id']}")).json()
        assert [d["hostname"] for d in view["devices"]] == ["LabA-PC1", "LabA-PC2"]
        assert view["devices"][0]["user"] == "diak01" and view["devices"][0]["online"] is True
        sid = session()
        w = (await t.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": sid})).json()
        assert w["enabled"] and w["interval_s"] == 5 and all(d["thumb"] is None for d in w["devices"])

        screen = (await pc1.heartbeat()).json()["config"]["classroom"]
        assert screen["active"] and screen["width"] == 480 and screen["quality"] == 60 and screen["detail"] is False
        assert (await put_frame(pc1)).status_code == 204
        assert (await put_frame(pc1, kind="detail")).status_code == 409  # nobody enlarged it

        w = (await t.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": sid})).json()
        thumb = next(d for d in w["devices"] if d["id"] == view["devices"][0]["id"])["thumb"]
        assert thumb["width"] == 480 and thumb["screen_width"] == 1920 and 0 <= thumb["age_s"] < 5
        r = await t.get(f"/api/v1/classroom/devices/{view['devices'][0]['id']}/frame")
        assert r.status_code == 200 and r.headers["content-type"] == "image/jpeg" and r.content == JPEG
        # never kept by the browser (not even in its disk cache): memory only, on both sides
        assert r.headers["cache-control"] == "no-store" and "etag" not in r.headers

        # enlarge PC2: only it gets the full-size request
        await t.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": sid, "detail_device_id": view["devices"][1]["id"]})
        assert (await pc2.heartbeat()).json()["config"]["classroom"]["detail"] is True
        assert (await pc1.heartbeat()).json()["config"]["classroom"]["detail"] is False
        assert (await put_frame(pc2, kind="detail", size="1600x900")).status_code == 204

        assert (await t.delete(f"/api/v1/classroom/rooms/{room['id']}/watch", params={"session": sid})).status_code == 204
        assert (await pc1.heartbeat()).json()["config"]["classroom"] == {"active": False}
        # frames are gone with the last viewer (memory only, nothing kept)
        assert (await t.get(f"/api/v1/classroom/devices/{view['devices'][0]['id']}/frame")).status_code == 404

    actions = [e["action"] for e in (await admin.get("/api/v1/audit", params={"action": "classroom."})).json()]
    assert {"classroom.watch.start", "classroom.watch.detail", "classroom.watch.stop"} <= set(actions)


async def test_a_viewer_that_vanishes_times_out(app, admin, monkeypatch):
    """A closed tab says nothing: once its time is up the pictures go, the PCs stop sending and the audit log says why."""
    from types import SimpleNamespace

    from smp.modules.classroom import api

    room, (pc,) = await setup_room(app, admin, n=1)
    mod = app.state.registry.get("classroom")
    late = 0.0
    monkeypatch.setattr(mod.watches, "_clock", lambda: time.monotonic() + late)
    # a pruner of this test's own, that looks every 10 ms instead of every 5 s
    looks = 0

    async def soon(_seconds: float) -> None:
        nonlocal looks
        looks += 1
        await asyncio.sleep(0.01)

    monkeypatch.setattr(api, "_pruner", None)
    monkeypatch.setattr(api, "asyncio", SimpleNamespace(**{**vars(asyncio), "sleep": soon}))
    await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})
    pruner = api._pruner
    assert pruner is not None
    try:
        assert (await put_frame(pc)).status_code == 204
        for _ in range(500):  # it looks, and leaves a live viewer alone
            if looks >= 3:
                break
            await asyncio.sleep(0.01)
        assert looks >= 3 and mod.watches.watched_rooms() == {uuid.UUID(room["id"])}
        late = 3600.0
        for _ in range(500):
            if stops := (await admin.get("/api/v1/audit", params={"action": "classroom.watch.stop"})).json():
                break
            await asyncio.sleep(0.01)
        assert [e["details"] for e in stops] == [{"reason": "timeout"}]
        assert mod.watches.watched_rooms() == set()
        assert (await put_frame(pc)).json()["code"] == "classroom.not_watched"
        assert not pruner.done()  # it goes on looking
    finally:
        pruner.cancel()


async def test_watching_wakes_waiting_agents(app, admin, monkeypatch):
    monkeypatch.setattr(get_settings(), "agent_longpoll_seconds", 5)
    room, (pc1,) = await setup_room(app, admin, n=1)

    async def start_watching_soon():
        await asyncio.sleep(0.3)
        async with login_as(app, admin, "teacher.w", [{"role": "teacher"}]) as t:
            await t.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})

    t0 = time.monotonic()
    r, _ = await asyncio.gather(pc1.heartbeat(wait=True), start_watching_soon())
    assert r.json()["config"]["classroom"]["active"] is True and time.monotonic() - t0 < 3


# --------------------------------------------------------------------------- permissions


async def test_teachers_see_only_their_rooms(app, admin):
    room_a, (a1,) = await setup_room(app, admin, "Lab A", 1)
    room_b, (b1,) = await setup_room(app, admin, "Lab B", 1)
    async with login_as(app, admin, "teacher.ab", [{"role": "teacher", "room_id": room_a["id"]}]) as t:
        assert [r["name"] for r in (await t.get("/api/v1/classroom/rooms")).json()] == ["Lab A"]
        assert (await t.get(f"/api/v1/classroom/rooms/{room_b['id']}")).status_code == 403
        assert (await t.post(f"/api/v1/classroom/rooms/{room_b['id']}/watch", json={"session": session()})).status_code == 403
        b_id = (await admin.get(f"/api/v1/classroom/rooms/{room_b['id']}")).json()["devices"][0]["id"]
        assert (await t.get(f"/api/v1/classroom/devices/{b_id}/frame")).status_code == 403
    async with login_as(app, admin, "student.x", [{"role": "student"}]) as s:
        assert (await s.get("/api/v1/classroom/rooms")).status_code == 403
    assert (await put_frame(FakeAgent(app))).status_code == 401  # unknown machines can't upload


async def test_frames_must_be_jpegs(app, admin):
    room, (pc1,) = await setup_room(app, admin, n=1)
    await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})
    assert (await put_frame(pc1, body=b"<html>not an image</html>")).status_code == 422
    assert (await put_frame(pc1, body=b"\xff\xd8" + b"\0" * (3 * 1024 * 1024))).status_code == 422  # too big


async def test_unchanged_screen_costs_no_picture(app, admin, monkeypatch):
    room, (pc1,) = await setup_room(app, admin, n=1)
    sid = session()
    await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": sid})
    # nothing to confirm yet (first frame, or the server restarted): the PC must send one
    assert (await put_frame(pc1, body=b"", unchanged=True)).json()["code"] == "classroom.need_frame"
    assert (await put_frame(pc1)).status_code == 204
    first = (await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": sid})).json()["devices"][0]["thumb"]

    import smp.modules.classroom.watch as watch_mod

    later = time.time() + 30
    monkeypatch.setattr(watch_mod.time, "time", lambda: later)
    assert (await put_frame(pc1, body=b"", unchanged=True)).status_code == 204
    again = (await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": sid})).json()["devices"][0]["thumb"]
    assert again["at"] == first["at"]  # same picture: same URL, the browser doesn't download it again
    assert again["age_s"] < 5  # but it's current, not stale


# --------------------------------------------------------------------------- policies


async def test_policy_controls_monitoring(app, admin):
    room, (pc1,) = await setup_room(app, admin, n=1)
    pol = (await admin.post("/api/v1/policies", json={"kind": "classroom", "name": "Weak Wi-Fi",
                                                      "data": {"interval_s": 20, "thumb_width": 320}})).json()
    await admin.post("/api/v1/policy-assignments", json={"policy_id": pol["id"], "target_type": "room", "target_id": room["id"]})
    w = (await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})).json()
    assert w["interval_s"] == 20
    screen = (await pc1.heartbeat()).json()["config"]["classroom"]
    assert screen["interval_s"] == 20 and screen["width"] == 320 and screen["quality"] == 60  # rest: school settings

    off = (await admin.post("/api/v1/policies", json={"kind": "classroom", "name": "Off", "data": {"enabled": False}})).json()
    await admin.post("/api/v1/policy-assignments", json={"policy_id": off["id"], "target_type": "room", "target_id": room["id"],
                                                         "priority": 10})
    w = (await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})).json()
    assert w["enabled"] is False
    assert (await pc1.heartbeat()).json()["config"]["classroom"] == {"active": False}


# --------------------------------------------------------------------------- layout


async def test_seating_layout(app, admin):
    room, (pc1, pc2) = await setup_room(app, admin)
    devices = (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"]
    body = {"mode": "grid", "rows": 3, "cols": 4, "positions": {devices[0]["id"]: [0, 3], devices[1]["id"]: [2, 0]}}
    async with login_as(app, admin, "teacher.l", [{"role": "teacher", "room_id": room["id"]}]) as t:
        assert (await t.put(f"/api/v1/classroom/rooms/{room['id']}/layout", json=body)).status_code == 200
        view = (await t.get(f"/api/v1/classroom/rooms/{room['id']}")).json()
        assert view["layout"]["mode"] == "grid" and view["layout"]["positions"][devices[0]["id"]] == [0, 3]
        assert view["can_edit_layout"] is True
        clash = {**body, "positions": {devices[0]["id"]: [1, 1], devices[1]["id"]: [1, 1]}}
        assert (await t.put(f"/api/v1/classroom/rooms/{room['id']}/layout", json=clash)).json()["code"] == "classroom.bad_layout"
        outside = {**body, "positions": {devices[0]["id"]: [5, 0]}}
        assert (await t.put(f"/api/v1/classroom/rooms/{room['id']}/layout", json=outside)).status_code == 422
        stranger = {**body, "positions": {str(uuid.uuid4()): [0, 0]}}
        assert (await t.put(f"/api/v1/classroom/rooms/{room['id']}/layout", json=stranger)).status_code == 422


# --------------------------------------------------------------------------- unit: time-outs


def test_viewers_time_out():
    now = [100.0]
    reg = WatchRegistry(clock=lambda: now[0])
    room, user, org = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    assert reg.touch(room, "s1", user, "t", org, None) == (True, False)
    assert reg.is_watched(room) and reg.touch(room, "s1", user, "t", org, None) == (False, False)
    now[0] += 19
    assert reg.is_watched(room)
    now[0] += 2  # 21 s without keep-alive
    assert not reg.is_watched(room)
    assert [r for r, _ in reg.prune()] == [room] and reg.watched_rooms() == set()

    store = FrameStore()
    from smp.modules.classroom.watch import Frame
    store.put(uuid.uuid4(), "thumb", Frame(b"x", 1, 1, 1, 1, room_id=room))
    store.drop_rooms_except(set())
    assert store._frames == {}


async def test_offline_pcs_show_no_user_and_the_list_follows_moves(app, admin, monkeypatch):
    room, (pc1, pc2) = await setup_room(app, admin)
    other = (await admin.post("/api/v1/rooms", json={"name": "Lab B"})).json()
    sid = session()
    watch = lambda: admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": sid})  # noqa: E731
    devices = (await watch()).json()["devices"]
    assert [(d["hostname"], d["user"], d["online"]) for d in devices] == [("LabA-PC1", "diak1", True), ("LabA-PC2", "diak2", True)]

    # a PC moves to another room (e.g. a laptop on another VLAN): the open page sees it without reloading
    await admin.patch(f"/api/v1/devices/{devices[1]['id']}", json={"room_id": other["id"]})
    assert [d["hostname"] for d in (await watch()).json()["devices"]] == ["LabA-PC1"]

    # nobody logged in any more
    await pc1.heartbeat(user=None)
    assert (await watch()).json()["devices"][0]["user"] is None

    # switched off: no "logged in" user for a PC that doesn't report
    await pc1.heartbeat(user="diak01")
    import smp.modules.classroom.api as classroom_api

    monkeypatch.setattr(classroom_api, "ONLINE_WINDOW", timedelta(0))
    d = (await watch()).json()["devices"][0]
    assert d["online"] is False and d["user"] is None
    assert (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"][0]["user"] is None


# --------------------------------------------------------------------------- screen lock


def make_png(width: int = 4, height: int = 3) -> bytes:
    """A small, valid RGBA PNG (built by hand: the server has no image library)."""
    import struct
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    rows = b"".join(b"\x00" + b"\x10\x20\x30\xff" * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


async def signed_get(agent: FakeAgent, path: str) -> httpx.Response:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    from smp.modules.agent.crypto import signed_message
    from tests.test_agent import b64url

    headers = agent.headers(path, b"")
    der = agent.key.sign(signed_message("GET", path, headers["x-smp-time"], b""), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    headers["x-smp-signature"] = b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    transport = httpx.ASGITransport(app=agent.app, client=(agent.ip, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        return await c.get(path, headers=headers)


async def lock_of(agent: FakeAgent) -> dict | None:
    return (await agent.heartbeat()).json()["config"]["classroom"].get("lock")


async def lock_section(agent: FakeAgent) -> dict:
    """lock_of() for a PC that must be locked."""
    lock = await lock_of(agent)
    assert lock is not None
    return lock


async def test_lock_and_unlock_a_room(app, admin):
    room, (pc1, pc2) = await setup_room(app, admin)
    assert await lock_of(pc1) is None  # unlocked PCs get no "lock" key at all

    async with login_as(app, admin, "teacher.l", [{"role": "teacher", "room_id": room["id"]}]) as t:
        view = (await t.get(f"/api/v1/classroom/rooms/{room['id']}")).json()
        assert view["can_lock"] is True and view["lock_message"] == ""
        assert view["lock_default"] == "A számítógépet a tanár zárolta."  # the block page's language: hu
        assert not any(d["locked"] for d in view["devices"])
        ids = [d["id"] for d in view["devices"]]

        r = await t.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "  Figyelj a táblára!\r\n "})
        assert r.status_code == 200 and sorted(r.json()["locked"]) == sorted(ids)
        assert await lock_of(pc1) == {"message": "Figyelj a táblára!", "language": "hu", "logo": None}
        assert (await lock_section(pc2))["message"] == "Figyelj a táblára!"
        # a lock doesn't need anyone watching: the screen part stays off
        assert (await pc1.heartbeat()).json()["config"]["classroom"]["active"] is False

        w = (await t.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})).json()
        assert all(d["locked"] for d in w["devices"])

        # locking again changes the message; unlocking one leaves the other locked
        await t.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "", "device_ids": [ids[1]]})
        assert (await lock_section(pc2))["message"] == "A számítógépet a tanár zárolta."  # empty: the built-in one
        r = await t.post(f"/api/v1/classroom/rooms/{room['id']}/unlock", json={"device_ids": [ids[0]]})
        assert r.json()["locked"] == [ids[1]]
        assert await lock_of(pc1) is None and await lock_of(pc2) is not None

        r = await t.post(f"/api/v1/classroom/rooms/{room['id']}/unlock", json={})
        assert r.json()["locked"] == [] and await lock_of(pc2) is None

    entries = (await admin.get("/api/v1/audit", params={"action": "classroom."})).json()
    locks = [e for e in entries if e["action"] == "classroom.lock"]
    assert len(locks) == 2 and {"LabA-PC1", "LabA-PC2"} <= set(locks[-1]["details"]["hostnames"])
    assert locks[-1]["details"]["message"] == "Figyelj a táblára!"
    assert len([e for e in entries if e["action"] == "classroom.unlock"]) == 2


async def test_only_teachers_of_the_room_lock_it(app, admin):
    room_a, (pc_a,) = await setup_room(app, admin, "Lab A", n=1)
    room_b, (pc_b,) = await setup_room(app, admin, "Lab B", n=1)
    b_device = (await admin.get(f"/api/v1/classroom/rooms/{room_b['id']}")).json()["devices"][0]["id"]
    async with login_as(app, admin, "teacher.b", [{"role": "teacher", "room_id": room_b["id"]}]) as t:
        r = await t.post(f"/api/v1/classroom/rooms/{room_a['id']}/lock", json={})
        assert r.status_code == 403 and r.json()["code"] == "permission.missing"
        assert (await t.post(f"/api/v1/classroom/rooms/{room_a['id']}/unlock", json={})).status_code == 403
        # a PC of another room can't be named into this room's lock
        r = await t.post(f"/api/v1/classroom/rooms/{room_b['id']}/lock", json={"device_ids": [str(uuid.uuid4())]})
        assert r.status_code == 404
        assert (await t.post(f"/api/v1/classroom/rooms/{room_b['id']}/lock", json={"device_ids": [b_device]})).status_code == 200
        r = await t.post(f"/api/v1/classroom/rooms/{room_b['id']}/lock", json={"message": "x" * 501})
        assert r.status_code == 422
    assert await lock_of(pc_a) is None and await lock_of(pc_b) is not None


async def test_a_lock_holds_only_in_its_room(app, admin):
    room, (pc1,) = await setup_room(app, admin, n=1)
    other = (await admin.post("/api/v1/rooms", json={"name": "Lab B"})).json()
    device_id = (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"][0]["id"]
    await admin.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "stop"})
    assert await lock_of(pc1) is not None

    # the laptop leaves the room: free there; nobody in the other room sees it locked
    await admin.patch(f"/api/v1/devices/{device_id}", json={"room_id": other["id"]})
    assert await lock_of(pc1) is None
    assert not (await admin.get(f"/api/v1/classroom/rooms/{other['id']}")).json()["devices"][0]["locked"]
    # ...and back before anyone unlocked it: locked again
    await admin.patch(f"/api/v1/devices/{device_id}", json={"room_id": room["id"]})
    assert (await lock_section(pc1))["message"] == "stop"
    # deleting the room frees it for good (no lock without its room)
    await admin.patch(f"/api/v1/devices/{device_id}", json={"room_id": other["id"]})
    assert (await admin.delete(f"/api/v1/rooms/{room['id']}")).status_code in (200, 204)
    assert await lock_of(pc1) is None


async def test_locking_wakes_waiting_agents(app, admin, monkeypatch):
    monkeypatch.setattr(get_settings(), "agent_longpoll_seconds", 5)
    room, (pc1,) = await setup_room(app, admin, n=1)
    await pc1.heartbeat()  # has the current config

    async def lock_soon():
        await asyncio.sleep(0.3)
        await admin.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "now"})

    t0 = time.monotonic()
    r, _ = await asyncio.gather(pc1.heartbeat(wait=True), lock_soon())
    assert r.json()["config"]["classroom"]["lock"]["message"] == "now" and time.monotonic() - t0 < 3


async def test_lock_screen_logo(app, admin):
    room, (pc1,) = await setup_room(app, admin, n=1)
    assert (await admin.get("/api/v1/classroom/lock-logo/info")).json() is None
    assert (await admin.get("/api/v1/classroom/lock-logo")).status_code == 404

    png = make_png(40, 30)
    up = lambda data: admin.post("/api/v1/classroom/lock-logo", content=data, headers={"content-type": "image/png"})  # noqa: E731
    r = await up(png)
    assert r.status_code == 200, r.text
    info = r.json()
    assert (info["width"], info["height"], info["size"]) == (40, 30, len(png))
    assert (await admin.get("/api/v1/classroom/lock-logo/info")).json()["sha256"] == info["sha256"]
    assert (await admin.get("/api/v1/classroom/lock-logo")).content == png

    # a locked PC's config names the logo by fingerprint; it fetches it with a signed request
    await admin.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={})
    logo = (await lock_section(pc1))["logo"]
    assert logo == {"sha256": info["sha256"], "size": len(png), "url": "/api/v1/classroom/agent/lock-logo"}
    r = await signed_get(pc1, logo["url"])
    assert r.status_code == 200 and r.content == png and r.headers["content-type"] == "image/png"
    stranger = FakeAgent(app, hostname="NOT-APPROVED", mac="aa:bb:cc:ff:ff:ff")
    assert (await signed_get(stranger, logo["url"])).status_code == 401

    # only PNGs of a sane size
    for bad in (b"GIF89a" + b"\x00" * 100, png[:-12], make_png(2049, 1), b""):
        r = await up(bad)
        assert r.status_code == 422 and r.json()["code"] == "classroom.bad_logo", bad[:10]
    assert (await up(b"\x89PNG" + b"\x00" * (1024 * 1024 + 1))).status_code == 413

    # teachers lock screens, but don't change the school's logo
    async with login_as(app, admin, "teacher.logo", [{"role": "teacher", "room_id": room["id"]}]) as t:
        r = await t.post("/api/v1/classroom/lock-logo", content=png, headers={"content-type": "image/png"})
        assert r.status_code == 403

    assert (await admin.delete("/api/v1/classroom/lock-logo")).status_code == 204
    assert (await lock_section(pc1))["logo"] is None  # back to the SMP logo
    assert (await signed_get(pc1, "/api/v1/classroom/agent/lock-logo")).status_code == 404
    actions = [e["action"] for e in (await admin.get("/api/v1/audit", params={"action": "classroom.lock_logo."})).json()]
    assert {"classroom.lock_logo.update", "classroom.lock_logo.delete"} <= set(actions)


def test_png_size():
    from smp.core.errors import AppError
    from smp.modules.classroom.api import png_size

    assert png_size(make_png(7, 5)) == (7, 5)
    for bad in (b"", b"\x89PNG\r\n\x1a\n", make_png(1, 1)[:30], make_png(3000, 1)):
        try:
            png_size(bad)
        except AppError as e:
            assert e.code == "classroom.bad_logo"
        else:
            raise AssertionError(f"accepted {bad[:16]!r}")


async def test_lock_text_follows_the_block_page_language(app, admin):
    """No message: the school's suggestion, else the built-in sentence in the block
    page's language (DNS settings), not each PC's Windows language."""
    room, (pc1,) = await setup_room(app, admin, n=1)
    await admin.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={})
    assert await lock_of(pc1) == {"message": "A számítógépet a tanár zárolta.", "language": "hu", "logo": None}

    assert (await admin.put("/api/v1/modules/dns/settings", json={"block_page_language": "en"})).status_code == 200
    assert (await lock_section(pc1))["message"] == "This computer was locked by the teacher."
    assert (await lock_section(pc1))["language"] == "en"
    assert (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["lock_default"] == \
        "This computer was locked by the teacher."

    r = await admin.put("/api/v1/modules/classroom/settings", json={"lock_message": "Kérlek, figyelj!"})
    assert r.status_code == 200
    assert (await lock_section(pc1))["message"] == "Kérlek, figyelj!"
    # a teacher's own text wins
    await admin.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "Szünet!"})
    assert (await lock_section(pc1))["message"] == "Szünet!"


# --------------------------------------------------------------------------- who reads pictures, and when


async def test_a_picture_is_for_those_watching_the_pcs_room_now(app, admin):
    room, (pc1, pc2) = await setup_room(app, admin)
    other = (await admin.post("/api/v1/rooms", json={"name": "Lab Z"})).json()
    ids = [d["id"] for d in (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"]]
    frame = f"/api/v1/classroom/devices/{ids[0]}/frame"
    async with login_as(app, admin, "teacher.w1", [{"role": "teacher", "room_id": room["id"]}]) as t1, \
            login_as(app, admin, "teacher.w2", [{"role": "teacher", "room_id": room["id"]},
                                                {"role": "teacher", "room_id": other["id"]}]) as t2:
        sid = session()
        await t1.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": sid, "detail_device_id": ids[0]})
        assert (await put_frame(pc1)).status_code == 204
        assert (await put_frame(pc1, kind="detail")).status_code == 204
        assert (await t1.get(frame)).status_code == 200 and (await t1.get(frame, params={"kind": "detail"})).status_code == 200
        # a colleague who may view the room but isn't watching it (nothing audited) gets nothing
        assert (await t2.get(frame)).status_code == 404
        # watching, but without that PC enlarged: thumbnails only
        await t2.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})
        assert (await t2.get(frame)).status_code == 200
        assert (await t2.get(frame, params={"kind": "detail"})).status_code == 404

        # the PC moves to the other room: what it showed in the first one isn't for that room's viewers
        await admin.patch(f"/api/v1/devices/{ids[0]}", json={"room_id": other["id"]})
        await t2.post(f"/api/v1/classroom/rooms/{other['id']}/watch", json={"session": session()})
        assert (await t2.get(frame)).status_code == 404


async def test_no_pictures_while_a_policy_has_monitoring_off(app, admin):
    room, (pc1,) = await setup_room(app, admin, n=1)
    await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})
    assert (await put_frame(pc1)).status_code == 204
    off = (await admin.post("/api/v1/policies", json={"kind": "classroom", "name": "Off", "data": {"enabled": False}})).json()
    await admin.post("/api/v1/policy-assignments", json={"policy_id": off["id"], "target_type": "room", "target_id": room["id"]})
    # the PC hasn't got its new config yet: its upload is refused all the same
    r = await put_frame(pc1)
    assert r.status_code == 409 and r.json()["code"] == "classroom.monitoring_off"
    w = (await admin.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": session()})).json()
    assert w["enabled"] is False and all(d["thumb"] is None for d in w["devices"])  # the old picture is gone too


async def test_pcs_whose_agent_cant_lock_are_skipped_not_shown_locked(app, admin):
    room, (pc1, pc2) = await setup_room(app, admin)
    await pc2.heartbeat(capabilities=["classroom"])  # an agent too old to lock
    view = (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()
    by_name = {d["hostname"]: d for d in view["devices"]}
    assert by_name["LabA-PC1"]["can_lock"] is True and by_name["LabA-PC2"]["can_lock"] is False

    r = await admin.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "Quiet"})
    assert r.json() == {"locked": [by_name["LabA-PC1"]["id"]], "skipped": 0, "unsupported": 1}
    view = (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()
    assert [d["locked"] for d in view["devices"]] == [True, False]
    entry = next(e for e in (await admin.get("/api/v1/audit", params={"action": "classroom.lock"})).json()
                 if e["action"] == "classroom.lock")
    assert entry["details"]["unsupported"] == 1 and entry["details"]["count"] == 1


async def test_pcs_where_the_lock_isnt_up_or_the_screen_is_elsewhere_are_shown(app, admin):
    """The agent reports what its screen really shows; the teacher sees a lock that didn't take and a PC whose screen is
    on another desktop. Agents that don't report (older ones) show nothing of it."""
    room, (pc1, pc2) = await setup_room(app, admin)
    url = f"/api/v1/classroom/rooms/{room['id']}"
    assert (await admin.post(f"{url}/lock", json={"message": "Quiet"})).status_code == 200

    async def by_name() -> dict:
        return {d["hostname"]: d for d in (await admin.get(url)).json()["devices"]}

    assert not any(d["lock_not_applied"] or d["foreign_desktop"] for d in (await by_name()).values())
    r = await pc1.post("/api/v1/classroom/agent/screen-state", {"lock": "not_applied", "foreign_desktop": True})
    assert r.status_code == 204, r.text
    devices = await by_name()
    assert devices["LabA-PC1"]["locked"] and devices["LabA-PC1"]["lock_not_applied"] and devices["LabA-PC1"]["foreign_desktop"]
    assert not devices["LabA-PC2"]["lock_not_applied"], "never reported: nothing shown"
    w = (await admin.post(f"{url}/watch", json={"session": session()})).json()
    assert [d["lock_not_applied"] for d in w["devices"]] == [True, False]

    # the lock came up, and the screen is back on the user's desktop
    await pc1.post("/api/v1/classroom/agent/screen-state", {"lock": "applied", "foreign_desktop": False})
    assert not any(d["lock_not_applied"] or d["foreign_desktop"] for d in (await by_name()).values())
    # an unlocked PC is never "not applied", whatever its agent said last
    await pc1.post("/api/v1/classroom/agent/screen-state", {"lock": "not_applied", "foreign_desktop": False})
    await admin.post(f"{url}/unlock", json={})
    assert not (await by_name())["LabA-PC1"]["lock_not_applied"]
    # only signed requests of the room's agents
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        assert (await c.post("/api/v1/classroom/agent/screen-state", json={"foreign_desktop": True})).status_code == 401


def test_screen_states_expire_and_say_nothing_when_all_is_well():
    from smp.modules.classroom.watch import SCREEN_STATE_TTL_S, ScreenStates

    now = [1000.0]
    states = ScreenStates(clock=lambda: now[0])
    pc = uuid.uuid4()
    states.put(pc, "applied", True)
    assert states.get(pc) is not None
    now[0] += SCREEN_STATE_TTL_S + 1  # the agent stopped renewing it (switched off)
    assert states.get(pc) is None
    states.put(pc, "not_applied", False)
    states.put(pc, None, False)  # unlocked, own desktop: forgotten
    assert states.get(pc) is None and states._states == {}


def test_wheel_numbers_must_be_finite():
    import json

    from smp.modules.classroom.remote import clean_events

    raw = json.loads('{"events": [{"t": "wheel", "dy": Infinity}, {"t": "wheel", "dx": -Infinity}, {"t": "wheel", "dy": 120}]}')
    assert clean_events(raw) == [{"t": "wheel", "dy": 120, "dx": 0}]
