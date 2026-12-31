# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Remote control: the teacher's WebSocket, the agent's frame uploads and input polls,
who may control what, and how it ends."""

import asyncio
import json
import uuid

import httpx
import pytest

from smp.modules.classroom.remote import RemoteSession, clean_events, coalesce_moves
from tests.conftest import login_as
from tests.test_agent import FakeAgent, b64url
from tests.test_classroom import JPEG, setup_room


class WsClient:
    """A minimal WebSocket client that talks ASGI to the app directly (httpx has no
    WebSockets). `closed` is set to (code, reason) once the server closes."""

    def __init__(self, app, path: str, cookie: str | None, origin: str | None = "http://test"):
        headers = [(b"host", b"test")]
        if cookie:
            headers.append((b"cookie", f"smp_session={cookie}".encode()))
        if origin:
            headers.append((b"origin", origin.encode()))
        self.scope = {"type": "websocket", "asgi": {"version": "3.0"}, "http_version": "1.1", "scheme": "ws",
                      "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
                      "headers": headers, "client": ("10.9.9.9", 40000), "server": ("test", 80), "subprotocols": []}
        self.app = app
        self.to_app: asyncio.Queue[dict] = asyncio.Queue()
        self.from_app: asyncio.Queue[dict] = asyncio.Queue()
        self.closed: tuple[int, str] | None = None

    async def connect(self) -> WsClient:
        self.task = asyncio.create_task(self.app(self.scope, self.to_app.get, self.from_app.put))
        await self.to_app.put({"type": "websocket.connect"})
        assert (await self.next())["type"] == "websocket.accept"
        return self

    async def next(self) -> dict:
        async with asyncio.timeout(5):  # a test waits at most this long for the server
            msg = await self.from_app.get()
        if msg["type"] == "websocket.close":
            self.closed = (msg.get("code", 1000), msg.get("reason", ""))
        return msg

    async def json(self) -> dict:
        msg = await self.next()
        assert msg["type"] == "websocket.send" and "text" in msg, msg
        return json.loads(msg["text"])

    async def send(self, data: dict) -> None:
        await self.to_app.put({"type": "websocket.receive", "text": json.dumps(data)})

    async def close_code(self) -> tuple[int, str]:
        while self.closed is None:
            await self.next()
        return self.closed

    async def leave(self) -> None:
        await self.to_app.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(self.task, 5)


def cookie_of(client: httpx.AsyncClient) -> str:
    cookie = client.cookies.get("smp_session")
    assert cookie is not None
    return cookie


async def signed(agent: FakeAgent, method: str, path: str, body: bytes = b"", headers: dict | None = None) -> httpx.Response:
    """A signed agent request of any method (FakeAgent signs POSTs only)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    from smp.modules.agent.crypto import signed_message

    h = agent.headers(path, body)
    der = agent.key.sign(signed_message(method, path, h["x-smp-time"], body), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    h["x-smp-signature"] = b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    transport = httpx.ASGITransport(app=agent.app, client=(agent.ip, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        return await c.request(method, path, content=body, headers={**h, **(headers or {})})


async def remote_of(agent: FakeAgent) -> dict | None:
    return (await agent.heartbeat(capabilities=["classroom", "lock", "remote"])).json()["config"]["classroom"].get("remote")


async def remote_section(agent: FakeAgent) -> dict:
    remote = await remote_of(agent)
    assert remote is not None
    return remote


async def setup(app, admin, n=1, capable=True):
    room, agents = await setup_room(app, admin, n=n)
    for a in agents:
        await a.heartbeat(capabilities=["classroom", "lock", "remote"] if capable else ["classroom"])
    devices = (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"]
    return room, agents, [d["id"] for d in devices]


async def test_remote_control_flow(app, admin, monkeypatch):
    monkeypatch.setattr("smp.modules.classroom.api.BLOCK_INPUT_MIN_S", 0.0)  # (its own test below)
    room, (pc,), (device_id,) = await setup(app, admin)
    async with login_as(app, admin, "teacher.r", [{"role": "teacher", "room_id": room["id"]}]) as t:
        view = (await t.get(f"/api/v1/classroom/rooms/{room['id']}")).json()
        assert view["can_control"] is True and view["devices"][0]["can_remote"] is True
        assert await remote_of(pc) is None

        ws = await WsClient(app, f"/api/v1/classroom/devices/{device_id}/remote", cookie_of(t)).connect()
        assert (await ws.json()) == {"type": "ready", "hostname": "LabA-PC1", "user": "diak01"}
        remote = await remote_section(pc)
        assert remote["interval_ms"] == 200 and remote["width"] == 1600 and remote["quality"] == 60
        assert remote["frame_path"] == "/api/v1/classroom/agent/remote/frame"
        controlled = (await t.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"][0]
        assert controlled["controlled_by"] == "teacher.r"

        # the PC's screen reaches the browser: sizes, then the JPEG
        frame = await signed(pc, "PUT", remote["frame_path"] + "?n=1", JPEG, {
            "content-type": "image/jpeg", "x-smp-remote-session": remote["session"],
            "x-smp-frame-size": "1600x900", "x-smp-screen-size": "1920x1080"})
        assert frame.status_code == 204, frame.text
        assert await ws.json() == {"type": "frame", "width": 1600, "height": 900, "screen_width": 1920, "screen_height": 1080}
        assert (await ws.next())["bytes"] == JPEG
        # a frame for another (old) session is turned away
        stale = await signed(pc, "PUT", remote["frame_path"] + "?n=2", JPEG, {"x-smp-remote-session": "old"})
        assert stale.status_code == 409 and stale.json()["code"] == "classroom.not_controlled"

        # the teacher's input reaches the PC, checked and with mouse moves merged
        await ws.send({"events": [{"t": "move", "x": 0.1, "y": 0.2}, {"t": "move", "x": 0.5, "y": 1.7},
                                  {"t": "button", "b": 0, "down": True}, {"t": "key", "code": "KeyA", "down": True},
                                  {"t": "key", "code": "rm -rf", "down": True}, {"t": "evil"}]})
        r = await signed(pc, "GET", f"{remote['input_path']}?session={remote['session']}&n=3")
        assert r.status_code == 200, r.text
        assert r.json()["events"] == [{"t": "move", "x": 0.5, "y": 1.0}, {"t": "button", "b": 0, "down": True},
                                      {"t": "key", "code": "KeyA", "down": True}]

        # blocking the student's own input: confirmed, in the PC's config, audited
        assert remote["block_local"] is False
        await ws.send({"block_input": True})
        assert await ws.json() == {"type": "block_input", "on": True}
        remote = await remote_section(pc)
        assert remote["block_local"] is True
        await ws.send({"block_input": False})
        assert await ws.json() == {"type": "block_input", "on": False}
        assert (await remote_section(pc))["block_local"] is False

        # the PC's next poll waits; closing the view ends it at once
        poll = asyncio.create_task(signed(pc, "GET", f"{remote['input_path']}?session={remote['session']}&n=4"))
        await asyncio.sleep(0.2)
        assert not poll.done()
        await ws.leave()
        assert (await asyncio.wait_for(poll, 5)).status_code == 409
        assert await remote_of(pc) is None

    entries = (await admin.get("/api/v1/audit", params={"action": "classroom.remote."})).json()
    stop = next(e for e in entries if e["action"] == "classroom.remote.stop")
    assert stop["details"]["hostname"] == "LabA-PC1" and stop["details"]["reason"] == "closed"
    assert any(e["action"] == "classroom.remote.start" for e in entries)
    toggles = [e["details"]["on"] for e in entries if e["action"] == "classroom.remote.block_input"]
    assert sorted(toggles) == [False, True]


async def test_who_may_control_what(app, admin):
    room, (pc,), (device_id,) = await setup(app, admin)
    path = f"/api/v1/classroom/devices/{device_id}/remote"

    # not signed in, or from another site's page
    assert (await (await WsClient(app, path, None).connect()).close_code())[0] == 4401
    assert (await (await WsClient(app, path, cookie_of(admin), origin="https://evil.example").connect()).close_code())[0] == 4401
    assert (await (await WsClient(app, path, cookie_of(admin), origin=None).connect()).close_code())[0] == 4401

    other = (await admin.post("/api/v1/rooms", json={"name": "Lab Z"})).json()
    async with login_as(app, admin, "teacher.z", [{"role": "teacher", "room_id": other["id"]}]) as t:
        code, reason = await (await WsClient(app, path, cookie_of(t)).connect()).close_code()
        assert (code, reason) == (4403, "permission.missing")

    # someone else controls it: busy; the same person again takes over
    first = await WsClient(app, path, cookie_of(admin)).connect()
    assert (await first.json())["type"] == "ready"
    async with login_as(app, admin, "teacher.a2", [{"role": "teacher", "room_id": room["id"]}]) as t:
        assert await (await WsClient(app, path, cookie_of(t)).connect()).close_code() == (4409, "classroom.remote_busy")
    second = await WsClient(app, path, cookie_of(admin)).connect()
    assert (await second.json())["type"] == "ready"
    assert await first.close_code() == (4000, "classroom.remote_taken_over")

    # locking ends control, and a locked PC can't be controlled
    await admin.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={})
    assert await second.close_code() == (4000, "classroom.remote_locked")
    assert await (await WsClient(app, path, cookie_of(admin)).connect()).close_code() == (4409, "classroom.remote_locked")
    assert await remote_of(pc) is None


async def test_control_ends_when_the_right_to_it_does(app, admin, monkeypatch):
    """Access is checked again while control lasts, not only when the view opens: a teacher who is
    moved to another room, disabled, or whose PC is moved away loses control within seconds."""
    from smp.modules.classroom import api as classroom_api

    monkeypatch.setattr(classroom_api, "REMOTE_RECHECK_S", 0.05)
    room, (pc,), (device_id,) = await setup(app, admin)
    path = f"/api/v1/classroom/devices/{device_id}/remote"
    other = (await admin.post("/api/v1/rooms", json={"name": "Lab Y"})).json()

    async with login_as(app, admin, "teacher.m", [{"role": "teacher", "room_id": room["id"]}]) as t:
        me = (await t.get("/api/v1/auth/me")).json()["id"]
        ws = await WsClient(app, path, cookie_of(t)).connect()
        assert (await ws.json())["type"] == "ready"
        r = await admin.put(f"/api/v1/users/{me}/roles", json=[{"role": "teacher", "room_id": other["id"]}])
        assert r.status_code == 200, r.text
        assert await ws.close_code() == (4000, "classroom.remote_access_lost")
        assert await remote_of(pc) is None

    async with login_as(app, admin, "teacher.d", [{"role": "teacher", "room_id": room["id"]}]) as t:
        me = (await t.get("/api/v1/auth/me")).json()["id"]
        ws = await WsClient(app, path, cookie_of(t)).connect()
        assert (await ws.json())["type"] == "ready"
        assert (await admin.patch(f"/api/v1/users/{me}", json={"disabled": True})).status_code == 200
        assert await ws.close_code() == (4000, "classroom.remote_signed_out")

    ws = await WsClient(app, path, cookie_of(admin)).connect()
    assert (await ws.json())["type"] == "ready"
    await admin.patch(f"/api/v1/devices/{device_id}", json={"room_id": other["id"]})
    assert await ws.close_code() == (4000, "classroom.remote_access_lost")

    # The view is closed before its classroom.remote.stop entry is written: wait for the last one.
    for _ in range(50):
        reasons = [e["details"]["reason"] for e in (await admin.get("/api/v1/audit", params={"action": "classroom.remote.stop"})).json()]
        if len(reasons) >= 3:
            break
        await asyncio.sleep(0.05)
    assert sorted(reasons) == ["access lost", "access lost", "signed out"]


async def test_control_goes_on_while_the_right_to_it_lasts(app, admin, monkeypatch):
    """The same checks, passed: they end nothing, and the next one still finds what changed."""
    from smp.modules.classroom import api as classroom_api

    monkeypatch.setattr(classroom_api, "REMOTE_RECHECK_S", 0.01)
    real, answers = classroom_api._remote_denied, []

    async def denied(websocket, remote_session):
        answers.append(await real(websocket, remote_session))
        return answers[-1]

    monkeypatch.setattr(classroom_api, "_remote_denied", denied)
    room, (pc,), (device_id,) = await setup(app, admin)
    ws = await WsClient(app, f"/api/v1/classroom/devices/{device_id}/remote", cookie_of(admin)).connect()
    assert (await ws.json())["type"] == "ready"
    for _ in range(500):
        if len(answers) >= 3:
            break
        await asyncio.sleep(0.01)
    assert len(answers) >= 3 and set(answers) == {None}
    assert await remote_of(pc) is not None
    await admin.patch(f"/api/v1/devices/{device_id}", json={"room_id": None})
    assert await ws.close_code() == (4000, "classroom.remote_access_lost")


async def test_policy_without_monitoring_allows_no_control(app, admin, monkeypatch):
    """A classroom policy with monitoring switched off (e.g. outside lessons) refuses remote control, gives
    the PC no "remote" entry, and ends a session that is running when it takes effect."""
    from smp.modules.classroom import api as classroom_api

    monkeypatch.setattr(classroom_api, "REMOTE_RECHECK_S", 0.05)
    room, (pc,), (device_id,) = await setup(app, admin)
    path = f"/api/v1/classroom/devices/{device_id}/remote"
    ws = await WsClient(app, path, cookie_of(admin)).connect()
    assert (await ws.json())["type"] == "ready"
    assert await remote_of(pc) is not None

    off = (await admin.post("/api/v1/policies", json={"kind": "classroom", "name": "Off", "data": {"enabled": False}})).json()
    r = await admin.post("/api/v1/policy-assignments", json={"policy_id": off["id"], "target_type": "room",
                                                             "target_id": room["id"]})
    assert r.status_code == 201, r.text
    assert await remote_of(pc) is None  # not even before the view notices
    assert await ws.close_code() == (4000, "classroom.remote_monitoring_off")
    assert await (await WsClient(app, path, cookie_of(admin)).connect()).close_code() == (4409, "classroom.remote_monitoring_off")
    assert await remote_of(pc) is None


async def test_leaving_during_the_handshake_ends_control(app, admin, monkeypatch):
    """A browser that goes before the session is set up (Stop pressed at once, the Wi-Fi drops) still ends
    it: the PC stops, the end is audited, and someone else may take control."""
    from smp.modules.classroom import api as classroom_api

    room, (pc,), (device_id,) = await setup(app, admin)
    path = f"/api/v1/classroom/devices/{device_id}/remote"

    async def gone(websocket, data):
        raise classroom_api.WebSocketDisconnect(1001)  # the browser left before "ready" reached it

    with monkeypatch.context() as m:
        m.setattr(classroom_api.WebSocket, "send_json", gone)
        ws = WsClient(app, path, cookie_of(admin))
        ws.task = asyncio.create_task(app(ws.scope, ws.to_app.get, ws.from_app.put))
        await ws.to_app.put({"type": "websocket.connect"})
        with pytest.raises(classroom_api.WebSocketDisconnect):
            await asyncio.wait_for(ws.task, 5)
    assert await remote_of(pc) is None
    stops = (await admin.get("/api/v1/audit", params={"action": "classroom.remote.stop"})).json()
    assert [e["details"]["reason"] for e in stops] == ["closed"]

    async with login_as(app, admin, "teacher.h", [{"role": "teacher", "room_id": room["id"]}]) as t:
        other = await WsClient(app, path, cookie_of(t)).connect()
        assert (await other.json())["type"] == "ready"
        await other.leave()


def test_ended_sessions_are_forgotten():
    from smp.modules.classroom.remote import RemoteSessions

    sessions = RemoteSessions()
    s = RemoteSession(uuid.uuid4(), None, uuid.uuid4(), "pc", uuid.uuid4(), "teacher")
    sessions.start(s)
    sessions.end_devices({s.device_id}, "locked")
    assert s.ended.is_set() and s.end_reason == "locked" and sessions.get(s.device_id) is None
    sessions.finish(s, "locked")  # its view finishing it afterwards changes nothing
    assert sessions.get(s.device_id) is None


async def test_old_agents_cant_be_controlled(app, admin):
    room, (pc,), (device_id,) = await setup(app, admin, capable=False)
    assert not (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"][0]["can_remote"]
    ws = await WsClient(app, f"/api/v1/classroom/devices/{device_id}/remote", cookie_of(admin)).connect()
    assert await ws.close_code() == (4426, "classroom.remote_unsupported")


async def test_input_waits_and_ends():
    s = RemoteSession(uuid.uuid4(), None, uuid.uuid4(), "pc", uuid.uuid4(), "teacher")
    assert await s.take_input(wait_s=0.05) == []  # nothing within the wait
    s.push_input([{"t": "key", "code": "KeyB", "down": True}])
    assert await s.take_input() == [{"t": "key", "code": "KeyB", "down": True}]
    waiting = asyncio.create_task(s.take_input(wait_s=5))
    await asyncio.sleep(0.05)
    s.end("closed")
    assert await asyncio.wait_for(waiting, 1) is None


@pytest.mark.parametrize("raw, expected", [
    ({"events": [{"t": "wheel", "dy": -99999}]}, [{"t": "wheel", "dy": -2400, "dx": 0}]),
    ({"events": [{"t": "wheel", "dy": 0}]}, []),
    ({"events": [{"t": "button", "b": 7, "down": True}, {"t": "button", "b": 1, "down": "yes"}]}, []),
    ({"events": [{"t": "move", "x": float("nan"), "y": 0}, {"t": "move", "x": True, "y": 0}]}, []),
    ({"events": "nope"}, []),
    ([1, 2], []),
])
def test_clean_events(raw, expected):
    assert clean_events(raw) == expected


def test_moves_are_merged():
    move = lambda x: {"t": "move", "x": x, "y": 0}  # noqa: E731
    click = {"t": "button", "b": 0, "down": True}
    assert coalesce_moves([move(1), move(2), click, move(3), move(4)]) == [move(2), click, move(4)]


async def test_block_input_switches_are_throttled_and_wake_only_that_pc(app, admin):
    """The student-input switch can't be flipped faster than once a second (each flip is audited and goes into the PC's
    config), and it wakes the controlled PC's long poll only, not every PC's."""
    from smp.core.events import Event

    room, _agents, (device_id, _) = await setup(app, admin, n=2)
    woken: list[Event] = []

    async def note(event: Event) -> None:
        woken.append(event)

    app.state.bus.subscribe("agent.config.changed", note)
    async with login_as(app, admin, "teacher.bi", [{"role": "teacher", "room_id": room["id"]}]) as t:
        ws = await WsClient(app, f"/api/v1/classroom/devices/{device_id}/remote", cookie_of(t)).connect()
        assert (await ws.json())["type"] == "ready"
        for on in (True, False, True, False, True):
            await ws.send({"block_input": on})
        answers = [(await ws.json())["on"] for _ in range(5)]
        assert answers == [True, True, True, True, True]  # the first flip counts; the rest come too soon
        await asyncio.sleep(0.05)
        flips = [e for e in woken if e.payload.get("reason", "").startswith("student input")]
        assert len(flips) == 1 and flips[0].payload["only_device_id"] == device_id
        await ws.leave()
    entries = (await admin.get("/api/v1/audit", params={"action": "classroom.remote.block_input"})).json()
    assert len(entries) == 1


async def test_a_locked_pc_gets_no_remote_entry_and_control_ends(app, admin, monkeypatch):
    """A lock that lands while control is starting: the PC's config carries the lock only, and the re-check ends
    the session as locked."""
    monkeypatch.setattr("smp.modules.classroom.api.REMOTE_RECHECK_S", 0.1)
    room, (pc,), (device_id,) = await setup(app, admin)
    async with login_as(app, admin, "teacher.lk", [{"role": "teacher", "room_id": room["id"]}]) as t:
        ws = await WsClient(app, f"/api/v1/classroom/devices/{device_id}/remote", cookie_of(t)).connect()
        assert (await ws.json())["type"] == "ready"
        session = app.state.registry.get("classroom").remote.get(uuid.UUID(device_id))
        # the lock is stored without ending the session (as when it commits between the handshake's check and the start)
        from smp.core import db
        from smp.core.models import Device
        from smp.modules.classroom.models import ClassroomLock

        async with db.sessionmaker()() as s:
            device = await s.get(Device, uuid.UUID(device_id))
            assert device is not None
            s.add(ClassroomLock(org_id=device.org_id, room_id=uuid.UUID(room["id"]), device_id=device.id, message="x"))
            await s.commit()
        section = (await pc.heartbeat(capabilities=["classroom", "lock", "remote"])).json()["config"]["classroom"]
        assert "lock" in section and "remote" not in section
        assert await ws.close_code() == (4000, "classroom.remote_locked")
        assert session is not None and session.end_reason == "locked"
