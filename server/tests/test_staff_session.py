# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Staff sessions on shared PCs (step 1): the opt-in setting, the device flag, and
what it switches off (screen lock, monitoring, remote control).

Step 1 never decides that anybody is staff (directory/staff.py decide() is constant False), so
most tests set `devices.staff_session` directly and read the config the way the heartbeat
builds it (without a heartbeat, which would re-decide and clear the flag). The tests that
need the heartbeat itself to flip the flag replace decide() by a stub, as step 2 will."""

import uuid

import pytest
from sqlalchemy import select, update

from smp.core import db
from smp.core.models import Device
from smp.modules.agent.api import agent_config
from smp.modules.classroom.watch import Frame
from smp.modules.directory import lookup, staff
from tests.conftest import login_as
from tests.test_agent import FakeAgent
from tests.test_classroom import JPEG, put_frame, setup_room
from tests.test_remote import WsClient, cookie_of, remote_of

CAPS = ["classroom", "lock", "remote"]
SETTINGS = "/api/v1/modules/classroom/settings"
SID = "S-1-5-21-1-2-3-1105"


async def set_exemption(admin, on: bool) -> None:
    r = await admin.put(SETTINGS, json={"staff_exemption": on})
    assert r.status_code == 200, r.text
    assert r.json()["staff_exemption"] is on


async def set_flag(agent: FakeAgent, value: bool) -> None:
    """Mark the PC as having a staff member logged in (what the heartbeat will do in step 2)."""
    async with db.sessionmaker()() as s:
        await s.execute(update(Device).where(Device.agent_id == agent.fingerprint).values(staff_session=value))
        await s.commit()


async def config_of(app, agent: FakeAgent) -> dict:
    """The classroom section of the PC's config from the database as it is now (no heartbeat)."""
    async with db.sessionmaker()() as s:
        device = (await s.execute(select(Device).where(Device.agent_id == agent.fingerprint))).scalar_one()
        return (await agent_config(app.state.registry, s, device))[0]["classroom"]


async def views(t, room: dict) -> list[dict]:
    return (await t.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"]


async def watch(t, room: dict) -> None:
    r = await t.post(f"/api/v1/classroom/rooms/{room['id']}/watch", json={"session": uuid.uuid4().hex})
    assert r.status_code == 200, r.text


def teacher(app, admin, room: dict, name: str = "teacher.s"):
    return login_as(app, admin, name, [{"role": "teacher", "room_id": room["id"]}])


# --------------------------------------------------------------------------- setting off: nothing changes


async def test_setting_off_changes_nothing(app, admin):
    room, (pc,) = await setup_room(app, admin, n=1)
    assert (await admin.get(SETTINGS)).json()["staff_exemption"] is False  # off by default
    await set_exemption(admin, False)
    # An agent that reports its SID: still not staff, and no session_user in the config.
    r = await pc.heartbeat(user="tanar1", user_sid=SID)
    assert r.status_code == 200 and r.json()["config"]["classroom"] == {"active": False}
    dev = (await admin.get("/api/v1/devices")).json()["items"][0]
    assert dev["staff_session"] is False and dev["logged_in_user"] == "tanar1"

    # Even a flag left in the database is ignored while the setting is off.
    await set_flag(pc, True)
    async with teacher(app, admin, room) as t:
        await watch(t, room)
        assert [d["staff_session"] for d in await views(t, room)] == [False]
        r = await t.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "x"})
        assert r.json()["skipped"] == 0 and len(r.json()["locked"]) == 1
    cfg = await config_of(app, pc)
    assert cfg["active"] is True and cfg["lock"]["message"] == "x" and "session_user" not in cfg
    # ... and the next heartbeat clears it (the setting is off: nobody is staff)
    await pc.heartbeat(user="tanar1")
    assert (await admin.get("/api/v1/devices")).json()["items"][0]["staff_session"] is False


async def test_heartbeat_with_and_without_user_sid(app, admin):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    old = await pc.heartbeat(user="diak01")  # an agent from before staff sessions: no user_sid
    assert old.status_code == 200
    new = await pc.heartbeat(user="diak01", user_sid=SID)
    assert new.status_code == 200
    # step 1 decides nobody is staff, with or without a SID; session_user is the logged-in user
    assert new.json()["config"]["classroom"] == {"active": False, "session_user": "diak01"}
    assert (await admin.get("/api/v1/devices")).json()["items"][0]["staff_session"] is False
    nobody = await pc.heartbeat(user=None)
    assert nobody.status_code == 200 and nobody.json()["config"]["classroom"] == {"active": False}  # no key, never null
    assert (await pc.heartbeat(user="diak01", user_sid=None)).status_code == 200


# --------------------------------------------------------------------------- the staff PC's config


async def test_staff_pc_config_and_lock_coming_back(app, admin):
    room, (pc, other) = await setup_room(app, admin, n=2)
    await set_exemption(admin, True)
    await pc.heartbeat(user="tanar1", capabilities=CAPS)
    await other.heartbeat(user="diak2", capabilities=CAPS)
    async with teacher(app, admin, room) as t:
        await watch(t, room)
        assert len((await t.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "Quiet"})).json()["locked"]) == 2
        device_id = next(d["id"] for d in await views(t, room) if d["hostname"] == pc.hostname)
        ws = await WsClient(app, f"/api/v1/classroom/devices/{device_id}/remote", cookie_of(t)).connect()
        # a locked PC can't be controlled: refused before any session exists
        assert await ws.close_code() == (4409, "classroom.remote_locked")

    cfg = await config_of(app, pc)
    assert cfg["active"] is True and cfg["lock"]["message"] == "Quiet" and cfg["session_user"] == "tanar1"

    await set_flag(pc, True)
    assert await config_of(app, pc) == {"active": False, "session_user": "tanar1"}  # watched and locked room, still nothing
    other_cfg = await config_of(app, other)  # the room's other PCs are unaffected
    assert other_cfg["active"] is True and other_cfg["lock"]["message"] == "Quiet" and other_cfg["session_user"] == "diak2"

    await set_exemption(admin, False)  # switching off: the flag in the database no longer counts
    cfg = await config_of(app, pc)
    assert "lock" in cfg and "session_user" not in cfg
    await set_exemption(admin, True)

    await set_flag(pc, False)  # the staff member logged off: the room's stored lock is back
    assert (await config_of(app, pc))["lock"]["message"] == "Quiet"


# --------------------------------------------------------------------------- the heartbeat sets the flag


async def test_heartbeat_sets_and_clears_the_flag(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    other = FakeAgent(app, hostname="LabA-PC9", mac="aa:bb:cc:00:00:99")
    await other.join()
    from tests.test_agent import approve
    await approve(admin, other, room_mode="fixed", room_id=room["id"])
    await other.heartbeat(user="diak9")
    await set_exemption(admin, True)
    seen: list[tuple] = []

    async def decide(db_, registry, device, user_name, user_sid) -> bool:
        seen.append((user_name, user_sid))
        return user_name.startswith("tanar")

    monkeypatch.setattr(staff, "decide", decide)
    async with teacher(app, admin, room) as t:
        await watch(t, room)
        await t.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "Quiet"})
        r = await pc.heartbeat(user="diak01", user_sid=SID)
        assert r.json()["config"]["classroom"]["lock"]["message"] == "Quiet"
        assert seen == [("diak01", SID)]

        # the staff member logs on: this very response already carries the staff config
        r = await pc.heartbeat(user="tanar1", user_sid=SID)
        assert r.json()["config"]["classroom"] == {"active": False, "session_user": "tanar1"}
        row = next(d for d in await views(t, room) if d["hostname"] == pc.hostname)
        assert row["staff_session"] is True and row["user"] == "tanar1"
        dev = next(d for d in (await admin.get("/api/v1/devices")).json()["items"] if d["hostname"] == pc.hostname)
        assert dev["staff_session"] is True
        # nobody is logged in: decide() isn't even asked, and the flag goes
        n = len(seen)
        r = await pc.heartbeat(user=None)
        assert len(seen) == n and r.json()["config"]["classroom"]["lock"]["message"] == "Quiet"
        # another student on the same PC: the lock is back
        await pc.heartbeat(user="tanar1")
        r = await pc.heartbeat(user="diak02")
        assert r.json()["config"]["classroom"]["lock"]["message"] == "Quiet"
        assert not next(d for d in await views(t, room) if d["hostname"] == pc.hostname)["staff_session"]


async def test_waiting_agents_are_woken_only_when_the_flag_changes(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    hub = app.state.registry.get("agent").hub
    gen = hub.generation

    async def decide(*_a) -> bool:
        return True

    monkeypatch.setattr(staff, "decide", decide)
    await pc.heartbeat(user="tanar1")
    await app.state.bus.drain()
    assert hub.generation > gen  # agent.config.changed went out
    gen = hub.generation
    await pc.heartbeat(user="tanar1")  # unchanged: nobody is woken for nothing
    await app.state.bus.drain()
    assert hub.generation == gen


# --------------------------------------------------------------------------- lock endpoint


async def test_lock_skips_staff_sessions(app, admin):
    room, (pc1, pc2) = await setup_room(app, admin)
    await set_exemption(admin, True)
    await set_flag(pc1, True)
    async with teacher(app, admin, room, "teacher.l") as t:
        devices = await views(t, room)
        ids = {d["hostname"]: d["id"] for d in devices}
        assert [d["staff_session"] for d in devices] == [True, False]

        r = await t.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "Quiet"})
        assert r.status_code == 200, r.text
        assert r.json() == {"locked": [ids["LabA-PC2"]], "skipped": 1, "unsupported": 0}

        # every chosen PC skipped: nothing locked, but the audit entry is written and says why
        r = await t.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"device_ids": [ids["LabA-PC1"]]})
        assert r.json() == {"locked": [ids["LabA-PC2"]], "skipped": 1, "unsupported": 0}

    entries = (await admin.get("/api/v1/audit", params={"action": "classroom.lock"})).json()
    locks = sorted((e for e in entries if e["action"] == "classroom.lock"), key=lambda e: e["id"])
    assert [(e["details"]["count"], e["details"]["skipped"]) for e in locks] == [(1, 1), (0, 1)]
    assert locks[1]["details"]["skipped_reason"] == "staff session" and locks[1]["details"]["hostnames"] == []

    # no staff session in the way: nothing is reported skipped, and the audit details are as before
    await set_flag(pc1, False)
    async with teacher(app, admin, room, "teacher.m") as t:
        assert (await t.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={})).json()["skipped"] == 0
    entries = (await admin.get("/api/v1/audit", params={"action": "classroom.lock"})).json()
    newest = max((e for e in entries if e["action"] == "classroom.lock"), key=lambda e: e["id"])
    assert "skipped" not in newest["details"] and newest["details"]["count"] == 2


async def test_stored_lock_survives_a_staff_session_and_unlock_is_unchanged(app, admin):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    async with teacher(app, admin, room) as t:
        await t.post(f"/api/v1/classroom/rooms/{room['id']}/lock", json={"message": "Quiet"})
        await set_flag(pc, True)
        (row,) = await views(t, room)
        assert row["staff_session"] is True and row["locked"] is True  # the lock is stored, just not in effect
        assert "lock" not in await config_of(app, pc)
        r = await t.post(f"/api/v1/classroom/rooms/{room['id']}/unlock", json={})
        assert r.json() == {"locked": [], "skipped": 0, "unsupported": 0}  # unlock works as before
        await set_flag(pc, False)
        assert "lock" not in await config_of(app, pc)


# --------------------------------------------------------------------------- frames


async def test_staff_pc_frames_are_refused(app, admin):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    async with teacher(app, admin, room) as t:
        await watch(t, room)
        assert (await put_frame(pc)).status_code == 204
        await set_flag(pc, True)
        r = await put_frame(pc)
        assert r.status_code == 409 and r.json()["code"] == "classroom.staff_session"
        await set_exemption(admin, False)
        assert (await put_frame(pc)).status_code == 204  # setting off: as today


# --------------------------------------------------------------------------- remote control


async def test_remote_control_refused_for_staff_pc(app, admin):
    room, (pc,) = await setup_room(app, admin, n=1)
    await pc.heartbeat(capabilities=CAPS)
    await set_exemption(admin, True)
    await set_flag(pc, True)
    device_id = (await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"][0]["id"]
    path = f"/api/v1/classroom/devices/{device_id}/remote"
    async with teacher(app, admin, room) as t:
        ws = await WsClient(app, path, cookie_of(t)).connect()
        assert await ws.close_code() == (4409, "classroom.remote_staff_session")
        await set_exemption(admin, False)  # setting off: as today
        ws = await WsClient(app, path, cookie_of(t)).connect()
        assert (await ws.json())["type"] == "ready"
        await ws.leave()


async def test_running_remote_session_ends_when_the_pc_turns_staff(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await pc.heartbeat(capabilities=CAPS)
    await set_exemption(admin, True)
    mod = app.state.registry.get("classroom")
    device_id = uuid.UUID((await admin.get(f"/api/v1/classroom/rooms/{room['id']}")).json()["devices"][0]["id"])

    async def decide(*_a) -> bool:
        return True

    async with teacher(app, admin, room) as t:
        ws = await WsClient(app, f"/api/v1/classroom/devices/{device_id}/remote", cookie_of(t)).connect()
        assert (await ws.json())["type"] == "ready"
        assert await remote_of(pc) is not None
        mod.frames.put(device_id, "thumb", Frame(jpeg=JPEG, width=1, height=1, screen_width=1, screen_height=1,
                                                 room_id=uuid.UUID(room["id"])))

        monkeypatch.setattr(staff, "decide", decide)
        r = await pc.heartbeat(user="tanar1", capabilities=CAPS)  # a staff member logs on
        assert "remote" not in r.json()["config"]["classroom"]
        assert await ws.close_code() == (4000, "classroom.remote_staff_session")
        assert mod.frames.get(device_id, "thumb") is None
        await ws.leave()


# --------------------------------------------------------------------------- step 2: the domain SID decides

DOM = "S-1-5-21-111-222-333"


@pytest.fixture(autouse=True)
def _no_cloud_folders():
    """The files module looks up the logged-on SID too, for the PC's cloud folder (test_files.py covers that); the
    tests here count the lookups of the staff check only. Its own MonkeyPatch: some tests here undo theirs."""
    from smp.modules.files import FilesModule

    async def none(self, db_, device):
        return None

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(FilesModule, "agent_config", none)
        yield


class FakeDirectory:
    """Stands in for smp.modules.directory.lookup.user_by_sid: SID -> the SMP user with that username."""

    def __init__(self, monkeypatch, sids: dict[str, str]) -> None:
        self.sids = sids
        self.calls: list[str] = []
        monkeypatch.setattr(lookup, "user_by_sid", self.lookup)

    async def lookup(self, db_, org_id, sid):
        from smp.core.models import User

        self.calls.append(sid)
        name = self.sids.get(sid)
        if name is None:
            return None
        return (await db_.execute(select(User).where(User.org_id == org_id, User.username == name))).scalar_one()


async def make_user(admin, username: str, role: str) -> str:
    r = await admin.post("/api/v1/users", json={"username": username, "password": "Initial-Pass-1", "roles": [{"role": role}]})
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def staff_flag(agent: FakeAgent) -> bool:
    async with db.sessionmaker()() as s:
        return bool(await s.scalar(select(Device.staff_session).where(Device.agent_id == agent.fingerprint)))


async def test_domain_sid_of_a_teacher_is_staff_and_a_student_is_not(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    await make_user(admin, "dom.teacher", "teacher")
    await make_user(admin, "dom.student", "student")
    directory = FakeDirectory(monkeypatch, {f"{DOM}-1105": "dom.teacher", f"{DOM}-1106": "dom.student"})

    r = await pc.heartbeat(user="dom.teacher", user_sid=f"{DOM}-1105")
    assert r.json()["config"]["classroom"] == {"active": False, "session_user": "dom.teacher"}
    assert await staff_flag(pc) is True
    # the student logs on: not staff, the lock and monitoring are back
    r = await pc.heartbeat(user="dom.student", user_sid=f"{DOM}-1106")
    assert r.json()["config"]["classroom"]["session_user"] == "dom.student" and await staff_flag(pc) is False
    assert directory.calls == [f"{DOM}-1105", f"{DOM}-1106"]


async def test_local_unknown_and_missing_sids_are_not_staff_and_names_never_match(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    await make_user(admin, "dom.teacher2", "teacher")
    directory = FakeDirectory(monkeypatch, {f"{DOM}-1105": "dom.teacher2"})
    # a local account (or a domain user SMP doesn't know) named exactly like the teacher: its SID is not on file
    await pc.heartbeat(user="dom.teacher2", user_sid="S-1-5-21-9-8-7-1001")
    assert await staff_flag(pc) is False
    # same for the name written as DOMAIN\user, and for no SID at all (an agent from before staff sessions)
    await pc.heartbeat(user="AD\\dom.teacher2", user_sid=f"{DOM}-9999")
    assert await staff_flag(pc) is False
    await pc.heartbeat(user="dom.teacher2")
    assert await staff_flag(pc) is False
    # SIDs that are not a domain user's (well-known, malformed) are not even looked up
    n = len(directory.calls)
    for sid in ("S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-2-3", "S-1-5-21-1-2-3-4-5", "junk", "S-1-5-21-1-2-3-4\n"):
        await pc.heartbeat(user="dom.teacher2", user_sid=sid)
        assert await staff_flag(pc) is False
    assert len(directory.calls) == n


async def test_a_disabled_domain_user_is_not_staff(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    uid = await make_user(admin, "dom.teacher3", "teacher")
    FakeDirectory(monkeypatch, {f"{DOM}-1107": "dom.teacher3"})
    await pc.heartbeat(user="dom.teacher3", user_sid=f"{DOM}-1107")
    assert await staff_flag(pc) is True
    assert (await admin.patch(f"/api/v1/users/{uid}", json={"disabled": True})).status_code == 200
    await app.state.bus.drain()  # core.user.updated: the PC is re-checked without a heartbeat
    assert await staff_flag(pc) is False


async def test_no_directory_module_means_no_domain(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    await make_user(admin, "dom.teacher4", "teacher")
    sid = f"{DOM}-1108"
    calls = []
    real = lookup.user_by_sid

    async def spy(db_, org_id, sid_):
        calls.append(sid_)
        return await real(db_, org_id, sid_)

    monkeypatch.setattr(lookup, "user_by_sid", spy)
    # the module is not enabled in this install: nothing is looked up, nobody is staff
    monkeypatch.delitem(app.state.registry._modules, "directory")
    await pc.heartbeat(user="dom.teacher4", user_sid=sid)
    assert await staff_flag(pc) is False and calls == []
    monkeypatch.undo()
    monkeypatch.setattr(lookup, "user_by_sid", spy)
    await pc.heartbeat(user="dom.teacher4", user_sid=sid)
    assert calls == [sid]  # enabled: asked (nobody has this SID, so still not staff)


async def test_setting_off_ignores_domain_sids(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, False)
    await make_user(admin, "dom.teacher5", "teacher")
    directory = FakeDirectory(monkeypatch, {f"{DOM}-1109": "dom.teacher5"})
    r = await pc.heartbeat(user="dom.teacher5", user_sid=f"{DOM}-1109")
    assert r.json()["config"]["classroom"] == {"active": False}
    assert await staff_flag(pc) is False and directory.calls == []


# --------------------------------------------------------------------------- role changes re-check the PCs


async def test_role_change_rechecks_the_users_pcs_and_wakes_the_agents(app, admin, monkeypatch):
    room, (pc, other) = await setup_room(app, admin, n=2)
    await set_exemption(admin, True)
    uid = await make_user(admin, "dom.teacher6", "student")
    await make_user(admin, "dom.student6", "student")
    directory = FakeDirectory(monkeypatch, {f"{DOM}-1110": "dom.teacher6", f"{DOM}-1111": "dom.student6"})
    await pc.heartbeat(user="dom.teacher6", user_sid=f"{DOM}-1110")
    await other.heartbeat(user="dom.student6", user_sid=f"{DOM}-1111")
    assert await staff_flag(pc) is False
    hub = app.state.registry.get("agent").hub

    async def roles(*role_list: str) -> None:
        r = await admin.put(f"/api/v1/users/{uid}/roles", json=[{"role": x} for x in role_list])
        assert r.status_code == 200, r.text
        await app.state.bus.drain()

    # promoted to teacher while logged in: exempt at once, no heartbeat needed, and the long polls wake
    directory.calls.clear()
    gen = hub.generation
    await roles("teacher")
    assert await staff_flag(pc) is True and await staff_flag(other) is False
    assert hub.generation > gen
    assert directory.calls.count(f"{DOM}-1111") == 1  # one lookup to see that the PC isn't theirs
    assert (await config_of(app, pc)) == {"active": False, "session_user": "dom.teacher6"}

    # demoted: the lock and monitoring are back
    gen = hub.generation
    await roles("student")
    assert await staff_flag(pc) is False and hub.generation > gen

    # a change that decides nothing new wakes nobody
    gen = hub.generation
    await roles("student")
    assert await staff_flag(pc) is False and hub.generation == gen


async def test_role_change_does_nothing_while_the_setting_is_off_or_nobody_is_logged_in(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    uid = await make_user(admin, "dom.teacher7", "student")
    directory = FakeDirectory(monkeypatch, {f"{DOM}-1112": "dom.teacher7"})
    await set_exemption(admin, True)
    await pc.heartbeat(user="dom.teacher7", user_sid=f"{DOM}-1112")
    await set_exemption(admin, False)
    directory.calls.clear()
    assert (await admin.put(f"/api/v1/users/{uid}/roles", json=[{"role": "teacher"}])).status_code == 200
    await app.state.bus.drain()
    assert directory.calls == [] and await staff_flag(pc) is False

    await set_exemption(admin, True)
    await pc.heartbeat(user=None)  # logged off: no domain session to re-check
    assert (await admin.put(f"/api/v1/users/{uid}/roles", json=[{"role": "student"}])).status_code == 200
    await app.state.bus.drain()
    assert directory.calls == []


# --------------------------------------------------------------------------- local administrators (setting local_admins_are_staff)


async def set_local_admins(admin, on: bool) -> None:
    r = await admin.put("/api/v1/modules/directory/settings", json={"local_admins_are_staff": on})
    assert r.status_code == 200, r.text
    assert r.json()["local_admins_are_staff"] is on


async def test_local_admin_is_staff_only_with_the_setting_on_and_the_agent_saying_so(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    FakeDirectory(monkeypatch, {})
    local = "S-1-5-21-9-8-7-1001"
    # default off: the report changes nothing
    await pc.heartbeat(user="pcadmin", user_sid=local, user_local_admin=True)
    assert await staff_flag(pc) is False
    await set_local_admins(admin, True)
    await app.state.bus.drain()
    await pc.heartbeat(user="pcadmin", user_sid=local, user_local_admin=True)
    assert await staff_flag(pc) is True
    assert app.state.registry.get("directory").staff.local_admins
    # a local account that is not an administrator, an old agent (no field) and no SID at all: not staff
    for kwargs in ({"user_local_admin": False}, {}, {"user_local_admin": None}):
        await pc.heartbeat(user="pcadmin", user_sid=local, **kwargs)
        assert await staff_flag(pc) is False
    assert not app.state.registry.get("directory").staff.local_admins
    await pc.heartbeat(user="pcadmin", user_local_admin=True)  # no SID: still the agent's word that counts
    assert await staff_flag(pc) is True
    # switched off again: the next heartbeat clears it
    await set_local_admins(admin, False)
    await app.state.bus.drain()
    await pc.heartbeat(user="pcadmin", user_sid=local, user_local_admin=True)
    assert await staff_flag(pc) is False


async def test_an_edit_of_some_user_keeps_a_local_admins_staff_flag(app, admin, monkeypatch):
    """A local administrator's SID looks like a domain SID and belongs to nobody: the re-check after a user change keeps
    what the PC's last heartbeat reported instead of clearing the flag until the next heartbeat."""
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    await set_local_admins(admin, True)
    await app.state.bus.drain()
    FakeDirectory(monkeypatch, {})
    await pc.heartbeat(user="pcadmin", user_sid="S-1-5-21-9-8-7-1001", user_local_admin=True)
    assert await staff_flag(pc) is True
    uid = await make_user(admin, "dom.someone", "student")
    r = await admin.put(f"/api/v1/users/{uid}/roles", json=[{"role": "teacher"}])
    assert r.status_code == 200, r.text
    await app.state.bus.drain()
    assert await staff_flag(pc) is True
    # the setting switched off: the re-check (and the next heartbeat) clear it as before
    await set_local_admins(admin, False)
    await app.state.bus.drain()
    await pc.heartbeat(user="pcadmin", user_sid="S-1-5-21-9-8-7-1001", user_local_admin=True)
    assert await staff_flag(pc) is False


async def test_local_admin_setting_does_not_touch_domain_users(app, admin, monkeypatch):
    room, (pc,) = await setup_room(app, admin, n=1)
    await set_exemption(admin, True)
    await set_local_admins(admin, True)
    await make_user(admin, "dom.teacher4", "teacher")
    await make_user(admin, "dom.student4", "student")
    FakeDirectory(monkeypatch, {f"{DOM}-1201": "dom.teacher4", f"{DOM}-1202": "dom.student4"})
    await pc.heartbeat(user="dom.teacher4", user_sid=f"{DOM}-1201")
    assert await staff_flag(pc) is True
    # a student whose SID is on file stays a student even if the report says administrator
    await pc.heartbeat(user="dom.student4", user_sid=f"{DOM}-1202", user_local_admin=True)
    assert await staff_flag(pc) is False
    await pc.heartbeat(user="dom.student4", user_sid=f"{DOM}-1202")
    assert await staff_flag(pc) is False
