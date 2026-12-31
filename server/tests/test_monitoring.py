# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Monitoring (issue #70): power and session actions, the rooms' prebuilt layout, seating plans of several rooms."""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update

from smp.core import db
from smp.core.models import Device, DeviceStatus
from smp.modules.classroom.models import ClassroomAction
from tests.conftest import login_as
from tests.test_classroom import setup_room
from tests.test_staff_session import config_of, set_exemption, set_flag

NEW = ["classroom", "lock", "power", "logoff", "open_url"]
API = "/api/v1/classroom"


async def new_agents(agents, caps=NEW) -> None:
    for a in agents:
        await a.heartbeat(user="diak", capabilities=caps)


async def actions_of(agent) -> list[dict] | None:
    return (await agent.heartbeat()).json()["config"]["classroom"].get("actions")


async def row_count() -> int:
    async with db.sessionmaker()() as s:
        return await s.scalar(select(func.count()).select_from(ClassroomAction)) or 0


async def device_ids(admin, room) -> dict[str, str]:
    return {d["hostname"]: d["id"] for d in (await admin.get(f"{API}/rooms/{room['id']}")).json()["devices"]}


# --------------------------------------------------------------------------- actions


async def test_action_flow_and_ack(app, admin):
    room, (pc1, pc2) = await setup_room(app, admin)
    await new_agents([pc1, pc2])
    ids = await device_ids(admin, room)
    assert await actions_of(pc1) == []  # an agent that can: the key, empty

    async with login_as(app, admin, "teacher.p", [{"role": "teacher", "room_id": room["id"]}]) as t:
        view = (await t.get(f"{API}/rooms/{room['id']}")).json()
        assert view["can_power"] and view["can_open_url"]
        assert all(d["can_power"] and d["can_logoff"] and d["can_open_url"] for d in view["devices"])

        r = await t.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "reboot"})
        assert r.status_code == 200 and r.json() == {"sent": 2, "offline": 0, "unsupported": 0, "skipped": 0, "already_on": 0, "no_relay": 0}
        r = await t.post(f"{API}/rooms/{room['id']}/actions",
                         json={"kind": "open_url", "url": "https://example.org/a?b=1", "browser": "edge",
                               "device_ids": [ids["LabA-PC1"]]})
        assert r.json()["sent"] == 1

    got = await actions_of(pc1)
    assert got is not None
    assert [(a["kind"], a.get("url"), a.get("browser")) for a in got] == [
        ("reboot", None, None), ("open_url", "https://example.org/a?b=1", "edge")]
    assert [a["kind"] for a in await actions_of(pc2) or []] == ["reboot"]
    assert await row_count() == 3

    # the ack deletes this PC's own rows only (also when another PC's id is named)
    other = (await actions_of(pc2) or [])[0]["id"]
    r = await pc1.post(f"{API}/agent/actions/done", {"ids": [got[0]["id"], other, str(uuid.uuid4())]})
    assert r.status_code == 204
    assert [a["kind"] for a in await actions_of(pc1) or []] == ["open_url"]
    assert [a["id"] for a in await actions_of(pc2) or []] == [other]
    assert (await pc1.post(f"{API}/agent/actions/done", {"ids": [str(uuid.uuid4())] * 51})).status_code == 422

    entries = (await admin.get("/api/v1/audit", params={"action": "classroom.action."})).json()
    by = {e["action"]: e["details"] for e in entries}
    assert by["classroom.action.reboot"]["count"] == 2 and len(by["classroom.action.reboot"]["users"]) == 2
    assert by["classroom.action.open_url"]["url"] == "https://example.org/a?b=1"
    assert by["classroom.action.open_url"]["hostnames"] == ["LabA-PC1"]


async def test_old_agents_never_see_actions(app, admin):
    room, (old, new) = await setup_room(app, admin)
    await new_agents([new])
    r = await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "shutdown"})
    assert r.json() == {"sent": 1, "offline": 0, "unsupported": 1, "skipped": 0, "already_on": 0, "no_relay": 0}
    assert "actions" not in (await old.heartbeat()).json()["config"]["classroom"]
    assert len(await actions_of(new) or []) == 1
    # a PC that can power off but not sign out: a kind it can't do is unsupported, and never delivered
    await new_agents([new], ["classroom", "power"])
    r = await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "logoff"})
    assert r.json()["unsupported"] == 2
    assert [a["kind"] for a in await actions_of(new) or []] == ["shutdown"]
    view = (await admin.get(f"{API}/rooms/{room['id']}")).json()["devices"]
    assert [(d["can_power"], d["can_logoff"]) for d in view] == [(False, False), (True, False)]


async def test_action_permissions_and_rooms(app, admin):
    room_a, (a1,) = await setup_room(app, admin, "Lab A", 1)
    room_b, (b1,) = await setup_room(app, admin, "Lab B", 1)
    await new_agents([a1, b1])
    async with login_as(app, admin, "teacher.pa", [{"role": "teacher", "room_id": room_a["id"]}]) as t:
        assert (await t.post(f"{API}/rooms/{room_a['id']}/actions", json={"kind": "shutdown"})).status_code == 200
        for kind in ("shutdown", "open_url"):
            r = await t.post(f"{API}/rooms/{room_b['id']}/actions", json={"kind": kind, "url": "https://a.b"})
            assert r.status_code == 403
        assert (await t.post(f"{API}/rooms/{uuid.uuid4()}/actions", json={"kind": "shutdown"})).status_code == 403
        b_pc = (await device_ids(admin, room_b))["LabB-PC1"]
        r = await t.post(f"{API}/rooms/{room_a['id']}/actions", json={"kind": "reboot", "device_ids": [b_pc]})
        assert r.status_code == 404  # a PC of another room
    async with login_as(app, admin, "student.p", [{"role": "student"}]) as s:
        assert (await s.post(f"{API}/rooms/{room_a['id']}/actions", json={"kind": "shutdown"})).status_code == 403
    assert (await actions_of(b1) or []) == []


async def test_offline_and_staff_pcs_are_counted_not_told(app, admin, monkeypatch):
    room, (pc1, pc2) = await setup_room(app, admin)
    await new_agents([pc1, pc2])
    await set_exemption(admin, True)
    await set_flag(pc1, True)
    r = await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "logoff"})
    assert r.json() == {"sent": 1, "offline": 0, "unsupported": 0, "skipped": 1, "already_on": 0, "no_relay": 0}
    assert "actions" not in await config_of(app, pc1)  # a staff PC gets none (config_of: no heartbeat to reset the flag)
    assert len((await config_of(app, pc2))["actions"]) == 1
    entry = (await admin.get("/api/v1/audit", params={"action": "classroom.action.logoff"})).json()[0]["details"]
    assert entry["count"] == 1 and entry["skipped"] == 1 and entry["skipped_reason"] == "staff session"

    import smp.modules.classroom.api as classroom_api

    monkeypatch.setattr(classroom_api, "ONLINE_WINDOW", timedelta(0))
    r = await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "reboot"})
    assert r.json() == {"sent": 0, "offline": 2, "unsupported": 0, "skipped": 0, "already_on": 0, "no_relay": 0}


async def test_open_url_is_checked(app, admin):
    room, agents = await setup_room(app, admin)
    await new_agents(agents)
    url = f"{API}/rooms/{room['id']}/actions"
    bad = [None, "", "ftp://example.org", "javascript:alert(1)", "https://", "example.org", "https://a.b/ x",
           "https://a.b/\"x", "https://a.b/'x", "https://a.b/x\\", "https://a.b/\nx", "https://a.b/\x07", "https://a.b/" + "x" * 2048,
           "https://[::1/"]
    for u in bad:
        r = await admin.post(url, json={"kind": "open_url", "url": u})
        assert r.status_code == 422 and r.json()["code"] == "classroom.bad_url", u
    assert (await admin.post(url, json={"kind": "reboot", "url": "https://a.b"})).json()["code"] == "classroom.bad_url"
    assert (await admin.post(url, json={"kind": "open_url", "url": "https://a.b", "browser": "ie"})).status_code == 422
    assert (await admin.post(url, json={"kind": "open_url", "url": " HTTP://a.b/p?q=1#f "})).json()["sent"] == 2
    assert (await actions_of(agents[0]) or [])[0]["url"] == "HTTP://a.b/p?q=1#f"
    assert await row_count() == 2


async def test_expired_actions_are_not_sent_and_are_purged(app, admin, monkeypatch):
    room, (pc1, pc2) = await setup_room(app, admin)
    await new_agents([pc1, pc2])
    import smp.modules.classroom.api as classroom_api

    monkeypatch.setattr(classroom_api, "ACTION_TTL", timedelta(seconds=-1))
    assert (await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "reboot"})).json()["sent"] == 2
    assert await actions_of(pc1) == []  # already expired: never delivered
    assert await row_count() == 2
    # kept for a while, so that a late confirmation is refused, not taken for a repeated one
    await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "reboot"})
    assert await row_count() == 4
    async with db.sessionmaker()() as s:
        await s.execute(update(ClassroomAction).values(expires_at=datetime.now(UTC) - timedelta(minutes=11)))
        await s.commit()
    monkeypatch.setattr(classroom_api, "ACTION_TTL", timedelta(seconds=120))
    await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "shutdown", "device_ids": [(await device_ids(admin, room))["LabA-PC1"]]})
    assert await row_count() == 1  # the new one; the expired ones went with it


async def test_an_expired_action_cannot_be_confirmed(app, admin):
    """The agent runs an action once its confirmation is taken: one that is over must not be."""
    room, (pc1,) = await setup_room(app, admin, "Lab A", 1)
    await new_agents([pc1])
    await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "shutdown"})
    got = await actions_of(pc1)
    assert got
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(ClassroomAction))).scalar_one()
        row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await s.commit()
    r = await pc1.post(f"{API}/agent/actions/done", {"ids": [got[0]["id"]]})
    assert r.status_code == 409 and r.json()["code"] == "classroom.action_expired"


# --------------------------------------------------------------------------- the room's prebuilt layout


async def test_room_layout_is_the_default_until_a_teacher_saves_one(app, admin):
    room, (pc1, pc2) = await setup_room(app, admin)
    ids = await device_ids(admin, room)
    gone = (await admin.post("/api/v1/rooms", json={"name": "Elsewhere"})).json()
    rid = room["id"]
    plan = {"rows": 2, "cols": 3, "positions": {ids["LabA-PC1"]: [0, 2], ids["LabA-PC2"]: [1, 0]}}

    for bad in ({"rows": 2, "cols": 3, "positions": {str(uuid.uuid4()): [0, 0]}},
                {"rows": 2, "cols": 3, "positions": {ids["LabA-PC1"]: [2, 0]}},
                {"rows": 2, "cols": 3, "positions": {ids["LabA-PC1"]: [1, 1], ids["LabA-PC2"]: [1, 1]}},
                {"rows": 21, "cols": 3, "positions": {}}):
        assert (await admin.patch(f"/api/v1/rooms/{rid}", json={"layout": bad})).status_code == 422
    assert (await admin.patch(f"/api/v1/rooms/{gone['id']}", json={"layout": plan})).status_code == 422  # not its PCs

    r = await admin.patch(f"/api/v1/rooms/{rid}", json={"layout": plan})
    assert r.status_code == 200 and r.json()["layout"] == plan
    assert (await admin.get(f"/api/v1/rooms/{rid}")).json()["layout"] == plan
    assert (await admin.patch(f"/api/v1/rooms/{rid}", json={"name": "Lab A1"})).json()["layout"] == plan  # untouched
    entries = (await admin.get("/api/v1/audit", params={"action": "core.room.update"})).json()
    assert {"rows": 2, "cols": 3, "placed": 2} in [e["details"].get("layout") for e in entries]

    async with login_as(app, admin, "teacher.r", [{"role": "teacher", "room_id": rid}]) as t:
        view = (await t.get(f"{API}/rooms/{rid}")).json()
        assert view["layout"]["mode"] == "grid" and view["layout"]["positions"][ids["LabA-PC1"]] == [0, 2]
        assert view["room_layout"] == view["layout"]
        # a PC that left the room drops out of the admin's plan
        await admin.patch(f"/api/v1/devices/{ids['LabA-PC2']}", json={"room_id": gone["id"]})
        assert list((await t.get(f"{API}/rooms/{rid}")).json()["layout"]["positions"]) == [ids["LabA-PC1"]]
        await admin.patch(f"/api/v1/devices/{ids['LabA-PC2']}", json={"room_id": rid})

        # the teacher's own plan wins; reset brings the admin's back
        own = {"mode": "auto", "rows": 4, "cols": 6, "positions": {}}
        assert (await t.put(f"{API}/rooms/{rid}/layout", json=own)).status_code == 200
        view = (await t.get(f"{API}/rooms/{rid}")).json()
        assert view["layout"] == own and view["room_layout"]["rows"] == 2
        assert (await t.delete(f"{API}/rooms/{rid}/layout")).status_code == 204
        assert (await t.get(f"{API}/rooms/{rid}")).json()["layout"]["rows"] == 2
        assert (await t.delete(f"{API}/rooms/{rid}/layout")).status_code == 204  # nothing to reset: still fine
        assert (await t.delete(f"{API}/rooms/{gone['id']}/layout")).status_code == 403
    audited = [e["action"] for e in (await admin.get("/api/v1/audit", params={"action": "classroom.layout."})).json()]
    assert audited.count("classroom.layout.reset") == 1

    assert (await admin.patch(f"/api/v1/rooms/{rid}", json={"layout": None})).json()["layout"] is None
    view = (await admin.get(f"{API}/rooms/{rid}")).json()
    assert view["room_layout"] is None and view["layout"]["mode"] == "auto"
    assert (await admin.post("/api/v1/rooms", json={"name": "New", "layout": {"rows": 1, "cols": 1}})).json()["layout"] == {
        "rows": 1, "cols": 1, "positions": {}}


async def test_room_layout_needs_the_rooms_permission(app, admin):
    room, _ = await setup_room(app, admin, n=1)
    async with login_as(app, admin, "teacher.w", [{"role": "teacher", "room_id": room["id"]}]) as t:
        r = await t.patch(f"/api/v1/rooms/{room['id']}", json={"layout": {"rows": 1, "cols": 1}})
        assert r.status_code == 403


# --------------------------------------------------------------------------- one plan for several rooms


async def test_set_layout(app, admin):
    room_a, _ = await setup_room(app, admin, "Lab A", 2)
    room_b, _ = await setup_room(app, admin, "Lab B", 1)
    room_c, _ = await setup_room(app, admin, "Lab C", 1)
    ids = {**await device_ids(admin, room_a), **await device_ids(admin, room_b), **await device_ids(admin, room_c)}
    ab = f"{room_a['id']},{room_b['id']}"
    ba = f"{room_b['id']},{room_a['id']}"
    body = {"mode": "grid", "rows": 2, "cols": 3, "positions": {ids["LabA-PC1"]: [0, 0], ids["LabB-PC1"]: [1, 2]}}

    async with login_as(app, admin, "teacher.s", [{"role": "teacher", "room_id": room_a["id"]},
                                                  {"role": "teacher", "room_id": room_b["id"]}]) as t:
        got = (await t.get(f"{API}/layouts", params={"rooms": ab})).json()
        assert got == {"layout": {"mode": "auto", "rows": 4, "cols": 6, "positions": {}}, "can_edit": True}
        assert (await t.put(f"{API}/layouts", params={"rooms": ab}, json=body)).status_code == 200
        assert (await t.get(f"{API}/layouts", params={"rooms": ba})).json()["layout"] == body  # order doesn't matter
        assert (await t.put(f"{API}/layouts", params={"rooms": ab}, json={**body, "rows": 3})).status_code == 200
        assert (await t.get(f"{API}/layouts", params={"rooms": ab})).json()["layout"]["rows"] == 3  # upsert

        # a PC of a room outside the set, clashes, out of range
        for positions in ({ids["LabC-PC1"]: [0, 0]}, {ids["LabA-PC1"]: [0, 0], ids["LabA-PC2"]: [0, 0]},
                          {ids["LabA-PC1"]: [3, 0]}):
            r = await t.put(f"{API}/layouts", params={"rooms": ab}, json={**body, "positions": positions})
            assert r.status_code == 422 and r.json()["code"] == "classroom.bad_layout"

        # rooms: 2 to 10 different, all visible
        for rooms in (str(room_a["id"]), f"{room_a['id']},{room_a['id']}", f"{room_a['id']},nope", ",".join([str(uuid.uuid4())] * 2),
                      ",".join(str(uuid.uuid4()) for _ in range(11))):
            assert (await t.get(f"{API}/layouts", params={"rooms": rooms})).status_code in (404, 422), rooms
        assert (await t.get(f"{API}/layouts", params={"rooms": f"{room_a['id']},{room_c['id']}"})).status_code == 403
        assert (await t.put(f"{API}/layouts", params={"rooms": f"{room_a['id']},{room_c['id']}"}, json=body)).status_code == 403
        assert (await t.delete(f"{API}/layouts", params={"rooms": f"{room_a['id']},{room_c['id']}"})).status_code == 403

    # a PC that left the rooms is not in the plan any more, so the plan can be saved again
    async with db.sessionmaker()() as s:
        pc = await s.get(Device, uuid.UUID(ids["LabB-PC1"]))
        assert pc is not None
        pc.room_id = uuid.UUID(room_c["id"])
        await s.commit()
    left = (await admin.get(f"{API}/layouts", params={"rooms": ab})).json()["layout"]
    assert left["positions"] == {ids["LabA-PC1"]: [0, 0]}
    assert (await admin.put(f"{API}/layouts", params={"rooms": ab}, json=left)).status_code == 200

    # may watch both, may edit only one: can_edit says no, and the writes are refused
    async with login_as(app, admin, "teacher.v", [{"role": "teacher", "room_id": room_a["id"]},
                                                  {"role": "teacher", "room_id": room_b["id"]}]) as t:
        assert (await t.get(f"{API}/layouts", params={"rooms": ab})).json()["layout"]["rows"] == 3  # shared

    assert (await admin.delete(f"{API}/layouts", params={"rooms": ab})).status_code == 204
    assert (await admin.get(f"{API}/layouts", params={"rooms": ab})).json()["layout"]["mode"] == "auto"
    actions = [e["action"] for e in (await admin.get("/api/v1/audit", params={"action": "classroom.layout."})).json()]
    assert sorted(actions) == ["classroom.layout.reset"] + ["classroom.layout.update"] * 3



# --------------------------------------------------------------------------- wake on LAN


async def place(hostname: str, ip: str | None, on: bool, mac: str | None = ...) -> None:  # type: ignore[assignment]
    """Set a PC's address and whether it counts as online (agents' heartbeats overwrite both)."""
    async with db.sessionmaker()() as s:
        d = (await s.execute(select(Device).where(Device.hostname == hostname))).scalar_one()
        d.last_ip = ip
        d.last_seen_at = datetime.now(UTC) if on else datetime.now(UTC) - timedelta(days=1)
        if mac is not ...:
            d.mac = mac
        await s.commit()


async def wake_rows() -> list[tuple[str, list[str]]]:
    async with db.sessionmaker()() as s:
        rows = (await s.execute(select(ClassroomAction, Device.hostname).join(Device, Device.id == ClassroomAction.device_id)
                                .where(ClassroomAction.kind == "wake").order_by(Device.hostname))).all()
    return [(h, a.payload["macs"]) for a, h in rows]


async def test_wake_goes_through_online_pcs_on_the_same_network(app, admin):
    room, (a1, a2, a3, a4) = await setup_room(app, admin, "Lab A", 4)
    other, (b1, b2, b3) = await setup_room(app, admin, "Lab B", 3)
    await new_agents([a1, b1, b2, b3], [*NEW, "wol"])
    await new_agents([a2, a3, a4], ["classroom", "power"])  # no "wol": never a relay
    await place("LabA-PC1", "10.1.0.5", True)  # relay, same room
    await place("LabB-PC1", "10.1.0.6", True)  # relay in another room
    await place("LabB-PC2", "10.1.0.7", True)  # a third relay: one network gets two at most
    await place("LabB-PC3", "10.9.0.7", True)  # wol but on another network
    await place("LabA-PC2", "10.1.0.20", False)  # off, same /24
    await place("LabA-PC3", "10.1.0.21", False, mac=None)  # off, no MAC: unsupported
    await place("LabA-PC4", "10.2.0.20", False)  # off, nobody on its network
    ids = await device_ids(admin, room)
    url = f"{API}/rooms/{room['id']}/actions"

    r = await admin.post(url, json={"kind": "wake"})
    assert r.status_code == 200, r.text
    assert r.json() == {"sent": 1, "offline": 0, "unsupported": 1, "skipped": 0, "already_on": 1, "no_relay": 1}
    mac2 = (await wake_rows())[0][1][0]
    assert await wake_rows() == [("LabA-PC1", [mac2]), ("LabB-PC1", [mac2])]  # same room first, then by name; two relays
    assert mac2.startswith("aa:bb:cc:")
    entry = (await admin.get("/api/v1/audit", params={"action": "classroom.action.wake"})).json()[0]["details"]
    assert entry["hostnames"] == ["LabA-PC2"] and entry["relays"] == ["LabA-PC1", "LabB-PC1"]
    assert (entry["count"], entry["already_on"], entry["unsupported"], entry["no_relay"]) == (1, 1, 1, 1)

    # a relay's own heartbeat carries the order, and only a relay's
    got = await actions_of(a1)
    assert got is not None and [(o["kind"], o["macs"]) for o in got] == [("wake", [mac2])]
    assert [o for o in await actions_of(b3) or [] if o["kind"] == "wake"] == []
    # an agent without "wol" never sees a wake order, even if one is stored for it
    async with db.sessionmaker()() as s:
        pc = await s.get(Device, uuid.UUID(ids["LabA-PC2"]))
        assert pc is not None
        s.add(ClassroomAction(org_id=pc.org_id, device_id=uuid.UUID(ids["LabA-PC4"]),
                              kind="wake", payload={"macs": [mac2]}, expires_at=datetime.now(UTC) + timedelta(minutes=2)))
        await s.commit()
    assert await actions_of(a4) is None or "wake" not in [o["kind"] for o in await actions_of(a4) or []]


async def test_wake_uses_the_rooms_subnets_and_chunks_macs(app, admin):
    room, agents = await setup_room(app, admin, "Lab A", 3)
    assert (await admin.patch(f"/api/v1/rooms/{room['id']}", json={"subnets": ["10.5.0.0/16"]})).status_code == 200
    await new_agents(agents[:1], [*NEW, "wol"])
    await place("LabA-PC1", "10.5.3.4", True)  # in the subnet, another /24 than the targets
    await place("LabA-PC2", "10.5.9.1", False)
    await place("LabA-PC3", None, False)  # no address: the room's subnet is used
    r = await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "wake"})
    assert r.json()["sent"] == 2 and r.json()["no_relay"] == 0
    assert [(h, len(m)) for h, m in await wake_rows()] == [("LabA-PC1", 2)]

    from smp.modules.classroom import api as classroom_api

    classroom_api.WAKE_MACS, old = 1, classroom_api.WAKE_MACS  # chunked: one order per MAC
    try:
        await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "wake"})
    finally:
        classroom_api.WAKE_MACS = old
    assert len(await wake_rows()) == 3  # the first order and two chunks


async def test_wake_picks_relays_on_the_sleeping_pcs_own_subnet(app, admin):
    room, agents = await setup_room(app, admin, "Lab A", 6)
    assert (await admin.patch(f"/api/v1/rooms/{room['id']}", json={"subnets": ["10.6.1.0/24", "10.6.2.0/24", "10.6.3.0/24"]})).status_code == 200
    await new_agents(agents[:3], [*NEW, "wol"])
    await place("LabA-PC1", "10.6.1.1", True)
    await place("LabA-PC2", "10.6.1.2", True)  # two relays that come first, on another subnet than PC4
    await place("LabA-PC3", "10.6.2.3", True)
    await place("LabA-PC4", "10.6.2.4", False)
    await place("LabA-PC5", "10.6.3.5", False)  # nobody is on in its subnet
    await place("LabA-PC6", "10.6.3.6", True)
    r = await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "wake"})
    assert (r.json()["sent"], r.json()["no_relay"]) == (1, 1)
    assert [(h, len(m)) for h, m in await wake_rows()] == [("LabA-PC3", 1)]


async def test_wake_leaves_retired_pcs_off(app, admin):
    room, agents = await setup_room(app, admin, "Lab A", 2)
    await new_agents(agents[:1], [*NEW, "wol"])
    await place("LabA-PC1", "10.7.0.1", True)
    await place("LabA-PC2", "10.7.0.2", False)
    async with db.sessionmaker()() as s:
        pc = (await s.execute(select(Device).where(Device.hostname == "LabA-PC2"))).scalar_one()
        pc.status = DeviceStatus.RETIRED
        await s.commit()
    r = await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "wake"})
    assert (r.json()["sent"], r.json()["no_relay"], r.json()["already_on"]) == (0, 0, 1)
    assert await wake_rows() == []


async def test_a_retired_pc_is_not_counted_as_locked_or_shut_down(app, admin):
    """The server refuses its agent, so neither would ever reach it."""
    room, agents = await setup_room(app, admin, "Lab A", 2)
    await new_agents(agents, [*NEW, "lock", "power"])
    async with db.sessionmaker()() as s:
        pc = (await s.execute(select(Device).where(Device.hostname == "LabA-PC2"))).scalar_one()
        pc.status = DeviceStatus.RETIRED
        await s.commit()
    r = await admin.post(f"{API}/rooms/{room['id']}/actions", json={"kind": "shutdown"})
    out = r.json()
    assert (r.status_code, out["sent"], out["unsupported"], out["offline"]) == (200, 1, 0, 0), r.text
    r = await admin.post(f"{API}/rooms/{room['id']}/lock", json={"message": "x"})
    assert (r.status_code, len(r.json()["locked"]), r.json()["unsupported"]) == (200, 1, 0), r.text


async def test_wake_permission_and_online_pcs(app, admin):
    room_a, (a1,) = await setup_room(app, admin, "Lab A", 1)
    room_b, (b1,) = await setup_room(app, admin, "Lab B", 1)
    await place("LabA-PC1", "10.1.0.5", True)
    async with login_as(app, admin, "teacher.w", [{"role": "teacher", "room_id": room_a["id"]}]) as t:
        r = await t.post(f"{API}/rooms/{room_a['id']}/actions", json={"kind": "wake"})
        assert r.json()["already_on"] == 1 and r.json()["sent"] == 0
        assert (await t.post(f"{API}/rooms/{room_b['id']}/actions", json={"kind": "wake"})).status_code == 403
    assert await wake_rows() == []
