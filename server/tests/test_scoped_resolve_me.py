# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Scoped roles in /policies-resolve, /auth/me scope names and the multi-role user filter."""

from tests.conftest import login_scoped, make_building
from tests.test_scoped_policies_audit import make_user

API = "/api/v1"


async def test_resolve_is_scoped(app, admin):
    a, (ra,) = await make_building("A", ["A1"])
    b, (rb,) = await make_building("B", ["B1"])
    dev_a = (await admin.post(f"{API}/devices", json={"hostname": "pc-a", "room_id": ra})).json()
    dev_b = (await admin.post(f"{API}/devices", json={"hostname": "pc-b", "room_id": rb})).json()
    dev_none = (await admin.post(f"{API}/devices", json={"hostname": "pc-x"})).json()
    u_a = await make_user("ua", [{"role": "student", "building_id": a}])
    u_b = await make_user("ub", [{"role": "student", "building_id": b}])
    assert (await admin.get(f"{API}/policies-resolve", params={"device_id": dev_b["id"]})).status_code == 200

    async with login_scoped(app, "mgr", [{"role": "manager", "building_id": a}]) as mgr:
        get = lambda **q: mgr.get(f"{API}/policies-resolve", params=q)  # noqa: E731
        assert (await get(device_id=dev_a["id"])).status_code == 200
        assert (await get(device_id=dev_b["id"])).status_code == 403
        assert (await get(device_id=dev_none["id"])).status_code == 403  # no room: org-wide readers only
        assert (await get(user_id=u_a)).status_code == 200
        assert (await get(user_id=u_b)).status_code == 403
        assert (await get()).status_code == 200  # school-wide policies only

    async with login_scoped(app, "bt", [{"role": "teacher", "building_id": a}]) as bt:
        assert (await bt.get(f"{API}/policies-resolve", params={"device_id": dev_a["id"]})).status_code == 200
        assert (await bt.get(f"{API}/policies-resolve", params={"device_id": dev_b["id"]})).status_code == 403

    # A room assignment grants core.policies.read in the room's building, as a building assignment does.
    async with login_scoped(app, "rt", [{"role": "teacher", "room_id": ra}]) as rt:
        assert (await rt.get(f"{API}/policies-resolve", params={"device_id": dev_a["id"]})).status_code == 200
        assert (await rt.get(f"{API}/policies-resolve", params={"device_id": dev_b["id"]})).status_code == 403


async def test_me_has_scope_names(app, admin):
    a, (ra,) = await make_building("Main", ["M1"])
    async with login_scoped(app, "stud", [{"role": "student", "building_id": a}, {"role": "teacher", "room_id": ra}]) as c:
        roles = (await c.get(f"{API}/auth/me")).json()["roles"]
    assert sorted(r["scope_name"] for r in roles) == ["M1", "Main"]
    me = (await admin.get(f"{API}/auth/me")).json()
    assert [r["scope_name"] for r in me["roles"]] == [None]


async def test_users_filter_by_several_roles(admin):
    await make_user("t1", [{"role": "teacher"}])
    await make_user("m1", [{"role": "manager"}])
    await make_user("s1", [{"role": "student"}])
    r = await admin.get(f"{API}/users", params=[("role", "teacher"), ("role", "manager")])
    assert r.status_code == 200, r.text
    assert sorted(u["username"] for u in r.json()["items"]) == ["m1", "t1"]
    r = await admin.get(f"{API}/users", params={"role": "student"})
    assert [u["username"] for u in r.json()["items"]] == ["s1"]
