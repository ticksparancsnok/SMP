# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Home-page cards for buildings and modules (who sees them, what they count)."""

from tests.conftest import login_scoped, make_building

API = "/api/v1"


async def widgets(client):
    return {w["id"]: w for w in (await client.get(f"{API}/dashboard")).json()}


async def test_buildings_and_modules_cards(app, admin):
    a, (ra,) = await make_building("A", ["A1"])
    await make_building("B", ["B1"])

    w = await widgets(admin)
    assert w["core.buildings"]["value"] == 2 and w["core.buildings"]["link"] == "/buildings"
    assert list(w).index("core.buildings") < list(w).index("core.rooms")  # the hierarchy reads top-down
    features = (await admin.get(f"{API}/modules/features")).json()
    on = sum(f["enabled"] for f in features)
    assert w["core.modules"]["link"] == "/modules"
    assert w["core.modules"]["value"] == on
    assert w["core.modules"]["data"] == {"on": on, "total": len(features)}

    # A teacher sees no Modules card. Buildings are a school-wide read for org and room teachers (as GET /buildings),
    # while a building-scoped teacher counts only their building.
    async with login_scoped(app, "teach_org", [{"role": "teacher"}]) as t:
        tw = await widgets(t)
        assert "core.modules" not in tw and tw["core.buildings"]["value"] == 2
    async with login_scoped(app, "teach_room", [{"role": "teacher", "room_id": ra}]) as t:
        tw = await widgets(t)
        assert tw["core.buildings"]["value"] == 2 and "core.modules" not in tw
    async with login_scoped(app, "teach_b", [{"role": "teacher", "building_id": a}]) as t:
        assert (await widgets(t))["core.buildings"]["value"] == 1

    # A manager sees only their own building and no Modules card; a unit manager sees both.
    async with login_scoped(app, "mgr_a", [{"role": "manager", "building_id": a}]) as m:
        mw = await widgets(m)
        assert mw["core.buildings"]["value"] == 1 and "core.modules" not in mw
    async with login_scoped(app, "unit", [{"role": "unit_manager"}]) as u:
        uw = await widgets(u)
        assert uw["core.buildings"]["value"] == 2 and uw["core.modules"]["value"] == on
