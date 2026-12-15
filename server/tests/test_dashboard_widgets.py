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

    # A teacher sees no Modules card. Buildings are a school-wide read for org teachers (as GET /buildings), while
    # a building-scoped teacher, and a teacher of a room in a building, count only that building.
    async with login_scoped(app, "teach_org", [{"role": "teacher"}]) as t:
        tw = await widgets(t)
        assert "core.modules" not in tw and tw["core.buildings"]["value"] == 2
    async with login_scoped(app, "teach_room", [{"role": "teacher", "room_id": ra}]) as t:
        tw = await widgets(t)
        assert tw["core.buildings"]["value"] == 1 and "core.modules" not in tw
    async with login_scoped(app, "teach_b", [{"role": "teacher", "building_id": a}]) as t:
        assert (await widgets(t))["core.buildings"]["value"] == 1

    # A manager sees only their own building and no Modules card; a school manager sees both.
    async with login_scoped(app, "mgr_a", [{"role": "manager", "building_id": a}]) as m:
        mw = await widgets(m)
        assert mw["core.buildings"]["value"] == 1 and "core.modules" not in mw
    async with login_scoped(app, "unit", [{"role": "unit_manager"}]) as u:
        uw = await widgets(u)
        assert uw["core.buildings"]["value"] == 2 and uw["core.modules"]["value"] == on


async def test_a_failing_module_loses_only_its_own_cards(app, admin, monkeypatch):
    """A module whose cards fail (here with a database error, so the transaction is rolled back) is left out;
    the modules after it still show theirs."""
    from sqlalchemy import text

    core = app.state.registry.get("core")
    assert list(app.state.registry)[0] is core  # the failing one comes first: every other module follows it

    async def broken(ctx):
        await ctx.db.execute(text("SELECT 1/0"))
        return []

    assert "shortlinks.mine" in await widgets(admin)
    monkeypatch.setattr(core, "dashboard", broken)
    r = await admin.get(f"{API}/dashboard")
    assert r.status_code == 200, r.text
    after = {w["id"] for w in r.json()}
    assert "shortlinks.mine" in after and "core.users" not in after
