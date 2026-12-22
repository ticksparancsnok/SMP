# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Home-page cards for buildings and modules (who sees them, what they count)."""

import uuid
from datetime import timedelta

from sqlalchemy import select

from smp.core import backup_status, db
from smp.core.db import utcnow
from smp.core.models import Device, Organization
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


async def add_devices(*specs: dict) -> None:
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        for spec in specs:
            s.add(Device(org_id=org_id, status="active", **spec))
        await s.commit()


async def test_attention_card(app, admin):
    now = utcnow()
    a, (r1,) = await make_building("A", ["a1"])
    _, (r2,) = await make_building("B", ["b1"])
    assert "core.attention" not in await widgets(admin)  # nothing wrong: no card

    await add_devices(
        {"hostname": "fresh", "last_seen_at": now - timedelta(days=6)},
        {"hostname": "old", "display_name": "Old PC", "last_seen_at": now - timedelta(days=8), "room_id": uuid.UUID(r1)},
        {"hostname": "older/pc", "last_seen_at": now - timedelta(days=30)},
        {"hostname": "stuck", "last_seen_at": now, "update_failed": {"gave_up": True}},
        {"hostname": "trying", "last_seen_at": now, "update_failed": {"gave_up": False}},
        {"hostname": "both", "last_seen_at": now - timedelta(days=9), "update_failed": {"gave_up": True}},
        {"hostname": "elsewhere", "last_seen_at": now - timedelta(days=9), "room_id": uuid.UUID(r2)},
    )
    items = (await widgets(admin))["core.attention"]["items"]
    assert [i["value"] for i in items] == ["update_stopped", "update_stopped", "offline", "offline", "offline"]
    # stopped ones first, then offline; each oldest first; "fresh" (6 days) and "trying" are not listed
    assert [i["label"] for i in items] == ["both", "stuck", "older/pc", "elsewhere", "Old PC"]
    assert next(i for i in items if i["label"] == "older/pc")["link"] == "/devices?q=older%2Fpc"
    assert (await widgets(admin))["core.attention"]["value"] == 5

    # A teacher (no device write access) sees none; a manager of building A sees only its PCs.
    async with login_scoped(app, "teach", [{"role": "teacher", "room_id": r1}]) as t:
        assert "core.attention" not in await widgets(t)
    async with login_scoped(app, "mgr", [{"role": "manager", "building_id": a}]) as m:
        assert [i["label"] for i in (await widgets(m))["core.attention"]["items"]] == ["Old PC"]


async def test_attention_more_and_backup(app, admin):
    now = utcnow()
    await add_devices(*({"hostname": f"pc{i:02}", "last_seen_at": now - timedelta(days=10 + i)} for i in range(13)))
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        await backup_status.record(s, org_id, now, interval="daily", result="failed", message="no space")
        await s.commit()
    w = (await widgets(admin))["core.attention"]
    assert w["value"] == 14
    assert [i["value"] for i in w["items"]] == ["backup_failed"] + ["offline"] * 10 + ["more"]
    assert w["items"][1]["label"] == "pc12"  # the oldest first
    assert w["items"][0]["label"] == "" and w["items"][-1]["label"] == "3" and w["items"][-1]["link"] == "/devices"


async def test_setup_card(app, admin):
    w = (await widgets(admin))["core.setup"]
    assert w["kind"] == "list" and [i["label"] for i in w["items"]] == ["buildings", "rooms", "users", "device", "policy"]
    assert not any(i["value"] for i in w["items"])
    await make_building("A", ["a1"])
    await add_devices({"hostname": "pc", "last_seen_at": utcnow()})
    w = (await widgets(admin))["core.setup"]
    assert {i["label"]: i["value"] for i in w["items"]} == {
        "buildings": "done", "rooms": "done", "users": "", "device": "done", "policy": ""}
    async with login_scoped(app, "unit", [{"role": "unit_manager"}]) as u:  # admins only
        assert "core.setup" not in await widgets(u)

