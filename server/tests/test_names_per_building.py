# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Two buildings may each have a room or a class of the same name; inside one building a name is still unique.
Rooms: the database's (org, building, name) constraint and the API's rooms.name_taken. Classes: the API's rule
(smp/core/group_names.py), the user import's matching, and migration 0048."""

import asyncio
import uuid

import asyncpg
import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.models import Group, GroupBuilding, Organization
from tests.conftest import TEST_DB_URL, login_scoped, make_building
from tests.test_scoped_users_groups import post_import, xlsx
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql

R = "/api/v1/rooms"
G = "/api/v1/groups"


def _code(r) -> str:
    return r.json().get("code") or r.json()["detail"].get("code")


# --------------------------------------------------------------------------- rooms


async def test_rooms_of_the_same_name_in_two_buildings(app, admin):
    main, _ = await make_building("Main")
    annex, _ = await make_building("Annex")
    a = await admin.post(R, json={"name": "Lab 1", "building_id": main})
    b = await admin.post(R, json={"name": "Lab 1", "building_id": annex})
    assert a.status_code == 201 and b.status_code == 201, (a.text, b.text)
    again = await admin.post(R, json={"name": "Lab 1", "building_id": main})
    assert again.status_code == 409 and _code(again) == "rooms.name_taken"
    assert again.json()["params"] == {"name": "Lab 1", "building": "Main"}
    names = sorted((x["name"], x["building"]) for x in (await admin.get(R)).json())
    assert names == [("Lab 1", "Annex"), ("Lab 1", "Main")]


async def test_rooms_in_no_building_are_unique_among_themselves(app, admin):
    main, _ = await make_building("Main")
    assert (await admin.post(R, json={"name": "Gym"})).status_code == 201
    r = await admin.post(R, json={"name": "Gym"})
    assert r.status_code == 409 and _code(r) == "rooms.name_taken" and r.json()["params"]["building"] == ""
    assert (await admin.post(R, json={"name": "Gym", "building_id": main})).status_code == 201


async def test_room_rename_and_move_are_checked(app, admin):
    main, _ = await make_building("Main")
    annex, _ = await make_building("Annex")
    lab = (await admin.post(R, json={"name": "Lab 1", "building_id": main})).json()
    other = (await admin.post(R, json={"name": "Lab 2", "building_id": main})).json()
    annex_lab = (await admin.post(R, json={"name": "Lab 1", "building_id": annex})).json()
    r = await admin.patch(f"{R}/{other['id']}", json={"name": "Lab 1"})  # rename onto a room of its building
    assert r.status_code == 409 and _code(r) == "rooms.name_taken"
    r = await admin.patch(f"{R}/{annex_lab['id']}", json={"building_id": main})  # move into a building that has one
    assert r.status_code == 409 and _code(r) == "rooms.name_taken"
    r = await admin.patch(f"{R}/{annex_lab['id']}", json={"building_id": main, "name": "Lab 3"})  # both at once: fine
    assert r.status_code == 200 and (r.json()["name"], r.json()["building"]) == ("Lab 3", "Main")
    r = await admin.patch(f"{R}/{lab['id']}", json={"name": "Lab 1", "description": "x"})  # its own name: fine
    assert r.status_code == 200
    r = await admin.patch(f"{R}/{lab['id']}", json={"building_id": None})
    assert r.status_code == 200 and r.json()["building_id"] is None
    r = await admin.patch(f"{R}/{other['id']}", json={"name": "Lab 1"})  # Lab 1 has left Main
    assert r.status_code == 200


async def test_the_classroom_room_list_names_the_building(app, admin):
    main, _ = await make_building("Main")
    annex, _ = await make_building("Annex")
    for b in (main, annex, None):
        assert (await admin.post(R, json={"name": "Lab 1", "building_id": b})).status_code == 201
    rooms = (await admin.get("/api/v1/classroom/rooms")).json()
    assert sorted((r["name"], r["building"]) for r in rooms) == [("Lab 1", ""), ("Lab 1", "Annex"), ("Lab 1", "Main")]


async def test_the_database_still_refuses_a_duplicate_in_one_building(app, admin):
    """The constraint behind the API's check (two requests at the same moment)."""
    from sqlalchemy.exc import IntegrityError

    from smp.core.models import Room

    main, _ = await make_building("Main", ["Lab 1"])
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        s.add(Room(org_id=org_id, name="Lab 1", building_id=uuid.UUID(main)))
        with pytest.raises(IntegrityError):
            await s.flush()
        await s.rollback()
        s.add_all([Room(org_id=org_id, name="Hall"), Room(org_id=org_id, name="Hall")])
        with pytest.raises(IntegrityError):  # NULLs not distinct: no building is one "building"
            await s.flush()


# --------------------------------------------------------------------------- groups


async def test_classes_of_the_same_name_in_two_buildings(app, admin):
    main, _ = await make_building("Main")
    annex, _ = await make_building("Annex")
    a = await admin.post(G, json={"name": "10.B", "kind": "class", "building_ids": [main]})
    b = await admin.post(G, json={"name": "10.B", "kind": "class", "building_ids": [annex]})
    assert a.status_code == 201 and b.status_code == 201, (a.text, b.text)
    for clash in ([main], [main, annex], []):  # a shared building, or school-wide
        r = await admin.post(G, json={"name": "10.b", "kind": "class", "building_ids": clash})  # case doesn't matter
        assert r.status_code == 409 and _code(r) == "groups.name_taken", clash
        assert r.json()["params"] == {"name": "10.b"}


async def test_a_school_wide_class_clashes_with_any_class_of_its_name(app, admin):
    main, _ = await make_building("Main")
    assert (await admin.post(G, json={"name": "Choir"})).status_code == 201  # school-wide
    r = await admin.post(G, json={"name": "CHOIR", "building_ids": [main]})
    assert r.status_code == 409 and _code(r) == "groups.name_taken"
    assert (await admin.post(G, json={"name": "Choir 2", "building_ids": [main]})).status_code == 201


async def test_group_rename_and_building_changes_are_checked(app, admin):
    main, _ = await make_building("Main")
    annex, _ = await make_building("Annex")
    m = (await admin.post(G, json={"name": "10.B", "building_ids": [main]})).json()
    a = (await admin.post(G, json={"name": "10.B", "building_ids": [annex]})).json()
    other = (await admin.post(G, json={"name": "10.C", "building_ids": [main]})).json()
    r = await admin.patch(f"{G}/{other['id']}", json={"name": "10.b"})  # rename onto Main's 10.B
    assert r.status_code == 409 and _code(r) == "groups.name_taken"
    r = await admin.patch(f"{G}/{a['id']}", json={"building_ids": [annex, main]})  # into Main, which has one
    assert r.status_code == 409 and _code(r) == "groups.name_taken"
    r = await admin.patch(f"{G}/{a['id']}", json={"building_ids": []})  # school-wide next to the other one
    assert r.status_code == 409 and _code(r) == "groups.name_taken"
    assert (await admin.get(f"{G}/{a['id']}")).json()["building_ids"] == [annex]  # nothing changed
    r = await admin.patch(f"{G}/{m['id']}", json={"name": "10.B", "description": "x"})  # its own name: fine
    assert r.status_code == 200
    r = await admin.patch(f"{G}/{other['id']}", json={"name": "10.B", "building_ids": [annex, main]})
    assert r.status_code == 409
    r = await admin.patch(f"{G}/{other['id']}", json={"name": "10.B", "building_ids": []})
    assert r.status_code == 409
    assert (await admin.delete(f"{G}/{m['id']}")).status_code == 204
    r = await admin.patch(f"{G}/{other['id']}", json={"name": "10.B"})  # Main's 10.B is gone
    assert r.status_code == 200


async def test_a_manager_gets_the_same_answer(app, admin):
    main, _ = await make_building("Main")
    annex, _ = await make_building("Annex")
    await admin.post(G, json={"name": "10.B", "building_ids": [annex]})
    async with login_scoped(app, "mgrMain", [{"role": "manager", "building_id": main}]) as mgr:
        r = await mgr.post(G, json={"name": "10.B", "kind": "class"})
        assert r.status_code == 201 and r.json()["building_ids"] == [main]
        r = await mgr.post(G, json={"name": "10.B", "kind": "class"})
        assert r.status_code == 409 and _code(r) == "groups.name_taken"


async def test_parallel_creates_of_one_class_name_make_one(app, admin):
    """The advisory lock: of two creates at the same moment, the second one sees the first one's class."""
    main, _ = await make_building("Main")
    rs = await asyncio.gather(*(admin.post(G, json={"name": "11.A", "building_ids": [main]}) for _ in range(4)))
    assert sorted(r.status_code for r in rs) == [201, 409, 409, 409]
    assert [g["name"] for g in (await admin.get(G)).json()].count("11.A") == 1


# --------------------------------------------------------------------------- the user import


async def _classes(name: str) -> list[tuple[list[str], int]]:
    """(buildings, members) of every class named `name`."""
    from smp.core.models import GroupMember

    async with db.sessionmaker()() as s:
        out = []
        for g in (await s.execute(select(Group).where(Group.name == name).order_by(Group.created_at))).scalars():
            members = (await s.execute(select(GroupMember.user_id).where(GroupMember.group_id == g.id))).all()
            links = (await s.execute(select(GroupBuilding.building_id).where(GroupBuilding.group_id == g.id))).scalars()
            out.append((sorted(map(str, links)), len(members)))
        return out


async def test_the_import_matches_classes_in_its_own_buildings(app, admin):
    main, _ = await make_building("Main")
    annex, _ = await make_building("Annex")
    await admin.post(G, json={"name": "10.B", "kind": "class", "building_ids": [main]})
    r = await post_import(admin, xlsx([("Kiss Anna", "kiss.anna", "10.b")]), building_ids=annex)
    assert r.status_code == 200 and r.json()["groups_created"] == ["10.b"], r.text  # Annex gets its own
    r = await post_import(admin, xlsx([("Nagy Bela", "nagy.bela", "10.B")]), building_ids=main)
    assert r.status_code == 200 and r.json()["groups_created"] == [], r.text  # Main's is found
    assert await _classes("10.B") == [([main], 1)]
    assert await _classes("10.b") == [([annex], 1)]


async def test_more_than_one_matching_class_is_an_error_per_row(app, admin):
    main, _ = await make_building("Main")
    annex, _ = await make_building("Annex")
    await admin.post(G, json={"name": "10.B", "kind": "class", "building_ids": [main]})
    await admin.post(G, json={"name": "10.B", "kind": "class", "building_ids": [annex]})
    data = xlsx([("Kiss Anna", "kiss.anna", "10.B"), ("Toth Cili", "toth.cili", "9.A"), ("Nagy Bela", "nagy.bela", "10.b")])
    for params in ({"building_ids": [main, annex]}, {}):  # both buildings, or school-wide: both classes are there
        r = await post_import(admin, data, dry_run=True, **params)
        assert r.status_code == 422, r.text
        errors = r.json()["detail"]["errors"]
        assert [(e["row"], e["code"], e["params"]) for e in errors] == [
            (2, "users.import_group_ambiguous", {"group": "10.B"}),
            (4, "users.import_group_ambiguous", {"group": "10.b"}),
        ]
    r = await post_import(admin, data, building_ids=annex)  # one building: one class
    assert r.status_code == 200 and r.json()["groups_created"] == ["9.A"], r.text
    assert await _classes("10.B") == [([main], 0), ([annex], 2)]
    assert await _classes("9.A") == [([annex], 1)]


async def test_a_school_wide_class_is_found_from_any_building(app, admin):
    main, _ = await make_building("Main")
    await admin.post(G, json={"name": "Choir"})
    r = await post_import(admin, xlsx([("Kiss Anna", "kiss.anna", "choir")]), building_ids=main)
    assert r.status_code == 200 and r.json()["groups_created"] == [], r.text
    assert await _classes("Choir") == [([], 1)]
    async with login_scoped(app, "mgrMain", [{"role": "manager", "building_id": main}]) as mgr:
        r = await post_import(mgr, xlsx([("Nagy Bela", "nagy.bela", "Choir")]))
        assert r.status_code == 422 and r.json()["detail"]["errors"][0]["code"] == "users.import_group_out_of_scope"


async def test_old_case_variants_are_told_apart_by_spelling(app, admin):
    """Left over from before 0048 (the old constraint was on the exact name): "9.a" and "9.A", both school-wide. The
    file's spelling picks one, as it did before."""
    async with db.sessionmaker()() as s:
        org = (await s.execute(select(Organization))).scalar_one()
        s.add_all([Group(org_id=org.id, name="9.a", kind="class"), Group(org_id=org.id, name="9.A", kind="class")])
        await s.commit()
    r = await post_import(admin, xlsx([("Kiss Anna", "kiss.anna", "9.A")]))
    assert r.status_code == 200 and r.json()["groups_created"] == [], r.text
    assert await _classes("9.A") == [([], 1)] and await _classes("9.a") == [([], 0)]
    r = await post_import(admin, xlsx([("Nagy Bela", "nagy.bela", "9.a")]))
    assert r.status_code == 200 and r.json()["groups_created"] == [], r.text
    assert await _classes("9.A") == [([], 1)] and await _classes("9.a") == [([], 1)]


# --------------------------------------------------------------------------- migration 0048


@pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")
def test_0048_up_and_down():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "0047_device_update_failed")
    org, main, annex = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    async def seed(c: asyncpg.Connection) -> None:
        await c.execute("INSERT INTO organizations (id, slug, name, timezone) VALUES ($1, 'u', 'u', 'UTC')", org)
        for bid, name in ((main, "Main"), (annex, "Annex")):
            await c.execute("INSERT INTO buildings (id, org_id, name, description) VALUES ($1, $2, $3, '')", bid, org, name)
        await c.execute("INSERT INTO rooms (id, org_id, name, building_id, description, subnets) "
                        "VALUES ($1, $2, 'Lab 1', $3, '', '[]')", uuid.uuid4(), org, main)
        with pytest.raises(asyncpg.UniqueViolationError):  # before 0048: one Lab 1 per school
            await c.execute("INSERT INTO rooms (id, org_id, name, building_id, description, subnets) "
                            "VALUES ($1, $2, 'Lab 1', $3, '', '[]')", uuid.uuid4(), org, annex)
        await c.execute("INSERT INTO groups (id, org_id, name, kind, description) VALUES ($1, $2, '10.B', 'class', '')",
                        uuid.uuid4(), org)

    _sql(seed)
    _alembic("upgrade", "0048_names_per_building")
    annex_lab, annex_class = uuid.uuid4(), uuid.uuid4()

    async def after(c: asyncpg.Connection) -> None:
        await c.execute("INSERT INTO rooms (id, org_id, name, building_id, description, subnets) "
                        "VALUES ($1, $2, 'Lab 1', $3, '', '[]')", annex_lab, org, annex)
        with pytest.raises(asyncpg.UniqueViolationError):  # still one per building
            await c.execute("INSERT INTO rooms (id, org_id, name, building_id, description, subnets) "
                            "VALUES ($1, $2, 'Lab 1', $3, '', '[]')", uuid.uuid4(), org, annex)
        await c.execute("INSERT INTO rooms (id, org_id, name, description, subnets) VALUES ($1, $2, 'Gym', '', '[]')",
                        uuid.uuid4(), org)
        with pytest.raises(asyncpg.UniqueViolationError):  # and one per "no building"
            await c.execute("INSERT INTO rooms (id, org_id, name, description, subnets) VALUES ($1, $2, 'Gym', '', '[]')",
                            uuid.uuid4(), org)
        await c.execute("INSERT INTO groups (id, org_id, name, kind, description) VALUES ($1, $2, '10.B', 'class', '')",
                        annex_class, org)

    _sql(after)
    with pytest.raises(Exception, match="(?i)unique|duplicate|could not create"):  # duplicates: the downgrade can't
        _alembic("downgrade", "0047_device_update_failed")

    async def resolve(c: asyncpg.Connection) -> None:
        await c.execute("UPDATE rooms SET name = 'Lab 1 (Annex)' WHERE id = $1", annex_lab)
        await c.execute("UPDATE groups SET name = '10.B (Annex)' WHERE id = $1", annex_class)

    _sql(resolve)
    _alembic("downgrade", "0047_device_update_failed")
    _alembic("upgrade", "0048_names_per_building")
