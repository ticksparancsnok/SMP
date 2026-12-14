# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# ruff: noqa: F811  (the imported `dc` fixture is asked for by name, as in test_directory_left_computer)
"""Class groups all sit in OU=Groups, while two buildings may each have a class of the same name: the newer one is
told apart by its building ("10.B (Annex)"), by ` (<hex>)` when that doesn't help, and nobody's name changes for it."""

import dataclasses
import uuid

from sqlalchemy import select

from smp.core import db
from smp.core.models import Group, GroupBuilding, Organization
from smp.modules.directory import naming, snapshot
from smp.modules.directory.snapshot import SGroup, Snapshot
from tests.test_directory import GROUPS, Sim, _created, build, building, dc, rename, su  # noqa: F401


def cls(name: str, *buildings, members=()) -> SGroup:
    return SGroup(uuid.uuid4(), name, "", _created(), frozenset(m.id for m in members),
                  frozenset(b.id for b in buildings))


def class_names(d) -> dict[uuid.UUID, str]:
    return {uuid.UUID(g.key[2:]): g.name for g in d.groups if g.kind == "group"}


def test_the_building_tells_two_classes_of_one_name_apart():
    main, annex, east = building("Main"), building("Annex"), building("East")
    first, second, both, wide = cls("10.B", main), cls("10.b", annex), cls("10.B", annex, east), cls("10.B")
    d = build(Snapshot([], [first, second, both, wide], [main, annex, east], []))
    names = class_names(d)
    assert names[first.id] == "10.B"  # the oldest keeps the plain name
    assert names[second.id] == "10.b (Annex)"
    assert names[both.id] == "10.B (Annex, East)"  # every building, by name
    assert names[wide.id] == naming.suffixed("10.B", str(wide.id))  # school-wide: nothing better than the hex
    alone = cls("11.A", annex)
    assert class_names(build(Snapshot([], [alone], [annex], [])))[alone.id] == "11.A"  # no clash: no suffix


def test_the_building_suffix_falls_back_to_hex_and_fits_the_limit():
    main, long_b = building("Main"), building("B" * 80)
    a, b, c = cls("10.B", main), cls("10.B", main), cls("10.B", main)  # (the API would refuse b and c: not the AD's job)
    d, e = cls("x" * 64, long_b), cls("x" * 64, long_b)
    names = class_names(build(Snapshot([], [a, b, c, d, e], [main, long_b], [])))
    assert (names[a.id], names[b.id]) == ("10.B", "10.B (Main)")
    assert names[c.id] == naming.suffixed("10.B", str(c.id))  # the building's form is taken too
    assert names[e.id] == "x" * 29 + " (" + "B" * 32 + ")"  # the class's name and the building's share the room
    assert len(names[e.id]) == naming.RDN_MAX


def test_a_name_in_the_directory_is_kept(dc):
    main, annex = building("Main"), building("Annex")
    anna = su("anna")
    old, new = cls("10.B", main, members=[anna]), cls("10.b", members=[anna])  # the newer one was school-wide
    sim = Sim(dc, Snapshot([anna], [old, new], [main, annex], []))
    sim.clean()
    hex_name = naming.suffixed("10.b", str(new.id))
    assert sim.entry("group", f"g:{new.id}").dn == f"CN={hex_name},{GROUPS}"
    # it is given a building now: the building would be the better name, but it keeps the one it has
    sim.snap.groups = [old, dataclasses.replace(new, building_ids=frozenset({annex.id}))]
    assert sim.clean().total_writes == 0 and sim.entry("group", f"g:{new.id}").dn == f"CN={hex_name},{GROUPS}"
    # a third class of the name takes the building's form; the two others stay as they are
    third = cls("10.B", annex, members=[anna])
    sim.snap.groups.append(third)
    out = sim.clean()
    assert dict(out.writes) == {"add": 1, "members": 1}
    assert sim.entry("group", f"g:{third.id}").dn == f"CN=10.B (Annex),{GROUPS}"
    assert sim.entry("group", f"g:{old.id}").dn == f"CN=10.B,{GROUPS}"
    assert sim.run().total_writes == 0
    # the plain name's holder is deleted: the oldest of the others gets it (as before; once the old object is gone,
    # which is the next run)
    sim.snap.groups = [g for g in sim.snap.groups if g.id != old.id]
    sim.run()
    sim.clean()
    assert sim.entry("group", f"g:{new.id}").dn == f"CN=10.b,{GROUPS}"
    assert sim.entry("group", f"g:{third.id}").dn == f"CN=10.B (Annex),{GROUPS}"
    assert sim.run().total_writes == 0


def test_the_older_class_keeps_its_plain_name_when_a_building_suffixed_one_exists(dc):
    main, annex = building("Main"), building("Annex")
    a, b = cls("10.B", main), cls("10.B", annex)
    sim = Sim(dc, Snapshot([], [a, b], [main, annex], []))
    sim.clean()
    assert sim.entry("group", f"g:{a.id}").dn == f"CN=10.B,{GROUPS}"
    assert sim.entry("group", f"g:{b.id}").dn == f"CN=10.B (Annex),{GROUPS}"
    assert sim.run().total_writes == 0
    # Annex's class has its plain name in the directory (a newer class was renamed onto the older one's name): the
    # one that has it keeps it, the other is told apart by its building
    rename(dc, sim.entry("group", f"g:{a.id}").dn, "CN=10.B (Main)")
    rename(dc, sim.entry("group", f"g:{b.id}").dn, "CN=10.B")
    sim.clean()
    assert sim.entry("group", f"g:{b.id}").dn == f"CN=10.B,{GROUPS}"
    assert sim.entry("group", f"g:{a.id}").dn == f"CN=10.B (Main),{GROUPS}"
    assert sim.run().total_writes == 0


async def test_the_snapshot_has_the_classes_buildings(app, admin):
    from tests.conftest import make_building

    main, _ = await make_building("Main")
    r = await admin.post("/api/v1/groups", json={"name": "10.B", "building_ids": [main]})
    wide = await admin.post("/api/v1/groups", json={"name": "Choir"})
    assert r.status_code == 201 and wide.status_code == 201
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        assert (await s.execute(select(GroupBuilding.group_id))).scalars().all() == [uuid.UUID(r.json()["id"])]
        snap = await snapshot.load_snapshot(s, org_id)
        by_name = {g.name: g.building_ids for g in snap.groups}
        assert by_name == {"10.B": frozenset({uuid.UUID(main)}), "Choir": frozenset()}
        assert len((await s.execute(select(Group))).scalars().all()) == 2
