# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""When two groups (classes) may not have the same name.

Two buildings may each have a "10.B". Inside one building a name means one class, so two groups clash when their
names are the same (`name_key`: whatever the case or accent form, as the user import matches them) and

  - they share a building, or
  - either of them is school-wide (belongs to no building). A school-wide class is visible in every building, so a
    "10.B" of the whole school next to the "10.B" of building Main would be two classes of the same name there.

A group may belong to several buildings, which no database constraint can express (migration 0048 dropped the old
school-wide one), so the rule lives here and every path that names a group or changes its buildings checks it: the
groups API (create, rename, buildings) and the user import (the classes it creates). They take `lock` first, so two
requests at the same moment run one after the other and the second one sees the first one's group.
"""

import uuid
from dataclasses import dataclass

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.inputs import name_key
from smp.core.models import Group, GroupBuilding

# Longest name a new or renamed group may have: it must fit a badge on a phone. Longer details go in the description.
# Not a column limit (String(200)): groups named before this rule keep their names until renamed.
NAME_MAX = 32

_TAG = 0x47524E4D  # "GRNM": which advisory lock of the school this is


async def lock(db: AsyncSession, org_id: uuid.UUID) -> None:
    """Serialise the changes of the school's group names and buildings until the commit. Take it before locking a
    group's row: the user import holds it while it adds members (which waits for a locked group row)."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": int.from_bytes(org_id.bytes[:8], "big", signed=True) ^ _TAG})


def overlap(a: set[uuid.UUID] | frozenset[uuid.UUID], b: set[uuid.UUID] | frozenset[uuid.UUID]) -> bool:
    """Do two groups with these buildings meet somewhere? An empty set is school-wide: it meets everything."""
    return not a or not b or bool(a & b)


@dataclass(frozen=True)
class Named:
    id: uuid.UUID
    name: str
    building_ids: frozenset[uuid.UUID]


async def same_named(db: AsyncSession, org_id: uuid.UUID, names: set[str]) -> dict[str, list[Named]]:
    """The school's groups whose `name_key` is one of `names` (keys), with their buildings, oldest first."""
    if not names:
        return {}
    found: dict[str, list[tuple[uuid.UUID, str]]] = {}
    for gid, gname in (await db.execute(
        select(Group.id, Group.name).where(Group.org_id == org_id).order_by(Group.created_at, Group.id)
    )).all():
        if (k := name_key(gname)) in names:
            found.setdefault(k, []).append((gid, gname))
    ids = [gid for rows in found.values() for gid, _ in rows]
    links: dict[uuid.UUID, set[uuid.UUID]] = {}
    if ids:
        for gid, bid in (await db.execute(
            select(GroupBuilding.group_id, GroupBuilding.building_id).where(GroupBuilding.group_id.in_(ids))
        )).all():
            links.setdefault(gid, set()).add(bid)
    return {k: [Named(gid, gname, frozenset(links.get(gid, ()))) for gid, gname in rows] for k, rows in found.items()}


async def clashes(
    db: AsyncSession, org_id: uuid.UUID, name: str, building_ids: set[uuid.UUID], own_id: uuid.UUID | None = None
) -> list[Named]:
    """The groups a group called `name` in `building_ids` (empty = school-wide) would clash with; `own_id`: the
    group itself, when it is being changed."""
    k = name_key(name)
    rows = (await same_named(db, org_id, {k})).get(k, [])
    return [g for g in rows if g.id != own_id and overlap(g.building_ids, building_ids)]
