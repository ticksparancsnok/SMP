# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""rooms and classes: the same name may be used in two different buildings

Rooms: unique per (org, building, name) instead of per (org, name). NULLs are not distinct, so the rooms in no
building are still unique among themselves.

Groups (classes): the unique (org, name) goes. A group may belong to several buildings (group_buildings), which a
constraint can't express, so the rule is the API's (smp/core/group_names.py): two groups clash when their names are
the same (whatever the case or accent form) and they share a building, or either of them is school-wide.

Downgrade recreates the old school-wide constraints. It fails while two rooms or two groups still share a name
(in different buildings): rename one of each pair first.

Revision ID: 0048_names_per_building
Revises: 0047_device_update_failed
Create Date: 2026-12-14 12:00:00
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0048_names_per_building"
down_revision: str | Sequence[str] | None = "0047_device_update_failed"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(op.f("uq_rooms_org_id_name"), "rooms", type_="unique")
    op.create_unique_constraint(
        op.f("uq_rooms_org_id_building_id_name"),
        "rooms",
        ["org_id", "building_id", "name"],
        postgresql_nulls_not_distinct=True,
    )
    op.drop_constraint(op.f("uq_groups_org_id_name"), "groups", type_="unique")


def downgrade() -> None:
    op.create_unique_constraint(op.f("uq_groups_org_id_name"), "groups", ["org_id", "name"])
    op.drop_constraint(op.f("uq_rooms_org_id_building_id_name"), "rooms", type_="unique")
    op.create_unique_constraint(op.f("uq_rooms_org_id_name"), "rooms", ["org_id", "name"])
