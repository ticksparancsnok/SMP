# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""units: a fixed network number each (organizations.unit_net_index)

Each unit's docker network `unit-<slug>` is a /28 of SMP_UNIT_NETWORK_BASE (cli.py plan_units). It used
to be the unit's position (oldest first), so only the newest unit could be removed: removing another
would have moved the networks of the units after it. The number is stored now. Every existing unit gets
its position, in the order plan_units used (created_at, then slug), so no network moves on upgrade.

Revision ID: 0046_unit_net_index
Revises: 0045_merge_room_allowed
Create Date: 2026-12-14 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0046_unit_net_index"
down_revision: str | Sequence[str] | None = "0045_merge_room_allowed"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("unit_net_index", sa.Integer(), nullable=True))
    op.execute(
        "UPDATE organizations o SET unit_net_index = n.i FROM ("
        " SELECT id, row_number() OVER (ORDER BY created_at, slug) - 1 AS i FROM organizations"
        ") n WHERE o.id = n.id"
    )
    op.create_unique_constraint(op.f("uq_organizations_unit_net_index"), "organizations", ["unit_net_index"])


def downgrade() -> None:
    op.drop_constraint(op.f("uq_organizations_unit_net_index"), "organizations", type_="unique")
    op.drop_column("organizations", "unit_net_index")
