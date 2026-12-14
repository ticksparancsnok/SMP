# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""devices: the agent update that failed to come up on a PC (reported in its heartbeats)

Revision ID: 0047_device_update_failed
Revises: 0046_unit_net_index
Create Date: 2026-12-14 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0047_device_update_failed"
down_revision: str | Sequence[str] | None = "0046_unit_net_index"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # NULL: no failed update of the build SMP offers (or an agent that doesn't report one).
    op.add_column("devices", sa.Column("update_failed", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("devices", "update_failed")
