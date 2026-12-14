# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""domain_joins.leave_retry: counts an admin's "retry leaving" presses

The leave section carries it (when above 0), so an agent that never saw the `leave_failed` state still notices the
press and drops its back-off. Rows keep 0, so nobody's config changes.

Revision ID: 0049_leave_retry
Revises: 0048_names_per_building
Create Date: 2026-12-14 15:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0049_leave_retry"
down_revision: str | Sequence[str] | None = "0048_names_per_building"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("domain_joins", sa.Column("leave_retry", sa.Integer(), server_default="0", nullable=False))


def downgrade() -> None:
    op.drop_column("domain_joins", "leave_retry")
