# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""guest role: the encrypted fixed password of a guest account

Revision ID: 0024_guest_role
Revises: 0023_units
Create Date: 2026-12-05 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0024_guest_role"
down_revision: str | Sequence[str] | None = "0023_units"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("guest_password", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "guest_password")
