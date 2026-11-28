# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""devices: staff session flag (Phase S, shared student/teacher PCs)

Revision ID: 0018_staff_session
Revises: 0017_buildings
Create Date: 2026-11-26 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018_staff_session"
down_revision: str | Sequence[str] | None = "0017_buildings"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # False everywhere: nobody is exempted until an admin switches the classroom
    # setting staff_exemption on (and, today, not even then: see classroom/staff_session.py).
    op.add_column("devices", sa.Column("staff_session", sa.Boolean(), server_default="false", nullable=False))


def downgrade() -> None:
    op.drop_column("devices", "staff_session")
