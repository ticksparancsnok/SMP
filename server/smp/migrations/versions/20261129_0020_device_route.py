# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""devices.route: how the agent reaches the server (lan / public), reported in its heartbeat

Revision ID: 0020_device_route
Revises: 0019_tunnel
Create Date: 2026-11-29 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0020_device_route"
down_revision: str | Sequence[str] | None = "0019_tunnel"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Null until the agent reports one (hybrid HTTPS is off until an admin sets a LAN address).
    op.add_column("devices", sa.Column("route", sa.String(8), nullable=True))


def downgrade() -> None:
    op.drop_column("devices", "route")
