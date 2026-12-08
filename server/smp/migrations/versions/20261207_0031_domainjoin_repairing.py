# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""domain_joins.repairing: a PC whose broken trust is being repaired

A repair (P9-4) is a leave followed by a join that reuses the computer account. The flag keeps the leave wanted until
the PC has left, and tells the service to request the join then.

Revision ID: 0031_domainjoin_repairing
Revises: 0030_audit_building_backfill
Create Date: 2026-12-07 11:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0031_domainjoin_repairing'
down_revision: str | Sequence[str] | None = '0030_audit_building_backfill'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("domain_joins", sa.Column("repairing", sa.Boolean(), server_default="false", nullable=False))


def downgrade() -> None:
    op.drop_column("domain_joins", "repairing")
