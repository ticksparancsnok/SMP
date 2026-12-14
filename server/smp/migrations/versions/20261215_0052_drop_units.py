# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""drop the multi-unit columns of organizations

One school, one stack: the host name, domain, DC address and network number a unit used to carry
come from the settings now (SMP_PUBLIC_HOSTNAME, SMP_AD_DOMAIN, SMP_DC_IP). The downgrade only
re-adds the empty columns.

Revision ID: 0052_drop_units
Revises: 0051_merge_leave_retry_files
Create Date: 2026-12-15 13:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0052_drop_units"
down_revision: str | Sequence[str] | None = "0051_merge_leave_retry_files"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(op.f("ck_organizations_hostname_lower"), "organizations", type_="check")
    op.drop_constraint(op.f("uq_organizations_hostname"), "organizations", type_="unique")
    op.drop_constraint(op.f("uq_organizations_unit_net_index"), "organizations", type_="unique")
    for col in ("hostname", "ad_domain", "ad_netbios", "dc_ip", "unit_net_index"):
        op.drop_column("organizations", col)


def downgrade() -> None:
    op.add_column("organizations", sa.Column("hostname", sa.String(255), nullable=True))
    op.add_column("organizations", sa.Column("ad_domain", sa.String(255), nullable=True))
    op.add_column("organizations", sa.Column("ad_netbios", sa.String(15), nullable=True))
    op.add_column("organizations", sa.Column("dc_ip", sa.String(45), nullable=True))
    op.add_column("organizations", sa.Column("unit_net_index", sa.Integer(), nullable=True))
    op.create_unique_constraint(op.f("uq_organizations_hostname"), "organizations", ["hostname"])
    op.create_unique_constraint(op.f("uq_organizations_unit_net_index"), "organizations", ["unit_net_index"])
    op.create_check_constraint(
        op.f("ck_organizations_hostname_lower"), "organizations", "hostname IS NULL OR hostname = lower(hostname)"
    )
