# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""units: several schools on one stack (a host name each), and a PC belongs to one unit

Revision ID: 0023_units
Revises: 0022_domainjoin
Create Date: 2026-11-30 14:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023_units"
down_revision: str | Sequence[str] | None = "0022_domainjoin"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("organizations", sa.Column("hostname", sa.String(255), nullable=True))
    op.add_column("organizations", sa.Column("ad_domain", sa.String(255), nullable=True))
    op.add_column("organizations", sa.Column("ad_netbios", sa.String(15), nullable=True))
    op.add_column("organizations", sa.Column("dc_ip", sa.String(45), nullable=True))
    op.create_unique_constraint(op.f("uq_organizations_hostname"), "organizations", ["hostname"])
    op.create_check_constraint(
        op.f("ck_organizations_hostname_lower"), "organizations", "hostname IS NULL OR hostname = lower(hostname)"
    )

    # D-M12: the one existing school answers on the install's public host name from now on.
    # (Nothing changes for it: a single unit answers on any host name anyway.)
    from smp.core.config import get_settings

    public = get_settings().public_hostname.strip().lower().rstrip(".")
    if public and ":" not in public and "/" not in public:
        op.execute(
            sa.text("UPDATE organizations SET hostname = :h WHERE (SELECT count(*) FROM organizations) = 1").bindparams(
                h=public
            )
        )

    # A PC's key belongs to one unit. (Fails if one key is enrolled in two schools: a
    # multi-unit stack didn't exist before, so that can't have happened on purpose.)
    op.drop_constraint("uq_devices_org_id_agent_id", "devices", type_="unique")
    op.create_unique_constraint(op.f("uq_devices_agent_id"), "devices", ["agent_id"])


def downgrade() -> None:
    op.drop_constraint("uq_devices_agent_id", "devices", type_="unique")
    op.create_unique_constraint("uq_devices_org_id_agent_id", "devices", ["org_id", "agent_id"])
    op.drop_constraint(op.f("ck_organizations_hostname_lower"), "organizations", type_="check")
    op.drop_constraint("uq_organizations_hostname", "organizations", type_="unique")
    op.drop_column("organizations", "dc_ip")
    op.drop_column("organizations", "ad_netbios")
    op.drop_column("organizations", "ad_domain")
    op.drop_column("organizations", "hostname")
