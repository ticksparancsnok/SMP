# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""staff skip DNS filtering: from the agentdns policies to one unit-wide switch (D-L4)

The flag `staff_unfiltered` of agentdns policies is replaced by the dns module's setting of the same name (Settings,
DNS content filtering). A unit where any agentdns policy had it on gets the switch on, so nothing changes for it on
upgrade (the setting `unfiltered_upstream` still has to be set, as before). The policies keep the old key; it is
ignored from now on.

Revision ID: 0028_dns_staff_switch
Revises: 0027_staff_permission
Create Date: 2026-12-06 18:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0028_dns_staff_switch'
down_revision: str | Sequence[str] | None = '0027_staff_permission'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
policies = sa.table("policies", sa.column("org_id", sa.Uuid()), sa.column("kind", sa.String()), sa.column("data", JSON))
module_settings = sa.table(
    "module_settings", sa.column("org_id", sa.Uuid()), sa.column("module", sa.String()), sa.column("data", JSON),
    sa.column("updated_at", sa.DateTime(timezone=True)),
)


def switch_on_where_a_policy_had_it(conn: sa.Connection) -> None:
    orgs = {org for org, data in conn.execute(sa.select(policies.c.org_id, policies.c.data).where(policies.c.kind == "agentdns"))
            if (data or {}).get("staff_unfiltered") is True}
    for org in orgs:
        row = conn.execute(sa.select(module_settings.c.data).where(
            module_settings.c.org_id == org, module_settings.c.module == "dns")).first()
        if row is None:
            conn.execute(sa.insert(module_settings).values(org_id=org, module="dns", data={"staff_unfiltered": True},
                                                           updated_at=sa.func.now()))
        else:
            conn.execute(sa.update(module_settings).where(module_settings.c.org_id == org, module_settings.c.module == "dns")
                         .values(data={**(row.data or {}), "staff_unfiltered": True}))


def upgrade() -> None:
    switch_on_where_a_policy_had_it(op.get_bind())


def downgrade() -> None:
    pass  # the policies still have their old flag; the extra setting key is ignored by older code
