# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""the database as the models describe it: org_id indexes, created_at/updated_at defaults

Four tables were created without what their models declare: the index on org_id (every table scoped to a unit has
one) and the now() default of created_at / updated_at. The DNS block list also had an index on (org_id, domain)
next to the unique constraint on the same columns, which keeps one of its own: a second copy of the largest index
to write on every import. `alembic check` (and the next --autogenerate) now find nothing to change.

Revision ID: 0043_schema_drift
Revises: 0042_username_ci
Create Date: 2026-12-13 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0043_schema_drift"
down_revision: str | Sequence[str] | None = "0042_username_ci"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = ("agent_join_requests", "classroom_layouts", "dns_allowlist_entries", "dns_blocklist_entries")


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"CREATE INDEX IF NOT EXISTS ix_{table}_org_id ON {table} (org_id)")
        for column in ("created_at", "updated_at"):
            op.alter_column(table, column, server_default=sa.text("now()"))
    op.execute("DROP INDEX IF EXISTS ix_dns_blocklist_entries_org_domain")


def downgrade() -> None:
    op.execute("CREATE INDEX IF NOT EXISTS ix_dns_blocklist_entries_org_domain ON dns_blocklist_entries (org_id, domain)")
    for table in TABLES:
        for column in ("created_at", "updated_at"):
            op.alter_column(table, column, server_default=None)
        op.execute(f"DROP INDEX IF EXISTS ix_{table}_org_id")
