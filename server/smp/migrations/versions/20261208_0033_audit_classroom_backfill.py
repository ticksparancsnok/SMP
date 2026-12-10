# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""audit_log.building_ids for the classroom entries written without it

The classroom entries written outside a request (a watch that timed out or was closed by switching Monitoring off, the
end of a remote control session, the student-input block) had no building_ids, so a building manager never saw them.
The writers are fixed; this gives the old rows what Ctx.audit would give them today (same rules as 0030): a `classroom.%`
entry about a room gets the room's building_id, one about a device its room's building. A target that is gone or has
no building (and the school-wide entries: the lock logo, the unlock on switching Monitoring off) stays NULL.

The table is append-only: the trigger is switched off for the UPDATE, inside this transaction.

Revision ID: 0033_audit_classroom_backfill
Revises: 0032_audit_software_backfill
Create Date: 2026-12-08 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0033_audit_classroom_backfill'
down_revision: str | Sequence[str] | None = '0032_audit_software_backfill'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    conn = op.get_bind()
    conn.execute(sa.text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only"))
    for target_type, building, join in (
        ("room", "t.building_id", "rooms t"),
        ("device", "r.building_id", "devices t JOIN rooms r ON r.id = t.room_id"),
    ):
        conn.execute(sa.text(f"""
            UPDATE audit_log a SET building_ids = ARRAY[{building}]
            FROM {join}
            WHERE a.building_ids IS NULL AND a.action LIKE 'classroom.%' AND a.target_type = '{target_type}'
              AND t.id::text = a.target_id AND t.org_id = a.org_id AND {building} IS NOT NULL
        """))
    conn.execute(sa.text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only"))


def downgrade() -> None:
    pass  # the column stays; older code ignores it, and the entries can't be told apart from the ones written since
