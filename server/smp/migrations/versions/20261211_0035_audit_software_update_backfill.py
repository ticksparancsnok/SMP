# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""audit_log.building_ids for the old software.assignment.update entries

0032 filled the create / delete entries from `details.target_id`; an update entry has none, but its own target_id column
is the assignment. So the entries whose building_ids is still NULL get what Ctx.audit would give them today: the
assignment's building, the building of the assignment's room, or the building of its computer's room. An assignment that
is gone, one that is school-wide and one whose room has no building leave the entry NULL.

The table is append-only: the trigger is switched off for the UPDATE, inside this transaction.

Revision ID: 0035_audit_sw_update_backfill
Revises: 0034_device_uninstall_request
Create Date: 2026-12-11 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0035_audit_sw_update_backfill'
down_revision: str | Sequence[str] | None = '0034_device_uninstall_request'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD = ("a.building_ids IS NULL AND a.action = 'software.assignment.update' AND a.target_type = 'softwareassignment'"
       " AND s.id::text = a.target_id AND s.org_id = a.org_id")


def upgrade() -> None:
    conn = op.get_bind()
    run = lambda sql: conn.execute(sa.text(sql))  # noqa: E731
    run("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
    for building, join in (
        ("s.building_id", "software_assignments s"),
        ("r.building_id", "software_assignments s JOIN rooms r ON r.id = s.room_id"),
        ("r.building_id", "software_assignments s JOIN devices d ON d.id = s.device_id JOIN rooms r ON r.id = d.room_id"),
    ):
        run(f"""
            UPDATE audit_log a SET building_ids = ARRAY[{building}]
            FROM {join}
            WHERE {OLD} AND {building} IS NOT NULL
        """)
    run("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only")


def downgrade() -> None:
    pass  # the column stays; older code ignores it, and the entries can't be told apart from the ones written since
