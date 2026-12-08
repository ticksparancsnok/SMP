# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""audit_log.building_ids for the software-assignment entries written before the buildings existed

0030 backfilled the entries whose target is the audit row's own target; a software assignment entry's target is the
assignment, and the place it was assigned to is in its details (`target_type`, `target_id`: written by create and
delete; an update entry has no `target_id` and stays NULL). Same rules as 0030: a building is its own, a room has its
building_id, a computer has its room's building; a target that is gone or has no building (and the school-wide
assignments) stays NULL. Only entries older than the first one that has building_ids are touched.

The cutoff is the first entry that has building_ids and is not of a kind 0030 fills in (0030's own results must not move
it): the first user / group / software ... entry written after the buildings came.

The table is append-only: the trigger is switched off for the UPDATE, inside this transaction.

Revision ID: 0032_audit_software_backfill
Revises: 0031_domainjoin_repairing
Create Date: 2026-12-08 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0032_audit_software_backfill'
down_revision: str | Sequence[str] | None = '0031_domainjoin_repairing'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID_RE = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
FILLED_BY_0030 = "('building', 'room', 'policy', 'schedule', 'agentjoinrequest', 'device')"
OLD = (f"a.building_ids IS NULL AND a.at < :cutoff AND a.target_type = 'softwareassignment'"
       f" AND a.details->>'target_id' ~ '{UUID_RE}'")


def upgrade() -> None:
    conn = op.get_bind()
    cutoff = conn.execute(sa.text(
        f"SELECT COALESCE(min(at), 'infinity') FROM audit_log WHERE building_ids IS NOT NULL AND target_type NOT IN {FILLED_BY_0030}"
    )).scalar()
    run = lambda sql: conn.execute(sa.text(sql), {"cutoff": cutoff})  # noqa: E731
    run("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
    run(f"""
        UPDATE audit_log a SET building_ids = ARRAY[(a.details->>'target_id')::uuid]
        WHERE {OLD} AND a.details->>'target_type' = 'building'
    """)
    for target_type, building, join in (
        ("room", "t.building_id", "rooms t"),
        ("device", "r.building_id", "devices t JOIN rooms r ON r.id = t.room_id"),
    ):
        run(f"""
            UPDATE audit_log a SET building_ids = ARRAY[{building}]
            FROM {join}
            WHERE {OLD} AND a.details->>'target_type' = '{target_type}' AND t.id::text = a.details->>'target_id'
              AND t.org_id = a.org_id AND {building} IS NOT NULL
        """)
    run("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only")


def downgrade() -> None:
    pass  # the column stays; older code ignores it, and the entries can't be told apart from the ones written since
