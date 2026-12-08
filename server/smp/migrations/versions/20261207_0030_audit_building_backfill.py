# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""audit_log.building_ids for the entries written before the buildings existed

0017 added the column; entries from before it are NULL (admins and unit managers only). Where the entry's target
still exists, it gets the buildings Ctx.audit would give it today: a building is its own, a room / policy /
schedule / join request has its building_id, a device has its room's building. Only entries older than the first
one that has building_ids are touched, so an org-level entry written later (a device that was in no room) stays
NULL. Entries whose target is gone (or never had a building), and the user / group / software entries that name
their buildings explicitly, stay NULL.

The table is append-only: the trigger is switched off for the UPDATE, inside this transaction.

Revision ID: 0030_audit_building_backfill
Revises: 0029_dns_policy_removed
Create Date: 2026-12-07 10:05:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0030_audit_building_backfill'
down_revision: str | Sequence[str] | None = '0029_dns_policy_removed'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID_RE = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
OLD = "a.building_ids IS NULL AND a.at < :cutoff"

# (target_type, table holding the target, SQL for the building id of one row `t`, extra FROM/join)
OWNED = (
    ("room", "rooms", "t.building_id", ""),
    ("policy", "policies", "t.building_id", ""),
    ("schedule", "schedules", "t.building_id", ""),
    ("agentjoinrequest", "agent_join_requests", "t.building_id", ""),
    ("device", "devices", "r.building_id", "JOIN rooms r ON r.id = t.room_id"),
)


def upgrade() -> None:
    conn = op.get_bind()
    # Fixed before the first UPDATE: the rows it fills in must not move the line.
    cutoff = conn.execute(sa.text("SELECT COALESCE(min(at), 'infinity') FROM audit_log WHERE building_ids IS NOT NULL")).scalar()
    run = lambda sql: conn.execute(sa.text(sql), {"cutoff": cutoff})  # noqa: E731
    run("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
    # A building's own entries (the building may be deleted since: its id is in the entry).
    run(f"""
        UPDATE audit_log a SET building_ids = ARRAY[a.target_id::uuid]
        WHERE {OLD} AND a.target_type = 'building' AND a.target_id ~ '{UUID_RE}'
    """)
    for target_type, table, building, join in OWNED:
        run(f"""
            UPDATE audit_log a SET building_ids = ARRAY[{building}]
            FROM {table} t {join}
            WHERE {OLD} AND a.target_type = '{target_type}' AND t.id::text = a.target_id
              AND t.org_id = a.org_id AND {building} IS NOT NULL
        """)
    run("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only")


def downgrade() -> None:
    pass  # the column stays; older code ignores it, and the entries can't be told apart from the ones written since
