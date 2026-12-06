# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""the permission classroom.staff_session becomes directory.staff_session

The staff detection moved from the classroom module to the directory module (it is always on, and a classroom
permission would vanish with Monitoring), and a permission code starts with its module's name. Roles are
code-defined, so the only stored copies are in api_tokens.permissions (a JSON list; JSONB on PostgreSQL).

Revision ID: 0027_staff_permission
Revises: 0026_device_retiring
Create Date: 2026-12-05 18:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0027_staff_permission'
down_revision: str | Sequence[str] | None = '0026_device_retiring'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD = "classroom.staff_session"
NEW = "directory.staff_session"

api_tokens = sa.table(
    "api_tokens",
    sa.column("id", sa.Uuid()),
    sa.column("permissions", sa.JSON().with_variant(postgresql.JSONB(), "postgresql")),
)


def rename_permission(conn: sa.Connection, old: str, new: str) -> None:
    """Replace `old` by `new` in the permission list of every token that holds it (once, in place)."""
    for token_id, perms in conn.execute(sa.select(api_tokens.c.id, api_tokens.c.permissions)).all():
        if old in (perms or ()):
            renamed = list(dict.fromkeys(new if p == old else p for p in perms))  # a token holding both keeps one
            conn.execute(sa.update(api_tokens).where(api_tokens.c.id == token_id).values(permissions=renamed))


def upgrade() -> None:
    rename_permission(op.get_bind(), OLD, NEW)


def downgrade() -> None:
    rename_permission(op.get_bind(), NEW, OLD)
