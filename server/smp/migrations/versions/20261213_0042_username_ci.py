# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""usernames unique per school whatever the case (as in the domain)

A database that already has two usernames of a school differing only in case (Kiss.Peter and kiss.peter) keeps
them: the migration prints them and leaves the index out, and the API still refuses any new such name. Once one of
each pair is renamed or deleted, the index can be made with:

    CREATE UNIQUE INDEX uq_users_org_username_ci ON users (org_id, lower(username));

Revision ID: 0042_username_ci
Revises: 0041_session_cookie_prefix
Create Date: 2026-12-13 10:05:00
"""

import sys
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0042_username_ci'
down_revision: str | Sequence[str] | None = '0041_session_cookie_prefix'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    dups = op.get_bind().execute(sa.text(
        "SELECT o.slug, string_agg(u.username, ', ' ORDER BY u.username) FROM users u JOIN organizations o ON o.id = u.org_id"
        " GROUP BY o.slug, u.org_id, lower(u.username) HAVING count(*) > 1 ORDER BY 1, 2"
    )).all()
    if dups:
        print(
            "WARNING: usernames that differ only in case (one of each should be renamed or deleted; until then"
            " usernames are not made unique whatever the case in the database, and SMP refuses new such names):\n"
            + "\n".join(f"  {slug}: {names}" for slug, names in dups),
            file=sys.stderr,
        )
        return
    op.create_index("uq_users_org_username_ci", "users", ["org_id", sa.literal_column("lower(username)")], unique=True)


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uq_users_org_username_ci")
