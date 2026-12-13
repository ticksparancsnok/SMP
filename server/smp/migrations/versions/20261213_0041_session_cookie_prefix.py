# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""auth_sessions.unprefixed_cookie, and no empty password hash

The session cookie is now "__Host-smp_session" over HTTPS. The sessions open at the upgrade are marked: their old
unprefixed cookie is still taken until they expire (session_ttl_hours), so nobody is signed out by the upgrade. A
session started later is only found by the new cookie.

users.password_hash: an empty hash is made NULL (no password, as it already meant), and a CHECK keeps it so.

Revision ID: 0041_session_cookie_prefix
Revises: 0035_audit_sw_update_backfill
Create Date: 2026-12-13 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0041_session_cookie_prefix'
down_revision: str | Sequence[str] | None = '0035_audit_sw_update_backfill'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "auth_sessions", sa.Column("unprefixed_cookie", sa.Boolean(), nullable=False, server_default=sa.text("false"))
    )
    op.execute("UPDATE auth_sessions SET unprefixed_cookie = true")
    op.execute("UPDATE users SET password_hash = NULL WHERE password_hash = ''")
    op.create_check_constraint(op.f("ck_users_password_hash_not_empty"), "users", "password_hash <> ''")


def downgrade() -> None:
    op.drop_constraint(op.f("ck_users_password_hash_not_empty"), "users", type_="check")
    op.drop_column("auth_sessions", "unprefixed_cookie")
