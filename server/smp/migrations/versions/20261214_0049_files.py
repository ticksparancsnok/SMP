# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""cloud folders (files module), and the logged-in user's SID on devices

files_spaces: one per user (change counter, bytes used). files_entries: the files and folders in it, deleted ones
kept as tombstones for a while (smp/modules/files). devices.logged_in_sid: the SID of the user logged on at the PC,
as its agent reports it, so the files module knows whose folder to sync there.

Downgrade drops the tables: every user's files are forgotten (their contents stay in SMP_FILES_DIR until removed
by hand).

Revision ID: 0049_files
Revises: 0048_names_per_building
Create Date: 2026-12-14 18:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0049_files"
down_revision: str | Sequence[str] | None = "0048_names_per_building"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _common() -> list[sa.Column]:
    return [
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
    ]


def upgrade() -> None:
    op.add_column("devices", sa.Column("logged_in_sid", sa.String(256), nullable=True))
    op.create_table(
        "files_spaces",
        *_common(),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("used_bytes", sa.BigInteger(), nullable=False),
        sa.Column("purged_revision", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("owner_id"),
    )
    op.create_index("ix_files_spaces_org_id", "files_spaces", ["org_id"])
    op.create_table(
        "files_entries",
        *_common(),
        sa.Column("path", sa.String(400), nullable=False),
        sa.Column("path_key", sa.String(400), nullable=False),
        sa.Column("is_folder", sa.Boolean(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=True),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("modified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("deleted", sa.Boolean(), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("owner_id", "path_key"),
    )
    op.create_index("ix_files_entries_org_id", "files_entries", ["org_id"])
    op.create_index("ix_files_entries_owner_id_revision", "files_entries", ["owner_id", "revision"])
    op.create_index("ix_files_entries_deleted_at", "files_entries", ["deleted_at"])


def downgrade() -> None:
    op.drop_table("files_entries")
    op.drop_table("files_spaces")
    op.drop_column("devices", "logged_in_sid")
