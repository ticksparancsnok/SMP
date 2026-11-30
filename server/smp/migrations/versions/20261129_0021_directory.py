# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""directory: mapping of SMP objects to Samba AD objects; users.local_only

Revision ID: 0021_directory
Revises: 0020_device_route
Create Date: 2026-11-29 18:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0021_directory"
down_revision: str | Sequence[str] | None = "0020_device_route"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Empty everywhere until a domain exists and the module has synced; nothing changes for
    # an install without a domain.
    op.create_table(
        "directory_objects",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("smp_key", sa.String(128), nullable=False),
        sa.Column("object_guid", sa.String(36), nullable=False),
        sa.Column("object_sid", sa.String(128), nullable=True),
        sa.Column("sam_account_name", sa.String(64), nullable=True),
        sa.Column("dn", sa.Text(), nullable=False),
        sa.Column("state", sa.String(16), server_default="active", nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("data", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("org_id", "kind", "smp_key"),
        sa.UniqueConstraint("org_id", "object_guid"),
    )
    op.create_index("ix_directory_objects_org_id", "directory_objects", ["org_id"])
    op.create_index("ix_directory_objects_object_sid", "directory_objects", ["org_id", "object_sid"])
    op.add_column("users", sa.Column("local_only", sa.Boolean(), server_default="false", nullable=False))


def downgrade() -> None:
    op.drop_column("users", "local_only")
    op.drop_table("directory_objects")
