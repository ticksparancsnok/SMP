# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""monitoring: power and session actions, the rooms' prebuilt layout, seating plans of several rooms

classroom_actions: one-shot orders for a PC (shut down, restart, sign out, open a link) until its agent confirms them.
classroom_set_layouts: the seating plan of several rooms shown together. rooms.layout: the admin's prebuilt plan.

Revision ID: 0055_monitoring
Revises: 0054_timetable
Create Date: 2026-12-21 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0055_monitoring"
down_revision: str | Sequence[str] | None = "0054_timetable"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _common() -> list[sa.Column]:
    return [
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    op.create_table(
        "classroom_actions",
        *_common(),
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    for column in ("org_id", "device_id", "expires_at"):
        op.create_index(f"ix_classroom_actions_{column}", "classroom_actions", [column])
    op.create_table(
        "classroom_set_layouts",
        *_common(),
        sa.Column("key", sa.String(400), nullable=False),
        sa.Column("mode", sa.String(8), nullable=False),
        sa.Column("rows", sa.Integer(), nullable=False),
        sa.Column("cols", sa.Integer(), nullable=False),
        sa.Column("positions", postgresql.JSONB(), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("org_id", "key"),
    )
    op.create_index("ix_classroom_set_layouts_org_id", "classroom_set_layouts", ["org_id"])
    op.add_column("rooms", sa.Column("layout", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("rooms", "layout")
    op.drop_table("classroom_set_layouts")
    op.drop_table("classroom_actions")
