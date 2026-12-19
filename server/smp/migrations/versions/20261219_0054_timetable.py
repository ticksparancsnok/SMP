# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""the timetable, and policy assignments that apply only during lessons

timetable_lessons: the weekly lessons of the classes (groups). timetable_changes: what is different on one date.
timetable_days_off: the days without school. timetable_bells: the bell plan. policy_assignments.during_lessons and lesson_group_id: apply only while
the timetable has a lesson on (of that class).

The downgrade drops the timetable, and deletes the assignments that apply only during lessons: without the condition
they would apply all the time.

Revision ID: 0054_timetable
Revises: 0053_files_school_quota
Create Date: 2026-12-19 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0054_timetable"
down_revision: str | Sequence[str] | None = "0053_files_school_quota"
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
        "timetable_lessons",
        *_common(),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("teacher_id", sa.Uuid(), nullable=True),
        sa.Column("room_id", sa.Uuid(), nullable=True),
        sa.Column("subject", sa.String(200), nullable=False),
        sa.Column("weekday", sa.Integer(), nullable=False),
        sa.Column("week", sa.String(8), nullable=False),
        sa.Column("start_time", sa.String(5), nullable=False),
        sa.Column("end_time", sa.String(5), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["group_id"], ["groups.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["teacher_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["room_id"], ["rooms.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    for column in ("org_id", "group_id", "teacher_id", "room_id"):
        op.create_index(f"ix_timetable_lessons_{column}", "timetable_lessons", [column])
    op.create_table(
        "timetable_changes",
        *_common(),
        sa.Column("lesson_id", sa.Uuid(), nullable=False),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("cancelled", sa.Boolean(), nullable=False),
        sa.Column("room_id", sa.Uuid(), nullable=True),
        sa.Column("teacher_id", sa.Uuid(), nullable=True),
        sa.Column("note", sa.String(200), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["lesson_id"], ["timetable_lessons.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["room_id"], ["rooms.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["teacher_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("lesson_id", "day"),
    )
    for column in ("org_id", "day"):
        op.create_index(f"ix_timetable_changes_{column}", "timetable_changes", [column])
    op.create_table(
        "timetable_days_off",
        *_common(),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("first_day", sa.Date(), nullable=False),
        sa.Column("last_day", sa.Date(), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_timetable_days_off_org_id", "timetable_days_off", ["org_id"])
    op.create_table(
        "timetable_bells",
        *_common(),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("start_time", sa.String(5), nullable=False),
        sa.Column("end_time", sa.String(5), nullable=False),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("org_id", "number"),
    )
    op.create_index("ix_timetable_bells_org_id", "timetable_bells", ["org_id"])
    op.add_column("policy_assignments", sa.Column("during_lessons", sa.Boolean(), server_default="false", nullable=False))
    op.add_column("policy_assignments", sa.Column("lesson_group_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(None, "policy_assignments", "groups", ["lesson_group_id"], ["id"], ondelete="CASCADE")


def downgrade() -> None:
    op.execute("DELETE FROM policy_assignments WHERE during_lessons")
    op.drop_column("policy_assignments", "lesson_group_id")
    op.drop_column("policy_assignments", "during_lessons")
    op.drop_table("timetable_bells")
    op.drop_table("timetable_days_off")
    op.drop_table("timetable_changes")
    op.drop_table("timetable_lessons")
