# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""merge the leave-retry branch with the files branch

0049_leave_retry and 0049_files (then 0050_files_restore) were both written on top of
0048_names_per_building, which left two heads. A database on either side (the lab was on
0049_leave_retry, others on 0050_files_restore) upgrades through the missing branch and then here.

Revision ID: 0051_merge_leave_retry_files
Revises: 0049_leave_retry, 0050_files_restore
Create Date: 2026-12-15 12:00:00
"""

from collections.abc import Sequence

revision: str = '0051_merge_leave_retry_files'
down_revision: str | Sequence[str] | None = ('0049_leave_retry', '0050_files_restore')
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
