# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""cloud folders after a restore: which restore each space has seen, and its revision then

files_spaces.restore_id: the restore id (SMP_FILES_DIR/.restore-id, written by tools/db-backup.sh after every
database restore) this space was last checked against. files_spaces.restored_revision: the space's revision when
it was found to be restored: PCs that synced past it remember files the restored database lost, and give them back
(smp/modules/files/api.py, agent_changes).

Revision ID: 0050_files_restore
Revises: 0049_files
Create Date: 2026-12-15 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0050_files_restore"
down_revision: str | Sequence[str] | None = "0049_files"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("files_spaces", sa.Column("restore_id", sa.String(64), nullable=True))
    op.add_column("files_spaces", sa.Column("restored_revision", sa.BigInteger(), server_default="0", nullable=False))


def downgrade() -> None:
    op.drop_column("files_spaces", "restored_revision")
    op.drop_column("files_spaces", "restore_id")
