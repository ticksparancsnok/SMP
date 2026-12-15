# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""files module setting unit_quota_gb is school_quota_gb now

One school per install: the saved Files settings (module_settings, module "files") carry the quota under its new
name. The downgrade moves it back.

Revision ID: 0053_files_school_quota
Revises: 0052_drop_units
Create Date: 2026-12-15 14:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0053_files_school_quota"
down_revision: str | Sequence[str] | None = "0052_drop_units"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
module_settings = sa.table(
    "module_settings", sa.column("org_id", sa.Uuid()), sa.column("module", sa.String()), sa.column("data", JSON),
)


def _rename(old: str, new: str) -> None:
    conn = op.get_bind()
    for org, data in conn.execute(sa.select(module_settings.c.org_id, module_settings.c.data)
                                  .where(module_settings.c.module == "files")).all():
        if old in (data or {}):
            data = dict(data)
            data[new] = data.pop(old)
            conn.execute(sa.update(module_settings).where(module_settings.c.org_id == org, module_settings.c.module == "files")
                         .values(data=data))


def upgrade() -> None:
    _rename("unit_quota_gb", "school_quota_gb")


def downgrade() -> None:
    _rename("school_quota_gb", "unit_quota_gb")
