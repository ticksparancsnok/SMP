# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""software_uploads.product_code: an .msi's ProductCode, read at upload

The computers get it with the package, so one asked to remove (or check) an .msi package doesn't download the
whole installer just to read it. Uploads from before stay empty: for them the computers read it from the file,
as before.

Revision ID: 0044_upload_product_code
Revises: 0043_schema_drift
Create Date: 2026-12-13 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0044_upload_product_code"
down_revision: str | Sequence[str] | None = "0043_schema_drift"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("software_uploads", sa.Column("product_code", sa.String(length=38), nullable=True))


def downgrade() -> None:
    op.drop_column("software_uploads", "product_code")
