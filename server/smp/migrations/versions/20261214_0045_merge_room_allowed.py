# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""merge the teachers' quick-add branch with the 0041-0044 branch

0036_dns_room_allowed and 0041_session_cookie_prefix were both written on top of
0035_audit_sw_update_backfill, which left two heads. A database on either side (the lab
was on 0036, others on 0044) upgrades through the missing branch and then here.

Revision ID: 0045_merge_room_allowed
Revises: 0036_dns_room_allowed, 0044_upload_product_code
Create Date: 2026-12-14 12:00:00
"""

from collections.abc import Sequence

revision: str = '0045_merge_room_allowed'
down_revision: str | Sequence[str] | None = ('0036_dns_room_allowed', '0044_upload_product_code')
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
