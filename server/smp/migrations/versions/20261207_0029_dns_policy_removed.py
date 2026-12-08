# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""the unused dns policy kind and the permission dns.review.manage are gone

The dns module declared a policy schema (`DnsPolicy`) and a permission for an AI review queue that never existed;
nothing read either. Policies of kind `dns` (their assignments go with them, ON DELETE CASCADE) and the stored
copies of the permission (roles are code-defined, so only api_tokens.permissions, a JSON list) are removed, so
nothing names a kind or permission that no longer exists. The filtering policy is `agentdns`'s, untouched.

Revision ID: 0029_dns_policy_removed
Revises: 0028_dns_staff_switch
Create Date: 2026-12-07 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0029_dns_policy_removed'
down_revision: str | Sequence[str] | None = '0028_dns_staff_switch'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PERMISSION = "dns.review.manage"

policies = sa.table("policies", sa.column("kind", sa.String()))
api_tokens = sa.table(
    "api_tokens",
    sa.column("id", sa.Uuid()),
    sa.column("permissions", sa.JSON().with_variant(postgresql.JSONB(), "postgresql")),
)


def upgrade() -> None:
    conn = op.get_bind()
    conn.execute(sa.delete(policies).where(policies.c.kind == "dns"))
    for token_id, perms in conn.execute(sa.select(api_tokens.c.id, api_tokens.c.permissions)).all():
        if PERMISSION in (perms or ()):
            conn.execute(sa.update(api_tokens).where(api_tokens.c.id == token_id)
                         .values(permissions=[p for p in perms if p != PERMISSION]))


def downgrade() -> None:
    pass  # the deleted policies and the token permission were unused; there is nothing to restore
