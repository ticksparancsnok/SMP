# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""the unused dns policy kind and the permission dns.review.manage are gone

The dns module declared a policy schema (`DnsPolicy`) and a permission for an AI review queue that never existed;
nothing read either. The stored copies of the permission (roles are code-defined, so only api_tokens.permissions, a
JSON list) are removed, so nothing names a permission that no longer exists. The filtering policy is `agentdns`'s,
untouched.

The kind `dns` is reused from this release on for extra blocked domains (`blocked`). An old `dns` policy is kept
and converted: its `blocked_domains` become `blocked` (names that are no blockable domain are dropped), and its
assignments are switched off, as the old list was never enforced and enforcing it now would change what the PCs
resolve without anyone deciding so. Each conversion is audited (`core.policy.update`, actor "upgrade") and logged:
an admin finds the policy under Policies, checks the list and switches its assignments on.

Revision ID: 0029_dns_policy_removed
Revises: 0028_dns_staff_switch
Create Date: 2026-12-07 10:00:00
"""

import logging
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0029_dns_policy_removed'
down_revision: str | Sequence[str] | None = '0028_dns_staff_switch'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PERMISSION = "dns.review.manage"

JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
MAX_BLOCKED = 500  # smp.modules.dns.MAX_EXTRA_BLOCKED

policies = sa.table(
    "policies", sa.column("id", sa.Uuid()), sa.column("org_id", sa.Uuid()), sa.column("building_id", sa.Uuid()),
    sa.column("kind", sa.String()), sa.column("name", sa.String()), sa.column("data", JSON),
)
assignments = sa.table("policy_assignments", sa.column("policy_id", sa.Uuid()), sa.column("enabled", sa.Boolean()))
audit_log = sa.table(
    "audit_log", sa.column("org_id", sa.Uuid()), sa.column("actor_type", sa.String()), sa.column("actor_name", sa.String()),
    sa.column("action", sa.String()), sa.column("target_type", sa.String()), sa.column("target_id", sa.String()),
    sa.column("details", JSON), sa.column("building_ids", postgresql.ARRAY(sa.Uuid())),
)
log = logging.getLogger("alembic.runtime.migration")


def _blockable(raw: object) -> str | None:
    """The domain as the new policy stores it, or None (dropped)."""
    if not isinstance(raw, str):
        return None
    try:
        from smp.modules.dns.domains import is_public_suffix, normalize_domain  # ruff: ignore[import-outside-top-level]
    except ImportError:  # the module's code is gone: keep only plain lower-case names
        name = raw.strip().lower().rstrip(".")
        return name if name and "." in name and all(c.isalnum() or c in ".-" for c in name) else None
    domain = normalize_domain(raw)
    return None if domain is None or is_public_suffix(domain) else domain


def convert_old_policies(conn: sa.Connection) -> None:
    """Old `dns` policies (`blocked_domains`) become new ones (`blocked`) with their assignments off, audited."""
    old = conn.execute(sa.select(policies.c.id, policies.c.org_id, policies.c.building_id, policies.c.name, policies.c.data)
                       .where(policies.c.kind == "dns")).all()
    for policy_id, org_id, building_id, name, data in old:
        data = data or {}
        if "blocked" in data and "blocked_domains" not in data:
            continue  # already the new shape
        raw = data.get("blocked_domains") or []
        kept = list(dict.fromkeys(d for d in map(_blockable, raw if isinstance(raw, list) else []) if d))
        dropped = [d for d in (raw if isinstance(raw, list) else []) if _blockable(d) is None]
        conn.execute(sa.update(policies).where(policies.c.id == policy_id).values(data={"blocked": kept[:MAX_BLOCKED]}))
        off = conn.execute(sa.update(assignments).where(assignments.c.policy_id == policy_id, assignments.c.enabled.is_(True))
                           .values(enabled=False)).rowcount
        conn.execute(sa.insert(audit_log).values(
            org_id=org_id, actor_type="system", actor_name="upgrade", action="core.policy.update", target_type="policy",
            target_id=str(policy_id), building_ids=[building_id] if building_id else None,
            details={"name": name, "reason": "converted to the new DNS block list policy; its assignments were switched off",
                     "blocked": kept[:MAX_BLOCKED], "dropped": [str(d) for d in dropped] + kept[MAX_BLOCKED:],
                     "assignments_disabled": off},
        ))
        log.warning("dns policy %r (unit %s) converted: %d domain(s), %d assignment(s) switched off; check it under "
                    "Policies and switch them on", name, org_id, len(kept[:MAX_BLOCKED]), off)
api_tokens = sa.table(
    "api_tokens",
    sa.column("id", sa.Uuid()),
    sa.column("permissions", sa.JSON().with_variant(postgresql.JSONB(), "postgresql")),
)


def upgrade() -> None:
    conn = op.get_bind()
    convert_old_policies(conn)
    for token_id, perms in conn.execute(sa.select(api_tokens.c.id, api_tokens.c.permissions)).all():
        if PERMISSION in (perms or ()):
            conn.execute(sa.update(api_tokens).where(api_tokens.c.id == token_id)
                         .values(permissions=[p for p in perms if p != PERMISSION]))


def downgrade() -> None:
    pass  # the token permission was unused; the converted policies stay (older code doesn't read them)
