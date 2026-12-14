# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""staff skip DNS filtering: from the agentdns policies to one unit-wide switch (D-L4)

The flag `staff_unfiltered` of agentdns policies is replaced by the dns module's setting of the same name (Settings,
DNS content filtering). The setting is unit-wide, the flag counted only where its policy won. So the switch goes on
only where the flag counted for every PC: a flagged policy is assigned (enabled) to the whole school, and every
enabled agentdns assignment is of a flagged policy. Elsewhere (the flag only on some places, or on a policy nobody
uses) it stays off, which keeps staff filtered on PCs where they were: an audit entry
(`core.upgrade.notice`) and a log line say so, and an admin can switch it on in Settings. The setting
`unfiltered_upstream` still has to be set, as before. The policies keep the old key; it is ignored from now on.

Revision ID: 0028_dns_staff_switch
Revises: 0027_staff_permission
Create Date: 2026-12-06 18:00:00
"""

import logging
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '0028_dns_staff_switch'
down_revision: str | Sequence[str] | None = '0027_staff_permission'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
policies = sa.table(
    "policies", sa.column("id", sa.Uuid()), sa.column("org_id", sa.Uuid()), sa.column("kind", sa.String()),
    sa.column("name", sa.String()), sa.column("data", JSON),
)
assignments = sa.table(
    "policy_assignments", sa.column("policy_id", sa.Uuid()), sa.column("target_type", sa.String()),
    sa.column("enabled", sa.Boolean()),
)
audit_log = sa.table(
    "audit_log", sa.column("org_id", sa.Uuid()), sa.column("actor_type", sa.String()), sa.column("actor_name", sa.String()),
    sa.column("action", sa.String()), sa.column("target_type", sa.String()), sa.column("target_id", sa.String()),
    sa.column("details", JSON),
)
log = logging.getLogger("alembic.runtime.migration")
module_settings = sa.table(
    "module_settings", sa.column("org_id", sa.Uuid()), sa.column("module", sa.String()), sa.column("data", JSON),
    sa.column("updated_at", sa.DateTime(timezone=True)),
)


def switch_on_where_a_policy_had_it(conn: sa.Connection) -> None:
    flagged: dict[object, list[str]] = {}  # unit -> names of its policies with the flag
    for org, name, data in conn.execute(
        sa.select(policies.c.org_id, policies.c.name, policies.c.data).where(policies.c.kind == "agentdns")
    ):
        if (data or {}).get("staff_unfiltered") is True:
            flagged.setdefault(org, []).append(name)
    used = conn.execute(
        sa.select(policies.c.org_id, policies.c.data, assignments.c.target_type)
        .join(assignments, assignments.c.policy_id == policies.c.id)
        .where(policies.c.kind == "agentdns", assignments.c.enabled.is_(True))
    ).all()
    orgs = set()
    for org, names in flagged.items():
        mine = [((data or {}).get("staff_unfiltered") is True, target) for o, data, target in used if o == org]
        if mine and all(flag for flag, _ in mine) and any(target == "org" for _, target in mine):
            orgs.add(org)
            continue
        log.warning("staff unfiltered DNS: not switched on for unit %s, where the policies %s had it only for some PCs; "
                    "switch it on in Settings if every PC should have it", org, ", ".join(sorted(names)))
        conn.execute(sa.insert(audit_log).values(
            org_id=org, actor_type="system", actor_name="upgrade", action="core.upgrade.notice", target_type="module",
            target_id="dns", details={"setting": "staff_unfiltered", "enabled": False, "policies": sorted(names),
                                      "reason": "the policy flag applied to some PCs only: the unit-wide switch stays off"},
        ))
    for org in orgs:
        row = conn.execute(sa.select(module_settings.c.data).where(
            module_settings.c.org_id == org, module_settings.c.module == "dns")).first()
        if row is None:
            conn.execute(sa.insert(module_settings).values(org_id=org, module="dns", data={"staff_unfiltered": True},
                                                           updated_at=sa.func.now()))
        else:
            conn.execute(sa.update(module_settings).where(module_settings.c.org_id == org, module_settings.c.module == "dns")
                         .values(data={**(row.data or {}), "staff_unfiltered": True}))


def upgrade() -> None:
    switch_on_where_a_policy_had_it(op.get_bind())


def downgrade() -> None:
    pass  # the policies still have their old flag; the extra setting key is ignored by older code
