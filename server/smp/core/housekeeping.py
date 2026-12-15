# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The core's periodic cleanup: rows that would otherwise only ever grow.

- Browser sessions past their expiry are deleted (an expired session can't be used anyway).
- Audit log entries older than the school's "Audit log retention (days)" setting (`core.audit_retention_days`,
  365 unless set; 30 to 3650) are deleted. The log is append-only (a trigger refuses UPDATE and DELETE); this job
  is the one that sets `smp.audit_purge` for its own transaction, as migration 0001 foresaw. What it deleted is not
  written back to the log itself (that row would outlive the retention too), only to the server log.
- Policy assignments whose `ends_at` (exam mode) passed more than a day ago are deleted, each with an audit entry.

Runs once at startup and then every PURGE_INTERVAL seconds (CoreModule.startup). Several server processes may run
it at once: deleting the same rows twice does no harm, and only the process that deleted an assignment audits it.
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, text

from smp.core import db
from smp.core.models import AuditLog, AuthSession, ModuleSetting, Policy, PolicyAssignment, TargetType
from smp.core.orgs import the_org
from smp.core.policy import TARGET_MODELS, assignment_buildings

log = logging.getLogger(__name__)

PURGE_INTERVAL = 6 * 3600.0
DEFAULT_RETENTION_DAYS = 365
EXPIRED_ASSIGNMENT_GRACE = timedelta(days=1)  # how long an ended assignment (exam mode) stays listed
MIN_RETENTION_DAYS = 30  # as the setting allows (core_module.CoreSettings)


def retention_days(core_settings: dict | None) -> int:
    """The school's audit retention from its stored core settings; the default for a missing or odd value."""
    days = (core_settings or {}).get("audit_retention_days")
    if not isinstance(days, int) or isinstance(days, bool) or days < MIN_RETENTION_DAYS:
        return DEFAULT_RETENTION_DAYS
    return days


async def purge(now: datetime | None = None) -> tuple[int, int, int]:
    """One pass. Returns (expired sessions, expired policy assignments, audit entries) deleted."""
    now = now or datetime.now(UTC)
    async with db.sessionmaker()() as s:
        sessions = (await s.execute(delete(AuthSession).where(AuthSession.expires_at < now))).rowcount or 0  # type: ignore[attr-defined]
        await s.commit()
        assignments = audit = 0
        if (org := await the_org(s)) is not None:
            # RETURNING: only the process that deleted a row audits it. No core.policy.changed: it ended a day ago.
            gone = (
                await s.execute(
                    delete(PolicyAssignment)
                    .where(PolicyAssignment.org_id == org.id, PolicyAssignment.ends_at < now - EXPIRED_ASSIGNMENT_GRACE)
                    .returning(
                        PolicyAssignment.id,
                        PolicyAssignment.policy_id,
                        PolicyAssignment.target_type,
                        PolicyAssignment.target_id,
                        PolicyAssignment.label,
                        PolicyAssignment.ends_at,
                    )
                )
            ).all()
            for a in gone:
                policy = await s.get(Policy, a.policy_id)
                model = TARGET_MODELS.get(TargetType(a.target_type))
                target: Any = await s.get(model, a.target_id) if model and a.target_id is not None else None
                if target is not None and target.org_id != org.id:
                    target = None
                s.add(
                    AuditLog(
                        org_id=org.id,
                        actor_type="system",
                        actor_name="housekeeping",
                        action="core.policy.unassign",
                        target_type="policyassignment",
                        target_id=str(a.id),
                        details={
                            "policy_id": str(a.policy_id),
                            "policy_name": policy.name if policy else None,
                            "kind": policy.kind if policy else None,
                            "target_type": a.target_type,
                            "target_id": str(a.target_id) if a.target_id is not None else None,
                            "label": a.label,
                            "expired": True,
                            "ends_at": a.ends_at.isoformat(),
                        },
                        building_ids=await assignment_buildings(s, TargetType(a.target_type), target),
                    )
                )
            assignments = len(gone)
            await s.commit()
            core = await s.scalar(select(ModuleSetting.data).where(ModuleSetting.org_id == org.id, ModuleSetting.module == "core"))
            await s.execute(text("SET LOCAL smp.audit_purge = 'on'"))  # this transaction only
            result = await s.execute(
                delete(AuditLog).where(AuditLog.org_id == org.id, AuditLog.at < now - timedelta(days=retention_days(core)))
            )
            audit += result.rowcount or 0  # type: ignore[attr-defined]
            await s.commit()
    if sessions or assignments or audit:
        log.info(
            "housekeeping: deleted %d expired sessions, %d expired policy assignments and %d audit entries past the retention",
            sessions,
            assignments,
            audit,
        )
    return sessions, assignments, audit


async def loop() -> None:
    """Forever (until cancelled)."""
    while True:
        try:
            await purge()
        except Exception:  # noqa: BLE001 - the next pass tries again
            log.exception("housekeeping: the cleanup failed")
        await asyncio.sleep(PURGE_INTERVAL)
