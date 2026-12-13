# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The core's periodic cleanup: rows that would otherwise only ever grow.

- Browser sessions past their expiry are deleted (an expired session can't be used anyway).
- Audit log entries older than the unit's "Audit log retention (days)" setting (`core.audit_retention_days`,
  365 unless set; 30 to 3650) are deleted. The log is append-only (a trigger refuses UPDATE and DELETE); this job
  is the one that sets `smp.audit_purge` for its own transaction, as migration 0001 foresaw. What it deleted is not
  written back to the log itself (that row would outlive the retention too), only to the server log.

Runs once at startup and then every PURGE_INTERVAL seconds (CoreModule.startup). Several server processes may run
it at once: deleting the same rows twice does no harm.
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, text

from smp.core import db
from smp.core.models import AuditLog, AuthSession, ModuleSetting
from smp.core.orgs import iter_orgs

log = logging.getLogger(__name__)

PURGE_INTERVAL = 6 * 3600.0
DEFAULT_RETENTION_DAYS = 365
MIN_RETENTION_DAYS = 30  # as the setting allows (core_module.CoreSettings)


def retention_days(core_settings: dict | None) -> int:
    """The unit's audit retention from its stored core settings; the default for a missing or odd value."""
    days = (core_settings or {}).get("audit_retention_days")
    if not isinstance(days, int) or isinstance(days, bool) or days < MIN_RETENTION_DAYS:
        return DEFAULT_RETENTION_DAYS
    return days


async def purge(now: datetime | None = None) -> tuple[int, int]:
    """One pass. Returns (expired sessions deleted, audit entries deleted)."""
    now = now or datetime.now(UTC)
    async with db.sessionmaker()() as s:
        sessions = (await s.execute(delete(AuthSession).where(AuthSession.expires_at < now))).rowcount or 0  # type: ignore[attr-defined]
        await s.commit()
        audit = 0
        for org_id in [org.id for org in await iter_orgs(s)]:  # ids first: the commits below expire the rows
            core = await s.scalar(select(ModuleSetting.data).where(ModuleSetting.org_id == org_id, ModuleSetting.module == "core"))
            await s.execute(text("SET LOCAL smp.audit_purge = 'on'"))  # this transaction only
            result = await s.execute(
                delete(AuditLog).where(AuditLog.org_id == org_id, AuditLog.at < now - timedelta(days=retention_days(core)))
            )
            audit += result.rowcount or 0  # type: ignore[attr-defined]
            await s.commit()
    if sessions or audit:
        log.info("housekeeping: deleted %d expired sessions and %d audit entries past the retention", sessions, audit)
    return sessions, audit


async def loop() -> None:
    """Forever (until cancelled)."""
    while True:
        try:
            await purge()
        except Exception:  # noqa: BLE001 - the next pass tries again
            log.exception("housekeeping: the cleanup failed")
        await asyncio.sleep(PURGE_INTERVAL)
