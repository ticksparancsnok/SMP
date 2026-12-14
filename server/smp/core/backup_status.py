# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""What the scheduled backups (tools/backup.sh) did last, for the admins' home page.

The server can't see backups/ (not mounted), so tools/backup.sh tells it: `smp backup report` runs in a
one-off server container at the end of every run and stores the outcome here, in the ModuleSetting row
BACKUP_KEY of every unit (the backups are the install's, so each unit's admins see the same outcome; why a run failed
only the install's own unit's, see cli.py _backup_report)."""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.models import AuditLog, ModuleSetting
from smp.core.module import Widget

BACKUP_KEY = "backup_status"  # ModuleSetting key (not a module: no generic settings endpoint)
PERIODS = {"hourly": timedelta(hours=1), "daily": timedelta(days=1), "weekly": timedelta(days=7)}
EVERY = {"hourly": "hour", "daily": "day", "weekly": "week"}  # "expected every day"
STALE_AFTER = 2  # a warning once the last good backup is older than this many intervals
MESSAGE_MAX = 300


async def record(
    db: AsyncSession, org_id, now: datetime, *, interval: str | None, result: str | None = None,
    remote: str | None = None, message: str = "", ok_at: datetime | None = None,
) -> None:
    """Store one report. `result` None: only the configured interval (install / --install-timer). `ok_at`: the
    last successful run, when it isn't this one (a run told again after a restore)."""
    row = await db.get(ModuleSetting, (org_id, BACKUP_KEY))
    if row is None:
        row = ModuleSetting(org_id=org_id, module=BACKUP_KEY)
        db.add(row)
    d: dict[str, Any] = dict(row.data or {})
    if interval and (d.get("interval") != interval or "configured_at" not in d):
        d["interval"], d["configured_at"] = interval, now.isoformat()
    if result:
        d["last_run"] = {"at": now.isoformat(), "result": result, "message": message[:MESSAGE_MAX]}
        if result == "ok":
            d["last_ok_at"] = now.isoformat()
        elif ok_at is not None:
            d["last_ok_at"] = ok_at.isoformat()
        if remote:
            d["remote"] = remote
    row.data = d  # (a new dict: the JSON column notices it)
    # The report in the unit's audit log (not the message: it can name the remote and other units' controllers)
    details = {k: v for k, v in (("interval", interval), ("result", result), ("remote", remote)) if v}
    db.add(AuditLog(org_id=org_id, actor_type="system", actor_name="cli", action="core.backup.report", details=details))


def _ago(delta: timedelta) -> tuple[int, int, str]:
    hours = int(delta.total_seconds() // 3600)
    days = hours // 24
    return hours, days, (f"{days} days" if hours >= 48 else f"{hours} h" if hours else "less than 1 h")


def card(d: dict[str, Any], now: datetime) -> Widget | None:
    """The home-page card for stored status `d` ({} = nothing reported ever); None while a freshly set up schedule
    is still waiting for its first run, and while nothing was ever reported (an upgraded install whose backup.sh hasn't
    run yet: the next run tells). The state is in data["state"]: ok, remote_failed, failed, stale, never, off."""
    if not d:
        return None
    interval = d.get("interval") or ""
    period = PERIODS.get(interval)
    ok_at = datetime.fromisoformat(d["last_ok_at"]) if d.get("last_ok_at") else None
    conf_at = datetime.fromisoformat(d["configured_at"]) if d.get("configured_at") else None
    run = d.get("last_run") or {}
    ago = _ago(now - ok_at) if ok_at else None
    state = "ok"
    if interval == "off":  # switched off: nothing runs, so no earlier result (and no growing age) is news any more
        state = "off"
    elif run.get("result") == "failed":
        state = "failed"
    elif ok_at is None:
        if conf_at is not None and period is not None and now - conf_at <= STALE_AFTER * period:
            return None
        else:
            state = "never"
    elif period is not None and now - ok_at > STALE_AFTER * period:
        state = "stale"
    elif d.get("remote") == "failed":
        state = "remote_failed"

    data: dict[str, int | float | str] = {"state": state}
    if ago:
        data["hours"], data["days"] = ago[0], ago[1]
    for k in ("interval", "remote"):
        if d.get(k):
            data[k] = d[k]
    if state == "failed":
        data["message"] = run.get("message") or ""
    last = f"last backup {ago[2]} ago" if ago else ""
    hint = {
        "ok": last + (", copied off the server" if d.get("remote") == "ok" else ""),
        "remote_failed": f"{last}; the copy off the server failed",
        "failed": f"the last run failed: {run.get('message') or 'see the journal'}" + (f" ({last})" if last else ""),
        "stale": f"{last} (expected every {EVERY.get(interval, interval)}): check the schedule",
        "never": "no backup recorded: see docs/operations.md",
        "off": "scheduled backups are off: see docs/operations.md" + (f" ({last})" if last else ""),
    }[state]
    good = state in ("ok", "off")
    return Widget(id="core.backup", title="Backups", value="OK" if state == "ok" else "–" if state == "off" else "!",
                  hint=hint, data=data, icon="💾" if good else "⚠️", order=80)


async def widget(db: AsyncSession, org_id, now: datetime) -> Widget | None:
    row = await db.get(ModuleSetting, (org_id, BACKUP_KEY))
    return card(dict(row.data) if row else {}, now)
