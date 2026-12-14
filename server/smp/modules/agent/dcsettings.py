# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Tells a unit's domain controller what the agent settings mean for its Group Policy baseline.

The DC (samba-dc/gpo.py) reads <unit jobs folder>/settings/gpo.json, e.g. {"repair_agent": false}: the "Repair the
agent at boot" setting. The DC makes the settings/ folder at each start (owned by the server's user, like requests/),
so a unit without a DC (or with an old DC image) is skipped. The file is rewritten when the setting changes and
every minute while it differs from the setting (a DC that came later, a volume that was reset); a missing file means
"on" to the DC, which is also the default.

The DC answers in settings/gpo-applied.json ({"repair_agent": bool}, written by gpo.py after a complete settle):
read_applied() gives what it applied, None while there is no (valid) file: an old DC image never writes it, a new one
not before its first settle. The file is the DC's (root); _write never touches it.

Next to it, settings/purged-sids.json ({"sids": [...]}) lists the SIDs of the user accounts the directory sync deleted
for good (purged) in the last PURGED_DAYS days, the newest PURGED_MAX: the `directory.user.purge` audit entries keep
them. The DC hands them to the PCs' profile cleanup script, which removes the local profiles still left of those
users (a PC that was off while the account was only disabled). A separate file, so that an older DC, which reads at
most 4 KiB of gpo.json, is not affected by a long list. Entries go when the audit log retention removes their entry.
"""

import asyncio
import json
import logging
import os
import re
import uuid
from datetime import timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db
from smp.core.models import AuditLog, ModuleSetting, Organization
from smp.core.orgs import the_org, unit_of
from smp.modules.agent import AgentSettings

log = logging.getLogger(__name__)

FILE = "gpo.json"
PURGED_FILE = "purged-sids.json"
APPLIED_FILE = "gpo-applied.json"
PURGED_DAYS = 180
PURGED_MAX = 2000  # samba-dc/gpo.py: PURGED_SIDS_MAX (a longer list is ignored there)
PURGE_ACTION = "directory.user.purge"
EVERY_S = 60.0

# What gpo.py accepts: a domain account's SID (it also checks the domain and drops built-in accounts).
_SID_RE = re.compile(r"S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}")


def _put(d: Path, name: str, body: bytes) -> None:
    target = d / name
    try:
        if target.read_bytes() == body:
            return
    except OSError:
        pass
    tmp = d / f".{name}.tmp"
    tmp.write_bytes(body)
    os.replace(tmp, target)  # the DC never sees half a file


def _write(folder: Path, repair: bool, purged: list[str]) -> bool:
    """Write the files unless they already say so. False: no settings/ folder (no DC for this unit)."""
    d = folder / "settings"
    if not d.is_dir():
        return False
    _put(d, FILE, json.dumps({"repair_agent": repair}).encode())
    _put(d, PURGED_FILE, json.dumps({"sids": purged}).encode())
    return True


def read_applied(folder: Path) -> bool | None:
    """What the unit's DC says it applied of "Repair the agent at boot"; None: it has not said (or it is unreadable)."""
    try:
        with open(folder / "settings" / APPLIED_FILE, "rb") as f:
            value = json.loads(f.read(4096)).get("repair_agent")
    except (OSError, ValueError, AttributeError):
        return None
    return value if isinstance(value, bool) else None


async def purged_sids(s: AsyncSession, org_id: uuid.UUID) -> list[str]:
    """The SIDs of the users purged in the last PURGED_DAYS days (the newest PURGED_MAX purges), sorted, each once."""
    since = db.utcnow() - timedelta(days=PURGED_DAYS)
    rows = await s.scalars(
        select(AuditLog.details)
        .where(AuditLog.org_id == org_id, AuditLog.action == PURGE_ACTION, AuditLog.at >= since)
        .order_by(AuditLog.at.desc(), AuditLog.id.desc())
        .limit(PURGED_MAX)
    )
    out: set[str] = set()
    for details in rows:
        sid = details.get("sid") if isinstance(details, dict) else None
        if isinstance(sid, str) and _SID_RE.fullmatch(sid):
            out.add(sid)
    return sorted(out)


async def sync_org(org: Organization) -> None:
    """Write the school's files. Never raises: a failure is logged and the next pass retries."""
    try:
        async with db.sessionmaker()() as s:
            row = await s.get(ModuleSetting, (org.id, "agent"))
            purged = await purged_sids(s, org.id)
        repair = AgentSettings.model_validate(row.data if row else {}).repair_agent_at_boot
        await asyncio.to_thread(_write, unit_of(org).jobs_dir, repair, purged)
    except Exception as e:  # noqa: BLE001 - the DC keeps what it has (or the default: on)
        log.warning("agent: cannot write the DC's settings file of %s: %s", org.slug, e)


async def sync_all() -> None:
    async with db.sessionmaker()() as s:
        org = await the_org(s)
    if org is not None:
        await sync_org(org)


async def sync_one(org_id: uuid.UUID) -> None:
    async with db.sessionmaker()() as s:
        org = await s.get(Organization, org_id)
    if org is not None:
        await sync_org(org)


async def loop() -> None:
    while True:
        try:
            await sync_all()
        except Exception:
            log.exception("agent: the DC settings pass failed")
        await asyncio.sleep(EVERY_S)
