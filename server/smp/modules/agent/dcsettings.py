# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Tells a unit's domain controller what the agent settings mean for its Group Policy baseline.

The DC (samba-dc/gpo.py) reads <unit jobs folder>/settings/gpo.json, e.g. {"repair_agent": false}: the "Repair the
agent at boot" setting. The DC makes the settings/ folder at each start (owned by the server's user, like requests/),
so a unit without a DC (or with an old DC image) is skipped. The file is rewritten when the setting changes and
every minute while it differs from the setting (a DC that came later, a volume that was reset); a missing file means
"on" to the DC, which is also the default.
"""

import asyncio
import json
import logging
import os
import uuid
from pathlib import Path

from smp.core import db
from smp.core.models import ModuleSetting, Organization
from smp.core.orgs import iter_orgs, unit_of
from smp.modules.agent import AgentSettings

log = logging.getLogger(__name__)

FILE = "gpo.json"
EVERY_S = 60.0


def _write(folder: Path, repair: bool) -> bool:
    """Write the file unless it already says so. False: no settings/ folder (no DC for this unit)."""
    d = folder / "settings"
    if not d.is_dir():
        return False
    body = json.dumps({"repair_agent": repair}).encode()
    target = d / FILE
    try:
        if target.read_bytes() == body:
            return True
    except OSError:
        pass
    tmp = d / f".{FILE}.tmp"
    tmp.write_bytes(body)
    os.replace(tmp, target)  # the DC never sees half a file
    return True


async def sync_org(org: Organization) -> None:
    """Write one unit's file. Never raises: a failure is logged and the next pass retries."""
    try:
        async with db.sessionmaker()() as s:
            row = await s.get(ModuleSetting, (org.id, "agent"))
        repair = AgentSettings.model_validate(row.data if row else {}).repair_agent_at_boot
        await asyncio.to_thread(_write, unit_of(org).jobs_dir, repair)
    except Exception as e:  # noqa: BLE001 - the DC keeps what it has (or the default: on)
        log.warning("agent: cannot write the DC's settings file of %s: %s", org.slug, e)


async def sync_all() -> None:
    async with db.sessionmaker()() as s:
        orgs = await iter_orgs(s)
    for org in orgs:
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
