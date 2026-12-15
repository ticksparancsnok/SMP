# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Directory endpoints (mounted at /api/v1/directory), for whoever holds directory.manage:

    GET  /status   is the domain configured and up, what the last sync did, what is not managed by SMP
    POST /sync     run the sync now and answer with what it did

Error codes (the UI translates them): directory.not_configured (409), directory.dc_not_ready (503),
directory.sync_disabled (409), directory.external (409: a write was asked of an external domain controller, which SMP only
reads), directory.unavailable / directory.bind_failed (503: the DC can't be
reached, or refused the sync account). What went wrong with single objects during a run is free English
text in `errors`.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select

from smp.core.config import get_settings
from smp.core.context import Ctx, require
from smp.core.errors import AppError
from smp.core.orgs import the_school
from smp.modules.directory import MANAGE
from smp.modules.directory.ldapconn import DirectoryError, readiness
from smp.modules.directory.models import (
    KIND_COMPUTER,
    KIND_GROUP,
    KIND_OU,
    KIND_ROLEGROUP,
    KIND_USER,
    STATE_ACTIVE,
    STATE_DELETED,
    DirectoryObject,
)
from smp.modules.directory.service import RunInfo, load_settings, service

log = logging.getLogger(__name__)
router = APIRouter()


class RunOut(BaseModel):
    at: datetime
    reason: str  # manual | event | timer | cli | ensure_user | ...
    ok: bool  # false: some objects could not be synced (see errors) or the run could not run (see error)
    duration_s: float
    writes: dict[str, int]  # operations done in the directory: add, modify, move, delete, members
    errors: list[str]  # English text, one per object that failed
    warnings: list[str]
    error: str | None = None
    error_code: str | None = None
    counts: dict[str, int]  # what the mapping holds afterwards: users, pending_purge, computers, computers_pending_purge, groups, ous


class UnmanagedOut(BaseModel):
    dn: str
    kind: str  # ou | user | group | other


class NotManagedUserOut(BaseModel):
    sam: str
    dn: str
    display_name: str


class MappedOut(BaseModel):
    users: int = 0
    pending_purge: int = 0  # deleted in SMP, disabled, waiting for the retention period
    groups: int = 0
    ous: int = 0
    computers: int = 0  # computer accounts of SMP's devices
    computers_pending_purge: int = 0  # of devices deleted in SMP: disabled, waiting for the retention period


class EnvGroupsOut(BaseModel):
    """The groups of .env (SMP_EXT_DC_*_GROUP) that stand in while the directory settings' fields are empty."""

    student: str = ""
    staff: str = ""


class StatusOut(BaseModel):
    # "external": the domain controller is an external AD that SMP only reads (SMP_DC_MODE=external); "samba": SMP's own.
    mode: Literal["samba", "external"] = "samba"
    external: dict[str, Any] | None = None  # external mode: what the last read-only sync returned (counts)
    env_groups: EnvGroupsOut = EnvGroupsOut()  # external mode: empty strings otherwise
    # not_configured: no domain on this install (SMP_AD_DOMAIN); dc_not_ready: the DC has not published its files
    # (it is starting, or the dcshare volume is missing); disabled: switched off in the settings; idle: configured,
    # no run since the server started; ok / error: the last run's result.
    state: Literal["not_configured", "dc_not_ready", "disabled", "idle", "ok", "error"]
    detail: str = ""  # English: why not_configured / dc_not_ready
    domain: str | None = None
    sync_enabled: bool
    reconcile_interval_minutes: int
    deleted_retention_days: int
    running: bool
    last_run: RunOut | None = None
    last_success_at: datetime | None = None
    next_run_at: datetime | None = None
    mapped: MappedOut
    unmanaged: list[UnmanagedOut]  # objects in OU=SMP that SMP did not make (listed, never touched), as of the last full run
    kept_ous: list[str]  # OUs SMP no longer has but that still hold something (kept)
    not_managed_users: list[NotManagedUserOut]  # user accounts outside OU=SMP (read-only)


def _run_out(r: RunInfo) -> RunOut:
    return RunOut(at=r.at, reason=r.reason, ok=r.ok, duration_s=r.duration_s, writes=r.writes, errors=r.errors,
                  warnings=r.warnings, error=r.error, error_code=r.error_code, counts=r.counts)


@router.get("/status", response_model=StatusOut)
async def directory_status(ctx: Ctx = Depends(require(MANAGE))) -> StatusOut:
    settings = await load_settings(ctx.db, ctx.org_id)
    ready = readiness(await the_school(ctx.db))  # the school's domain and DC
    st = service.state(ctx.org_id)
    counts = MappedOut()
    for kind, state, n in (await ctx.db.execute(
        select(DirectoryObject.kind, DirectoryObject.state, func.count()).where(DirectoryObject.org_id == ctx.org_id)
        .group_by(DirectoryObject.kind, DirectoryObject.state)
    )):
        if kind == KIND_USER and state == STATE_ACTIVE:
            counts.users = n
        elif kind == KIND_USER and state == STATE_DELETED:
            counts.pending_purge = n
        elif kind == KIND_COMPUTER and state == STATE_ACTIVE:
            counts.computers = n
        elif kind == KIND_COMPUTER and state == STATE_DELETED:
            counts.computers_pending_purge = n
        elif kind in (KIND_GROUP, KIND_ROLEGROUP):
            counts.groups += n
        elif kind == KIND_OU:
            counts.ous = n
    if ready.state != "ok":
        state = ready.state
    elif not settings.sync_enabled:
        state = "disabled"
    elif st.last_run is None:
        state = "idle"
    else:
        state = "ok" if st.last_run.ok else "error"
    env = get_settings()
    return StatusOut(
        mode="external" if env.external_dc else "samba", external=st.external,
        env_groups=EnvGroupsOut(student=env.ext_dc_student_group, staff=env.ext_dc_staff_group) if env.external_dc else EnvGroupsOut(),
        state=state, detail=ready.detail if ready.state != "ok" else "", domain=ready.info.domain if ready.info else None,
        sync_enabled=settings.sync_enabled, reconcile_interval_minutes=settings.reconcile_interval_minutes,
        deleted_retention_days=settings.deleted_retention_days, running=st.running,
        last_run=_run_out(st.last_run) if st.last_run else None, last_success_at=st.last_success_at,
        next_run_at=st.next_due_at if ready.state == "ok" and settings.sync_enabled else None, mapped=counts,
        unmanaged=[UnmanagedOut(**u) for u in st.unmanaged], kept_ous=st.kept,
        not_managed_users=[NotManagedUserOut(**u) for u in st.not_managed_users],
    )


@router.post("/sync", response_model=RunOut)
async def directory_sync(ctx: Ctx = Depends(require(MANAGE))) -> RunOut:
    """Sync now (waits for a run that is going on, then runs once more). With an external domain controller: the read-only
    sync of its users (nothing is written there)."""
    try:
        result = await service.run(ctx.org_id, reason="manual", registry=ctx.registry, bus=ctx.bus)
    except DirectoryError as e:
        # The code says what happened (the UI translates it); the message can carry the LDAP server's own text and
        # DNs: in the server log, not in the answer.
        log.warning("directory: manual sync of school %s failed: %s", ctx.org_id, e.message)
        raise AppError(e.status, e.code, "the domain sync failed: see the server log") from e
    return _run_out(result)
