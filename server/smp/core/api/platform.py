# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Platform endpoints: module manifests, per-module settings, API tokens, audit log."""

import logging
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select

from smp.core.api import ORMModel
from smp.core.backup_status import widget as backup_widget
from smp.core.context import Ctx, get_ctx, module_disabled, require
from smp.core.dashboard import audit_in_scope
from smp.core.db import utcnow
from smp.core.errors import AppError
from smp.core.features import check_toggle, note_switch
from smp.core.inputs import Name, UtcDatetime
from smp.core.models import ApiToken, AuditLog, ModuleSetting, Organization
from smp.core.module import Widget
from smp.core.orgs import feature_enabled, missing_requirements, module_on, required_by, set_feature
from smp.core.security import new_token
from smp.core.tokens import check_creator, revoke_children

router = APIRouter(tags=["platform"])
log = logging.getLogger(__name__)


# --------------------------------------------------------------------------- dashboard


@router.get("/dashboard", response_model=list[Widget])
async def dashboard(ctx: Ctx = Depends(get_ctx)):
    """Home-page cards from every module, filtered by the caller's permissions.
    A failing module only loses its own cards."""
    widgets: list[Widget] = []
    org = await ctx.get_org()
    # Decided up front: the rollback after a failing card expires `org`, which can't be lazy-loaded here.
    modules = [m for m in ctx.registry if module_on(ctx.registry, org, m.name)]
    for m in modules:
        try:
            widgets.extend(await m.dashboard(ctx))
        except Exception:
            log.exception("dashboard() of module %s failed", m.name)
            await ctx.db.rollback()
    if ctx.principal.can("*"):  # the install's backups: for its administrators only
        try:
            if backup := await backup_widget(ctx.db, ctx.org_id, utcnow()):
                widgets.append(backup)
        except Exception:
            log.exception("backup card failed")
            await ctx.db.rollback()
    return sorted(widgets, key=lambda w: w.order)


# --------------------------------------------------------------------------- modules


@router.get("/modules")
async def list_modules(ctx: Ctx = Depends(get_ctx)) -> list[dict[str, Any]]:
    """Manifests of the modules enabled for this unit. The UI builds its navigation from
    ui_routes, filtered by the permissions returned from /auth/me."""
    org = await ctx.get_org()
    return [m.manifest() for m in ctx.registry if module_on(ctx.registry, org, m.name)]


class FeatureOut(BaseModel):
    feature: str
    modules: list[str]
    enabled: bool
    available: bool
    reason: str | None = None  # why it can't be switched on (English; the UI translates by feature)
    requires_missing: list[str] = []  # the modules it needs that are off (part of `reason`)
    required_by: list[str] = []  # features that are on and need it: it can't be switched off while they are


class FeatureToggleIn(BaseModel):
    enabled: bool
    dry_run: bool = False  # run the checks and report `details`, change nothing


class FeatureToggleOut(FeatureOut):
    details: dict[str, Any] = {}  # what the modules' toggle_check hooks report (warning counts...)


async def _feature_out(ctx: Ctx, feature: str) -> FeatureOut:
    org = await ctx.get_org()
    mods = ctx.registry.feature_modules(feature)
    reason = None
    if missing := missing_requirements(ctx.registry, org, feature):
        reason = f"needs {', '.join(missing)}"
    for m in mods:
        reason = reason or await m.feature_available(ctx.db, org)
    return FeatureOut(
        feature=feature,
        modules=[m.name for m in mods],
        enabled=feature_enabled(ctx.registry, org, feature),
        available=reason is None,
        reason=reason,
        requires_missing=missing,
        required_by=await required_by(ctx.registry, ctx.db, org, feature),
    )


@router.get("/modules/features", response_model=list[FeatureOut])
async def list_features(ctx: Ctx = Depends(require("core.modules.manage"))):
    """The switchable features of this unit (only those with a module on this server)."""
    features = dict.fromkeys(m.feature for m in ctx.registry if m.feature)
    return [await _feature_out(ctx, f) for f in features]


# The path parameter is called `name`, like the module name of /modules/{name}/settings, which tests/test_unit_isolation.py
# treats as install-wide (the same in every unit): a feature is not a per-unit object either.
@router.put("/modules/features/{name}", response_model=FeatureToggleOut)
async def toggle_feature(name: str, body: FeatureToggleIn, ctx: Ctx = Depends(require("core.modules.manage"))):
    """Switch a feature on or off for the caller's own unit. Off: its modules look absent (routes 404
    `module.disabled`, no permissions, nav, policies or agent config); the data stays."""
    feature = name
    # The unit's row is locked until the commit and read again: switches running in parallel are made one after the
    # other, each checked (needs, needed by) against the other's result, instead of one undoing the other.
    org = (await ctx.db.execute(
        select(Organization).where(Organization.id == ctx.org_id).with_for_update().execution_options(populate_existing=True)
    )).scalar_one()
    details = await check_toggle(ctx.registry, ctx.db, org, feature, body.enabled)
    if not body.dry_run:
        set_feature(ctx.registry, org, feature, body.enabled)
        ctx.audit("core.modules.toggle", org, {"feature": feature, "enabled": body.enabled})
        ctx.emit("core.modules.changed", {"org_id": str(org.id), "feature": feature})
        # Before the commit, whose event publishing awaits: a watcher pass running meanwhile must not announce it again.
        # (A failed commit leaves the watcher believing in a switch that didn't happen: one spurious announcement.)
        note_switch(org.id, feature, body.enabled)
        await ctx.commit()
    return FeatureToggleOut(**(await _feature_out(ctx, feature)).model_dump(), details=details)


async def _settings_model(ctx: Ctx, name: str):
    mod = ctx.registry.get(name)
    if mod is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown module")
    if not module_on(ctx.registry, await ctx.get_org(), name):
        raise module_disabled(name)
    if mod.settings_model is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "module has no settings")
    return mod.settings_model


def settings_access(core_perm: str):
    """Dependency: core.settings.read/write, or the module's own settings_permission (it only ever
    reaches the caller's unit: settings are stored per ctx.org_id). Unknown module: 404 as before."""

    async def dep(name: str, ctx: Ctx = Depends(get_ctx)) -> Ctx:
        mod = ctx.registry.get(name)
        extra = mod.settings_permission if mod is not None else None
        if not ctx.principal.can(core_perm) and not (extra and ctx.principal.can(extra)):
            ctx.check(core_perm)  # raises the usual 403
        return ctx

    return dep


@router.get("/modules/{name}/settings")
async def get_module_settings(name: str, ctx: Ctx = Depends(settings_access("core.settings.read"))) -> dict[str, Any]:
    await _settings_model(ctx, name)
    data = (await ctx.settings(name)).model_dump(mode="json")
    if name == "core":  # the school's name lives in the unit itself (Organization.name); the stored copy may lag
        data["school_name"] = (await ctx.get_org()).name
    return data


@router.put("/modules/{name}/settings")
async def put_module_settings(
    name: str, body: dict[str, Any], ctx: Ctx = Depends(settings_access("core.settings.write"))
) -> dict[str, Any]:
    """Save a module's settings. The body may hold only some of them: the others keep their stored values."""
    model = await _settings_model(ctx, name)
    mod = ctx.registry.get(name)
    assert mod is not None  # _settings_model answered 404 for an unknown module
    row = await ctx.db.get(ModuleSetting, (ctx.org_id, name))
    stored = dict(row.data or {}) if row is not None else {}
    if name == "core":  # the school's name is the unit's own (below): the stored copy may lag
        stored.pop("school_name", None)
    body = {**stored, **body}
    await mod.validate_settings(ctx.db, ctx.org_id, body)
    try:
        data = model.model_validate(body).model_dump(mode="json")
    except ValidationError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, e.errors(include_url=False)) from e
    if row is None:
        row = ModuleSetting(org_id=ctx.org_id, module=name)
        ctx.db.add(row)
    if name == "core":  # saving the school name renames this unit (and only this one); left out = unchanged
        org = await ctx.get_org()
        new_name = str(body["school_name"]).strip() if "school_name" in body else org.name
        data["school_name"] = new_name
        if new_name != org.name:
            ctx.audit("core.unit.rename", target_type="organization", target_id=org.id, details={"old": org.name, "new": new_name})
            org.name = new_name
    old = dict(row.data or {})
    row.data = data
    row.updated_by = ctx.principal.id
    ctx.audit("core.settings.update", target_type="module", target_id=name, details={"old": old, "new": data})
    ctx.emit("core.settings.changed", {"module": name})
    await ctx.commit()
    return data


# --------------------------------------------------------------------------- API tokens


class TokenIn(BaseModel):
    name: Name
    permissions: list[str] = Field(max_length=1000)
    expires_at: UtcDatetime | None = None


class TokenOut(ORMModel):
    id: uuid.UUID
    name: str
    prefix: str
    permissions: list[str]
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None
    created_by: uuid.UUID | None  # the user, or the token, that created it (None: made with the `smp` command)


class TokenCreated(TokenOut):
    token: str  # shown exactly once


@router.get("/tokens", response_model=list[TokenOut])
async def list_tokens(ctx: Ctx = Depends(require("core.tokens.manage"))):
    return list((await ctx.db.execute(ctx.select(ApiToken).order_by(ApiToken.created_at.desc()))).scalars())


@router.post("/tokens", response_model=TokenCreated, status_code=201)
async def create_token(body: TokenIn, ctx: Ctx = Depends(require("core.tokens.manage"))):
    unknown = set(body.permissions) - set(ctx.registry.permissions)
    if unknown:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"unknown permissions: {sorted(unknown)}")
    # A token can never hold more than its creator.
    for p in body.permissions:
        ctx.check(p)
    if ctx.principal.kind == "user":
        # ... nor than the creator has when it is stored: a demotion or reset may have come in meanwhile. (A token
        # made by a token needs no such check: it stops working with the token that made it.)
        await check_creator(ctx, body.permissions)
    plain, digest = new_token("smpt")
    t = ApiToken(
        org_id=ctx.org_id,
        name=body.name,
        prefix=plain[:12],
        token_hash=digest,
        permissions=sorted(set(body.permissions)),
        created_by=ctx.principal.id,
        expires_at=body.expires_at,
    )
    ctx.db.add(t)
    await ctx.db.flush()
    ctx.audit("core.token.create", t, {"name": t.name, "permissions": t.permissions})
    await ctx.commit()
    return TokenCreated(**TokenOut.model_validate(t).model_dump(), token=plain)


@router.delete("/tokens/{token_id}", status_code=204)
async def revoke_token(token_id: uuid.UUID, ctx: Ctx = Depends(require("core.tokens.manage"))):
    t = await ctx.get(ApiToken, token_id)
    # Below an admin, only tokens that hold nothing the caller lacks (a unit manager
    # must not be able to disable an admin's token).
    p = ctx.principal
    assert p is not None
    if "*" not in p.global_perms and not set(t.permissions) <= set(p.all_permissions(ctx.registry)):
        raise AppError(
            status.HTTP_403_FORBIDDEN, "tokens.exceeds_permissions", "the token holds permissions you don't have"
        )
    # The tokens it created go with it (and theirs): they hold nothing it did not.
    children = await revoke_children(ctx, t)
    if t.revoked_at is None or children:
        t.revoked_at = t.revoked_at or utcnow()
        details: dict[str, Any] = {"name": t.name}
        if children:
            details["child_tokens"] = [{"id": str(c.id), "name": c.name} for c in children]
        ctx.audit("core.token.revoke", t, details)
        await ctx.commit()


# --------------------------------------------------------------------------- audit log


class AuditOut(ORMModel):
    id: int
    at: datetime
    actor_type: str
    actor_id: str | None
    actor_name: str
    action: str
    target_type: str | None
    target_id: str | None
    details: dict[str, Any]
    building_ids: list[uuid.UUID] | None
    ip: str | None


@router.get("/audit", response_model=list[AuditOut])
async def list_audit(
    ctx: Ctx = Depends(require("core.audit.read", any_room=True)),
    action: str | None = Query(None, description="exact action, or prefix ending in '.' e.g. 'core.user.'"),
    actor_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    building_id: uuid.UUID | None = Query(None, description="only entries about this building"),
    since: UtcDatetime | None = None,
    until: UtcDatetime | None = None,
    before_id: int | None = Query(None, ge=1, le=2**63 - 1, description="keyset pagination: pass the last id you received"),
    limit: int = Query(100, ge=1, le=1000),
):
    stmt = ctx.select(AuditLog)
    assert ctx.principal is not None
    if (in_scope := audit_in_scope(ctx.principal)) is not None:
        stmt = stmt.where(in_scope)  # building managers: entries about their buildings only
    if building_id:  # on top of the scope above, so it can only narrow
        stmt = stmt.where(AuditLog.building_ids.contains([building_id]))
    if action:
        stmt = stmt.where(AuditLog.action.startswith(action, autoescape=True) if action.endswith(".") else AuditLog.action == action)
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id == actor_id)
    if target_type:
        stmt = stmt.where(AuditLog.target_type == target_type)
    if target_id:
        stmt = stmt.where(AuditLog.target_id == target_id)
    if since:
        stmt = stmt.where(AuditLog.at >= since)
    if until:
        stmt = stmt.where(AuditLog.at < until)
    if before_id:
        stmt = stmt.where(AuditLog.id < before_id)
    return list((await ctx.db.execute(stmt.order_by(AuditLog.id.desc()).limit(limit))).scalars())
