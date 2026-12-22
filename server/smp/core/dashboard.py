# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Home-page cards contributed by the core."""

from datetime import datetime, timedelta
from urllib.parse import quote

from fastapi.concurrency import run_in_threadpool
from sqlalchemy import ColumnElement, exists, func, or_, select

from smp.core import backup_status, dc_status
from smp.core.context import Ctx, Principal
from smp.core.db import utcnow
from smp.core.models import (
    AuditLog,
    Building,
    Device,
    DeviceStatus,
    Group,
    Policy,
    PolicyAssignment,
    Role,
    RoleAssignment,
    Room,
    User,
)
from smp.core.module import Widget, WidgetItem
from smp.core.orgs import feature_enabled, require_school
from smp.core.policy import assignment_scope

# A device is online while its agent reports; agents check in at least every ~25 s
# (long poll), so 90 s without a heartbeat means it's off or off the network.
# The web UI uses the same window (WEBUI/src/format.ts, isOnline).
ONLINE_WINDOW = timedelta(seconds=90)
# "Needs attention": an ACTIVE PC unheard of this long is reported (not just off for the night or a weekend).
OFFLINE_AFTER = timedelta(days=7)
ATTENTION_DEVICES = 10  # device items shown; the rest are one "more" item
BACKUP_PROBLEMS = {"failed", "stale", "never", "remote_failed"}
ROLE_LABELS = {
    "admin": ("admin", "admins"),
    "unit_manager": ("school manager", "school managers"),
    "manager": ("manager", "managers"),
    "teacher": ("teacher", "teachers"),
    "student": ("student", "students"),
    "guest": ("guest", "guests"),
}


def audit_in_scope(principal: Principal) -> ColumnElement[bool] | None:
    """Which audit entries the principal may read: None = all (org-wide grant);
    otherwise a condition on AuditLog.building_ids (entries about their buildings;
    org-level entries have NULL there and never match)."""
    buildings = principal.buildings_with("core.audit.read")
    if buildings is None:
        return None
    return AuditLog.building_ids.overlap(list(buildings))


async def _attention(ctx: Ctx, p: Principal, now: datetime) -> Widget | None:
    """The "Needs attention" card. Items carry a code in `value` (the UI words it); see the table in
    docs/plans/sprint-2026-12-22/issue-121-A.md (A4)."""
    backup: list[WidgetItem] = []
    if p.can("*") and (card := await backup_status.widget(ctx.db, ctx.org_id, now)):
        if (state := card.data.get("state")) in BACKUP_PROBLEMS:
            backup.append(WidgetItem(label="", value=f"backup_{state}"))
    devices: list[WidgetItem] = []
    if p.can_anywhere("core.devices.write"):
        stmt = select(Device).where(
            Device.org_id == ctx.org_id,
            Device.status == DeviceStatus.ACTIVE,
            or_(Device.last_seen_at < now - OFFLINE_AFTER, Device.update_failed["gave_up"].as_boolean().is_(True)),
        )
        if (rooms := p.rooms_with("core.devices.write")) is not None:
            stmt = stmt.where(Device.room_id.in_(rooms))

        def stopped(d: Device) -> bool:
            return (d.update_failed or {}).get("gave_up") is True

        # A PC both stopped and offline is listed once, as stopped. Oldest first.
        for d in sorted((await ctx.db.scalars(stmt)).all(), key=lambda d: (not stopped(d), d.last_seen_at or now)):
            devices.append(
                WidgetItem(
                    label=d.display_name or d.hostname,
                    value="update_stopped" if stopped(d) else "offline",
                    link=f"/devices?q={quote(d.hostname, safe='')}",
                    at=d.last_seen_at,
                )
            )
    if not backup and not devices:
        return None
    items = backup + devices[:ATTENTION_DEVICES]
    if len(devices) > ATTENTION_DEVICES:
        items.append(WidgetItem(label=str(len(devices) - ATTENTION_DEVICES), value="more", link="/devices"))
    return Widget(id="core.attention", kind="list", title="Needs attention", icon="⚠️", order=1,
                  value=len(backup) + len(devices), items=items)


async def _setup(ctx: Ctx) -> Widget | None:
    """The getting-started checklist for admins, until every step is done."""

    async def exists_(stmt) -> bool:
        return bool(await ctx.db.scalar(select(exists(stmt))))

    o = ctx.org_id
    done = {
        "buildings": await exists_(select(Building.id).where(Building.org_id == o)),
        "rooms": await exists_(select(Room.id).where(Room.org_id == o)),
        "users": await exists_(select(RoleAssignment.id).where(RoleAssignment.org_id == o, RoleAssignment.role == Role.STUDENT)),
        "device": await exists_(select(Device.id).where(Device.org_id == o, Device.status == DeviceStatus.ACTIVE)),
        "policy": await exists_(select(Policy.id).where(Policy.org_id == o)),
    }
    if all(done.values()):
        return None
    links = {"buildings": "/buildings", "rooms": "/rooms", "users": "/users", "device": "/devices",
             "policy": "/policies?tab=policies"}
    return Widget(
        id="core.setup", kind="list", title="Getting started", icon="🚀", order=0,
        items=[WidgetItem(label=k, value="done" if v else "", link=links[k]) for k, v in done.items()],
    )


async def core_widgets(ctx: Ctx) -> list[Widget]:
    p = ctx.principal
    assert p is not None
    now = utcnow()
    out: list[Widget] = []

    async def count(stmt) -> int:
        return (await ctx.db.scalar(stmt)) or 0

    if p.can_anywhere("core.buildings.read"):
        stmt = select(func.count()).select_from(Building).where(Building.org_id == ctx.org_id)
        allowed = p.buildings_with("core.buildings.read")  # as GET /buildings lists them
        if allowed is not None:
            stmt = stmt.where(Building.id.in_(allowed))
        # Fail closed: a grant that reaches no building shows no card rather than "0".
        if allowed is None or allowed:
            out.append(
                Widget(id="core.buildings", title="Buildings", value=await count(stmt), icon="🏫", link="/buildings", order=5)
            )

    if p.can_anywhere("core.rooms.read"):
        stmt = select(func.count()).select_from(Room).where(Room.org_id == ctx.org_id)
        if (allowed := p.rooms_with("core.rooms.read")) is not None:
            stmt = stmt.where(Room.id.in_(allowed))
        out.append(Widget(id="core.rooms", title="Rooms", value=await count(stmt), icon="🏢", link="/rooms", order=10))

    if p.can_anywhere("core.devices.read"):
        base = select(func.count()).select_from(Device).where(Device.org_id == ctx.org_id)
        if (allowed := p.rooms_with("core.devices.read")) is not None:
            base = base.where(Device.room_id.in_(allowed))
        total = await count(base)
        online = await count(base.where(Device.last_seen_at >= now - ONLINE_WINDOW))
        hint = f"{online} online"
        data: dict[str, int] = {"online": online}
        if p.can("core.devices.read"):
            unassigned = await count(base.where(Device.room_id.is_(None)))
            data["unassigned"] = unassigned
            if unassigned:
                hint += f" · {unassigned} without a room"
        out.append(
            Widget(id="core.devices", title="Devices", value=total, hint=hint, data=data, icon="💻", link="/devices", order=20)
        )

    if p.can_anywhere("core.users.read"):
        users_q = select(func.count()).select_from(User).where(User.org_id == ctx.org_id)
        roles_q = select(RoleAssignment.role, func.count(func.distinct(RoleAssignment.user_id))).where(
            RoleAssignment.org_id == ctx.org_id
        )
        if (mine := p.buildings_with("core.users.read")) is not None:
            # A building manager counts the users of their buildings: those with a role
            # scoped to the building or to one of its rooms.
            b = list(mine)
            in_building = or_(
                RoleAssignment.building_id.in_(b),
                RoleAssignment.room_id.in_(select(Room.id).where(Room.building_id.in_(b))),
            )
            users_q = users_q.where(exists().where(RoleAssignment.user_id == User.id, in_building))
            roles_q = roles_q.where(in_building)
        total = await count(users_q)
        rows = await ctx.db.execute(roles_q.group_by(RoleAssignment.role))
        by_role = dict(rows.all())
        hint = " · ".join(
            f"{by_role[r]} {one if by_role[r] == 1 else many}" for r, (one, many) in ROLE_LABELS.items() if by_role.get(r)
        )
        data = {r: by_role.get(r, 0) for r in ROLE_LABELS}
        out.append(
            Widget(id="core.users", title="Users", value=total, hint=hint, data=data, icon="🎓", link="/users", order=30)
        )

    if p.can("core.groups.read"):
        n = await count(select(func.count()).select_from(Group).where(Group.org_id == ctx.org_id))
        out.append(Widget(id="core.groups", title="Groups", value=n, icon="👥", link="/groups", order=40))

    if p.can_anywhere("core.policies.read"):
        temp_q = (
            select(func.count())
            .select_from(PolicyAssignment)
            .where(
                PolicyAssignment.org_id == ctx.org_id,
                PolicyAssignment.enabled.is_(True),
                PolicyAssignment.ends_at > now,
                (PolicyAssignment.starts_at.is_(None)) | (PolicyAssignment.starts_at <= now),
            )
        )
        if (listable := assignment_scope(p)) is not None:  # only what GET /policy-assignments would list
            temp_q = temp_q.where(listable)
        n = await count(temp_q)
        out.append(
            Widget(id="core.temporary_policies", title="Temporary policies", value=n, hint="e.g. exam mode",
                   icon="📋", link="/policies?tab=assignments", order=50)
        )

    if p.can("core.modules.manage"):
        features = dict.fromkeys(m.feature for m in ctx.registry if m.feature)  # as GET /modules/features
        if features:
            org = await ctx.get_org()
            on = sum(feature_enabled(ctx.registry, org, f) for f in features)
            out.append(
                Widget(id="core.modules", title="Modules", value=on, hint=f"of {len(features)} features on",
                       data={"on": on, "total": len(features)}, icon="🧩", link="/modules", order=70)
            )

    if p.can_anywhere("core.audit.read"):
        in_scope = audit_in_scope(p)
        if in_scope is None:  # org-level entries (failed logins) are for org-wide readers only
            failed = await count(
                select(func.count())
                .select_from(AuditLog)
                .where(
                    AuditLog.org_id == ctx.org_id,
                    AuditLog.action == "core.auth.login_failed",
                    AuditLog.at >= now - timedelta(hours=24),
                )
            )
            out.append(
                Widget(id="core.failed_logins", title="Failed logins", value=failed, hint="last 24 hours",
                       icon="🔒", link="/audit?action=core.auth.login_failed", order=60)
            )
        recent_q = select(AuditLog).where(AuditLog.org_id == ctx.org_id)
        if in_scope is not None:
            recent_q = recent_q.where(in_scope)
        recent = await ctx.db.execute(recent_q.order_by(AuditLog.id.desc()).limit(8))
        out.append(
            Widget(
                id="core.recent_activity",
                kind="list",
                title="Recent activity",
                icon="📜",
                link="/audit",
                order=200,
                items=[
                    WidgetItem(label=e.action, value=e.actor_name or e.actor_type, at=e.at,
                               link=f"/audit?action={e.action}")
                    for e in recent.scalars()
                ],
            )
        )

    if card := await _attention(ctx, p, now):
        out.append(card)
    if p.can("*") and (card := await _setup(ctx)):
        out.append(card)

    if p.can("core.settings.read"):  # the Samba DC's replication health (not for an external DC)
        school = await require_school(ctx.db)
        if card := dc_status.widget(await run_in_threadpool(dc_status.status_of, school, now)):
            out.append(card)
    return out
