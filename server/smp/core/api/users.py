# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import asyncio
import unicodedata
import uuid
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import date, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator
from sqlalchemy import ColumnElement, and_, delete, false, func, or_, select

from smp.core import group_names
from smp.core import roles as role_table
from smp.core.api import ORMModel, Page
from smp.core.config import get_settings
from smp.core.context import Ctx, Principal, get_ctx, require
from smp.core.errors import AppError
from smp.core.identity import LDAP_SOURCE, password_directory
from smp.core.inputs import LIKE_ESCAPE, MAX_OFFSET, DisplayName, contains_pattern, name_key, not_null, zone_or_utc
from smp.core.models import (
    AuthSession,
    AuthSource,
    Building,
    Group,
    GroupBuilding,
    GroupMember,
    GroupTeacher,
    Organization,
    Role,
    RoleAssignment,
    Room,
    TargetType,
    User,
)
from smp.core.otp import clear_otp, issue_otps, otp_state, readable_otp
from smp.core.passwords import password_problem
from smp.core.policy import emit_policy_changed, remove_assignments_for
from smp.core.security import encrypt_secret, hash_password_async, require_secret_key
from smp.core.tokens import delete_tokens_of, revoke_tokens_of
from smp.core.uploads import read_limited
from smp.core.usernames import check_username, username_key
from smp.core.xlsx_users import (
    DATETIME_FORMATS,
    FILE_NAMES,
    SAMPLE_ROWS,
    XLSX_MIME,
    Lang,
    natural_key,
    read_users,
    write_users,
)

router = APIRouter(prefix="/users", tags=["users"])


class RoleIn(BaseModel):
    """One role assignment: org-wide (no scope), for a building or for a room (never
    both). Where each role may sit is the table in smp/core/roles.py."""

    role: Role
    room_id: uuid.UUID | None = None
    building_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _one_scope(self) -> RoleIn:
        if self.room_id is not None and self.building_id is not None:
            raise ValueError("room_id and building_id are mutually exclusive")
        return self


class RoleOut(ORMModel):
    role: str
    room_id: uuid.UUID | None
    building_id: uuid.UUID | None = None


class GroupRef(ORMModel):
    id: uuid.UUID
    name: str
    kind: str


class UserOut(ORMModel):
    id: uuid.UUID
    username: str
    display_name: str
    email: str | None
    auth_source: str  # local | ldap (a domain account) | ...
    local_only: bool = False  # never in the domain: works without the domain controller
    external_id: str | None
    disabled: bool
    roles: list[RoleOut]
    groups: list[GroupRef]
    last_login_at: datetime | None
    created_at: datetime
    # Admin-only (null for everyone else): which accounts haven't been activated yet
    # is useful to whoever manages them and to nobody else.
    must_change_password: bool | None = None
    otp_status: str | None = None  # "active" | "expired" | null
    otp_expires_at: datetime | None = None
    # Whether the caller may issue a new one-time password for this user: whoever may
    # edit them (for every local user), class teachers for the students of groups they teach.
    can_reset_password: bool = False
    # Whether the caller may edit this user (update, delete, roles, groups).
    can_edit: bool = False


class DirectoryWarning(BaseModel):
    """Something worked, but not completely; `code` is stable (the UI translates it)."""

    code: str
    message: str
    params: dict[str, str | int] = {}


class UserCreated(UserOut):
    one_time_password: str | None = None  # shown once; also in the credentials export until used
    warnings: list[DirectoryWarning] = []


class PasswordResetOut(BaseModel):
    one_time_password: str | None = None  # set when an OTP was generated
    otp_expires_at: datetime | None = None
    warnings: list[DirectoryWarning] = []


class UserCreate(BaseModel):
    username: str  # the rule (smp/core/usernames.py) is checked in create_user, with a code the UI can translate
    display_name: DisplayName = ""
    email: EmailStr | None = None
    # Omitted: a one-time password is generated (returned once, exportable until used).
    password: str | None = Field(default=None, max_length=1024)
    roles: list[RoleIn] = []
    group_ids: list[uuid.UUID] = []  # classes / groups to put the new user in


class UserUpdate(BaseModel):
    """Only what is sent changes; null only clears the e-mail address."""

    display_name: DisplayName | None = None
    email: EmailStr | None = None
    disabled: bool | None = None

    v_null = field_validator("display_name", "disabled", mode="before")(not_null)


class PasswordSet(BaseModel):
    password: str | None = Field(default=None, max_length=1024)  # omitted: generate a one-time password


def _check_admin_password(password: str, username: str) -> None:
    if problem := password_problem(password, username):
        raise AppError.from_problem(status.HTTP_422_UNPROCESSABLE_CONTENT, problem)


async def _to_domain(ctx: Ctx, accounts: list[tuple[User, str]], *, typed: bool = False) -> list[DirectoryWarning]:
    """While the domain directory is in use, put these local users' passwords (one-time or typed, each "must change at
    first logon") into the domain, so they work at the PCs too, and make them domain users (local_only users stay local).

    The domain being down is no reason to fail: whoever can't be switched stays local, with their password in SMP, and the
    warning says so (the next reset or one-time password switches them). A typed password the domain's policy refuses is an
    error, as the person who typed it can fix it. Nothing is committed here."""
    directory = password_directory(ctx.request.app)
    todo = [(u, p) for u, p in accounts if u.auth_source == AuthSource.LOCAL and not u.local_only]
    if get_settings().external_dc:  # an external domain controller is read only for SMP: local users stay local
        return []
    if directory is None or directory.directory_state() == "not_configured" or not todo:
        return []
    failures = await directory.adopt(ctx.db, todo)
    if typed:
        for _, error in failures:
            if error.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT:
                raise error
    if not failures:
        return []
    return [
        DirectoryWarning(
            code="directory.account_pending",
            message="The domain account could not be set up right now; it will be set up with the next password reset or "
            "one-time password. Until then the account only works in the portal.",
            params={"count": len(failures)},
        )
    ]


RESET_CLASS = "core.users.reset_class_password"
USERS_READ = "core.users.read"
USERS_WRITE = "core.users.write"
GROUPS_READ = "core.groups.read"
GROUPS_WRITE = "core.groups.write"
TOKENS_MANAGE = "core.tokens.manage"

Assignment = tuple[str, uuid.UUID | None, uuid.UUID | None]  # (role, room_id, building_id)


def users_in_buildings(buildings: set[uuid.UUID]) -> ColumnElement[bool]:
    """SQL condition: the user has an assignment in one of these buildings, directly or
    through a room of one. This is how a user "belongs" to a building."""
    if not buildings:
        return false()
    rooms = select(Room.id).where(Room.building_id.in_(buildings))
    return User.roles.any(or_(RoleAssignment.building_id.in_(buildings), RoleAssignment.room_id.in_(rooms)))


def visible_user_buildings(p: Principal) -> set[uuid.UUID] | None:
    """The buildings whose users the caller may see (None = every user): the union of
    their users.read and users.write buildings, unless one of them is school-wide."""
    read_b, write_b = p.buildings_with(USERS_READ), p.buildings_with(USERS_WRITE)
    if read_b is None or write_b is None:
        return None
    return read_b | write_b


def group_visible(p: Principal, g: Group) -> bool:
    """May the caller see this group? Everything for a school-wide reader; otherwise a
    group with a building among theirs (a school-wide group has none)."""
    read_b, write_b = p.buildings_with(GROUPS_READ), p.buildings_with(GROUPS_WRITE)
    if read_b is None or write_b is None:
        return True
    return bool({b.id for b in g.buildings} & (read_b | write_b))


def _token_managing_roles(ctx: Ctx) -> set[str]:
    """The roles whose holders may create API tokens (from the permission defaults, so
    no role is named here)."""
    out = set()
    for name in role_table.ROLE_DEFS:
        perms = ctx.registry.role_permissions(name)
        if "*" in perms or TOKENS_MANAGE in perms:
            out.add(name)
    return out


def _grantable_roles(ctx: Ctx, p: Principal) -> frozenset[str]:
    """The roles the caller may give to others (see roles.can_grant). This is also what
    the caller may edit and reset (_Access.may_edit). A token acts for nobody in
    particular: the wildcard token for everyone; any other one only roles whose every
    permission it holds itself (a sign-in to such an account would otherwise reach
    further than the token: a users-and-groups sync token may give and manage students
    and guests, and teachers only if it also holds the teacher's permissions; a self_only
    permission such as the student's own cloud folder reaches nobody else and does not count), and
    never a role that can manage tokens (it must not mint staff above itself)."""
    if p.kind == "user":
        return frozenset(r for r in role_table.ROLE_DEFS if any(role_table.can_grant(sr.role, r) for sr in p.roles))
    if "*" in p.global_perms:
        return frozenset(role_table.ROLE_DEFS)
    managing = _token_managing_roles(ctx)
    own = frozenset(code for code, perm in ctx.registry.permissions.items() if perm.self_only)
    return frozenset(
        r for r in role_table.ROLE_DEFS if r not in managing and p.holds_all(ctx.registry.role_permissions(r) - own)
    )


@dataclass
class _Access:
    """What the caller may do with which users, worked out once per request.

    read_b / write_b are the buildings of core.users.read / core.users.write (None = the
    whole school). A user belongs to the buildings of their assignments (a building
    scope, or the building of a room scope); an org-wide assignment, a room in no
    building, or no assignment at all means "outside every building".
    """

    ctx: Ctx
    p: Principal
    taught: set[uuid.UUID]
    read_b: set[uuid.UUID] | None
    write_b: set[uuid.UUID] | None
    grantable: frozenset[str]
    room_b: dict[uuid.UUID, uuid.UUID | None] = field(default_factory=dict)

    @property
    def has_write(self) -> bool:
        return self.write_b is None or bool(self.write_b)

    @property
    def org_wide_write(self) -> bool:
        return self.write_b is None

    async def load_rooms(self, room_ids: Iterable[uuid.UUID]) -> None:
        missing = {r for r in room_ids if r not in self.room_b}
        if not missing:
            return
        rows = await self.ctx.db.execute(select(Room.id, Room.building_id).where(Room.id.in_(missing)))
        self.room_b.update({room_id: building_id for room_id, building_id in rows})
        self.room_b.update({r: None for r in missing if r not in self.room_b})

    async def load_users(self, users: Iterable[User]) -> None:
        await self.load_rooms({ra.room_id for u in users for ra in u.roles if ra.room_id is not None})

    def scope(self, assignments: Iterable[tuple[uuid.UUID | None, uuid.UUID | None]]) -> tuple[set[uuid.UUID], bool]:
        """(buildings, outside) of (room_id, building_id) pairs; `outside` is True when
        something is not inside a building, or there is nothing at all."""
        buildings: set[uuid.UUID] = set()
        outside = False
        found = False
        for room_id, building_id in assignments:
            found = True
            b = building_id if building_id is not None else self.room_b.get(room_id) if room_id is not None else None
            if b is None:
                outside = True
            else:
                buildings.add(b)
        return buildings, outside or not found

    def user_scope(self, user: User) -> tuple[set[uuid.UUID], bool]:
        return self.scope((ra.room_id, ra.building_id) for ra in user.roles)

    def user_buildings(self, user: User) -> set[uuid.UUID]:
        return self.user_scope(user)[0]

    def visible(self, user: User) -> bool:
        vis = visible_user_buildings(self.p)
        if vis is None or (self.p.kind == "user" and user.id == self.p.id):
            return True
        return bool(self.user_buildings(user) & vis)

    def may_edit(self, user: User) -> bool:
        """Edit = update, delete, roles, groups, password/OTP reset, credentials export.
        Every role the target holds must be one the caller may grant, and, for a caller
        limited to buildings, every assignment must lie inside them (so a user with an
        assignment elsewhere, or none, is out of reach)."""
        if not self.has_write or not {ra.role for ra in user.roles} <= self.grantable:
            return False
        if self.write_b is None:
            return True
        buildings, outside = self.user_scope(user)
        return not outside and buildings <= self.write_b

    def may_reset(self, user: User) -> bool:
        if user.auth_source not in (AuthSource.LOCAL, LDAP_SOURCE):  # not one whose password is managed elsewhere
            return False
        if self.may_edit(user):
            return True
        # Class teachers: only plain students of their groups. Never staff accounts (a
        # teacher must not be able to take over a colleague's or an admin's account).
        if not (user.id in self.taught and user.id != self.p.id and {r.role for r in user.roles} == {Role.STUDENT}):
            return False
        # A class teacher limited to buildings reaches no student assigned to a building
        # outside them: group membership alone is no way into another building, since
        # a manager can fill a group and name its class teachers (also teachers the
        # manager made). The limit is the caller's own assignments (a room counts as its
        # building), on top of read_b; one school-wide assignment or a room in no
        # building leaves the caller unlimited. A student's
        # school-wide assignment is no other building's, so it doesn't count against
        # (unlike may_edit): students imported without a building stay resettable by
        # the class teachers of a school whose rooms are in buildings.
        caller_b, caller_unlimited = self.scope((r.room_id, r.building_id) for r in self.p.roles)
        limits = [b for b in (self.read_b, None if caller_unlimited else caller_b) if b is not None]
        buildings = self.user_buildings(user)
        return all(buildings <= b for b in limits)


async def _taught_students(ctx: Ctx) -> set[uuid.UUID]:
    """Members of the groups the caller teaches (empty unless they may reset)."""
    p = ctx.principal
    if p is None or p.kind != "user" or not p.can(RESET_CLASS):
        return set()
    taught = select(GroupTeacher.group_id).where(GroupTeacher.user_id == p.id)
    rows = await ctx.db.execute(
        select(GroupMember.user_id).where(GroupMember.org_id == ctx.org_id, GroupMember.group_id.in_(taught))
    )
    return set(rows.scalars())


async def _access(ctx: Ctx, users: Iterable[User] = ()) -> _Access:
    p = ctx.principal
    assert p is not None
    acc = _Access(
        ctx,
        p,
        await _taught_students(ctx),
        p.buildings_with(USERS_READ),
        p.buildings_with(USERS_WRITE),
        _grantable_roles(ctx, p),
    )
    await acc.load_users(users)
    if acc.taught:  # may_reset's class-teacher route needs the caller's rooms' buildings
        await acc.load_rooms({r.room_id for r in p.roles if r.room_id is not None})
    return acc


def _building_ids(*sets: set[uuid.UUID]) -> list[uuid.UUID] | None:
    """The audit building_ids for the union of these sets (None: an org-level entry)."""
    union = set().union(*sets)
    return sorted(union) if union else None


def _not_found(model: str) -> AppError:
    return AppError(status.HTTP_404_NOT_FOUND, "not_found", f"{model} not found", entity=model)


async def _load_user(ctx: Ctx, user_id: uuid.UUID, acc: _Access, *, edit: bool = False) -> User:
    """The user, or 404 when the caller can't see them (a manager never learns that a
    user of another building exists), or 403 when they may see but not edit them."""
    user = await ctx.get(User, user_id)
    await acc.load_users([user])
    if not acc.visible(user):
        raise _not_found("User")
    if edit and not acc.may_edit(user):
        raise AppError(
            status.HTTP_403_FORBIDDEN, "users.not_editable", "you may not change this user (outside your buildings or above your level)"
        )
    return user


def _is_admin(user: User) -> bool:
    """Holds the school-wide admin role and can use it (not disabled)."""
    return not user.disabled and any(ra.role == Role.ADMIN and ra.room_id is None and ra.building_id is None for ra in user.roles)


async def _lock_admins(ctx: Ctx) -> None:
    """For a change that can take an admin's powers away (roles replaced, disabled, deleted): such changes of one
    school run one after the other (the school's row is locked until the commit), and the caller's own roles are read
    again first. Two admins removing each other at the same moment would otherwise both succeed, though each is
    refused once the other is done; the school would be left without an admin."""
    await ctx.db.execute(select(Organization.id).where(Organization.id == ctx.org_id).with_for_update())
    p = ctx.principal
    if p.kind != "user":
        return
    me = (await ctx.db.execute(select(User).where(User.id == p.id).execution_options(populate_existing=True))).scalar_one_or_none()
    if me is not None:
        await ctx.db.refresh(me, ["roles"])
    if me is None or me.disabled or {(r.role, r.room_id, r.building_id) for r in me.roles} != {
        (r.role, r.room_id, r.building_id) for r in p.roles
    }:
        raise AppError(status.HTTP_409_CONFLICT, "users.caller_changed", "your own account was changed meanwhile: reload and try again")


async def _lock_user(ctx: Ctx, acc: _Access, user: User) -> None:
    """Lock the user's row until the commit and read their roles again: two changes of the same user (each replaces a
    whole list: roles, groups) run one after the other instead of merging, and whether the caller may edit the user
    is decided on what is stored now."""
    await ctx.db.execute(select(User.id).where(User.id == user.id).with_for_update())
    await ctx.db.refresh(user, ["roles", "disabled"])
    await acc.load_users([user])
    if acc.has_write and not acc.may_edit(user):
        raise AppError(
            status.HTTP_403_FORBIDDEN, "users.not_editable", "you may not change this user (outside your buildings or above your level)"
        )


async def _check_not_last_admin(ctx: Ctx, user: User) -> None:
    """Refuse a change that leaves the school without an admin who can sign in (only `smp bootstrap` on the
    server would get one back). Call under _lock_admins, before the change."""
    if not _is_admin(user):
        return
    org_admin = RoleAssignment.role == Role.ADMIN, RoleAssignment.room_id.is_(None), RoleAssignment.building_id.is_(None)
    others = await ctx.db.scalar(
        select(func.count()).select_from(User).where(
            User.org_id == ctx.org_id, User.id != user.id, User.disabled.is_(False), User.roles.any(and_(*org_admin))
        )
    )
    if not others:
        raise AppError(status.HTTP_409_CONFLICT, "users.last_admin", "this is the school's last administrator")


def _out(acc: _Access, user: User, model: type[UserOut] = UserOut, **extra) -> UserOut:
    out = model.model_validate(user).model_copy(update=extra)
    # A caller limited to buildings sees only the groups of their buildings.
    out.groups = [gr for gr, g in zip(out.groups, user.groups, strict=True) if group_visible(acc.p, g)]
    out.can_edit = acc.may_edit(user)
    out.can_reset_password = acc.may_reset(user)
    # Activation state only for those who manage the account (editors, its class
    # teachers); for everyone else it would just list accounts worth attacking.
    if out.can_reset_password:
        out.must_change_password = user.must_change_password
        out.otp_status = otp_state(user)
        out.otp_expires_at = user.otp_expires_at
    else:
        out.must_change_password = None
        out.otp_expires_at = None
        out.last_login_at = None  # "never logged in" says the same as the activation state
    return out


async def _check_email_free(ctx: Ctx, email: str | None, except_user: uuid.UUID | None = None) -> None:
    """E-mail addresses are unique per school (case-insensitive); see the DB index."""
    if not email:
        return
    stmt = select(User.id).where(User.org_id == ctx.org_id, func.lower(User.email) == email.lower())
    if except_user is not None:
        stmt = stmt.where(User.id != except_user)
    if (await ctx.db.execute(stmt.limit(1))).first() is not None:
        raise AppError(status.HTTP_409_CONFLICT, "users.email_taken", "This e-mail address already belongs to another user.")


async def _check_username_free(ctx: Ctx, username: str) -> None:
    """Usernames are unique per school whatever the case, as in the domain (smp/core/usernames.py)."""
    stmt = select(User.id).where(User.org_id == ctx.org_id, func.lower(User.username) == username_key(username))
    if (await ctx.db.execute(stmt.limit(1))).first() is not None:
        raise AppError(
            status.HTTP_409_CONFLICT, "users.username_taken", "This username already belongs to another user.", username=username
        )


def guests_available(app) -> bool:
    """Guests need SMP's own domain controller (the fixed password, the profile wipe): the directory module is on, the
    school has a domain, and the DC is not an external one. Also what the portal reads (/auth/me) to offer the role."""
    directory = password_directory(app)
    return directory is not None and not get_settings().external_dc and directory.directory_state() != "not_configured"


async def _grant(ctx: Ctx, acc: _Access, roles: list[RoleIn]) -> list[Assignment]:
    """Check the requested assignments and turn them into rows. A caller limited to
    buildings (a manager) gives a role without a scope to every one of their
    buildings; everything else must be in their buildings or the rooms of them, and
    only roles they may grant (roles.can_grant) at scopes the role allows
    (roles.allowed_scope)."""
    out: dict[Assignment, None] = {}
    for r in roles:
        role = r.role.value
        kind = role_table.SCOPE_ROOM if r.room_id else role_table.SCOPE_BUILDING if r.building_id else role_table.SCOPE_ORG
        if kind == role_table.SCOPE_ROOM and role == Role.ADMIN:
            raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "users.admin_not_room_scoped", "admin role cannot be room-scoped")
        if role not in acc.grantable:
            raise AppError(
                status.HTTP_403_FORBIDDEN, "users.role_not_grantable", f"you may not grant the {role} role", role=role
            )
        if role == role_table.GUEST:
            if not guests_available(ctx.request.app):
                raise AppError(
                    status.HTTP_409_CONFLICT, "users.guest_needs_smp_dc", "the guest role needs SMP's own domain controller"
                )
            if len(roles) > 1:
                raise AppError(
                    status.HTTP_422_UNPROCESSABLE_CONTENT, "users.guest_only_role", "a guest has no other role", role=role
                )
        if kind == role_table.SCOPE_ORG and acc.write_b is not None and role_table.allowed_scope(role, role_table.SCOPE_BUILDING):
            out.update({(role, None, b): None for b in sorted(acc.write_b)})
            continue
        if not role_table.allowed_scope(role, kind):
            raise AppError(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "users.scope_not_allowed",
                f"the {role} role cannot be assigned at {kind} scope",
                role=role,
                scope=kind,
            )
        out_of_scope = AppError(
            status.HTTP_403_FORBIDDEN, "users.out_of_scope", "that building or room is outside the buildings you manage"
        )
        if r.building_id is not None:
            if acc.write_b is not None and r.building_id not in acc.write_b:
                raise out_of_scope
            await ctx.get(Building, r.building_id)
        elif r.room_id is not None:
            room = await ctx.get(Room, r.room_id)
            acc.room_b[room.id] = room.building_id
            if acc.write_b is not None and room.building_id not in acc.write_b:
                raise out_of_scope
        out[(role, r.room_id, r.building_id)] = None
    return list(out)


def _org_scoped(roles: Iterable[tuple[str, uuid.UUID | None, uuid.UUID | None]]) -> set[str]:
    return {role for role, room_id, building_id in roles if room_id is None and building_id is None}


def _org_perms_shrink(
    ctx: Ctx,
    before: Iterable[tuple[str, uuid.UUID | None, uuid.UUID | None]],
    after: Iterable[tuple[str, uuid.UUID | None, uuid.UUID | None]],
) -> bool:
    """Do the user's org-wide permissions lose anything? Their tokens may hold any of
    them (a token can't hold more than its creator had), so e.g. an admin made a school
    manager must not keep a token with core.settings.write."""

    def perms(roles) -> set[str]:
        out: set[str] = set()
        for role in _org_scoped(roles):
            out |= ctx.registry.role_permissions(role)
        return out

    old, new = perms(before), perms(after)
    if "*" in new:
        return False
    return "*" in old or not old <= new


async def _drop_tokens(ctx: Ctx, user: User, action: str) -> None:
    """Delete the API tokens `user` created (and their child tokens) and audit which
    ones, without anything that could authenticate. Tokens are created by roles with
    core.tokens.manage, so this runs when such a user is deleted or loses any of their
    org-wide permissions (a role removed or lowered, e.g. admin -> school manager).
    Otherwise their tokens would keep rights the user no longer has."""
    if tokens := await delete_tokens_of(ctx, user.id):
        ctx.audit(action, user, {"username": user.username, "count": len(tokens), "tokens": tokens})


async def _revoke_tokens(ctx: Ctx, user: User, action: str) -> None:
    """Revoke the API tokens `user` created (and their child tokens) and audit which ones,
    like _drop_tokens, but they stay listed as revoked. For a user who is disabled or
    whose password someone else resets: the account may be in the wrong hands, and its
    tokens must not keep working without it."""
    if tokens := await revoke_tokens_of(ctx, user.id):
        ctx.audit(action, user, {"username": user.username, "count": len(tokens), "tokens": tokens})


def _event(u: User) -> dict:
    return {"id": str(u.id), "username": u.username}


def _str(v: uuid.UUID | None) -> str | None:
    return str(v) if v is not None else None


def _guest_event(u: User) -> dict:
    """For created / deleted: marks a guest, as the classroom module wakes the agents then (their SIDs are in the config)."""
    return _event(u) | ({"guest": True} if role_table.is_guest(ra.role for ra in u.roles) else {})


def _filtered_users(
    ctx: Ctx, q: str | None, role: list[Role] | None, group_id: uuid.UUID | None, within: set[uuid.UUID] | None = None
):
    """The user list query with the UI's filters. Shared by the list and the export so
    "export what I see" holds by construction. `within`: only users of these buildings
    (None = no restriction); `role`: holds any of these roles."""
    stmt = ctx.select(User)
    if within is not None:
        stmt = stmt.where(users_in_buildings(within))
    if q:
        like = contains_pattern(q)
        stmt = stmt.where(or_(User.username.ilike(like, escape=LIKE_ESCAPE), User.display_name.ilike(like, escape=LIKE_ESCAPE), User.email.ilike(like, escape=LIKE_ESCAPE)))
    if role:
        stmt = stmt.where(User.roles.any(RoleAssignment.role.in_(role)))
    if group_id:
        stmt = stmt.where(User.id.in_(select(GroupMember.user_id).where(GroupMember.group_id == group_id)))
    return stmt


@router.get("", response_model=Page[UserOut])
async def list_users(
    ctx: Ctx = Depends(require(USERS_READ, any_room=True)),
    q: str | None = None,
    role: list[Role] | None = Query(None),
    group_id: uuid.UUID | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0, le=MAX_OFFSET),
):
    """Everyone for an org-wide reader; otherwise the users with an assignment in the
    caller's buildings."""
    acc = await _access(ctx)
    stmt = _filtered_users(ctx, q, role, group_id, acc.read_b)
    total = await ctx.db.scalar(stmt.with_only_columns(func.count()).order_by(None))
    rows = await ctx.db.execute(stmt.order_by(User.username).limit(limit).offset(offset))
    users = list(rows.scalars())
    await acc.load_users(users)
    return Page(items=[_out(acc, u) for u in users], total=total or 0)


@router.post("", response_model=UserCreated, status_code=201)
async def create_user(body: UserCreate, ctx: Ctx = Depends(require(USERS_WRITE, any_room=True))):
    """Every new local user can log in: with the given password, or with a generated
    one-time password. Either way they must choose their own at first login.

    A manager (limited to buildings) may only create teachers and students; a role
    without a scope goes to every building they manage."""
    try:
        check_username(body.username)
    except ValueError as e:
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "users.invalid_username", f"invalid username: {e}", username=body.username
        ) from e
    acc = await _access(ctx)
    if not body.roles and not acc.org_wide_write:
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "users.role_required", "give the new user at least one role (it decides their building)"
        )
    assignments = await _grant(ctx, acc, body.roles)
    await _check_username_free(ctx, body.username)
    await _check_email_free(ctx, body.email)
    if body.group_ids:
        _check_groups_anywhere(ctx)
    guest = any(role == role_table.GUEST for role, _, _ in assignments)
    if guest and body.password is None:
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "users.guest_password_required", "a guest needs a password (no one-time password)"
        )
    if body.password is not None:
        _check_admin_password(body.password, body.username)
    user = User(
        org_id=ctx.org_id,
        username=body.username,
        display_name=body.display_name or body.username,
        email=body.email,
        auth_source=AuthSource.LOCAL,
        must_change_password=not guest,  # a guest's password is fixed: nobody changes it at logon
        guest_password=encrypt_secret(body.password) if guest and body.password is not None else None,
        roles=[RoleAssignment(org_id=ctx.org_id, role=role, room_id=room, building_id=b) for role, room, b in assignments],
    )
    otp = None
    if body.password is not None:
        user.password_hash = await hash_password_async(body.password)
    else:
        (otp,) = await issue_otps(ctx, [user])
    ctx.db.add(user)
    await ctx.db.flush()
    await _set_groups(ctx, user, set(body.group_ids))
    secret = body.password if body.password is not None else otp
    assert secret is not None  # ruff: ignore[assert]
    warnings = await _to_domain(ctx, [(user, secret)], typed=body.password is not None)
    ctx.audit(
        "core.user.create",
        user,
        {
            "username": user.username,
            "roles": [{"role": r, "room_id": str(rm) if rm else None, "building_id": str(b) if b else None} for r, rm, b in assignments],
            "group_ids": sorted(map(str, body.group_ids)),
            "one_time_password": otp is not None,  # never the value itself
            "directory": user.auth_source == LDAP_SOURCE,  # the account and password are in the domain
        },
        building_ids=_building_ids(acc.user_buildings(user)),
    )
    ctx.emit("core.user.created", _guest_event(user))
    await ctx.commit()
    await ctx.db.refresh(user, ["groups"])
    return _out(acc, user, UserCreated, one_time_password=otp, warnings=warnings)


def _check_groups_anywhere(ctx: Ctx) -> None:
    p = ctx.principal
    if p is None or not p.can_anywhere(GROUPS_WRITE):
        ctx.check(GROUPS_WRITE)  # raises permission.missing


async def _set_groups(ctx: Ctx, user: User, wanted: set[uuid.UUID]) -> tuple[set[uuid.UUID], set[uuid.UUID]]:
    """Make `user` a member of exactly `wanted`. Returns (added, removed) group ids
    and emits the same events as editing the groups directly.

    A caller limited to buildings (core.groups.write) may only join the user to groups
    inside their buildings, and leaves the user's other memberships alone."""
    assert ctx.principal is not None
    write_b = ctx.principal.buildings_with(GROUPS_WRITE)

    def editable(g: Group) -> bool:
        return write_b is None or (bool(g.buildings) and {b.id for b in g.buildings} <= write_b)

    groups: dict[uuid.UUID, Group] = {}
    current = set(
        (await ctx.db.execute(select(GroupMember.group_id).where(GroupMember.user_id == user.id))).scalars()
    )
    if wanted or current:
        rows = await ctx.db.execute(select(Group).where(Group.org_id == ctx.org_id, Group.id.in_(wanted | current)))
        groups = {g.id: g for g in rows.scalars()}
    if missing := wanted - set(groups):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"unknown groups: {sorted(map(str, missing))}")
    added = wanted - current
    if write_b is not None:
        if any(not editable(groups[g]) for g in added):
            raise AppError(
                status.HTTP_403_FORBIDDEN, "groups.out_of_scope", "that group is outside the buildings you manage"
            )
        removed = {g for g in current - wanted if editable(groups[g])}  # others are not theirs to touch
    else:
        removed = current - wanted
    if removed:
        await ctx.db.execute(
            delete(GroupMember).where(GroupMember.user_id == user.id, GroupMember.group_id.in_(removed))
        )
    ctx.db.add_all(GroupMember(org_id=ctx.org_id, group_id=g, user_id=user.id) for g in added)
    for g in added | removed:
        ctx.emit("core.group.members_changed", {"id": str(g)})
    if added or removed:
        emit_policy_changed(ctx, user_id=user.id)
    return added, removed


# --------------------------------------------------------------------------- xlsx export / import
# All declared before /{user_id} so e.g. "export.xlsx" isn't parsed as a user id.

MAX_IMPORT_BYTES = 5 * 1024 * 1024


EXPORT_MAX = 20000  # users in one export file
CAPPED_HEADER = "X-SMP-Export-Capped"  # on an export that stopped at EXPORT_MAX users: its value is EXPORT_MAX


def _xlsx(data: bytes, filename: str, capped: bool = False) -> Response:
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if capped:
        headers[CAPPED_HEADER] = str(EXPORT_MAX)
    return Response(data, media_type=XLSX_MIME, headers=headers)


_exporting: set[uuid.UUID] = set()  # who has an export running in this process


@asynccontextmanager
async def _one_export(ctx: Ctx) -> AsyncIterator[None]:
    """One export at a time per caller: a file of 20,000 users takes seconds to build (in a thread, off the event
    loop), and a user who starts ten of them must not take the server's time from everyone else."""
    who = ctx.principal.id
    if who in _exporting:
        raise AppError(
            status.HTTP_429_TOO_MANY_REQUESTS, "users.export_busy", "an export of yours is still being made; try again when it is done"
        )
    _exporting.add(who)
    try:
        yield
    finally:
        _exporting.discard(who)


def _class_names(acc: _Access, u: User) -> str:
    """The user's classes as the Class column: those the caller may see (as GET /users lists them), comma separated."""
    return ", ".join(sorted((g.name for g in u.groups if g.kind == "class" and group_visible(acc.p, g)), key=natural_key))


@router.get("/export.xlsx", response_class=Response, responses={200: {"content": {XLSX_MIME: {}}}})
async def export_users(
    ctx: Ctx = Depends(require(USERS_READ, any_room=True)),
    q: str | None = None,
    role: list[Role] | None = Query(None),
    group_id: uuid.UUID | None = None,
    lang: Lang = "en",
):
    """The users matching the same filters as GET /users, as Name | Username | Class
    (the user's class-type groups, comma separated). `lang` picks the column headers
    (en: Name | Username | Class, hu: Név | Felhasználónév | Osztály)."""
    acc = await _access(ctx)
    async with _one_export(ctx):
        stmt = _filtered_users(ctx, q, role, group_id, acc.read_b).order_by(User.display_name, User.username).limit(EXPORT_MAX + 1)
        users = list((await ctx.db.execute(stmt)).scalars())
        capped = len(users) > EXPORT_MAX
        users = users[:EXPORT_MAX]
        rows = [(u.display_name, u.username, _class_names(acc, u)) for u in users]
        data = await asyncio.to_thread(write_users, rows, lang)
    # Exporting personal data is worth an audit entry (GDPR: who took a copy of what).
    ctx.audit(
        "core.user.export",
        target_type="user",
        details={"count": len(rows), "capped": capped, "filter": {"q": q, "role": role, "group_id": str(group_id) if group_id else None}},
        building_ids=_building_ids(acc.read_b or set()),
    )
    await ctx.commit()
    return _xlsx(data, f"{FILE_NAMES[lang][0]}-{date.today().isoformat()}.xlsx", capped)


@router.get("/credentials.xlsx", response_class=Response, responses={200: {"content": {XLSX_MIME: {}}}})
async def export_credentials(
    ctx: Ctx = Depends(get_ctx),
    q: str | None = None,
    role: list[Role] | None = Query(None),
    group_id: uuid.UUID | None = None,
    lang: Lang = "en",
):
    """Login slips: the filtered users that have a usable (unused, unexpired) one-time
    password, with that password. Whoever may edit users gets every such user they may
    edit (a manager: those of their buildings); class teachers only the students they
    may reset (members of groups they teach). Audited. The first three columns are the
    import format, so the file also works as a user list."""
    acc = await _access(ctx)
    is_editor = acc.has_write
    if not is_editor and not ctx.principal.can(RESET_CLASS):  # type: ignore[union-attr]
        raise AppError(
            status.HTTP_403_FORBIDDEN, "permission.missing", "missing permission core.users.write", permission="core.users.write"
        )
    require_secret_key()
    org = await ctx.get_org()
    tz = zone_or_utc(org.timezone)
    # Narrowed in SQL to whom the caller may reset at all (may_reset below decides): a class teacher's students, a
    # manager's buildings (and their students), so a teacher with no class doesn't wait for the whole school.
    stmt = _filtered_users(ctx, q, role, group_id).where(User.otp_secret.is_not(None))
    taught = User.id.in_(acc.taught) if acc.taught else false()
    if not is_editor:
        stmt = stmt.where(taught)
    elif acc.write_b is not None:
        stmt = stmt.where(or_(users_in_buildings(acc.write_b), taught))
    rows = []
    async with _one_export(ctx):
        users = list((await ctx.db.execute(stmt.order_by(User.display_name, User.username).limit(EXPORT_MAX + 1))).scalars())
        capped = len(users) > EXPORT_MAX
        users = users[:EXPORT_MAX]
        await acc.load_users(users)
        for u in users:
            if not acc.may_reset(u):
                continue  # only users the caller may reset: editors' scope, class teachers' own students
            otp = readable_otp(u)
            if otp is None:  # expired, or SMP_SECRET_KEY changed since it was issued
                continue
            until = u.otp_expires_at.astimezone(tz).strftime(DATETIME_FORMATS[lang]) if u.otp_expires_at else ""
            rows.append((u.display_name, u.username, _class_names(acc, u), otp, until))
        data = await asyncio.to_thread(write_users, rows, lang, True)
    ctx.audit(
        "core.user.credentials_export",
        target_type="user",
        details={
            "count": len(rows),
            "capped": capped,
            "as": "admin" if is_editor else "class_teacher",
            "usernames": [r[1] for r in rows],
            "filter": {"q": q, "role": role, "group_id": str(group_id) if group_id else None},
        },
        building_ids=_building_ids(acc.write_b or set()),
    )
    await ctx.commit()
    return _xlsx(data, f"{FILE_NAMES[lang][1]}-{date.today().isoformat()}.xlsx", capped)


@router.get("/import-sample.xlsx", response_class=Response, responses={200: {"content": {XLSX_MIME: {}}}})
async def import_sample(lang: Lang = "en", ctx: Ctx = Depends(require(USERS_READ, any_room=True))):
    """Example file in the import/export format, with `lang` headers (same content as
    docs/samples/users-sample.xlsx and felhasznalok-minta.xlsx)."""
    return _xlsx(write_users(SAMPLE_ROWS, lang), FILE_NAMES[lang][2])


class ImportIssue(BaseModel):
    row: int  # spreadsheet row; 0 = the file itself
    error: str  # English message
    code: str  # stable code the UI translates (see smp/core/errors.py)
    params: dict[str, str | int] = {}


class ImportResult(BaseModel):
    dry_run: bool
    created: list[str] = []  # usernames
    warnings: list[DirectoryWarning] = []
    skipped: list[str] = []  # usernames that already exist (left untouched)
    groups_created: list[str] = []
    errors: list[ImportIssue] = []


@router.post(
    "/import",
    response_model=ImportResult,
    openapi_extra={"requestBody": {"required": True, "content": {XLSX_MIME: {"schema": {"type": "string", "format": "binary"}}}}},
)
async def import_users(
    request: Request,
    dry_run: bool = False,
    building_ids: list[uuid.UUID] = Query(default=[]),
    ctx: Ctx = Depends(require(USERS_WRITE, GROUPS_WRITE, any_room=True)),
):
    """Create students from an .xlsx (body = the raw file). Each gets their own
    one-time password (download them with GET /users/credentials.xlsx) and must choose
    a password at first login; usernames that already exist are skipped. Any invalid
    row rejects the whole file (422, detail = ImportResult). With dry_run=true nothing
    is written: use it to preview.

    Where the students go: a manager's import always goes to their own building(s)
    (`building_ids` may name a subset); an admin's or school manager's goes to the given
    `building_ids` (repeat the parameter), or school-wide when there are none. Classes
    the file creates belong to the same buildings."""
    assert ctx.principal is not None
    # The buildings the caller may put users and classes into (None = the whole school).
    limit: set[uuid.UUID] | None = None
    for allowed in (ctx.principal.buildings_with(USERS_WRITE), ctx.principal.buildings_with(GROUPS_WRITE)):
        if allowed is not None:
            limit = allowed if limit is None else limit & allowed
    chosen = set(building_ids)
    if limit is not None:
        if chosen and not chosen <= limit:
            raise AppError(
                status.HTTP_403_FORBIDDEN, "users.out_of_scope", "that building is outside the buildings you manage"
            )
        chosen = chosen or limit
        if not chosen:
            raise AppError(status.HTTP_403_FORBIDDEN, "users.out_of_scope", "you manage no building to import into")
    elif chosen:
        found = set((await ctx.db.execute(select(Building.id).where(Building.org_id == ctx.org_id, Building.id.in_(chosen)))).scalars())
        if missing := chosen - found:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"unknown buildings: {sorted(map(str, missing))}")
    require_secret_key()  # fail before the preview, not after
    data = await read_limited(request, MAX_IMPORT_BYTES)

    parsed = await asyncio.to_thread(read_users, data)  # seconds for a big file: not on the event loop
    if parsed.errors:
        result = ImportResult(dry_run=dry_run, errors=[ImportIssue(row=r, error=p.message, code=p.code, params=p.params) for r, p in parsed.errors])
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, result.model_dump())

    # A name that exists whatever its case is that user (as in the domain): skipped
    usernames = [username_key(r.username) for r in parsed.rows]
    existing = set(
        username_key(n) for n in (await ctx.db.execute(
            select(User.username).where(User.org_id == ctx.org_id, func.lower(User.username).in_(usernames))
        )).scalars()
    ) if usernames else set()
    new_rows = [r for r in parsed.rows if username_key(r.username) not in existing]
    if existing and (vis := visible_user_buildings(ctx.principal)) is not None:
        # A name that belongs to someone the caller can't see (another building's user) is not "already there, left
        # alone": it is taken, and the row needs another name.
        seen = {
            username_key(n) for n in (await ctx.db.execute(select(User.username).where(
                User.org_id == ctx.org_id, func.lower(User.username).in_(existing), users_in_buildings(vis)
            ))).scalars()
        }
        if taken := [r for r in parsed.rows if username_key(r.username) in existing - seen]:
            result = ImportResult(dry_run=dry_run, errors=[
                ImportIssue(row=r.row, error=f"the username {r.username!r} is taken", code="import.username_taken",
                            params={"username": r.username})
                for r in taken
            ])
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, result.model_dump())

    # Classes are matched whatever their case or accent form ("9.a" is the class 9.A, and a class the file spells in
    # two ways is one class): an existing class keeps its name; a new one gets the file's first spelling. Two
    # buildings may each have a class of the same name (smp/core/group_names.py), so a name is looked for only where
    # the import goes: the classes that share a building with it, and the school-wide ones (or every class, for a
    # school-wide import). More than one there (say 10.B of Main and 10.B of Annex, for an import into both): the rows
    # that name it are refused, the file must not guess which one is meant.
    spelled: dict[str, str] = {}
    for r in new_rows:
        for c in r.classes:
            spelled.setdefault(name_key(c), unicodedata.normalize("NFC", c))
    groups: dict[str, Group] = {}  # by name_key
    if spelled:
        if not dry_run and new_rows:
            await group_names.lock(ctx.db, ctx.org_id)  # no other request makes one of these classes meanwhile
        ids: dict[str, uuid.UUID] = {}
        ambiguous: set[str] = set()
        for k, same in (await group_names.same_named(ctx.db, ctx.org_id, set(spelled))).items():
            here = [g for g in same if group_names.overlap(g.building_ids, chosen)]
            if len(here) > 1:  # left over from before names were per building ("10.b" and "10.B"): the spelling decides
                here = [g for g in here if g.name == spelled[k]] or here
            if len(here) > 1:
                ambiguous.add(k)
            elif here:
                ids[k] = here[0].id
        if ambiguous:
            result = ImportResult(
                dry_run=dry_run,
                errors=[
                    ImportIssue(
                        row=r.row,
                        error=f"there is more than one class {c!r} in the buildings of the import: import into one building",
                        code="users.import_group_ambiguous",
                        params={"group": c},
                    )
                    for r in new_rows
                    for c in dict.fromkeys(r.classes)
                    if name_key(c) in ambiguous
                ],
            )
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, result.model_dump())
        if ids:
            by_id = {g.id: g for g in (await ctx.db.execute(select(Group).where(Group.id.in_(ids.values())))).scalars()}
            groups = {k: by_id[i] for k, i in ids.items()}
    missing_groups = sorted((spelled[k] for k in spelled.keys() - groups.keys()), key=natural_key)
    if limit is not None:
        # A manager can't put students into a class that reaches beyond their buildings (or a school-wide one).
        foreign = [g.name for g in groups.values() if not ({b.id for b in g.buildings} and {b.id for b in g.buildings} <= limit)]
        if foreign:
            result = ImportResult(
                dry_run=dry_run,
                errors=[
                    ImportIssue(
                        row=0,
                        error=f"class {n!r} exists outside your buildings",
                        code="users.import_group_out_of_scope",
                        params={"group": n},
                    )
                    for n in sorted(foreign, key=natural_key)
                ],
            )
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, result.model_dump())

    too_long = [n for n in missing_groups if len(n) > group_names.NAME_MAX]  # existing long classes still match
    if too_long:
        result = ImportResult(
            dry_run=dry_run,
            errors=[
                ImportIssue(
                    row=0,
                    error=f"class name {n!r} is longer than {group_names.NAME_MAX} characters",
                    code="users.import_group_name_long",
                    params={"group": n, "max": group_names.NAME_MAX},
                )
                for n in too_long
            ],
        )
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, result.model_dump())

    result = ImportResult(
        dry_run=dry_run,
        created=[r.username for r in new_rows],
        skipped=[r.username for r in parsed.rows if username_key(r.username) in existing],
        groups_created=missing_groups,
    )
    if dry_run or not new_rows:
        return result

    for name in missing_groups:
        g = Group(org_id=ctx.org_id, name=name, kind="class", description="Created by import")
        ctx.db.add(g)
        groups[name_key(name)] = g
    await ctx.db.flush()
    ctx.db.add_all(
        GroupBuilding(org_id=ctx.org_id, group_id=groups[name_key(name)].id, building_id=b)
        for name in missing_groups for b in sorted(chosen)
    )
    scopes: list[uuid.UUID | None] = [*sorted(chosen)] or [None]  # school-wide when no building
    users = [
        User(
            org_id=ctx.org_id,
            username=r.username,
            display_name=unicodedata.normalize("NFC", r.name),  # as the API stores names (smp/core/inputs.py)
            auth_source=AuthSource.LOCAL,
            roles=[RoleAssignment(org_id=ctx.org_id, role=Role.STUDENT, building_id=b) for b in scopes],
        )
        for r in new_rows
    ]
    otps = await issue_otps(ctx, users)  # an individual one-time password each
    ctx.db.add_all(users)
    await ctx.db.flush()
    result.warnings = await _to_domain(ctx, list(zip(users, otps, strict=True)))
    touched_groups: set[uuid.UUID] = set()
    for r, u in zip(new_rows, users, strict=True):
        for k in dict.fromkeys(name_key(c) for c in r.classes):
            ctx.db.add(GroupMember(org_id=ctx.org_id, group_id=groups[k].id, user_id=u.id))
            touched_groups.add(groups[k].id)
        ctx.emit("core.user.created", _event(u))
    for gname in missing_groups:
        ctx.emit("core.group.created", {"id": str(groups[name_key(gname)].id), "name": gname})
    for gid in touched_groups:
        ctx.emit("core.group.members_changed", {"id": str(gid)})
    if touched_groups:
        emit_policy_changed(ctx, reason="user import")
    ctx.audit(
        "core.user.import",
        target_type="user",
        details={
            "created": result.created,
            "skipped": result.skipped,
            "groups_created": missing_groups,
            "building_ids": sorted(map(str, chosen)),
            "directory": sum(u.auth_source == LDAP_SOURCE for u in users),  # accounts and passwords made in the domain
        },
        building_ids=_building_ids(chosen),
    )
    await ctx.commit()
    return result


@router.get("/{user_id}", response_model=UserOut)
async def get_user(user_id: uuid.UUID, ctx: Ctx = Depends(require(USERS_READ, any_room=True))):
    acc = await _access(ctx)
    return _out(acc, await _load_user(ctx, user_id, acc))


@router.patch("/{user_id}", response_model=UserOut)
async def update_user(user_id: uuid.UUID, body: UserUpdate, ctx: Ctx = Depends(require(USERS_WRITE, any_room=True))):
    acc = await _access(ctx)
    user = await _load_user(ctx, user_id, acc, edit=True)
    changes = body.model_dump(exclude_unset=True)
    if changes.get("disabled") and user.id == ctx.principal.id:
        raise AppError(status.HTTP_400_BAD_REQUEST, "users.cannot_disable_self", "you cannot disable yourself")
    if changes.get("disabled") and not user.disabled:
        await _lock_admins(ctx)
        await _lock_user(ctx, acc, user)
        await _check_not_last_admin(ctx, user)
    if "email" in changes:
        await _check_email_free(ctx, changes["email"], except_user=user.id)
    for k, v in changes.items():
        setattr(user, k, v)
    if changes.get("disabled"):
        await ctx.db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
        await _revoke_tokens(ctx, user, "core.token.revoke_with_user_disabled")
    ctx.audit("core.user.update", user, changes, building_ids=_building_ids(acc.user_buildings(user)))
    ctx.emit("core.user.updated", _event(user))
    await ctx.commit()
    return _out(acc, user)


@router.put("/{user_id}/roles", response_model=UserOut)
async def set_roles(user_id: uuid.UUID, body: list[RoleIn], ctx: Ctx = Depends(require(USERS_WRITE, any_room=True))):
    """Replace the user's role assignments. See `create_user` for what the caller may
    grant. Nobody changes their own roles, except an admin, who must keep their highest
    org-wide role."""
    acc = await _access(ctx)
    user = await _load_user(ctx, user_id, acc, edit=True)
    await _lock_admins(ctx)
    await _lock_user(ctx, acc, user)  # parallel replacements of the same roles: one after the other, not merged
    if not body and not acc.org_wide_write:  # nobody of the building could see the user again, to undo it
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "users.role_required", "leave the user at least one role (it decides their building)"
        )
    assignments = await _grant(ctx, acc, body)
    before = [(ra.role, ra.room_id, ra.building_id) for ra in user.roles]
    if role_table.is_guest(r for r, _, _ in before) != role_table.is_guest(r for r, _, _ in assignments):
        raise AppError(  # its password is fixed and was typed for a guest: make a new account instead
            status.HTTP_422_UNPROCESSABLE_CONTENT, "users.guest_role_fixed", "an account becomes (or stops being) a guest only by being created anew"
        )
    p = ctx.principal
    assert p is not None
    if p.kind == "user" and user.id == p.id:
        if "*" not in p.global_perms:
            raise AppError(status.HTTP_400_BAD_REQUEST, "users.cannot_change_own_roles", "you cannot change your own roles")
        own = _org_scoped(before)
        if own and max(own, key=role_table.rank) not in _org_scoped(assignments):
            raise AppError(
                status.HTTP_400_BAD_REQUEST, "users.cannot_remove_own_admin", "you cannot remove your own highest role"
            )
    if Role.ADMIN not in _org_scoped(assignments):
        await _check_not_last_admin(ctx, user)
    if _org_scoped(before) & _token_managing_roles(ctx) and _org_perms_shrink(ctx, before, assignments):
        await _drop_tokens(ctx, user, "core.token.delete_with_admin_role")
    before_b = acc.user_buildings(user)
    # Delete first: the unit of work would otherwise insert before deleting and trip
    # the (user, role, room, building) unique constraint.
    await ctx.db.execute(delete(RoleAssignment).where(RoleAssignment.user_id == user.id))
    ctx.db.expire(user, ["roles"])
    ctx.db.add_all(
        RoleAssignment(org_id=ctx.org_id, user_id=user.id, role=role, room_id=room, building_id=b) for role, room, b in assignments
    )
    ctx.audit(
        "core.user.roles",
        user,
        {"roles": [{"role": r, "room_id": str(rm) if rm else None, "building_id": str(b) if b else None} for r, rm, b in assignments]},
        building_ids=_building_ids(before_b, acc.scope((rm, b) for _, rm, b in assignments)[0]),
    )
    ctx.emit("core.user.updated", _event(user))
    await ctx.commit()
    await ctx.db.refresh(user, ["roles"])
    return _out(acc, user)


@router.put("/{user_id}/groups", response_model=UserOut)
async def set_groups(
    user_id: uuid.UUID, group_ids: list[uuid.UUID], ctx: Ctx = Depends(require(GROUPS_WRITE, any_room=True))
):
    """Replace the user's class/group memberships (the user-side view of
    PUT /groups/{id}/members). A manager only touches groups of their buildings."""
    acc = await _access(ctx)
    # Whoever may edit users needs to be able to edit this one; a caller with only
    # the groups permission (no user rights at all) just needs to see them.
    user = await _load_user(ctx, user_id, acc, edit=acc.has_write)
    await _lock_user(ctx, acc, user)  # a parallel replacement waits for this one
    added, removed = await _set_groups(ctx, user, set(group_ids))
    ctx.audit(
        "core.user.groups",
        user,
        {"added": sorted(map(str, added)), "removed": sorted(map(str, removed))},
        building_ids=_building_ids(acc.user_buildings(user)),
    )
    await ctx.commit()
    await ctx.db.refresh(user, ["groups"])
    return _out(acc, user)


@router.post("/{user_id}/password", response_model=PasswordResetOut)
async def set_password(user_id: uuid.UUID, body: PasswordSet, ctx: Ctx = Depends(get_ctx)):
    """Reset: a given password (whoever may edit the user), or (body without password) a
    new one-time password (the same, or class teachers for their students). Either way
    all sessions end, the API tokens they created are revoked, and the user must choose a new password."""
    p = ctx.principal
    assert p is not None
    acc = await _access(ctx)
    # Permission first, so callers without it can't probe which user ids exist.
    if not acc.has_write and not p.can(RESET_CLASS):
        raise AppError(
            status.HTTP_403_FORBIDDEN, "permission.missing", "missing permission core.users.write", permission="core.users.write"
        )
    if not acc.has_write and body.password is not None:
        raise AppError(
            status.HTTP_403_FORBIDDEN, "users.typed_password_admin_only", "only administrators can set a typed password"
        )
    user = await ctx.get(User, user_id)
    await acc.load_users([user])
    if user.auth_source not in (AuthSource.LOCAL, LDAP_SOURCE):
        raise AppError(status.HTTP_400_BAD_REQUEST, "auth.external_password", "password is managed by an external directory")
    if user.auth_source == LDAP_SOURCE and get_settings().external_dc:  # its password is changed in the external AD
        raise AppError(status.HTTP_400_BAD_REQUEST, "auth.external_password", "password is managed by an external directory")
    is_editor = acc.may_edit(user)
    if body.password is not None and not is_editor:
        raise AppError(
            status.HTTP_403_FORBIDDEN, "users.typed_password_admin_only", "only administrators can set a typed password"
        )
    if not acc.may_reset(user):
        if acc.has_write and acc.visible(user):
            raise AppError(
                status.HTTP_403_FORBIDDEN, "users.not_editable", "you may not change this user (outside your buildings or above your level)"
            )
        raise AppError(
            status.HTTP_403_FORBIDDEN, "users.reset_own_students_only", "you can only reset students of groups you teach"
        )
    if user.id == ctx.principal.id and body.password is None:
        # It would end this session before the password could be read.
        raise AppError(status.HTTP_400_BAD_REQUEST, "users.cannot_reset_self", "change your own password on the Account page")
    guest = role_table.is_guest(ra.role for ra in user.roles)
    if guest and body.password is None:
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "users.guest_password_required", "a guest needs a password (no one-time password)"
        )
    otp = None
    domain = user.auth_source == LDAP_SOURCE  # the password is in the domain, and set there
    directory = password_directory(ctx.request.app)
    if body.password is not None:
        _check_admin_password(body.password, user.username)
    if domain and (directory is None or directory.directory_state() != "ok"):
        raise AppError(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "directory.unavailable",
            "The domain controller cannot be reached right now, so the password was not changed. Try again in a moment.",
        )
    old_guest_password = user.guest_password
    if body.password is not None:
        secret = body.password
        user.must_change_password = not guest  # a guest's password is fixed
        if guest:
            user.guest_password = encrypt_secret(secret)
        clear_otp(user)
        if not domain:
            user.password_hash = await hash_password_async(secret)
    else:
        (otp,) = await issue_otps(ctx, [user])
        secret = otp
    if guest:
        # Stored before the domain is touched: a reconcile that runs in between sees the new pwdLastSet and restores
        # this (new) password, never the old one.
        await ctx.db.commit()
    warnings: list[DirectoryWarning] = []
    try:
        if domain:
            assert directory is not None  # ruff: ignore[assert]
            await directory.set_password(ctx.db, user, secret, must_change=not guest)
        else:
            # A user from before the domain, or while it is down: switched now if possible (see _to_domain).
            warnings = await _to_domain(ctx, [(user, secret)], typed=body.password is not None)
    except AppError:
        if guest:  # refused: the password in the domain is the old one, so is the one SMP would restore
            user.guest_password = old_guest_password
            await ctx.db.commit()
        raise
    await ctx.db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
    await _revoke_tokens(ctx, user, "core.token.revoke_with_password_reset")
    ctx.audit(
        "core.user.password_reset",
        user,
        {
            "one_time_password": otp is not None,
            "as": "admin" if is_editor else "class_teacher",
            "directory": user.auth_source == LDAP_SOURCE,  # set in the domain
        },
        building_ids=_building_ids(acc.user_buildings(user)),
    )
    await ctx.commit()
    return PasswordResetOut(one_time_password=otp, otp_expires_at=user.otp_expires_at, warnings=warnings)


@router.delete("/{user_id}", status_code=204)
async def delete_user(user_id: uuid.UUID, ctx: Ctx = Depends(require(USERS_WRITE, any_room=True))):
    acc = await _access(ctx)
    user = await _load_user(ctx, user_id, acc, edit=True)
    if user.id == ctx.principal.id:
        raise AppError(status.HTTP_400_BAD_REQUEST, "users.cannot_delete_self", "you cannot delete yourself")
    await _lock_admins(ctx)
    await _lock_user(ctx, acc, user)
    await _check_not_last_admin(ctx, user)
    removed = await remove_assignments_for(ctx, TargetType.USER, user.id)
    await _drop_tokens(ctx, user, "core.token.delete_with_user")
    # What goes with the account (ON DELETE CASCADE), so the entry says what the user was.
    groups = (await ctx.db.execute(select(GroupMember.group_id).where(GroupMember.user_id == user.id))).scalars()
    taught = (await ctx.db.execute(select(GroupTeacher.group_id).where(GroupTeacher.user_id == user.id))).scalars()
    ctx.audit(
        "core.user.delete",
        user,
        {
            "username": user.username,
            "removed_assignments": removed,
            "roles": [{"role": ra.role, "room_id": _str(ra.room_id), "building_id": _str(ra.building_id)} for ra in user.roles],
            "group_ids": sorted(map(str, groups)),
            "teacher_of_group_ids": sorted(map(str, taught)),
        },
        building_ids=_building_ids(acc.user_buildings(user)),
    )
    ctx.emit("core.user.deleted", _guest_event(user))
    if removed:
        emit_policy_changed(ctx, user_id=user.id)
    await ctx.db.delete(user)
    await ctx.commit()
