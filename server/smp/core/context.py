# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Request context: who is calling (Principal) and the toolbox handlers use (Ctx).

Typical module handler::

    @router.post("/things")
    async def create_thing(body: ThingIn, ctx: Ctx = Depends(require("mymod.things.write"))):
        thing = Thing(org_id=ctx.org_id, name=body.name)
        ctx.db.add(thing)
        await ctx.db.flush()
        ctx.audit("mymod.thing.create", thing, {"name": thing.name})
        ctx.emit("mymod.thing.created", {"id": str(thing.id)})
        await ctx.commit()          # commits, then publishes queued events
        return thing
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import TYPE_CHECKING, Any, NamedTuple, TypeVar, overload
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import Select, case, select
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import HTTPConnection

from smp.core.config import get_settings
from smp.core.db import get_session, utcnow
from smp.core.errors import AppError
from smp.core.events import Event, EventBus
from smp.core.models import (
    ApiToken,
    AuditLog,
    AuthSession,
    Building,
    ModuleSetting,
    Organization,
    Room,
    User,
)
from smp.core.orgs import module_on, require_org, resolve_org, unknown_unit
from smp.core.security import hash_token

if TYPE_CHECKING:
    from smp.core.module import ModuleRegistry

T = TypeVar("T")

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# The only endpoints a user may call until they replace an admin-set password.
# (/auth/logout doesn't go through get_principal at all.) /auth/preferences only stores
# the user's own UI settings: the language switch is on the password-change screen too.
_ALLOWED_DURING_PASSWORD_CHANGE = {
    "/api/v1/auth/me",
    "/api/v1/auth/password",
    "/api/v1/auth/preferences",
    "/api/v1/modules",
}
_TOUCH_INTERVAL = timedelta(minutes=1)
# Sent by the portal on requests it makes on its own (a page refreshing itself, the classroom keep-alive) while
# nobody has used the page for a while: they don't keep the session from ending when idle.
BACKGROUND_HEADER = "x-smp-background"


def session_cookie_name() -> str:
    """The name of the session cookie: "__Host-smp_session" over HTTPS (the browser only takes a cookie of that
    name from this very host name with Secure and Path=/, so another host of the same parent domain can't plant
    one), the plain name for local development over http."""
    settings = get_settings()
    return f"__Host-{settings.session_cookie_name}" if settings.cookie_secure else settings.session_cookie_name


def legacy_session_cookie_name() -> str | None:
    """The cookie's name before the __Host- prefix, still read for the sessions started before it (see
    session_token); None when that is the current name anyway."""
    name = get_settings().session_cookie_name
    return None if name == session_cookie_name() else name


def session_token(conn: HTTPConnection) -> tuple[str, bool] | None:
    """The session token the browser sent, and whether it came under the old unprefixed name. That one is
    only honoured for sessions started before the upgrade (AuthSession.unprefixed_cookie), so it ends with them."""
    if token := conn.cookies.get(session_cookie_name()):
        return token, False
    if (legacy := legacy_session_cookie_name()) and (token := conn.cookies.get(legacy)):
        return token, True
    return None


class ScopedRole(NamedTuple):
    """One role assignment of a user: org-wide when both ids are None."""

    role: str
    room_id: uuid.UUID | None = None
    building_id: uuid.UUID | None = None


@dataclass
class Principal:
    """An authenticated caller: a user (browser session) or a service (API token).

    What a caller may do is split by where the grant applies (see Permission in
    smp/core/module.py for the three kinds of permission):
      global_perms    everywhere ("*" = everything: admin)
      room_perms      per room (room-scoped permissions of room- and building-scoped roles;
                      a building's room-scoped permissions are expanded to its rooms)
      building_perms  per building (building-level permissions of building-scoped roles,
                      and of room-scoped roles for the building their room is in)
      room_buildings  room -> building for the rooms of the buildings in building_perms,
                      so a building grant can be checked for a room
    """

    kind: str  # "user" | "token"
    id: uuid.UUID
    org_id: uuid.UUID
    name: str
    global_perms: frozenset[str]
    room_perms: dict[uuid.UUID, frozenset[str]] = field(default_factory=dict)
    building_perms: dict[uuid.UUID, frozenset[str]] = field(default_factory=dict)
    room_buildings: dict[uuid.UUID, uuid.UUID] = field(default_factory=dict)
    roles: list[ScopedRole] = field(default_factory=list)
    must_change_password: bool = False
    # Modules the principal's unit switched off: their permissions are gone, "*" included.
    off_modules: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if self.off_modules:
            self.global_perms = frozenset(p for p in self.global_perms if self._on(p))
            self.room_perms = {k: frozenset(p for p in v if self._on(p)) for k, v in self.room_perms.items()}
            self.building_perms = {k: frozenset(p for p in v if self._on(p)) for k, v in self.building_perms.items()}

    def _on(self, perm: str) -> bool:
        # Permission codes always start with "<module>." (ModuleRegistry._add).
        return perm == "*" or perm.split(".", 1)[0] not in self.off_modules

    def can(self, perm: str, room_id: uuid.UUID | None = None, building_id: uuid.UUID | None = None) -> bool:
        """Org-wide check, or (when room_id / building_id is given) org-wide OR granted
        for that room (directly or through its building) OR for that building."""
        if not self._on(perm):
            return False
        if "*" in self.global_perms or perm in self.global_perms:
            return True
        if room_id is not None:
            if perm in self.room_perms.get(room_id, frozenset()):
                return True
            room_building = self.room_buildings.get(room_id)
            if room_building is not None and perm in self.building_perms.get(room_building, frozenset()):
                return True
        return building_id is not None and perm in self.building_perms.get(building_id, frozenset())

    def holds_all(self, perms: frozenset[str] | set[str]) -> bool:
        """Is every one of `perms` granted org-wide? Permissions of a module the unit
        switched off don't count: nobody here has them."""
        return all(self.can(p) for p in perms if self._on(p))

    def can_anywhere(self, perm: str) -> bool:
        return (
            self.can(perm)
            or any(perm in p for p in self.room_perms.values())
            or any(perm in p for p in self.building_perms.values())
        )

    def rooms_with(self, perm: str) -> set[uuid.UUID] | None:
        """Rooms where perm applies; None means all rooms (org-wide grant).
        Use it to filter list endpoints."""
        if self.can(perm):
            return None
        rooms = {room for room, perms in self.room_perms.items() if perm in perms}
        rooms |= {
            room for room, b in self.room_buildings.items() if perm in self.building_perms.get(b, frozenset())
        }
        return rooms

    def buildings_with(self, perm: str) -> set[uuid.UUID] | None:
        """Buildings where perm applies; None means all buildings (org-wide grant)."""
        if self.can(perm):
            return None
        return {b for b, perms in self.building_perms.items() if perm in perms}

    @property
    def scope_building_ids(self) -> set[uuid.UUID]:
        """Every building the principal holds a building-scoped role in."""
        return {r.building_id for r in self.roles if r.building_id is not None}

    def all_permissions(self, registry: ModuleRegistry) -> list[str]:
        if "*" in self.global_perms:
            return sorted(p for p in registry.permissions if self._on(p))
        return sorted(self.global_perms)


class Ctx:
    def __init__(
        self,
        request: Request,
        db: AsyncSession,
        principal: Principal | None,
        org_id: uuid.UUID,
    ):
        self.request = request
        self.db = db
        self._principal = principal
        self.org_id = org_id
        self.registry: ModuleRegistry = request.app.state.registry
        self.bus: EventBus = request.app.state.bus
        self._pending: list[Event] = []

    @property
    def principal(self) -> Principal:
        """The signed-in user or API token. Only public_ctx() has none, and its routes never ask."""
        if self._principal is None:
            raise RuntimeError("no principal in a public context")
        return self._principal

    # ---- authorization
    def check(self, perm: str, room_id: uuid.UUID | None = None, building_id: uuid.UUID | None = None) -> None:
        if self._principal is None or not self._principal.can(perm, room_id, building_id):
            raise AppError(status.HTTP_403_FORBIDDEN, "permission.missing", f"missing permission {perm}", permission=perm)

    # ---- org-scoped data access
    @overload
    def select(self, model: type[T]) -> Select[T]: ...
    @overload
    def select(self, model: type[T], *extra: Any) -> Select[T, *tuple[Any, ...]]: ...
    def select(self, model: type[T], *extra: Any) -> Select[T, *tuple[Any, ...]]:
        """select(model) already filtered to this org."""
        return select(model, *extra).where(model.org_id == self.org_id)  # type: ignore[attr-defined]

    async def get(self, model: type[T], id: uuid.UUID) -> T:
        """Fetch by primary key within this org, or 404."""
        obj = await self.db.get(model, id)
        if obj is None or obj.org_id != self.org_id:  # type: ignore[attr-defined]
            raise AppError(status.HTTP_404_NOT_FOUND, "not_found", f"{model.__name__} not found", entity=model.__name__)
        return obj

    async def get_org(self) -> Organization:
        org = await self.db.get(Organization, self.org_id)
        assert org is not None
        return org

    async def module_on(self, name: str) -> bool:
        """Is the module present and switched on for this unit (smp.core.orgs.module_on)?"""
        return module_on(self.registry, await self.get_org(), name)

    # ---- settings
    async def settings(self, module: str) -> BaseModel:
        mod = self.registry.get(module)
        if mod is None or mod.settings_model is None:
            raise KeyError(f"module {module!r} has no settings")
        row = await self.db.get(ModuleSetting, (self.org_id, module))
        return mod.settings_model.model_validate(row.data if row else {})

    # ---- audit & events
    def audit(
        self,
        action: str,
        target: Any = None,
        details: dict[str, Any] | None = None,
        *,
        target_type: str | None = None,
        target_id: Any = None,
        building_ids: list[uuid.UUID] | None = None,
        actor: tuple[str, str] | None = None,
    ) -> None:
        """Record an audit entry in the current transaction (committed with the change).
        `target` may be an ORM object; its class name and id are recorded. `actor` (type, name) names who
        acted when no user is behind the request (an agent's signed request).

        building_ids says which buildings the entry is about (their managers may read
        it); NULL means an org-level entry. Without it they come from the target: a
        Building is its own; an object with a building_id (Room, Policy...) has that
        one; one with a room_id (Device, software assignment...) has its room's
        building, looked up by the INSERT itself (the table is append-only, so it can't
        be filled in later)."""
        if target is not None:
            target_type = target_type or type(target).__name__.lower()
            target_id = target_id if target_id is not None else getattr(target, "id", None)
        p = self._principal  # None in a public context
        self.db.add(
            AuditLog(
                org_id=self.org_id,
                actor_type=actor[0] if actor else p.kind if p else "anonymous",
                actor_id=str(p.id) if p and not actor else None,
                actor_name=actor[1] if actor else p.name if p else "",
                action=action,
                target_type=target_type,
                target_id=str(target_id) if target_id is not None else None,
                details=details or {},
                building_ids=audit_building_ids(target, building_ids),  # type: ignore[arg-type]
                ip=client_ip(self.request),
                user_agent=(self.request.headers.get("user-agent") or "")[:400] or None,
            )
        )

    def emit(self, subject: str, payload: dict[str, Any]) -> None:
        """Queue an event; it is published only after commit() succeeds."""
        self._pending.append(Event(subject=subject, org_id=self.org_id, payload=payload))

    async def commit(self) -> None:
        await self.db.commit()
        pending, self._pending = self._pending, []
        for ev in pending:
            await self.bus.publish(ev)


def audit_building_ids(target: Any, explicit: list[uuid.UUID] | None) -> Any:
    """The AuditLog.building_ids value for a target: a list, a SQL expression that
    yields one when the row is inserted, or None (an org-level entry)."""
    if explicit is not None:
        return list(explicit)
    if target is None:
        return None
    if isinstance(target, Building):
        return [target.id]
    if (building_id := getattr(target, "building_id", None)) is not None:
        return [building_id]
    if (room_id := getattr(target, "room_id", None)) is not None:
        # NULL (not {NULL}) when the room is in no building.
        return (
            select(case((Room.building_id.is_not(None), pg_array([Room.building_id])), else_=None))
            .where(Room.id == room_id)
            .scalar_subquery()
        )
    return None


def client_ip(request: Request) -> str | None:
    # Behind a reverse proxy, run uvicorn with --forwarded-allow-ips so this is the real client.
    return request.client.host if request.client else None


# --------------------------------------------------------------------------- authentication


async def _off_modules(db: AsyncSession, org_id: uuid.UUID) -> frozenset[str]:
    org = await db.get(Organization, org_id)  # a primary-key get: no query when the unit is already loaded
    return frozenset(org.disabled_modules or ()) if org else frozenset()


async def principal_for_user(db: AsyncSession, user: User, registry: ModuleRegistry) -> Principal:
    global_perms: set[str] = set()
    room_perms: dict[uuid.UUID, set[str]] = {}
    building_perms: dict[uuid.UUID, set[str]] = {}
    building_roles: list[tuple[uuid.UUID, frozenset[str]]] = []
    room_roles: list[tuple[uuid.UUID, frozenset[str]]] = []
    for ra in user.roles:
        perms = registry.role_permissions(ra.role)
        if ra.building_id is not None:
            # Building assignment: room-scoped permissions per room (below), school-wide
            # data org-wide, the admin-type powers only inside that building. Never
            # global: a building-level permission must not leak to the whole school.
            building_roles.append((ra.building_id, perms))
            for p in perms:
                if registry.is_org_wide(p):
                    global_perms.add(p)
                elif not registry.is_room_scoped(p):
                    building_perms.setdefault(ra.building_id, set()).add(p)
        elif ra.room_id is None:
            global_perms |= perms
        else:
            room_roles.append((ra.room_id, perms))
    if room_roles:
        # Room assignment: room-scoped permissions only for that room, school-wide data
        # org-wide, and the rest (reading users, groups, policies...) inside the room's
        # building, as from a building assignment: a room of building A is no way to the
        # data of building B. Only a room in no building leaves the rest org-wide.
        rows = await db.execute(
            select(Room.id, Room.building_id).where(Room.org_id == user.org_id, Room.id.in_({r for r, _ in room_roles}))
        )
        building_of: dict[uuid.UUID, uuid.UUID | None] = {room_id: building_id for room_id, building_id in rows}
        for room_id, perms in room_roles:
            room_perms.setdefault(room_id, set()).update(p for p in perms if registry.is_room_scoped(p))
            building_id = building_of.get(room_id)
            for p in perms:
                if registry.is_room_scoped(p):
                    continue
                if building_id is None or registry.is_org_wide(p):
                    global_perms.add(p)
                else:
                    building_perms.setdefault(building_id, set()).add(p)
    room_buildings: dict[uuid.UUID, uuid.UUID] = {}
    if building_perms or building_roles:
        # Rooms are looked up now, so a room moved into a building is covered at once.
        rows = await db.execute(
            select(Room.id, Room.building_id).where(
                Room.org_id == user.org_id,
                Room.building_id.in_({b for b, _ in building_roles} | set(building_perms)),
            )
        )
        rooms_of: dict[uuid.UUID, list[uuid.UUID]] = {}
        for room_id, building_id in rows:
            assert building_id is not None
            room_buildings[room_id] = building_id
            rooms_of.setdefault(building_id, []).append(room_id)
        for building_id, perms in building_roles:
            scoped = {p for p in perms if registry.is_room_scoped(p)}
            for room_id in rooms_of.get(building_id, ()):
                room_perms.setdefault(room_id, set()).update(scoped)
    return Principal(
        kind="user",
        id=user.id,
        org_id=user.org_id,
        name=user.username,
        global_perms=frozenset(global_perms),
        room_perms={k: frozenset(v) for k, v in room_perms.items()},
        building_perms={k: frozenset(v) for k, v in building_perms.items()},
        room_buildings=room_buildings,
        roles=[ScopedRole(ra.role, ra.room_id, ra.building_id) for ra in user.roles],
        must_change_password=user.must_change_password,
        off_modules=await _off_modules(db, user.org_id),
    )


def check_origin(request: Request) -> None:
    """CSRF defence for cookie auth (in addition to SameSite=Strict): unsafe requests
    carrying an Origin header must come from our own host."""
    origin = request.headers.get("origin")
    if request.method in _SAFE_METHODS or not origin:
        return
    allowed = {o.strip() for o in get_settings().cors_origins.split(",") if o.strip()}
    if origin in allowed:
        return
    if urlsplit(origin).netloc != request.headers.get("host"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "cross-origin request rejected")


# How many tokens deep a token minted by a token may be found (a longer chain is refused).
_MAX_TOKEN_CHAIN = 16


async def _creator_ok(db: AsyncSession, token: ApiToken) -> bool:
    """Does whoever created the token still stand behind it? Up the chain of tokens that
    minted tokens, none may be revoked, and the user at its top must exist and not be
    disabled. A token made with the `smp` command has no creator."""
    creator = token.created_by
    for _ in range(_MAX_TOKEN_CHAIN):
        if creator is None:
            return True
        if (parent := await db.get(ApiToken, creator)) is not None:
            if parent.revoked_at is not None:
                return False
            creator = parent.created_by
            continue
        user = await db.get(User, creator)
        return user is not None and not user.disabled
    return False


async def _principal_from_bearer(db: AsyncSession, token: str, registry: ModuleRegistry) -> Principal | None:
    row = (await db.execute(select(ApiToken).where(ApiToken.token_hash == hash_token(token)))).scalar_one_or_none()
    now = utcnow()
    if row is None or row.revoked_at is not None or (row.expires_at and row.expires_at <= now):
        return None
    if not await _creator_ok(db, row):
        return None
    if row.last_used_at is None or now - row.last_used_at > _TOUCH_INTERVAL:
        row.last_used_at = now
        await db.commit()
    perms = frozenset(p for p in row.permissions if p in registry.permissions)
    off = await _off_modules(db, row.org_id)
    return Principal(
        kind="token", id=row.id, org_id=row.org_id, name=f"token:{row.name}", global_perms=perms, off_modules=off
    )


async def _principal_from_cookie(
    db: AsyncSession, token: str, registry: ModuleRegistry, *, legacy: bool = False, active: bool = True
) -> Principal | None:
    """The user of a session cookie (see session_token). `active`: the request is someone using the page, so
    the session's idle time starts again; a background request doesn't do that."""
    sess = (
        await db.execute(select(AuthSession).where(AuthSession.token_hash == hash_token(token)))
    ).scalar_one_or_none()
    now = utcnow()
    if sess is None or sess.expires_at <= now or (legacy and not sess.unprefixed_cookie):
        return None
    idle = get_settings().session_idle_minutes
    if idle > 0 and now - sess.last_seen_at > timedelta(minutes=idle):
        return None
    user = await db.get(User, sess.user_id)
    if user is None or user.disabled:
        return None
    if active and now - sess.last_seen_at > _TOUCH_INTERVAL:
        sess.last_seen_at = now
        await db.commit()
    return await principal_for_user(db, user, registry)


async def host_org(request: HTTPConnection, db: AsyncSession) -> Organization | None:
    """The unit this request's Host header serves (orgs.resolve_org), looked up once per request."""
    if not hasattr(request.state, "host_org"):
        request.state.host_org = await resolve_org(db, request.headers.get("host"))
    return request.state.host_org


async def _belongs_to_host(request: Request, db: AsyncSession, principal: Principal) -> bool:
    """Is the principal (a user's session or an API token) of the school this host name serves?
    Several schools can share a server: a login of school A is no login on school B's host name,
    whichever way it got there (cookies are per host anyway; a Bearer token is not). A host no
    school answers on (several schools exist) is a 404, like everywhere (D-M11)."""
    org = await host_org(request, db)
    if org is None:
        raise unknown_unit()
    return org.id == principal.org_id


async def get_principal(request: Request, db: AsyncSession = Depends(get_session)) -> Principal:
    registry: ModuleRegistry = request.app.state.registry
    auth = request.headers.get("authorization", "")
    principal: Principal | None = None
    if auth.lower().startswith("bearer "):
        principal = await _principal_from_bearer(db, auth[7:].strip(), registry)
    elif cookie := session_token(request):
        check_origin(request)
        principal = await _principal_from_cookie(
            db, cookie[0], registry, legacy=cookie[1], active=request.headers.get(BACKGROUND_HEADER) != "1"
        )
    if principal is None:
        raise AppError(status.HTTP_401_UNAUTHORIZED, "auth.not_authenticated", "not authenticated")
    if not await _belongs_to_host(request, db, principal):
        raise AppError(status.HTTP_401_UNAUTHORIZED, "auth.not_authenticated", "not authenticated")
    if principal.must_change_password and request.url.path not in _ALLOWED_DURING_PASSWORD_CHANGE:
        raise AppError(status.HTTP_403_FORBIDDEN, "auth.password_change_required", "password change required")
    return principal


async def get_ctx(
    request: Request,
    db: AsyncSession = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> Ctx:
    return Ctx(request, db, principal, principal.org_id)


def websocket_origin_ok(websocket: Any) -> bool:
    """A browser WebSocket must come from a page of ours. WebSockets aren't covered by
    CORS, so (unlike check_origin for requests) a missing Origin is refused too:
    browsers always send one."""
    origin = websocket.headers.get("origin")
    if not origin:
        return False
    allowed = {o.strip() for o in get_settings().cors_origins.split(",") if o.strip()}
    return origin in allowed or urlsplit(origin).netloc == websocket.headers.get("host")


async def websocket_ctx(websocket: Any, db: AsyncSession) -> Ctx | None:
    """The signed-in user of a browser WebSocket (session cookie, our own Origin), as a
    Ctx for permission checks and audit entries; None if not allowed. `websocket` is a
    Starlette WebSocket: it has the headers, cookies, client and app a Ctx uses."""
    if not websocket_origin_ok(websocket):
        return None
    cookie = session_token(websocket)
    if not cookie:
        return None
    principal = await _principal_from_cookie(db, cookie[0], websocket.app.state.registry, legacy=cookie[1])
    if principal is None or principal.must_change_password:
        return None
    org = await resolve_org(db, websocket.headers.get("host"))
    if org is None or org.id != principal.org_id:
        return None
    return Ctx(websocket, db, principal, principal.org_id)


def require(*perms: str, any_room: bool = False) -> Callable[..., Awaitable[Ctx]]:
    """Dependency factory: authenticate and check permissions.

    any_room=False (default): the permission must be granted org-wide.
    any_room=True: a grant for at least one room is enough, and so is one for a
    building (or a building's rooms); the handler MUST then filter/check per room or
    building with ctx.principal.rooms_with(...) / buildings_with(...) or
    ctx.check(perm, room_id=..., building_id=...).
    """

    async def dep(ctx: Ctx = Depends(get_ctx)) -> Ctx:
        for perm in perms:
            ok = ctx.principal.can_anywhere(perm) if any_room else ctx.principal.can(perm)
            if not ok:
                raise AppError(status.HTTP_403_FORBIDDEN, "permission.missing", f"missing permission {perm}", permission=perm)
        return ctx

    return dep


def module_gate(name: str, always_open: tuple[str, ...] = ()) -> Callable[..., Awaitable[None]]:
    """Router-level dependency of a toggleable module: 404 `module.disabled` while the unit this request's Host
    serves has it switched off, so the module looks absent. It runs before any authentication on purpose
    (agent routes authenticate inside the handler). A host no unit answers on passes: the handler's own
    unit lookup refuses it (404 core.unknown_unit, 401, ...)."""

    # HTTPConnection: the routers of some modules have WebSocket routes too.
    async def dep(request: HTTPConnection, db: AsyncSession = Depends(get_session)) -> None:
        if always_open and request.url.path.endswith(always_open):
            return
        org = await host_org(request, db)
        if org is not None and not module_on(request.app.state.registry, org, name):
            raise module_disabled(name)

    return dep


def module_disabled(name: str) -> AppError:
    return AppError(status.HTTP_404_NOT_FOUND, "module.disabled", f"module {name!r} is switched off for this unit", module=name)


async def public_ctx(request: Request, db: AsyncSession = Depends(get_session)) -> Ctx:
    """Unauthenticated context bound to the school this host name serves (for public routes such
    as short-link redirects): 404 `core.unknown_unit` on a host no school answers on."""
    org = await require_org(
        db, request.headers.get("host"), none_exist=HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "not bootstrapped")
    )
    return Ctx(request, db, None, org.id)
