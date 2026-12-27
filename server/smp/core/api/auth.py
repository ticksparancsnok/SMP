# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)  # ruff: ignore[missing-copyright-notice, undocumented-public-module]
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import asyncio
import contextlib
import logging
import time
import uuid
from datetime import timedelta
from typing import Annotated, Literal, NoReturn

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import (
    AsyncSession,  # FastAPI resolves endpoint parameter types at runtime
)

from smp.core import roles as role_table
from smp.core.api.users import guests_available
from smp.core.config import get_settings
from smp.core.context import (
    Ctx,
    check_origin,
    client_ip,
    get_ctx,
    legacy_session_cookie_name,
    principal_for_user,
    session_cookie_name,
    session_token,
)
from smp.core.db import get_session, utcnow
from smp.core.errors import AppError
from smp.core.identity import LDAP_SOURCE, DirectoryPasswords, password_directory
from smp.core.models import (
    AuditLog,
    AuthSession,
    AuthSource,
    Building,
    Organization,
    Room,
    User,
)
from smp.core.orgs import the_org
from smp.core.otp import clear_otp
from smp.core.passwords import password_problem
from smp.core.security import (
    hash_password_async,
    hash_token,
    new_token,
    password_needs_rehash,
    verify_password_async,
)
from smp.core.throttle import LoginThrottle, name_digest
from smp.core.usernames import username_key

router = APIRouter(prefix="/auth", tags=["auth"])
log = logging.getLogger(__name__)


class LoginIn(BaseModel):  # ruff: ignore[undocumented-public-class]
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)
    # Accepted and ignored: there is one school per stack (old scripts may still send its slug).
    org: str | None = None


# The rows-per-page choices the UI offers (WEBUI/src/paging.ts PAGE_SIZES).
PageSize = Literal[10, 50, 100, 500]

# The UI languages (WEBUI/src/i18n/index.ts LOCALES).
Locale = Literal["hu", "en"]

# How the UI writes dates and times (WEBUI date/time fields).
DateFormat = Literal["ymd", "dmy", "mdy"]
TimeFormat = Literal["24h", "12h"]

# A list's key in the UI, e.g. "dns.blocklist" or "users".
PrefKey = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_.-]{1,64}$")]

# Far more lists than the UI has; keeps the stored JSON small
MAX_PAGE_SIZE_KEYS = 100


class PreferencesOut(BaseModel):
    """A user's own UI settings, stored on their account (users.preferences)."""  # ruff: ignore[line-too-long]

    page_size: dict[str, PageSize] = {}
    # None = not chosen on this account yet (the UI then keeps the browser's choice).  # ruff: ignore[line-too-long]
    locale: Locale | None = None
    favourite_rooms: list[uuid.UUID] = []  # shown first on the monitoring page
    date_format: DateFormat | None = None
    time_format: TimeFormat | None = None


class PreferencesPatch(BaseModel):
    """Merged into the stored preferences: only the fields sent change. A null page size
    removes that list's choice; "locale", "date_format" and "time_format": null forgets the choice;
    favourite_rooms replaces the list.
    """  # ruff: ignore[line-too-long, missing-blank-line-after-summary]

    model_config = ConfigDict(extra="forbid")

    page_size: dict[PrefKey, PageSize | None] = Field(default={}, max_length=MAX_PAGE_SIZE_KEYS)  # ruff: ignore[line-too-long]
    locale: Locale | None = None
    date_format: DateFormat | None = None
    time_format: TimeFormat | None = None
    favourite_rooms: list[uuid.UUID] | None = Field(None, max_length=50)


def _favourite_rooms(raw: object) -> list[uuid.UUID]:
    ids: list[uuid.UUID] = []
    for v in raw if isinstance(raw, list) else []:
        with contextlib.suppress(ValueError, TypeError, AttributeError):
            ids.append(uuid.UUID(v))
    return ids[:50]


def _preferences(user: User | None) -> PreferencesOut:
    # Unknown or no-longer-valid stored values are dropped rather than failing /auth/me.  # ruff: ignore[line-too-long]
    raw = (user.preferences if user else None) or {}
    stored_sizes = raw.get("page_size")
    sizes = stored_sizes if isinstance(stored_sizes, dict) else {}
    locale = raw.get("locale") if raw.get("locale") in {"hu", "en"} else None
    date_format = raw.get("date_format") if raw.get("date_format") in {"ymd", "dmy", "mdy"} else None
    time_format = raw.get("time_format") if raw.get("time_format") in {"24h", "12h"} else None
    return PreferencesOut(
        page_size={k: v for k, v in sizes.items() if v in {10, 50, 100, 500}},
        locale=locale,
        date_format=date_format,
        time_format=time_format,
        favourite_rooms=_favourite_rooms(raw.get("favourite_rooms")),
    )


class MeOut(BaseModel):  # ruff: ignore[undocumented-public-class]
    id: uuid.UUID
    kind: str
    username: str
    display_name: str
    org_id: uuid.UUID
    org_name: str
    roles: list[dict[str, str | None]]
    permissions: list[str]
    room_permissions: dict[str, list[str]]
    # Building-level permissions per building (of building-scoped roles, and of room-scoped
    # ones for their room's building), and which building each room of those buildings is
    # in (room id -> building id).
    building_permissions: dict[str, list[str]] = {}
    room_buildings: dict[str, str] = {}
    must_change_password: bool = False
    preferences: PreferencesOut = PreferencesOut()
    guests_available: bool = False  # the guest role can be given (the school has SMP's own domain); the role picker hides it else


class PasswordChangeIn(BaseModel):  # ruff: ignore[undocumented-public-class]
    current_password: str
    new_password: str = Field(min_length=8, max_length=1024)


def _attempted_name(user: User | None, typed: str) -> str:
    """The name a login attempt is recorded under (audit log, server log). A name that is no account is left
    out: people type their password into the username field, and every admin reads the failed sign-ins."""
    if user is not None:
        return user.username
    return f"(no such account, {len(typed)} characters)"


def _audit_login(  # ruff: ignore[too-many-arguments, too-many-positional-arguments]
    db: AsyncSession,
    request: Request,
    org_id,
    user: User | None,
    username: str,
    ok: bool,
    reason=""
) -> None:
    details: dict[str, str] = {"reason": reason} if reason else {}
    if user is None and not ok:
        # Not the name, but what finds its failure counter again after a restart (smp/core/throttle.py).
        details["name_digest"] = name_digest(username)
    db.add(
        AuditLog(
            org_id=org_id,
            actor_type="user" if user else "anonymous",
            actor_id=str(user.id) if user else None,
            actor_name=_attempted_name(user, username),
            action="core.auth.login" if ok else "core.auth.login_failed",
            target_type="user" if user else None,
            target_id=str(user.id) if user else None,
            details=details,
            ip=client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:400] or None,
        )
    )


async def _start_session(db: AsyncSession, request: Request, response: Response, user: User) -> None:
    """Create a session row and set its cookie (the caller commits)."""
    settings = get_settings()
    token, token_hash = new_token("smps")
    db.add(
        AuthSession(
            org_id=user.org_id,
            user_id=user.id,
            token_hash=token_hash,
            expires_at=utcnow() + timedelta(hours=settings.session_ttl_hours),
            ip=client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:400] or None,
        )
    )
    response.set_cookie(
        session_cookie_name(),
        token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )
    _delete_legacy_cookie(response)


def _delete_legacy_cookie(response: Response) -> None:
    """Drop the session cookie of the name before the __Host- prefix (context.session_token), if the browser has one."""
    if legacy := legacy_session_cookie_name():
        response.delete_cookie(legacy, path="/", secure=get_settings().cookie_secure, httponly=True, samesite="strict")


def _find_user(candidates: list[User], typed: str) -> User | None:
    """The account a login names: usernames don't differ by case (smp/core/usernames.py). A database from
    before that rule may still hold two names differing only in case: then only the exact one is either."""
    exact = [u for u in candidates if u.username == typed.strip()]
    if exact:
        return exact[0]
    return candidates[0] if len(candidates) == 1 else None


# How many seconds it takes to send a response for any kind of invalid login.
# This shoud be slower successful login on purpose.
# All invalid paths login can take should take the same time.
LOGIN_PENALTY_SECONDS: float = 1.0


@router.post("/login", response_model=MeOut)
async def login(body: LoginIn, request: Request, response: Response, db: Annotated[AsyncSession, Depends(get_session)]) -> MeOut:  # ruff: ignore[line-too-long, undocumented-public-function]
    deadline = time.perf_counter() + LOGIN_PENALTY_SECONDS

    throttle: LoginThrottle = request.app.state.login_throttle
    bad = AppError(status.HTTP_401_UNAUTHORIZED, "auth.invalid_credentials", "invalid username or password")  # ruff: ignore[line-too-long]
    ip = client_ip(request) or "unknown"

    # The one school. Cheap, and before the throttle because the account counters are per school.
    org = await the_org(db)

    # Checked before any hashing, and identical for existing and unknown  # ruff: ignore[line-too-long]
    # usernames, so it's no enumeration oracle. A locked account refuses even the  # ruff: ignore[line-too-long]
    # right password (see smp/core/throttle.py for the lockout trade-off).
    if not throttle.allowed(ip, body.username, org.id if org else None):
        await asyncio.sleep(deadline - time.perf_counter())
        raise AppError(status.HTTP_429_TOO_MANY_REQUESTS, "auth.too_many_attempts", "too many login attempts, try again later")  # ruff: ignore[line-too-long]
    throttle.record_attempt(ip)

    if org is None:
        await asyncio.sleep(deadline - time.perf_counter())
        raise bad
    # Counted against the account until its outcome is recorded: parallel attempts are no extra guesses.
    with throttle.checking(body.username, org.id):
        return await _check_login(body, request, response, db, org, deadline)


async def _check_login(  # ruff: ignore[too-many-arguments, too-many-positional-arguments]
    body: LoginIn, request: Request, response: Response, db: AsyncSession, org: Organization, deadline: float
) -> MeOut:
    registry = request.app.state.registry
    throttle: LoginThrottle = request.app.state.login_throttle
    bad = AppError(status.HTTP_401_UNAUTHORIZED, "auth.invalid_credentials", "invalid username or password")  # ruff: ignore[line-too-long]
    ip = client_ip(request) or "unknown"

    # Whatever the case and surrounding spaces it is typed with (a phone writes "Anna"), as in the domain.
    candidates = (
        await db.execute(select(User).where(User.org_id == org.id, func.lower(User.username) == username_key(body.username)))
    ).scalars().all()
    user = _find_user(list(candidates), body.username)

    now = utcnow()
    ok, reason = False, "unknown or disabled user"
    refused: AppError | None = None  # a provider that can say more than "wrong": a locked or unreachable domain account
    provider = request.app.state.identity_providers.get(user.auth_source) if user is not None else None
    asked_dc = False  # the domain controller was asked (a domain user's check): it answered, or `refused` says it didn't
    if (user is not None) and (not user.disabled) and (provider is not None):
        asked_dc = user.auth_source == LDAP_SOURCE
        checked_hash = user.password_hash
        try:
            ok = await provider.verify_password(user, body.password)
        except AppError as e:
            refused, reason = e, e.code
        else:
            reason = "bad password"
        # Every provider: a one-time password stops working when it expires.
        if ok and user.otp_expires_at is not None and user.otp_expires_at <= now:
            ok, reason = False, "one-time password expired"
        # The password may have been changed while it was checked (a change ends every session, and this one is
        # not there yet). The user's row stays locked until the session is stored, and a change locks it too:
        # either the change comes first and this login fails, or the login does and the change ends its session.
        if ok:
            current = await db.execute(select(User.password_hash).where(User.id == user.id).with_for_update())
            if current.scalar_one_or_none() != checked_hash:
                ok, reason = False, "password changed meanwhile"
    else:
        # The same hashing, and the same wait for a free hash slot, as a wrong password (smp/core/security.py).
        await verify_password_async(None, body.password)

    if not ok:
        directory = request.app.state.identity_providers.get(LDAP_SOURCE)
        if refused is None and not asked_dc and (outage := getattr(directory, "login_outage", None)) is not None:
            # A school with a domain whose controller is down answers every failed login with the same 503, not only
            # those of domain accounts: else 401 against 503 would tell which names are domain accounts.
            if (refused := await outage(body.password)) is not None:
                reason = f"{reason}; {refused.code}"
        # Counted alike whatever the answer: a 503 only for domain accounts would let their counters stand still.
        throttle.record_failure(body.username, org=org.id)
        _audit_login(db, request, org.id, user, body.username, False, reason)
        try:
            await db.commit()
        except Exception:
            # Never let a DB hiccup turn a failed login into a 500 or lose the trace:
            # fall back to the server log, still answer like any failed login.
            log.exception("could not write login_failed audit entry: user=%r ip=%s reason=%s",
                          _attempted_name(user, body.username), ip, reason)
            await db.rollback()
        await asyncio.sleep(deadline - time.perf_counter())
        raise refused or bad

    # This should be the case :D
    assert user is not None  # ruff: ignore[assert]
    if role_table.is_guest(ra.role for ra in user.roles):  # shared accounts for the domain PCs only
        _audit_login(db, request, org.id, user, body.username, False, "guest accounts have no web login")
        await db.commit()
        raise AppError(status.HTTP_403_FORBIDDEN, "auth.guest_no_web", "guest accounts cannot sign in to the web portal")
    throttle.record_success(body.username, org=org.id)

    user.last_login_at = now
    if (
        not user.must_change_password  # an OTP/admin-set password is about to be replaced anyway
        and user.auth_source == AuthSource.LOCAL
        and user.password_hash
        and password_needs_rehash(user.password_hash)
    ):
        user.password_hash = await hash_password_async(body.password)
    await _start_session(db, request, response, user)
    _audit_login(db, request, org.id, user, body.username, True)
    await db.commit()
    return await _me(db, await principal_for_user(db, user, registry), user, org, registry, request.app)


@router.post("/logout", status_code=204)
async def logout(request: Request, response: Response, db: AsyncSession = Depends(get_session)):
    """Deliberately does not require a valid session: if it already expired the
    user should still end up logged out (cookie cleared) instead of getting a 401."""
    settings = get_settings()
    check_origin(request)
    if cookie := session_token(request):
        sess = (
            await db.execute(select(AuthSession).where(AuthSession.token_hash == hash_token(cookie[0])))
        ).scalar_one_or_none()
        if sess is not None:
            user = await db.get(User, sess.user_id)
            db.add(
                AuditLog(
                    org_id=sess.org_id,
                    actor_type="user",
                    actor_id=str(sess.user_id),
                    actor_name=user.username if user else "",
                    action="core.auth.logout",
                    ip=client_ip(request),
                    user_agent=(request.headers.get("user-agent") or "")[:400] or None,
                )
            )
            await db.delete(sess)
            await db.commit()
    response.delete_cookie(session_cookie_name(), path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")
    _delete_legacy_cookie(response)


@router.get("/me", response_model=MeOut)
async def me(ctx: Ctx = Depends(get_ctx)):
    p = ctx.principal
    assert p is not None
    org = await ctx.db.get(Organization, ctx.org_id)
    user = await ctx.db.get(User, p.id) if p.kind == "user" else None
    return await _me(ctx.db, p, user, org, ctx.registry, ctx.request.app)


@router.post("/password", status_code=204)
async def change_password(body: PasswordChangeIn, response: Response, ctx: Ctx = Depends(get_ctx)):
    p = ctx.principal
    if p is None or p.kind != "user":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "only users have passwords")
    user = await ctx.get(User, p.id)
    if role_table.is_guest(ra.role for ra in user.roles):
        raise AppError(status.HTTP_403_FORBIDDEN, "auth.guest_password_fixed", "a guest's password is fixed")
    domain = user.auth_source == LDAP_SOURCE  # the password is in the domain, and changed there
    directory = password_directory(ctx.request.app)
    if user.auth_source not in (AuthSource.LOCAL, LDAP_SOURCE):
        raise AppError(status.HTTP_400_BAD_REQUEST, "auth.external_password", "password is managed by an external directory")
    if domain and get_settings().external_dc:  # the password is changed in the external AD, never by SMP
        raise AppError(status.HTTP_400_BAD_REQUEST, "auth.external_password", "password is managed by an external directory")
    if domain and directory is None:
        raise AppError(
            status.HTTP_503_SERVICE_UNAVAILABLE, "directory.unavailable", "The domain controller cannot be reached right now."
        )
    # The same per-account counter as the login (smp/core/throttle.py), so an open
    # session (a teacher's unlocked PC) can't be used to guess the account's password.
    throttle: LoginThrottle = ctx.request.app.state.login_throttle
    ip = client_ip(ctx.request) or "unknown"
    if not throttle.allowed(ip, user.username, user.org_id):
        raise AppError(status.HTTP_429_TOO_MANY_REQUESTS, "auth.too_many_attempts", "too many attempts, try again later")
    throttle.record_attempt(ip)

    # Counted against the account until its outcome is recorded, as in the login.
    with throttle.checking(user.username, user.org_id):
        await _change_password(body, response, ctx, user, domain, directory)


async def _change_password(  # ruff: ignore[too-many-arguments, too-many-positional-arguments]
    body: PasswordChangeIn, response: Response, ctx: Ctx, user: User, domain: bool, directory: DirectoryPasswords | None
) -> None:
    throttle: LoginThrottle = ctx.request.app.state.login_throttle

    async def wrong_current() -> NoReturn:
        throttle.record_failure(user.username, org=user.org_id)
        ctx.audit("core.auth.password_change_failed", user, {"reason": "wrong current password"})
        if throttle.locked(user.username, user.org_id):
            # Locked like after failed logins; and whoever is guessing loses the session.
            await ctx.db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
            ctx.audit("core.auth.sessions_ended", user, {"reason": "too many wrong current passwords"})
            await ctx.commit()
            raise AppError(status.HTTP_429_TOO_MANY_REQUESTS, "auth.too_many_attempts", "too many attempts, try again later")
        await ctx.commit()
        raise AppError(status.HTTP_400_BAD_REQUEST, "auth.wrong_current_password", "The current password is incorrect.")

    if not domain:
        checked_hash = user.password_hash
        if not await verify_password_async(checked_hash, body.current_password):
            await wrong_current()
        throttle.record_success(user.username, org=user.org_id)
    if body.new_password == body.current_password:
        raise AppError(
            status.HTTP_400_BAD_REQUEST, "auth.password_unchanged", "The new password must be different from the current one."
        )
    if problem := password_problem(body.new_password, user.username):
        raise AppError.from_problem(status.HTTP_400_BAD_REQUEST, problem)
    if domain:
        # SMP's rules are met; the domain checks the current password (a bind) and has its own rules too.
        assert directory is not None  # ruff: ignore[assert]
        try:
            await directory.change_password(ctx.db, user, body.current_password, body.new_password)
        except AppError as e:
            if e.code == "auth.wrong_current_password":
                await wrong_current()
            if e.code == "directory.password_rejected":
                throttle.record_success(user.username, org=user.org_id)  # the current one was right
            raise
        throttle.record_success(user.username, org=user.org_id)
    else:
        new_hash = await hash_password_async(body.new_password)
        # Locked until the commit: a login that checked the old password meanwhile fails, or its session is ended below.
        current = await ctx.db.execute(select(User.password_hash, User.disabled).where(User.id == user.id).with_for_update())
        # An admin's reset (or a disabled account) that came meanwhile wins: the password checked above is no longer the one.
        if current.one_or_none() != (checked_hash, False):
            raise AppError(status.HTTP_409_CONFLICT, "auth.password_changed_meanwhile", "the password was changed meanwhile; sign in again")
        user.password_hash = new_hash
    was_forced = user.must_change_password
    user.must_change_password = False
    clear_otp(user)
    # Rotate the session: end every session of this user (including this one) and
    # start a fresh one, so a token known to anyone else stops working.
    await ctx.db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
    await _start_session(ctx.db, ctx.request, response, user)
    ctx.audit("core.auth.password_change", user, {"forced": was_forced, **({"directory": True} if domain else {})})
    await ctx.commit()


@router.patch("/preferences", response_model=PreferencesOut)
async def update_preferences(body: PreferencesPatch, ctx: Ctx = Depends(get_ctx)):
    """Save the signed-in user's own UI settings (not audited: they change nothing
    for anyone else). API tokens have no account to store them on."""
    p = ctx.principal
    if p is None or p.kind != "user":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "only users have preferences")
    user = await ctx.get(User, p.id)
    current = _preferences(user)
    sizes = dict(current.page_size)
    for key, size in body.page_size.items():
        if size is None:
            sizes.pop(key, None)
        else:
            sizes[key] = size
    if len(sizes) > MAX_PAGE_SIZE_KEYS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "too many saved page sizes")
    locale = body.locale if "locale" in body.model_fields_set else current.locale
    date_format = body.date_format if "date_format" in body.model_fields_set else current.date_format
    time_format = body.time_format if "time_format" in body.model_fields_set else current.time_format
    favourites = body.favourite_rooms if body.favourite_rooms is not None else current.favourite_rooms
    updated = PreferencesOut(page_size=sizes, locale=locale, date_format=date_format, time_format=time_format, favourite_rooms=favourites)  # ruff: ignore[line-too-long]
    # Assign a new dict: in-place changes to a JSON column are not detected.
    user.preferences = {**(user.preferences or {}), **updated.model_dump(mode="json")}
    await ctx.commit()
    return updated


async def _me(db: AsyncSession, p, user: User | None, org, registry, app) -> MeOut:
    # Names of the caller's own role scopes: a student has no core.buildings.read to look them up.
    names: dict[uuid.UUID, str] = {}
    for model, ids in ((Building, {r.building_id for r in p.roles}), (Room, {r.room_id for r in p.roles})):
        if ids := ids - {None}:
            names |= dict((await db.execute(select(model.id, model.name).where(model.id.in_(ids)))).all())
    return MeOut(
        id=p.id,
        kind=p.kind,
        username=user.username if user else p.name,
        display_name=user.display_name if user else p.name,
        org_id=org.id,
        org_name=org.name,
        roles=[
            {
                "role": r.role,
                "room_id": str(r.room_id) if r.room_id else None,
                "building_id": str(r.building_id) if r.building_id else None,
                "scope_name": names.get(r.room_id or r.building_id),
            }
            for r in p.roles
        ],
        permissions=p.all_permissions(registry),
        room_permissions={str(k): sorted(v) for k, v in p.room_perms.items()},
        building_permissions={str(k): sorted(v) for k, v in p.building_perms.items()},
        room_buildings={str(k): str(v) for k, v in p.room_buildings.items()},
        must_change_password=bool(user and user.must_change_password),
        preferences=_preferences(user),
        guests_available=guests_available(app),
    )
