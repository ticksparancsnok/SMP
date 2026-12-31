# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The login and its sessions: parallel attempts, the counters after a restart, the same work for every
failed login, the cookie's name, the idle timeout, and usernames that differ only in case."""

import asyncio
import time
import uuid
from datetime import timedelta

import asyncpg
import httpx
import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from smp.core import db
from smp.core.config import get_settings
from smp.core.db import utcnow
from smp.core.models import AuthSession, Organization, User
from smp.core.security import hash_password, verify_password
from smp.core.throttle import name_digest, seed_throttle_from_audit
from tests.conftest import ADMIN_PW, LOGIN_PENALTY_SECONDS, TEST_DB_URL, make_client
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql
from tests.test_xlsx import post_import, xlsx


def client_from(app, ip: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 40000)), base_url="http://test")


async def login(c, username, password, **extra):
    return await c.post("/api/v1/auth/login", json={"username": username, "password": password, **extra})


async def failed_logins(admin) -> list[dict]:
    return (await admin.get("/api/v1/audit", params={"action": "core.auth.login_failed", "limit": 1000})).json()


# --------------------------------------------------------------------------- the fixed time of a failed login


async def test_every_failed_login_is_answered_after_the_same_fixed_time(app, org, monkeypatch):
    """conftest.py sets the wait to 0 for the other tests: here it is the server's own again."""
    assert LOGIN_PENALTY_SECONDS >= 1.0
    for _ in range(5):  # lock one name, while failures are still free
        async with client_from(app, "10.3.3.3") as c:
            assert (await login(c, "locked-name", "wrong")).status_code == 401
    monkeypatch.setattr("smp.core.api.auth.LOGIN_PENALTY_SECONDS", LOGIN_PENALTY_SECONDS)

    async def timed(username: str, password: str) -> tuple[int, float]:
        async with client_from(app, "10.4.4.4") as c:
            start = time.perf_counter()
            status = (await login(c, username, password)).status_code
            return status, time.perf_counter() - start

    # a wrong password, an unknown name, a locked one (all at once, so the test waits only once)
    answers = await asyncio.gather(timed("admin", "wrong"), timed("nobody-here", "wrong"), timed("locked-name", "wrong"))
    assert [status for status, _ in answers] == [401, 401, 429]
    assert all(seconds >= LOGIN_PENALTY_SECONDS - 0.01 for _, seconds in answers), answers


# --------------------------------------------------------------------------- parallel attempts


async def test_parallel_wrong_logins_get_no_more_guesses(app, org):
    """A burst of wrong passwords at once gets as many guesses as the same ones one after the other."""
    async def one(i: int) -> int:
        async with client_from(app, f"2001:db8:{i}::1") as c:  # many senders: the per-IP limit doesn't stop them
            return (await login(c, "admin", f"guess-{i}")).status_code

    codes = await asyncio.gather(*(one(i) for i in range(12)))
    assert sorted(codes) == [401] * 5 + [429] * 7
    async with client_from(app, "10.9.9.9") as c:
        assert (await login(c, "admin", ADMIN_PW)).status_code == 429  # locked like after five in a row


def test_logins_being_checked_count_against_the_account():
    from smp.core.throttle import LoginThrottle

    t = LoginThrottle(max_failures=3, lockout_seconds=60, ip_per_minute=100, clock=lambda: 1000.0)
    t.record_failure("anna")
    with t.checking("anna"):
        assert t.allowed("ip", "Anna")
        with t.checking("ANNA "):
            assert not t.allowed("ip", "anna")  # 1 failure + 2 being checked: the third may not start
            assert t.allowed("ip", "bela")
        assert t.allowed("ip", "anna")  # one finished without a failure
    with t.checking("anna"):
        t.record_failure("anna")
    assert t.allowed("ip", "anna") and not t._checking
    t.record_failure("anna")
    assert t.locked("anna")


# --------------------------------------------------------------------------- after a restart


async def test_unknown_names_stay_locked_after_a_restart_like_real_ones(app, admin):
    for name in ("admin", "no.such.user"):
        async with client_from(app, "10.5.5.5") as c:
            for _ in range(5):
                assert (await login(c, name, "wrong")).status_code == 401
    rows = [e for e in await failed_logins(admin) if e["actor_type"] == "anonymous"]
    assert rows and all("no.such.user" not in str(e) for e in rows)  # what was typed is not kept
    assert {e["details"]["name_digest"] for e in rows} == {name_digest("no.such.user")}

    app.state.login_throttle.reset()  # the server restarts
    async with db.sessionmaker()() as s:
        await seed_throttle_from_audit(app.state.login_throttle, s)
    async with client_from(app, "10.6.6.6") as c:
        assert (await login(c, "admin", ADMIN_PW)).status_code == 429
        assert (await login(c, "No.Such.User ", "x")).status_code == 429  # no different answer for a made-up name
        assert (await login(c, "someone.else", "x")).status_code == 401


# --------------------------------------------------------------------------- the same work for every failure


@pytest.mark.parametrize("case", ["unknown", "disabled", "no password"])
async def test_every_failed_login_hashes_once_through_the_slots(app, admin, monkeypatch, case):
    from smp.core.api import auth

    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        s.add(User(org_id=org_id, username="off.user", password_hash=hash_password("Off-Pass-123"), disabled=True))
        s.add(User(org_id=org_id, username="no.pw", password_hash=None))
        await s.commit()
    calls: list[str | None] = []
    real = auth.verify_password_async

    async def counted(password_hash, password):
        calls.append(password_hash)
        return await real(password_hash, password)

    monkeypatch.setattr(auth, "verify_password_async", counted)
    name = {"unknown": "ghost", "disabled": "off.user", "no password": "no.pw"}[case]
    async with make_client(app) as c:
        assert (await login(c, name, "Off-Pass-123" if case == "disabled" else ADMIN_PW)).status_code == 401
    if case == "no password":  # the local provider checks the missing hash itself, through the same slots
        assert calls == [] or calls == [None]
    else:
        assert calls == [None]


def test_an_empty_hash_matches_nothing():
    assert not verify_password("", "smp-dummy-password")
    assert not verify_password(None, "smp-dummy-password")
    assert verify_password(hash_password("x-Y-123456"), "x-Y-123456")


async def test_the_database_refuses_an_empty_hash(org):
    async with db.sessionmaker()() as s:
        s.add(User(org_id=org.id, username="empty.hash", password_hash=""))
        with pytest.raises(IntegrityError):
            await s.commit()


async def test_a_school_named_in_the_request_is_ignored(app, admin):
    # one school per stack: an old client may still send `org`; it changes nothing
    async with client_from(app, "10.7.7.7") as c:
        assert (await login(c, "admin", ADMIN_PW, org="nope")).status_code == 200


# --------------------------------------------------------------------------- the cookie


@pytest.fixture
def https(monkeypatch):
    monkeypatch.setattr(get_settings(), "cookie_secure", True)


def _set_cookies(r: httpx.Response) -> list[str]:
    return r.headers.get_list("set-cookie")


async def test_over_https_the_cookie_is_host_only(app, org, https):
    async with make_client(app) as c:
        r = await login(c, "admin", ADMIN_PW)
        assert r.status_code == 200
        cookies = _set_cookies(r)
        new = next(h for h in cookies if h.startswith("__Host-smp_session="))
        assert "Secure" in new and "Path=/" in new and "Domain" not in new and "HttpOnly" in new
        assert any(h.startswith("smp_session=") and "Max-Age=0" in h for h in cookies)  # the old one is dropped
        token = new.split(";")[0].split("=", 1)[1]
    async with make_client(app) as c:
        assert (await c.get("/api/v1/auth/me", headers={"cookie": f"__Host-smp_session={token}"})).status_code == 200
        # The same session under the old name (another host of the parent domain can set that one): refused
        assert (await c.get("/api/v1/auth/me", headers={"cookie": f"smp_session={token}"})).status_code == 401
        r = await c.post("/api/v1/auth/logout", headers={"cookie": f"__Host-smp_session={token}"})
        assert any(h.startswith("__Host-smp_session=") and "Secure" in h for h in _set_cookies(r))
        assert (await c.get("/api/v1/auth/me", headers={"cookie": f"__Host-smp_session={token}"})).status_code == 401


async def test_sessions_from_before_the_upgrade_keep_their_old_cookie(app, org, https):
    async with make_client(app) as c:
        token = (await login(c, "admin", ADMIN_PW)).cookies["__Host-smp_session"]
    async with db.sessionmaker()() as s:  # as migration 0041 marks the sessions open at the upgrade
        await s.execute(update(AuthSession).values(unprefixed_cookie=True))
        await s.commit()
    async with make_client(app) as c:
        assert (await c.get("/api/v1/auth/me", headers={"cookie": f"smp_session={token}"})).status_code == 200
        # both sent: the new name wins
        both = f"smp_session=junk; __Host-smp_session={token}"
        assert (await c.get("/api/v1/auth/me", headers={"cookie": both})).status_code == 200


async def test_plain_http_development_keeps_the_plain_name(app, org):
    async with make_client(app) as c:
        r = await login(c, "admin", ADMIN_PW)
        assert [h for h in _set_cookies(r) if "__Host-" in h] == []
        assert c.cookies.get("smp_session")


# --------------------------------------------------------------------------- idle sessions


async def _last_seen(ago: timedelta) -> None:
    async with db.sessionmaker()() as s:
        await s.execute(update(AuthSession).values(last_seen_at=utcnow() - ago))
        await s.commit()


async def _stored_last_seen():
    async with db.sessionmaker()() as s:
        return (await s.execute(select(AuthSession.last_seen_at))).scalar_one()


async def test_an_unused_session_ends(app, admin):
    assert get_settings().session_idle_minutes == 60
    await _last_seen(timedelta(minutes=59))
    assert (await admin.get("/api/v1/auth/me")).status_code == 200
    await _last_seen(timedelta(minutes=61))
    assert (await admin.get("/api/v1/auth/me")).status_code == 401


async def test_background_requests_dont_keep_it_alive(app, admin):
    await _last_seen(timedelta(minutes=30))
    before = await _stored_last_seen()
    assert (await admin.get("/api/v1/auth/me", headers={"x-smp-background": "1"})).status_code == 200
    assert await _stored_last_seen() == before
    assert (await admin.get("/api/v1/auth/me")).status_code == 200  # someone used the page
    assert await _stored_last_seen() > before


async def test_no_idle_limit_when_switched_off(app, admin, monkeypatch):
    monkeypatch.setattr(get_settings(), "session_idle_minutes", 0)
    await _last_seen(timedelta(hours=5))
    assert (await admin.get("/api/v1/auth/me")).status_code == 200


# --------------------------------------------------------------------------- usernames and case


async def test_the_login_ignores_case_and_surrounding_spaces(app, org):
    async with client_from(app, "10.8.8.8") as c:
        assert (await login(c, "Admin ", ADMIN_PW)).status_code == 200
        assert (await login(c, " ADMIN", ADMIN_PW)).json()["username"] == "admin"


async def test_a_capitalised_name_counts_against_the_same_account(app, org):
    async with client_from(app, "10.8.8.9") as c:
        for _ in range(5):
            assert (await login(c, "Admin", "wrong")).status_code == 401
        assert (await login(c, "admin", ADMIN_PW)).status_code == 429


async def test_a_name_differing_only_in_case_is_taken(admin):
    r = await admin.post("/api/v1/users", json={"username": "kiss.peter", "roles": [{"role": "student"}]})
    assert r.status_code == 201, r.text
    r = await admin.post("/api/v1/users", json={"username": "Kiss.Peter", "roles": [{"role": "student"}]})
    assert r.status_code == 409 and r.json()["code"] == "users.username_taken"
    assert r.json()["params"] == {"username": "Kiss.Peter"}


async def test_the_database_refuses_a_name_differing_only_in_case(org):
    async with db.sessionmaker()() as s:
        s.add(User(org_id=org.id, username="ADMIN"))
        with pytest.raises(IntegrityError):
            await s.commit()


async def test_import_compares_names_whatever_the_case(admin):
    r = await post_import(admin, xlsx([("Nagy Anna", "nagy.anna", ""), ("Nagy Anna 2", "NAGY.ANNA", "")]))
    assert r.status_code == 422
    assert [e["code"] for e in r.json()["detail"]["errors"]] == ["import.duplicate_username"]
    assert (await admin.post("/api/v1/users", json={"username": "kiss.peter", "roles": [{"role": "student"}]})).status_code == 201
    r = await post_import(admin, xlsx([("Kiss Peter", "Kiss.Peter", ""), ("Uj Diak", "uj.diak", "")]))
    assert r.status_code == 200, r.text
    assert r.json()["created"] == ["uj.diak"] and r.json()["skipped"] == ["Kiss.Peter"]


def test_names_differing_only_in_case_from_an_old_database():
    from smp.core.api.auth import _find_user

    upper, lower = User(username="Kiss.Peter"), User(username="kiss.peter")
    assert _find_user([upper, lower], "kiss.peter ") is lower  # the exact one
    assert _find_user([upper, lower], "KISS.PETER") is None  # either: neither
    assert _find_user([lower], "KISS.PETER") is lower
    assert _find_user([], "x") is None


# --------------------------------------------------------------------------- migrations 0041 and 0042

needs_db = pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")


def _recreate_mig_db() -> None:
    async def go():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(go())


@needs_db
def test_0041_0042_on_old_data(capfd):
    _recreate_mig_db()
    _alembic("upgrade", "0041_session_cookie_prefix-1")
    orgs = [uuid.uuid4(), uuid.uuid4()]
    users = {name: uuid.uuid4() for name in ("Kiss.Peter", "kiss.peter", "nagy.anna", "empty")}

    async def seed(c: asyncpg.Connection) -> None:
        for o, slug in zip(orgs, ("one", "two"), strict=True):
            await c.execute("INSERT INTO organizations (id, slug, name, timezone) VALUES ($1, $2, $2, 'UTC')", o, slug)
        for name, uid in users.items():
            await c.execute(
                "INSERT INTO users (id, org_id, username, display_name, auth_source, password_hash, disabled, created_at,"
                " updated_at) VALUES ($1, $2, $3, '', 'local', $4, false, now(), now())",
                uid, orgs[0], name, "" if name == "empty" else "x",
            )
        await c.execute(  # the same name in another school is another account
            "INSERT INTO users (id, org_id, username, display_name, auth_source, disabled, created_at, updated_at)"
            " VALUES ($1, $2, 'NAGY.ANNA', '', 'local', false, now(), now())", uuid.uuid4(), orgs[1])
        await c.execute("INSERT INTO auth_sessions (id, org_id, user_id, token_hash, created_at, expires_at, last_seen_at)"
                        " VALUES ($1, $2, $3, 'h', now(), now() + interval '1 hour', now())", uuid.uuid4(), orgs[0],
                        users["nagy.anna"])

    _sql(seed)
    capfd.readouterr()
    _alembic("upgrade", "0042_username_ci")
    err = capfd.readouterr().err
    assert "differ only in case" in err and "one: Kiss.Peter, kiss.peter" in err and "two" not in err

    async def check(c: asyncpg.Connection) -> None:
        assert await c.fetchval("SELECT bool_and(unprefixed_cookie) FROM auth_sessions")
        assert await c.fetchval("SELECT password_hash FROM users WHERE username = 'empty'") is None
        with pytest.raises(asyncpg.CheckViolationError):
            await c.execute("UPDATE users SET password_hash = '' WHERE username = 'nagy.anna'")
        # the old names stay; the index waits until they are sorted out
        assert await c.fetchval("SELECT count(*) FROM pg_indexes WHERE indexname = 'uq_users_org_username_ci'") == 0

    _sql(check)

    # Once one of them is renamed, the migration makes the index
    _alembic("downgrade", "0041_session_cookie_prefix")
    _sql(lambda c: c.execute("UPDATE users SET username = 'kiss.peter2' WHERE username = 'kiss.peter'"))
    _alembic("upgrade", "0042_username_ci")

    async def check_index(c: asyncpg.Connection) -> None:
        assert await c.fetchval("SELECT count(*) FROM pg_indexes WHERE indexname = 'uq_users_org_username_ci'") == 1
        with pytest.raises(asyncpg.UniqueViolationError):
            await c.execute("UPDATE users SET username = 'KISS.PETER' WHERE username = 'kiss.peter2'")
        await c.execute(  # a new session is not marked
            "INSERT INTO auth_sessions (id, org_id, user_id, token_hash, created_at, expires_at, last_seen_at)"
            " VALUES ($1, $2, $3, 'h2', now(), now() + interval '1 hour', now())", uuid.uuid4(), orgs[0], users["nagy.anna"])
        assert await c.fetchval("SELECT unprefixed_cookie FROM auth_sessions WHERE token_hash = 'h2'") is False

    _sql(check_index)
    _alembic("downgrade", "0041_session_cookie_prefix-1")
    _alembic("upgrade", "0042_username_ci")
