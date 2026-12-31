# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Integration tests run against a real Postgres (the schema relies on JSONB, NULLS NOT
DISTINCT and a plpgsql trigger). Start one with:

    docker compose -f docker-compose.yml -f docker-compose.dev-db.yml up -d db   # from the repo root
    pytest                           # uses 127.0.0.1:5432 by default

Override with SMP_TEST_DATABASE_URL. Only the separate smp_test database is touched.

The test databases are dropped and recreated on every run.

CI splits the suite over several jobs: SMP_TEST_SHARD=1/12 runs the first of twelve parts (.github/workflows/server.yml).

In parallel (pytest-xdist: `pytest -n auto`), each worker has a database of its own, named
after it (smp_test_gw0, smp_test_gw1, ...), because the tests empty theirs between tests.
`pytest -n 0` runs them one by one in smp_test.
"""

import asyncio
import importlib
import json
import os
import threading
import uuid
from collections.abc import Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import asyncpg
import httpx
import pytest
import pytest_asyncio
from argon2 import PasswordHasher
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

TEST_DB_URL = os.environ.get("SMP_TEST_DATABASE_URL", "postgresql+asyncpg://smp:smp@127.0.0.1:5432/smp_test")
if _xdist_worker := os.environ.get("PYTEST_XDIST_WORKER"):  # "gw0", "gw1", ... (set before this file is imported)
    _url = urlsplit(TEST_DB_URL)
    TEST_DB_URL = _url._replace(path=f"{_url.path}_{_xdist_worker}").geturl()
os.environ.update(
    SMP_DATABASE_URL=TEST_DB_URL,
    SMP_COOKIE_SECURE="false",
    SMP_SECRET_KEY="test-secret-key-0123456789-abcdefghijklmnop",
    SMP_DEFAULT_ORG="default",
)

from smp.core import db, security  # noqa: E402
from smp.core.api import auth  # noqa: E402
from smp.core.config import get_settings  # noqa: E402
from smp.core.events import Event, InProcessEventBus  # noqa: E402
from smp.core.models import Organization, Role, RoleAssignment, User  # noqa: E402
from smp.core.module import EventSubject, Module, ModuleRegistry  # noqa: E402
from smp.core.orgs import the_org  # noqa: E402
from smp.core.security import hash_password  # noqa: E402
from smp.main import create_app  # noqa: E402
from smp.modules import all_modules  # noqa: E402
from smp.modules.directory import service as dirservice  # noqa: E402

get_settings.cache_clear()

# Real password hashing (64 MiB, about 0.1 s) was over a third of the suite's time: the cheapest argon2 settings instead.
# tests/test_password_hashing.py checks the real ones.
security._hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
security._DUMMY_HASH = security._hasher.hash("smp-dummy-password")
security._otp_hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)

# A failed login is answered only after this many seconds: no test waits them out, except the one that checks the wait
# itself (tests/test_login_hardening.py).
LOGIN_PENALTY_SECONDS = auth.LOGIN_PENALTY_SECONDS
auth.LOGIN_PENALTY_SECONDS = 0.0

ADMIN_PW = "admin-password"
INITIAL_PW = "kezdo-Jelszo-77"  # set by the admin in login_as()
OWN_PW = "sajat-Jelszo-88"  # what the user changes it to


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """SMP_TEST_SHARD=i/n: keep the i-th of n parts. The jobs of CI never see each other's choice, but each deals out the
    same whole list in the same way, so between them they run every test exactly once. Dealt out by time, slowest first, to
    the part with the least so far: slow_tests.json has the seconds of the slow ones (pytest --durations=0); one that is
    missing there, or out of date, only makes the parts less even."""
    if not (shard := os.environ.get("SMP_TEST_SHARD")):
        return
    index, count = (int(x) for x in shard.split("/"))
    if not 1 <= index <= count:
        raise pytest.UsageError(f"SMP_TEST_SHARD={shard}: expected i/n with 1 <= i <= n")
    slow = json.loads((Path(__file__).parent / "slow_tests.json").read_text())
    seconds = {item.nodeid: slow.get(item.nodeid, 0.15) for item in items}
    totals = [0.0] * count
    mine = set()
    for nodeid in sorted(seconds, key=lambda n: (-seconds[n], n)):
        part = totals.index(min(totals))
        totals[part] += seconds[nodeid]
        if part == index - 1:
            mine.add(nodeid)
    config.hook.pytest_deselected(items=[item for item in items if item.nodeid not in mine])
    items[:] = [item for item in items if item.nodeid in mine]


class TestPolicy(BaseModel):
    blocked: list[str] = []


class PolicyTestModule(Module):
    """A fake module that defines a policy kind, as the DNS module will."""

    name = "testpol"
    title = "Test policies"
    policy_model = TestPolicy
    events = (EventSubject("testpol.dummy", "unused"),)

    def __init__(self) -> None:
        self.received: list[Event] = []

    def subscribe(self, bus) -> None:
        async def handler(ev: Event) -> None:
            self.received.append(ev)

        bus.subscribe("core.>", handler)


def _recreate_db() -> None:
    u = urlsplit(TEST_DB_URL.replace("+asyncpg", ""))
    name = u.path.lstrip("/")
    admin_dsn = u._replace(path="/postgres").geturl()

    async def go():
        conn = await asyncpg.connect(admin_dsn)
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{name}"')
            await conn.execute(f'ALTER DATABASE "{name}" SET synchronous_commit = off')  # a test database may lose data
        finally:
            await conn.close()

    asyncio.run(go())

    from alembic import command

    from smp.cli import alembic_config

    command.upgrade(alembic_config(), "head")


@pytest.fixture(scope="session")
def migrated_db():
    # Alembic's env.py calls asyncio.run(), so run it outside pytest's event loop.
    err: list[BaseException] = []

    def target():
        try:
            _recreate_db()
        except BaseException as e:  # noqa: BLE001
            err.append(e)

    t = threading.Thread(target=target)
    t.start()
    t.join()
    if err:
        raise err[0]


@pytest.fixture(scope="session")
def testpol() -> PolicyTestModule:
    return PolicyTestModule()


@pytest_asyncio.fixture(scope="session", loop_scope="session")
async def app(migrated_db, testpol):
    # The app lives for the whole run, so its timers would write while the next test's `org` fixture empties the
    # tables (a lock cycle with it). Each one still runs its first pass at startup; tests call the passes
    # themselves (service.tick(), resync_all(), ...), so none of them needs the timer.
    for mod, attr in (
        ("smp.core.features", "WATCH_S"),
        ("smp.modules.agent.dcsettings", "EVERY_S"),
        ("smp.modules.dns.api", "RESYNC_S"),
        ("smp.modules.directory.service", "TICK_S"),
        ("smp.modules.directory.service", "STARTUP_DELAY_S"),
        ("smp.modules.domainjoin.service", "TICK_S"),
        ("smp.modules.tunnel.service", "TICK_S"),
    ):
        setattr(importlib.import_module(mod), attr, 3600.0)
    importlib.import_module("smp.modules.dns").DnsModule.HEAL_INTERVAL = 3600.0  # the sinkhole heal loop (tests call heal_sinkholes())
    application = create_app(registry=ModuleRegistry([*all_modules(), testpol]), bus=InProcessEventBus())
    async with application.router.lifespan_context(application):
        yield application


# Empties what TRUNCATE organizations CASCADE would: that table and all that refer to it, directly or not. But TRUNCATE
# makes new files for every table and index (0.1 s for each test), and DELETE costs next to nothing on a few rows.
# session_replication_role = replica: no foreign key checks or triggers, like TRUNCATE.
_EMPTY_TABLES = """
DO $$
DECLARE t regclass;
BEGIN
    SET LOCAL session_replication_role = replica;
    FOR t IN
        WITH RECURSIVE tree(rel) AS (
            SELECT 'organizations'::regclass::oid
            UNION
            SELECT c.conrelid FROM pg_constraint c JOIN tree ON c.confrelid = tree.rel WHERE c.contype = 'f'
        )
        SELECT rel::regclass FROM tree
    LOOP
        EXECUTE format('DELETE FROM %s', t);
    END LOOP;
END $$
"""


async def _empty_tables() -> None:
    """This locks its tables one by one, so a timer of the session-wide app (directory sync, domainjoin
    tick, tunnel sync, ...) writing at that moment can deadlock with it, or hold a lock it waits for. Postgres
    then aborts one side (deadlock) or the lock_timeout does: when that is this one, try it again."""
    for attempt in range(5):
        try:
            async with db.sessionmaker()() as s:
                await s.execute(text("SET LOCAL lock_timeout = '3s'"))
                await s.execute(text(_EMPTY_TABLES))
                await s.commit()
            return
        except DBAPIError as e:
            # 40P01: deadlock_detected, 55P03: lock_not_available (the lock_timeout)
            if attempt == 4 or getattr(e.orig, "sqlstate", None) not in ("40P01", "55P03"):
                raise
            await asyncio.sleep(0.05)


@pytest_asyncio.fixture(loop_scope="session")
async def org(app, testpol):
    """Fresh data for every test: one org with an admin user."""
    await app.state.bus.drain()  # handlers the previous test left running would write while the tables are emptied
    # So would directory syncs the previous test started (events, the timer): a run for its school, once its rows
    # are gone, still writes to the domain controller of this test, where the same accounts sit at the same places.
    await dirservice.service.wait_idle()
    for lock in list(dirservice.service._locks.values()):  # a timer run holds its school's lock until it is done
        async with lock:
            pass
    await app.state.registry.get("domainjoin").service.idle()  # likewise the passes a request kicked off
    await _empty_tables()
    async with db.sessionmaker()() as s:
        o = Organization(slug="default", name="Test School")
        s.add(o)
        await s.flush()
        s.add(
            User(
                org_id=o.id,
                username="admin",
                password_hash=hash_password(ADMIN_PW),
                roles=[RoleAssignment(org_id=o.id, role=Role.ADMIN)],
            )
        )
        await s.commit()
    testpol.received.clear()
    app.state.login_throttle.reset()  # in-memory, so it would leak between tests
    return o


def make_client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


@pytest_asyncio.fixture(loop_scope="session")
async def admin(app, org):
    async with make_client(app) as c:
        r = await c.post("/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PW})
        assert r.status_code == 200, r.text
        yield c


@pytest_asyncio.fixture(loop_scope="session")
async def anon(app, org):
    async with make_client(app) as c:
        yield c


@asynccontextmanager
async def login_as(app, admin: httpx.AsyncClient, username: str, roles: list[dict]):
    """Create a user through the API and yield a logged-in client for them."""
    r = await admin.post("/api/v1/users", json={"username": username, "password": INITIAL_PW, "roles": roles})
    assert r.status_code == 201, r.text
    async with make_client(app) as c:
        r = await c.post("/api/v1/auth/login", json={"username": username, "password": INITIAL_PW})
        assert r.status_code == 200, r.text
        # Admin-set passwords must be replaced at first login.
        assert r.json()["must_change_password"] is True
        r = await c.post("/api/v1/auth/password", json={"current_password": INITIAL_PW, "new_password": OWN_PW})
        assert r.status_code == 204, r.text
        yield c


async def make_building(name: str, rooms: Sequence[str] = ()) -> tuple[str, list[str]]:
    """Create a building (and rooms in it) directly in the DB: (building id, room ids)."""
    from smp.core.models import Building, Room

    async with db.sessionmaker()() as s:
        org = await the_org(s)
        assert org is not None
        b = Building(org_id=org.id, name=name)
        s.add(b)
        await s.flush()
        room_rows = [Room(org_id=org.id, name=r, building_id=b.id) for r in rooms]
        s.add_all(room_rows)
        await s.commit()
        return str(b.id), [str(r.id) for r in room_rows]


@asynccontextmanager
async def login_scoped(app, username: str, roles: list[dict]):
    """Create a user directly in the DB with any role assignments, including the
    building-scoped ones the users API may not hand out to the caller ({"role":
    "manager", "building_id": ...}), and yield a logged-in client for them."""
    async with db.sessionmaker()() as s:
        org = await the_org(s)
        assert org is not None
        s.add(
            User(
                org_id=org.id,
                username=username,
                password_hash=hash_password(OWN_PW),
                roles=[
                    RoleAssignment(
                        org_id=org.id,
                        role=r["role"],
                        room_id=uuid.UUID(r["room_id"]) if r.get("room_id") else None,
                        building_id=uuid.UUID(r["building_id"]) if r.get("building_id") else None,
                    )
                    for r in roles
                ],
            )
        )
        await s.commit()
    async with make_client(app) as c:
        r = await c.post("/api/v1/auth/login", json={"username": username, "password": OWN_PW})
        assert r.status_code == 200, r.text
        yield c
