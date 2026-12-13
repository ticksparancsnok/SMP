# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""A database that is down, starting or full answers 503 `db.unavailable` with one log line a minute, not a
500 with a traceback per request; other errors are unchanged. No test database needed: the routes below raise
what the driver raises during an outage (and one really connects to a closed port)."""

import logging

import httpx
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, InterfaceError, ProgrammingError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.ext.asyncio import create_async_engine

from smp.main import _QuietAgentPolls, create_app


class _Orig(Exception):
    def __init__(self, message: str, sqlstate: str) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate


def _app():
    app = create_app()

    @app.get("/t/refused")
    async def refused() -> None:
        engine = create_async_engine("postgresql+asyncpg://smp:smp@127.0.0.1:1/smp")  # nothing listens on port 1
        try:
            async with engine.connect() as c:
                await c.execute(text("SELECT 1"))
        finally:
            await engine.dispose()

    @app.get("/t/starting")
    async def starting() -> None:
        raise DBAPIError("SELECT 1", {}, _Orig("the database system is starting up", "57P03"))

    @app.get("/t/lost")
    async def lost() -> None:
        raise InterfaceError("SELECT 1", {}, Exception("connection was closed in the middle of operation"))

    @app.get("/t/pool")
    async def pool() -> None:
        raise PoolTimeoutError("QueuePool limit of size 5 overflow 10 reached")

    @app.get("/t/bug")
    async def bug() -> None:
        raise ProgrammingError("SELEC 1", {}, _Orig('syntax error at or near "SELEC"', "42601"))

    @app.get("/t/other-oserror")
    async def other_oserror() -> None:
        raise ConnectionRefusedError("an LDAP server, not the database")

    return app


def _client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test")


async def test_outages_answer_503_db_unavailable(caplog):
    app = _app()
    caplog.set_level(logging.WARNING, logger="smp")
    async with _client(app) as c:
        for path in ("/t/refused", "/t/starting", "/t/lost", "/t/pool"):
            r = await c.get(path)
            assert r.status_code == 503, (path, r.text)
            assert r.json()["code"] == "db.unavailable"
    records = [rec for rec in caplog.records if rec.name == "smp"]
    # one line for the first failure (with no traceback); the next three within the minute are only counted
    assert len(records) == 1 and records[0].getMessage().startswith("database unavailable: ") and not records[0].exc_info


async def test_other_errors_stay_500():
    async with _client(_app()) as c:
        for path in ("/t/bug", "/t/other-oserror"):
            r = await c.get(path)
            assert r.status_code == 500, (path, r.text)
            assert "db.unavailable" not in r.text


def test_successful_agent_polls_stay_out_of_the_access_log():
    create_app()
    access = logging.getLogger("uvicorn.access")

    def logged(path: str, code: int) -> bool:
        rec = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
                                ("10.0.0.5:5000", "POST", path, "1.1", code), None)
        return bool(access.filter(rec))

    assert not logged("/api/v1/agent/heartbeat", 200)
    assert not logged("/api/v1/agentdns/agent/query", 200)
    assert not logged("/api/v1/classroom/agent/remote/frame", 204)
    assert logged("/api/v1/agent/heartbeat", 503)  # failures are still written
    assert logged("/api/v1/agent/heartbeat", 401)
    assert logged("/api/v1/auth/login", 200)  # everything else too
    assert sum(isinstance(f, _QuietAgentPolls) for f in access.filters) == 1  # once, however many apps
