# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Migration 0055 (monitoring): the new tables and rooms.layout come and go."""

import asyncio

import asyncpg
import pytest

from tests.conftest import TEST_DB_URL
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql

pytestmark = pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")


def test_0055_up_and_down():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "0054_timetable")

    async def present(c: asyncpg.Connection) -> list[bool]:
        tables = {r["t"] for r in await c.fetch("SELECT tablename AS t FROM pg_tables")}
        layout = await c.fetchval("SELECT count(*) FROM information_schema.columns WHERE table_name='rooms' AND column_name='layout'")
        return [("classroom_actions" in tables), ("classroom_set_layouts" in tables), bool(layout)]

    async def before(c):
        assert await present(c) == [False, False, False]

    _sql(before)
    _alembic("upgrade", "0055_monitoring")

    async def after(c):
        assert await present(c) == [True, True, True]

    _sql(after)
    _alembic("downgrade", "0054_timetable")
    _sql(before)
    _alembic("upgrade", "head")
