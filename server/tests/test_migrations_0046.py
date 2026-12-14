# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Migration 0046 (organizations.unit_net_index): every unit gets its position as its network number, in the order
`smp unit compose` numbered them before (created_at, then slug), so no unit's docker network moves on upgrade."""

import asyncio
import uuid
from datetime import UTC, datetime

import asyncpg
import pytest

from tests.conftest import TEST_DB_URL
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql

pytestmark = pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")


def test_0046_numbers_the_units_by_position():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "0045_merge_room_allowed")

    async def seed(c: asyncpg.Connection) -> None:
        # inserted out of order; "b" and "a" were made at the same moment: the slug decides
        for slug, day in (("c", 3), ("b", 2), ("first", 1), ("a", 2)):
            await c.execute("INSERT INTO organizations (id, slug, name, timezone, created_at, updated_at) "
                            "VALUES ($1, $2, $2, 'UTC', $3, $3)", uuid.uuid4(), slug, datetime(2026, 12, day, tzinfo=UTC))

    _sql(seed)
    _alembic("upgrade", "0046_unit_net_index")

    async def check(c: asyncpg.Connection) -> None:
        got = {r["slug"]: r["unit_net_index"] for r in await c.fetch("SELECT slug, unit_net_index FROM organizations")}
        assert got == {"first": 0, "a": 1, "b": 2, "c": 3}
        with pytest.raises(asyncpg.UniqueViolationError):  # one network per number
            await c.execute("UPDATE organizations SET unit_net_index = 0 WHERE slug = 'c'")
        await c.execute("INSERT INTO organizations (id, slug, name, timezone) VALUES ($1, 'new', 'new', 'UTC')", uuid.uuid4())

    _sql(check)
    _alembic("downgrade", "0045_merge_room_allowed")
    _alembic("upgrade", "0046_unit_net_index")
