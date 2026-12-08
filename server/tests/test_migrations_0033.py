"""Migration 0033 (audit_log.building_ids for the old classroom entries), run on data written at 0032."""

import asyncio
import json
import uuid
from datetime import UTC, datetime

import asyncpg
import pytest

from tests.conftest import TEST_DB_URL
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql

pytestmark = pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")


def test_0033_on_old_data():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "0032_audit_software_backfill")

    org, other_org = uuid.uuid4(), uuid.uuid4()
    bld, room, loose_room, dev, loose_dev = (uuid.uuid4() for _ in range(5))
    at = datetime(2026, 12, 7, tzinfo=UTC)

    async def seed(c: asyncpg.Connection) -> None:
        for o, slug in ((org, "one"), (other_org, "two")):
            await c.execute("INSERT INTO organizations (id, slug, name, timezone) VALUES ($1, $2, $2, 'UTC')", o, slug)
        await c.execute("INSERT INTO buildings (id, org_id, name, description, created_at, updated_at) VALUES ($1, $2, 'b', '', now(), now())", bld, org)
        for r, rb in ((room, bld), (loose_room, None)):
            await c.execute("INSERT INTO rooms (id, org_id, name, description, subnets, building_id) VALUES ($1, $2, $4, '', '[]', $3)", r, org, rb, str(r))
        for d, r in ((dev, room), (loose_dev, loose_room)):
            await c.execute("INSERT INTO devices (id, org_id, hostname, display_name, status, notes, room_id) VALUES ($1, $2, $4, '', 'active', '', $3)", d, org, r, str(d))

        async def audit(action, target_type, tid, building_ids=None, o=org):
            await c.execute("INSERT INTO audit_log (org_id, at, actor_type, actor_name, action, target_type, target_id, details, building_ids) "
                            "VALUES ($1, $2, 'user', 'x', $3, $4, $5, $6, $7)",
                            o, at, action, target_type, str(tid) if tid else None, json.dumps({}), building_ids)

        await audit("classroom.watch.stop", "room", room)
        await audit("classroom.remote.stop", "room", room)
        await audit("classroom.remote.start", "device", dev)
        await audit("classroom.watch.stop", "room", loose_room)  # a room in no building
        await audit("classroom.remote.start", "device", loose_dev)
        await audit("classroom.watch.stop", "room", uuid.uuid4())  # the room is gone
        await audit("classroom.watch.stop", "room", room, o=other_org)  # not the org's room
        await audit("classroom.unlock", "organization", org)  # school-wide
        await audit("classroom.lock_logo.update", None, None)
        await audit("classroom.lock", "room", room, [uuid.uuid4()])  # already has one
        await audit("core.room.update", "room", room)  # not a classroom entry

    _sql(seed)
    _alembic("upgrade", "head")

    async def check(c):
        got = [r["building_ids"] for r in await c.fetch("SELECT building_ids FROM audit_log ORDER BY id")]  # as inserted
        assert got[:3] == [[bld]] * 3
        assert got[3:9] == [None] * 6  # no building, gone, another org's room, school-wide, lock logo
        assert got[9] is not None and got[9] != [bld]  # untouched
        assert got[10] is None  # not a classroom entry
        with pytest.raises(asyncpg.RaiseError):  # the trigger is back on
            await c.execute("UPDATE audit_log SET actor_name = 'y'")

    _sql(check)
    _alembic("downgrade", "0032_audit_software_backfill")
    _alembic("upgrade", "head")
