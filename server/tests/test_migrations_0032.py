"""Migration 0032 (audit_log.building_ids for the old software-assignment entries), run on data written at 0031."""

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta

import asyncpg
import pytest

from tests.conftest import TEST_DB_URL
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql

pytestmark = pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")


def test_0032_on_old_data():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "0031_domainjoin_repairing")

    org, other_org = uuid.uuid4(), uuid.uuid4()
    bld, room, loose_room, dev, loose_dev, gone = (uuid.uuid4() for _ in range(6))
    old = datetime(2026, 1, 1, tzinfo=UTC)
    new = old + timedelta(days=100)

    async def seed(c: asyncpg.Connection) -> None:
        for o, slug in ((org, "one"), (other_org, "two")):
            await c.execute("INSERT INTO organizations (id, slug, name, timezone) VALUES ($1, $2, $2, 'UTC')", o, slug)
        await c.execute("INSERT INTO buildings (id, org_id, name, description, created_at, updated_at) VALUES ($1, $2, 'b', '', now(), now())", bld, org)
        for r, rb in ((room, bld), (loose_room, None)):
            await c.execute("INSERT INTO rooms (id, org_id, name, description, subnets, building_id) VALUES ($1, $2, $4, '', '[]', $3)", r, org, rb, str(r))
        for d, r in ((dev, room), (loose_dev, loose_room)):
            await c.execute("INSERT INTO devices (id, org_id, hostname, display_name, status, notes, room_id) VALUES ($1, $2, $4, '', 'active', '', $3)", d, org, r, str(d))

        async def audit(action, ttype, tid, at, details, building_ids=None, o=org, target_type="softwareassignment"):
            await c.execute("INSERT INTO audit_log (org_id, at, actor_type, actor_name, action, target_type, target_id, details, building_ids) "
                            "VALUES ($1, $2, 'user', 'x', $3, $4, $5, $6, $7)", o, at, action, target_type, str(uuid.uuid4()), json.dumps(details), building_ids)

        def sw(ttype, tid):
            return {"target_type": ttype, "target_id": str(tid) if tid else None}

        # a row 0030 filled in earlier than anything else: it must not move the cutoff
        await audit("filled_by_0030", None, None, old - timedelta(days=1), {}, [bld], target_type="device")
        await audit("old.building", None, None, old, sw("building", gone))  # the building may be deleted since
        await audit("old.room", None, None, old, sw("room", room))
        await audit("old.device", None, None, old, sw("device", dev))
        await audit("old.loose_room", None, None, old, sw("room", loose_room))
        await audit("old.loose_device", None, None, old, sw("device", loose_dev))
        await audit("old.org", None, None, old, sw("org", None))
        await audit("old.update_no_target", None, None, old, {"target_type": "room"})
        await audit("old.gone_room", None, None, old, sw("room", uuid.uuid4()))
        await audit("old.other_org", None, None, old, sw("room", room), o=other_org)
        await audit("first.explicit", None, None, old + timedelta(days=50), {}, [bld], target_type="user")
        await audit("new.device", None, None, new, sw("device", dev))

    _sql(seed)
    _alembic("upgrade", "head")

    async def check(c):
        got = {r["action"]: r["building_ids"] for r in await c.fetch("SELECT action, building_ids FROM audit_log")}
        assert got == {
            "filled_by_0030": [bld], "old.building": [gone], "old.room": [bld], "old.device": [bld],
            "old.loose_room": None, "old.loose_device": None, "old.org": None, "old.update_no_target": None,
            "old.gone_room": None, "old.other_org": None, "first.explicit": [bld], "new.device": None,
        }
        with pytest.raises(asyncpg.RaiseError):  # the trigger is back on
            await c.execute("UPDATE audit_log SET actor_name = 'y'")

    _sql(check)
    _alembic("downgrade", "0031_domainjoin_repairing")
    _alembic("upgrade", "head")
