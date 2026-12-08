"""Migrations 0029 (the dns policy kind and dns.review.manage are removed) and 0030 (audit_log.building_ids backfill),
run on data written at 0028."""

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta

import asyncpg
import pytest

from tests.conftest import TEST_DB_URL
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql

pytestmark = pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")


def test_0029_and_0030_on_old_data():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "0028_dns_staff_switch")

    org, other_org = uuid.uuid4(), uuid.uuid4()
    bld, bld2, room, loose_room, dev, loose_dev, pol, pol_school, gone = (uuid.uuid4() for _ in range(9))
    old = datetime(2026, 1, 1, tzinfo=UTC)
    new = old + timedelta(days=100)

    async def seed(c: asyncpg.Connection) -> None:
        for o, slug in ((org, "one"), (other_org, "two")):
            await c.execute("INSERT INTO organizations (id, slug, name, timezone) VALUES ($1, $2, $2, 'UTC')", o, slug)
        for b in (bld, bld2):
            await c.execute("INSERT INTO buildings (id, org_id, name, description, created_at, updated_at) VALUES ($1, $2, $3, '', now(), now())", b, org, str(b))
        for r, rb in ((room, bld), (loose_room, None)):
            await c.execute("INSERT INTO rooms (id, org_id, name, description, subnets, building_id) VALUES ($1, $2, $4, '', '[]', $3)", r, org, rb, str(r))
        for d, r in ((dev, room), (loose_dev, loose_room)):
            await c.execute("INSERT INTO devices (id, org_id, hostname, display_name, status, notes, room_id) VALUES ($1, $2, $4, '', 'active', '', $3)", d, org, r, str(d))
        for p, kind, pb in ((pol, "agentdns", bld), (pol_school, "agentdns", None), (uuid.uuid4(), "dns", bld)):
            await c.execute("INSERT INTO policies (id, org_id, kind, name, description, data, building_id) VALUES ($1, $2, $3, $5, '', '{}', $4)", p, org, kind, pb, str(p))
        await c.execute("INSERT INTO api_tokens (id, org_id, name, prefix, token_hash, permissions, created_at) VALUES ($1, $2, 't', 'p', $4, $3, now())",
                        uuid.uuid4(), org, json.dumps(["dns.review.manage", "dns.blocklist.read"]), "h")

        async def audit(action, ttype, tid, at, building_ids=None, o=org):
            await c.execute("INSERT INTO audit_log (org_id, at, actor_type, actor_name, action, target_type, target_id, details, building_ids) "
                            "VALUES ($1, $2, 'user', 'x', $3, $4, $5, '{}', $6)", o, at, action, ttype, str(tid) if tid else None, building_ids)

        # old, NULL: derivable
        await audit("old.building", "building", bld, old)
        await audit("old.deleted_building", "building", gone, old)
        await audit("old.room", "room", room, old)
        await audit("old.device", "device", dev, old)
        await audit("old.policy", "policy", pol, old)
        # old, NULL: not derivable
        await audit("old.loose_room", "room", loose_room, old)
        await audit("old.loose_device", "device", loose_dev, old)
        await audit("old.school_policy", "policy", pol_school, old)
        await audit("old.gone_room", "room", gone, old)
        await audit("old.other_org", "room", room, old, o=other_org)  # the room is another unit's
        await audit("old.not_a_uuid", "building", "abc", old)
        await audit("old.no_target", None, None, old)
        await audit("old.module", "module", "dns", old)
        # first row with building_ids; everything after it is not "old"
        await audit("first.explicit", "user", uuid.uuid4(), old + timedelta(days=50), [bld2])
        await audit("new.null_device", "device", dev, new)

    _sql(seed)
    _alembic("upgrade", "head")

    async def check(c):
        got = {r["action"]: r["building_ids"] for r in await c.fetch("SELECT action, building_ids FROM audit_log")}
        assert got == {
            "old.building": [bld], "old.deleted_building": [gone], "old.room": [bld], "old.device": [bld], "old.policy": [bld],
            "old.loose_room": None, "old.loose_device": None, "old.school_policy": None, "old.gone_room": None,
            "old.other_org": None, "old.not_a_uuid": None, "old.no_target": None, "old.module": None,
            "first.explicit": [bld2], "new.null_device": None,
        }
        assert await c.fetchval("SELECT count(*) FROM policies WHERE kind = 'dns'") == 0
        assert await c.fetchval("SELECT count(*) FROM policies WHERE kind = 'agentdns'") == 2
        assert await c.fetchval("SELECT permissions FROM api_tokens") == '["dns.blocklist.read"]'
        # the trigger is back on
        with pytest.raises(asyncpg.RaiseError):
            await c.execute("UPDATE audit_log SET actor_name = 'y'")

    _sql(check)
    _alembic("downgrade", "0028_dns_staff_switch")
    _alembic("upgrade", "head")  # and forward again


def test_0030_on_an_empty_database():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "head")
