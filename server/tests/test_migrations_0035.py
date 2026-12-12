"""Migration 0035 (audit_log.building_ids for the old software.assignment.update entries), run on data written at 0034."""

import asyncio
import json
import uuid
from datetime import UTC, datetime

import asyncpg
import pytest

from tests.conftest import TEST_DB_URL
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql

pytestmark = pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")


def test_0035_on_old_data():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "0034_device_uninstall_request")

    org, other_org = uuid.uuid4(), uuid.uuid4()
    bld, room, loose_room, dev, loose_dev, upload, pkg = (uuid.uuid4() for _ in range(7))
    a_bld, a_room, a_dev, a_loose_room, a_loose_dev, a_org = (uuid.uuid4() for _ in range(6))
    at = datetime(2026, 12, 7, tzinfo=UTC)

    async def seed(c: asyncpg.Connection) -> None:
        for o, slug in ((org, "one"), (other_org, "two")):
            await c.execute("INSERT INTO organizations (id, slug, name, timezone) VALUES ($1, $2, $2, 'UTC')", o, slug)
        await c.execute("INSERT INTO buildings (id, org_id, name, description, created_at, updated_at) VALUES ($1, $2, 'b', '', now(), now())", bld, org)
        for r, rb in ((room, bld), (loose_room, None)):
            await c.execute("INSERT INTO rooms (id, org_id, name, description, subnets, building_id) VALUES ($1, $2, $4, '', '[]', $3)", r, org, rb, str(r))
        for d, r in ((dev, room), (loose_dev, loose_room)):
            await c.execute("INSERT INTO devices (id, org_id, hostname, display_name, status, notes, room_id) VALUES ($1, $2, $4, '', 'active', '', $3)", d, org, r, str(d))
        await c.execute("INSERT INTO software_uploads (id, org_id, sha256, size, kind, file_name, created_at) VALUES ($1, $2, 'x', 1, 'msi', 'a.msi', now())", upload, org)
        await c.execute("INSERT INTO software_packages (id, org_id, name, version, publisher, notes, upload_id, install_args, uninstall_command, detection, reboot, "
                        "success_codes, timeout_s) VALUES ($1, $2, 'p', '1', '', '', $3, '', '', '{}', 'never', '[0]', 60)", pkg, org, upload)
        rows: tuple[tuple[uuid.UUID, str, uuid.UUID | None, uuid.UUID | None, uuid.UUID | None], ...] = (
            (a_bld, "building", bld, None, None), (a_room, "room", None, room, None), (a_dev, "device", None, None, dev),
            (a_loose_room, "room", None, loose_room, None), (a_loose_dev, "device", None, None, loose_dev), (a_org, "org", None, None, None),
        )
        for a, ttype, t_bld, t_room, t_dev in rows:
            await c.execute("INSERT INTO software_assignments (id, org_id, package_id, target_type, building_id, room_id, device_id, action) "
                            "VALUES ($1, $2, $3, $4, $5, $6, $7, 'install')", a, org, pkg, ttype, t_bld, t_room, t_dev)

        async def audit(action, tid, building_ids=None, o=org, target_type="softwareassignment"):
            await c.execute("INSERT INTO audit_log (org_id, at, actor_type, actor_name, action, target_type, target_id, details, building_ids) "
                            "VALUES ($1, $2, 'user', 'x', $3, $4, $5, $6, $7)", o, at, action, target_type, str(tid), json.dumps({"target_type": "room"}), building_ids)

        up = "software.assignment.update"
        await audit(up, a_bld)
        await audit(up, a_room)
        await audit(up, a_dev)
        await audit(up, a_loose_room)  # the room is in no building
        await audit(up, a_loose_dev)
        await audit(up, a_org)  # school-wide
        await audit(up, uuid.uuid4())  # the assignment is gone
        await audit(up, a_room, o=other_org)  # not the org's assignment
        await audit(up, a_room, [uuid.uuid4()])  # already has one
        await audit("software.assignment.create", a_room)  # not an update entry
        await audit(up, a_room, target_type="device")  # not about an assignment

    _sql(seed)
    _alembic("upgrade", "head")

    async def check(c):
        got = [r["building_ids"] for r in await c.fetch("SELECT building_ids FROM audit_log ORDER BY id")]  # as inserted
        assert got[:3] == [[bld]] * 3
        assert got[3:8] == [None] * 5  # no building, school-wide, gone, another org's
        assert got[8] is not None and got[8] != [bld]  # untouched
        assert got[9:] == [None, None]
        with pytest.raises(asyncpg.RaiseError):  # the trigger is back on
            await c.execute("UPDATE audit_log SET actor_name = 'y'")

    _sql(check)
    _alembic("downgrade", "0034_device_uninstall_request")
    _alembic("upgrade", "head")
