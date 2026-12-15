"""Migration 0053 (the Files setting unit_quota_gb is school_quota_gb), run on settings saved at 0052."""

import asyncio
import json
import uuid

import asyncpg
import pytest

from tests.conftest import TEST_DB_URL
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql

pytestmark = pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")


def test_0053_renames_the_quota_key_both_ways():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "0052_drop_units")
    org = uuid.uuid4()

    async def seed(c: asyncpg.Connection) -> None:
        await c.execute("INSERT INTO organizations (id, slug, name, timezone) VALUES ($1, 'one', 'one', 'UTC')", org)
        for module, data in (("files", {"max_file_mb": 10, "unit_quota_gb": 7}), ("dns", {"unit_quota_gb": 1})):
            await c.execute("INSERT INTO module_settings (org_id, module, data, updated_at) VALUES ($1, $2, $3::jsonb, now())",
                            org, module, json.dumps(data))

    async def data(c: asyncpg.Connection) -> dict[str, dict]:
        return {r["module"]: json.loads(r["data"]) for r in await c.fetch("SELECT module, data::text FROM module_settings")}

    _sql(seed)
    _alembic("upgrade", "0053_files_school_quota")

    async def up(c):
        d = await data(c)
        assert d["files"] == {"max_file_mb": 10, "school_quota_gb": 7}
        assert d["dns"] == {"unit_quota_gb": 1}  # only the files module's setting

    _sql(up)
    _alembic("downgrade", "0052_drop_units")

    async def down(c):
        assert (await data(c))["files"] == {"max_file_mb": 10, "unit_quota_gb": 7}

    _sql(down)
    _alembic("upgrade", "head")
