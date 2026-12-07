# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Secrets stay out of places they don't belong: error responses, the audit log, the server log."""

import logging

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db
from tests.conftest import ADMIN_PW, make_client

TYPED = "Tavaszi-Szel-42"  # what someone typed into the username field: their password


async def test_a_rejected_password_is_not_echoed_in_the_422(admin):
    r = await admin.post("/api/v1/auth/password", json={"current_password": ADMIN_PW, "new_password": "Ab1-xyz"})
    assert r.status_code == 422
    assert "Ab1-xyz" not in r.text and ADMIN_PW not in r.text
    [err] = r.json()["detail"]
    assert err["loc"] == ["body", "new_password"] and "at least 8" in err["msg"]  # what the UI shows


async def test_failed_logins_record_unknown_names_masked(app, admin):
    async with make_client(app) as c:
        assert (await c.post("/api/v1/auth/login", json={"username": TYPED, "password": "x"})).status_code == 401
        assert (await c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})).status_code == 401
    failed = (await admin.get("/api/v1/audit", params={"action": "core.auth.login_failed"})).json()
    assert TYPED not in str(failed)
    names = {e["actor_name"] for e in failed}
    assert names == {f"(no such account, {len(TYPED)} characters)", "admin"}  # a real account's name stays


async def test_the_server_log_fallback_masks_unknown_names_too(app, org, monkeypatch, caplog):
    async def broken_commit(self):
        raise RuntimeError("database went away")

    monkeypatch.setattr(AsyncSession, "commit", broken_commit)
    async with make_client(app) as c:
        with caplog.at_level(logging.ERROR):
            r = await c.post("/api/v1/auth/login", json={"username": TYPED, "password": "x"})
    monkeypatch.undo()
    assert r.status_code == 401
    assert "could not write login_failed audit entry" in caplog.text and TYPED not in caplog.text


async def test_database_errors_do_not_carry_the_values_sent(org):
    """hide_parameters (smp/core/db.py): an error names the statement, not the values bound to it. (asyncpg's own
    message still shows a value it could not even convert to the column's type: a bug in the calling code.)"""
    from sqlalchemy.ext.asyncio import create_async_engine

    from tests.conftest import TEST_DB_URL

    failing = text("SELECT CAST(:v AS text), 1 / 0")
    async with db.sessionmaker()() as s:
        with pytest.raises(DBAPIError) as hidden:
            await s.execute(failing, {"v": TYPED})
    assert "division by zero" in str(hidden.value) and "SELECT CAST" in str(hidden.value)
    assert TYPED not in str(hidden.value)

    plain = create_async_engine(TEST_DB_URL)  # SQLAlchemy's default, for contrast: the test can fail
    try:
        async with plain.connect() as conn:
            with pytest.raises(DBAPIError) as shown:
                await conn.execute(failing, {"v": TYPED})
        assert TYPED in str(shown.value)
    finally:
        await plain.dispose()
