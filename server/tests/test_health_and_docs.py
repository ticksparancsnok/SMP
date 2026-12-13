# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""/healthz says the process answers; /readyz also needs the database. /api/docs loads Swagger UI at a pinned
version, each file with its integrity hash."""

import re

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from smp import main
from smp.core import db


async def test_readyz_is_ok_with_the_database(anon):
    r = await anon.get("/readyz")
    assert r.status_code == 200 and r.json()["status"] == "ok"


async def test_readyz_is_503_without_the_database_but_healthz_stays_ok(anon, monkeypatch):
    engine = create_async_engine("postgresql+asyncpg://smp:smp@127.0.0.1:1/smp")  # nothing listens on port 1
    monkeypatch.setattr(db, "sessionmaker", lambda: async_sessionmaker(engine))
    try:
        r = await anon.get("/readyz")
        assert r.status_code == 503 and r.json()["status"] == "unavailable"
        assert (await anon.get("/healthz")).json()["status"] == "ok"  # Docker's healthcheck: no restart loop
    finally:
        await engine.dispose()


async def test_api_docs_load_pinned_files_with_their_hashes(admin):
    html = (await admin.get("/api/docs")).text
    scripts = re.findall(r"<script src=\"([^\"]+)\"([^>]*)>", html)
    sheets = re.findall(r"<link type=\"text/css\" rel=\"stylesheet\" href=\"([^\"]+)\"([^>]*)>", html)
    assert [u for u, _ in scripts] == [main.SWAGGER_UI_URL + "swagger-ui-bundle.js"]
    assert [u for u, _ in sheets] == [main.SWAGGER_UI_URL + "swagger-ui.css"]
    for _, attrs in scripts + sheets:
        assert 'integrity="sha384-' in attrs and 'crossorigin="anonymous"' in attrs
    assert re.search(r"swagger-ui-dist@\d+\.\d+\.\d+/", main.SWAGGER_UI_URL)  # an exact version, never "@5"
    assert "fastapi.tiangolo.com" not in html  # no third-party favicon
