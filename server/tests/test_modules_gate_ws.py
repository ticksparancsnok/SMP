# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The per-school module gate on WebSocket routes, and the school lookups of one request."""

import asyncio

from sqlalchemy import event

from smp.core import db
from smp.core.models import Organization
from smp.core.policy import effective_policies
from tests.test_modules_toggle import toggle
from tests.test_remote import WsClient, cookie_of, setup


async def test_websocket_of_a_switched_off_module_is_refused(app, org, admin):
    room, (pc,), (device_id,) = await setup(app, admin)
    path = f"/api/v1/classroom/devices/{device_id}/remote"
    ws = await WsClient(app, path, cookie_of(admin)).connect()  # control: on, it is accepted
    assert (await ws.json())["type"] == "ready"
    await ws.leave()

    assert (await toggle(admin, "monitoring", False)).status_code == 200
    ws = WsClient(app, path, cookie_of(admin))
    ws.task = asyncio.create_task(app(ws.scope, ws.to_app.get, ws.from_app.put))
    await ws.to_app.put({"type": "websocket.connect"})
    done, _ = await asyncio.wait({ws.task}, timeout=5)
    assert done, "the app neither refused nor accepted"
    sent = []
    while not ws.from_app.empty():
        sent.append(ws.from_app.get_nowait()["type"])
    assert "websocket.accept" not in sent  # refused before the handshake (an HTTPException of the gate, 404 module.disabled)


async def test_effective_policies_does_not_select_the_loaded_organization_again(app, org):
    """The identity map answers a primary-key get of the school the request already loaded (_off_modules): no extra SELECT."""
    seen: list[str] = []

    def count(conn, cursor, statement, *a):
        if "FROM organizations" in statement:
            seen.append(statement)

    engine = db.sessionmaker().kw["bind"].sync_engine
    async with db.sessionmaker()() as s:
        loaded = await s.get(Organization, org.id)  # the identity map holds it weakly: the request keeps it in request.state
        assert loaded is not None
        event.listen(engine, "before_cursor_execute", count)
        try:
            await effective_policies(s, org.id)
        finally:
            event.remove(engine, "before_cursor_execute", count)
    assert seen == []
