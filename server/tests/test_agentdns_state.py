# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Agent DNS state reporting: POST /api/v1/agentdns/agent/state (signed, answer 204) and its place in GET /status."""

import json
import time

import httpx

from smp.modules.agentdns.api import REPORT_GRACE
from tests.test_agentdns import dns, fresh_proxy, pc, ready, status_of  # noqa: F401  (fresh_proxy: an autouse fixture, dns: a fixture)

STATE = "/api/v1/agentdns/agent/state"


async def test_signed_state_is_stored_and_shown_in_the_status(app, admin):
    agent, device_id = await pc(app, admin)
    assert (await status_of(admin))[device_id]["reported"] is None

    body = {"state": "bind_failed", "error": "port 53 is in use", "route": "doh", "unfiltered": True, "config_version": "abc123",
            "browser_list_problem": "left out: \"x..example\" is not a domain name"}
    assert (await agent.post(STATE, body)).status_code == 204
    reported = (await status_of(admin))[device_id]["reported"]
    assert {k: reported[k] for k in body} == body and reported["received_at"]

    await agent.post(STATE, {"state": "something_new"})  # forward compatible: any state up to 32 characters; the latest wins
    reported = (await status_of(admin))[device_id]["reported"]
    assert (reported["state"], reported["error"], reported["route"], reported["unfiltered"]) == ("something_new", None, None, False)
    assert reported["browser_list_problem"] is None  # an older agent never sends it
    assert (await agent.post(STATE, {"state": "active", "browser_list_problem": "x" * 501})).status_code == 422


async def test_unsigned_and_malformed_reports_are_refused(app, admin):
    agent, device_id = await pc(app, admin)
    transport = httpx.ASGITransport(app=app, client=(agent.ip, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        assert (await c.post(STATE, json={"state": "active"})).status_code == 401
    other, _ = await pc(app, admin)  # a signature of another device's key
    bad_key = agent.headers(STATE, b'{"state": "active"}', key=other.key)
    assert (await agent.post(STATE, {"state": "active"}, headers=bad_key)).status_code == 401

    for body in ({}, {"state": ""}, {"state": "x" * 33}, {"state": "active", "error": "e" * 501}, {"state": "active", "unfiltered": "maybe"}):
        assert (await agent.post(STATE, body)).status_code == 422, body
    assert (await agent.post(STATE, {"state": "active", "error": "x" * 5000})).status_code == 400  # over the size limit
    assert (await status_of(admin))[device_id]["reported"] is None  # none of it was stored


async def test_a_replayed_report_or_one_signed_without_its_query_is_refused(app, admin):
    agent, device_id = await pc(app, admin)
    raw = json.dumps({"state": "active"}).encode()
    signed = agent.headers(STATE, raw)
    transport = httpx.ASGITransport(app=app, client=(agent.ip, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        assert (await c.post(STATE, content=raw, headers=signed)).status_code == 204
        assert (await c.post(STATE, content=raw, headers=signed)).status_code == 401  # the same request again
        # a query string is part of what is signed: one added to a signed request is not
        raw = json.dumps({"state": "off"}).encode()
        assert (await c.post(STATE + "?x=1", content=raw, headers=agent.headers(STATE, raw))).status_code == 401
        assert (await c.post(STATE + "?x=1", content=raw, headers=agent.headers(STATE + "?x=1", raw))).status_code == 204
    assert (await status_of(admin))[device_id]["reported"]["state"] == "off"


async def test_a_missing_report_is_awaited_only_while_it_could_still_come(app, admin, dns):  # noqa: F811
    agent, device_id = await ready(app, admin, dns)
    module = app.state.registry.get("agentdns")
    assert (await status_of(admin))[device_id]["awaiting_report"] is True  # the server has just started: none could have come yet

    assert (await agent.post(STATE, {"state": "active"})).status_code == 204
    assert (await status_of(admin))[device_id]["awaiting_report"] is False

    module.reports.clear()  # the same, after the report's turn has passed: now it is a PC that does not report
    module.started = time.monotonic() - REPORT_GRACE - 1
    assert (await status_of(admin))[device_id]["awaiting_report"] is False



def test_a_full_report_store_makes_room_in_the_biggest_school(monkeypatch):
    """The reports are bounded in all; a school with many PCs gives way first, so a small school keeps its reports."""
    import uuid
    from datetime import UTC, datetime

    from smp.modules.agentdns import api

    monkeypatch.setattr(api, "MAX_REPORTS", 4)
    big, small = uuid.uuid4(), uuid.uuid4()
    reports = {}
    for org in (small, big, big, big, big):
        reports[uuid.uuid4()] = api.Reported(state="active", received_at=datetime.now(UTC), org_id=org)
    first_small, first_big = list(reports)[:2]
    api._make_room(reports)
    assert len(reports) == 4 and first_small in reports and first_big not in reports
