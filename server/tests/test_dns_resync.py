# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The periodic sinkhole resync: a failed push, a sinkhole that came back empty and a server restart all converge."""

import asyncio
import json
from datetime import UTC, datetime
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import delete

from smp.core import db
from smp.core.config import get_settings
from smp.core.models import Organization
from smp.modules.dns import DnsModule, api
from smp.modules.dns.models import DnsBlocklistEntry

REAL_CLIENT = httpx.AsyncClient


class FakeSinkhole:
    """The Go sinkhole's two endpoints: POST /api/blocklist/sync replaces the lists, GET /api/blocklist/status reports them."""

    def __init__(self) -> None:
        self.up = True
        self.limit: int | None = None  # entries above which a sync is refused as too big (413)
        self.pushes = 0
        self.checks = 0
        self.reset()

    def reset(self) -> None:  # a sinkhole that restarted without its data volume
        self.state = {"entries": 0, "allowlist": 0, "blockPageLanguage": "hu", "upstreams": None}

    def handle(self, request: httpx.Request) -> httpx.Response:
        if not self.up:
            raise httpx.ConnectError("down", request=request)
        if request.method == "POST":
            body = json.loads(request.content)
            self.pushes += 1
            if self.limit is not None and len(body["entries"]) > self.limit:
                return httpx.Response(413, text="request body too large")
            self.state = {"entries": len(body["entries"]), "allowlist": len(body["allowlist"]),
                          "blockPageLanguage": body["blockPageLanguage"], "upstreams": body.get("upstreams")}
            return httpx.Response(200, json={})
        self.checks += 1
        return httpx.Response(200, json={"status": "ok", **self.state})


@pytest.fixture
def sink(monkeypatch, tmp_path):
    fake = FakeSinkhole()
    patched = SimpleNamespace(
        AsyncClient=lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(fake.handle), **kw),
        Timeout=httpx.Timeout, HTTPError=httpx.HTTPError,
    )
    monkeypatch.setattr(api, "httpx", patched)
    monkeypatch.setattr(get_settings(), "dns_units_dir", str(tmp_path))
    api._pushed.clear()
    api._too_large.clear()
    return fake


async def block(org: Organization, domain: str) -> None:
    async with db.sessionmaker()() as s:
        s.add(DnsBlocklistEntry(org_id=org.id, domain=domain, added_by="test", added_at=datetime.now(UTC)))
        await s.commit()


async def test_a_failed_push_is_retried_and_then_left_alone(org, sink):
    await api.sync_org(org.id)
    sink.up = False
    await block(org, "a.example")
    with pytest.raises(httpx.HTTPError):
        await api.sync_org(org.id)  # an edit while the sinkhole is down: saved, not pushed
    await api.resync_all()  # still down: nothing to do, nothing raised
    assert sink.state["entries"] == 0

    sink.up = True
    await api.resync_all()
    assert sink.state["entries"] == 1  # converged without anybody editing a list
    pushes, checks = sink.pushes, sink.checks
    await api.resync_all()
    assert sink.pushes == pushes and sink.checks == checks + 1  # nothing changed: one small GET, no push


async def test_a_sinkhole_that_came_back_empty_gets_the_lists_again(org, sink):
    await block(org, "a.example")
    await api.sync_org(org.id)
    sink.reset()
    await api.resync_all()
    assert sink.state["entries"] == 1


async def test_after_a_server_restart_one_push_then_none(org, sink):
    await block(org, "a.example")
    await api.sync_org(org.id)
    api._pushed.clear()  # what a restart does
    await api.resync_all()
    assert sink.pushes == 2
    await api.resync_all()
    assert sink.pushes == 2


async def test_a_sinkhole_that_is_not_ours_to_push_to_is_skipped(org, sink):
    async with db.sessionmaker()() as s:
        s.add(Organization(slug="school-b", name="B"))  # two units, neither with a sinkhole of its own
        await s.commit()
    await api.resync_all()
    assert sink.pushes == 0 and sink.checks == 0


async def test_one_failing_school_does_not_stop_the_loop(org, sink, monkeypatch):
    async def boom(org_id) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(api, "sync_org", boom)
    await api.resync_all()  # logged, not raised


async def test_lists_refused_as_too_big_are_not_sent_again_until_they_change(org, sink):
    await block(org, "a.example")
    await api.sync_org(org.id)
    sink.limit = 1
    await block(org, "b.example")
    with pytest.raises(api.SyncTooLarge):
        await api.sync_org(org.id)
    pushes = sink.pushes
    await api.resync_all()
    await api.resync_all()
    assert sink.pushes == pushes and sink.state["entries"] == 1  # the same lists are not built and sent again

    async with db.sessionmaker()() as s:  # the lists got smaller (an import removed): sent with the next round
        await s.execute(delete(DnsBlocklistEntry).where(DnsBlocklistEntry.domain == "b.example"))
        await s.commit()
    await api.resync_all()
    assert sink.pushes == pushes + 1 and sink.state["entries"] == 1 and org.id not in api._too_large


async def test_the_module_runs_the_loop_between_startup_and_shutdown():
    module = DnsModule()
    await module.startup()
    assert module._resync is not None and not module._resync.done()
    await module.shutdown()
    assert module._resync is None


async def test_a_slow_sinkhole_does_not_hold_up_list_edits(admin, org, monkeypatch):
    """An edit waits for its push only briefly (the change is saved anyway); edits made while a push hangs share one
    push that follows it, instead of each queueing behind the slow sinkhole."""
    release = asyncio.Event()
    calls: list = []

    async def slow(org_id) -> None:
        calls.append(org_id)
        await release.wait()

    monkeypatch.setattr(api, "sync_org", slow)
    monkeypatch.setattr(api, "SYNC_WAIT_S", 0.05)
    for domain in ("a.example", "b.example", "c.example"):
        r = await admin.post("/api/v1/dns/blocklist", json={"domain": domain})
        assert r.status_code == 201, r.text
    assert calls == [org.id]  # the first push hangs; the two later edits wait for one push together
    release.set()
    await asyncio.wait_for(asyncio.gather(*list(api._running)), 5)
    assert calls == [org.id, org.id] and not api._running and not api._waiting


async def test_one_slow_sinkhole_does_not_hold_up_the_others(org, sink, monkeypatch, tmp_path):
    """resync_all looks at the units side by side: a sinkhole that hangs delays only its own unit."""
    async with db.sessionmaker()() as s:
        b = Organization(slug="school-b", name="B")
        s.add(b)
        await s.commit()
    for slug in ("default", "school-b"):
        (tmp_path / slug).mkdir()
        (tmp_path / slug / "dns-sync-token").write_text("t\n")
    other_pushed = asyncio.Event()

    async def state(target):
        if "-default:" in target.url:  # the oldest unit, looked at first: hangs until the other one was dealt with
            await other_pushed.wait()
        return (-1, 0, "hu", ())

    async def push(org_id) -> None:
        if org_id == b.id:
            other_pushed.set()

    monkeypatch.setattr(api, "sinkhole_state", state)
    monkeypatch.setattr(api, "sync_org", push)
    await asyncio.wait_for(api.resync_all(), 5)  # one unit at a time would never finish
    assert other_pushed.is_set()
