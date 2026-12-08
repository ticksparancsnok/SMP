# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The periodic sinkhole resync: a failed push, a sinkhole that came back empty and a server restart all converge."""

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import httpx
import pytest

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


async def test_the_module_runs_the_loop_between_startup_and_shutdown():
    module = DnsModule()
    await module.startup()
    assert module._resync is not None and not module._resync.done()
    await module.shutdown()
    assert module._resync is None
