# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""One sinkhole per unit: each school's lists go to its own sinkhole, with its own token."""

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import httpx
import pytest

from smp.core import db
from smp.core.config import get_settings
from smp.core.models import Organization
from smp.modules.dns import api
from smp.modules.dns.models import DnsBlocklistEntry

REAL_CLIENT = httpx.AsyncClient


@pytest.fixture
def sinkholes(monkeypatch, tmp_path):
    """The HTTP calls to the sinkholes, as (url, bearer token, parsed body); a fake
    <units dir> (Settings.dns_units_dir) to put token files in."""
    sent: list[tuple[str, str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        sent.append((str(request.url), request.headers.get("authorization", ""), body))
        return httpx.Response(200, json={})

    fake = SimpleNamespace(
        AsyncClient=lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw),
        Timeout=httpx.Timeout,
        HTTPError=httpx.HTTPError,
    )
    monkeypatch.setattr(api, "httpx", fake)
    monkeypatch.setattr(get_settings(), "dns_units_dir", str(tmp_path))
    return SimpleNamespace(sent=sent, units=tmp_path)


def give_token(units, slug: str, token: str) -> None:
    (units / slug).mkdir()
    (units / slug / "dns-sync-token").write_text(token + "\n")


async def add_org(slug: str) -> Organization:
    async with db.sessionmaker()() as s:
        o = Organization(slug=slug, name=slug)
        s.add(o)
        await s.commit()
        return o


async def block(org: Organization, domain: str) -> None:
    async with db.sessionmaker()() as s:
        s.add(DnsBlocklistEntry(org_id=org.id, domain=domain, added_by="test", added_at=datetime.now(UTC)))
        await s.commit()


async def test_each_unit_syncs_to_its_own_sinkhole(org, sinkholes):
    b = await add_org("school-b")
    give_token(sinkholes.units, "default", "token-of-a")
    give_token(sinkholes.units, "school-b", "token-of-b")
    await block(org, "only-a.example")
    await block(b, "only-b.example")

    await api.sync_org(org.id)
    await api.sync_org(b.id)

    (url_a, auth_a, body_a), (url_b, auth_b, body_b) = sinkholes.sent
    assert url_a == "http://dns-sinkhole-default:8080/api/blocklist/sync" and auth_a == "Bearer token-of-a"
    assert url_b == "http://dns-sinkhole-school-b:8080/api/blocklist/sync" and auth_b == "Bearer token-of-b"
    assert [e["domain"] for e in body_a["entries"]] == ["only-a.example"]  # A's list never goes to B's target
    assert [e["domain"] for e in body_b["entries"]] == ["only-b.example"]


async def test_the_sinkhole_port_follows_the_environment_url(org, sinkholes, monkeypatch):
    monkeypatch.setattr(get_settings(), "dns_sinkhole_url", "http://dns-sinkhole:9090")
    give_token(sinkholes.units, "default", "t")
    await api.sync_org(org.id)
    assert sinkholes.sent[0][0] == "http://dns-sinkhole-default:9090/api/blocklist/sync"


async def test_a_single_school_keeps_the_environment_sinkhole(org, sinkholes, monkeypatch):
    monkeypatch.setattr(get_settings(), "dns_sinkhole_url", "http://dns-sinkhole:8080")
    monkeypatch.setattr(get_settings(), "dns_sync_token", "env-token")
    await block(org, "ads.example")
    await api.sync_org(org.id)
    ((url, auth, body),) = sinkholes.sent
    assert url == "http://dns-sinkhole:8080/api/blocklist/sync" and auth == "Bearer env-token"
    assert [e["domain"] for e in body["entries"]] == ["ads.example"]


async def test_a_school_without_its_own_sinkhole_never_uses_the_shared_one(org, sinkholes, monkeypatch):
    monkeypatch.setattr(get_settings(), "dns_sync_token", "env-token")
    b = await add_org("school-b")
    give_token(sinkholes.units, "school-b", "token-of-b")
    with pytest.raises(api.SinkholeNotConfigured):  # "default" has no token file, and it is not alone
        await api.sync_org(org.id)
    assert sinkholes.sent == []
    await api.sync_org(b.id)
    assert sinkholes.sent[0][0].startswith("http://dns-sinkhole-school-b:")


async def test_a_bad_slug_is_never_a_path_or_host(sinkholes):
    (sinkholes.units / "Default").mkdir()
    (sinkholes.units / "Default" / "dns-sync-token").write_text("x")
    give_token(sinkholes.units, "ok", "x")
    assert api._unit_token("../ok") is None
    assert api._unit_token("Default") is None  # slugs are lower case
    assert api._unit_token("ok") == "x"


async def test_the_token_is_not_in_any_response(app, admin, org, sinkholes):
    give_token(sinkholes.units, "default", "very-secret-token")
    r = await admin.get("/api/v1/dns/status")
    assert r.status_code == 200
    assert r.json()["sinkhole_url"] == "http://dns-sinkhole-default:8080" and r.json()["sync_configured"] is True
    assert "very-secret-token" not in r.text
    for path in ("/api/v1/modules/dns/settings", "/api/v1/modules"):
        assert "very-secret-token" not in (await admin.get(path)).text


async def test_a_sinkhole_that_could_not_load_its_lists_gets_them_again(app, org, sinkholes, monkeypatch):
    """A sinkhole that started with a blocklist.json it couldn't load runs unfiltered and says so (loadError):
    the server's check sends that unit's lists again, and only to units that have DNS switched on."""
    from smp.core.orgs import set_feature

    registry = app.state.registry
    b = await add_org("school-b")
    c = await add_org("school-c")
    for slug in ("default", "school-b", "school-c"):
        give_token(sinkholes.units, slug, f"token-of-{slug}")
    async with db.sessionmaker()() as s:
        off = await s.get(Organization, c.id)
        assert off is not None
        set_feature(registry, off, "dns", False)
        await s.commit()
    await block(b, "only-b.example")
    broken = {"dns-sinkhole-school-b", "dns-sinkhole-school-c"}
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.host}{request.url.path}")
        if request.method == "POST":
            broken.discard(request.url.host)
            sinkholes.sent.append((str(request.url), "", json.loads(request.content)))
            return httpx.Response(200, json={})
        body = {"loadError": "blocklist.json: entry 3 has no addedAt"} if request.url.host in broken else {"entries": 1}
        return httpx.Response(200, json=body)

    monkeypatch.setattr(api, "httpx", SimpleNamespace(
        AsyncClient=lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw),
        Timeout=httpx.Timeout, HTTPError=httpx.HTTPError))

    assert await api.heal_sinkholes(registry) == [b.id]
    ((url, _, body),) = sinkholes.sent
    assert url == "http://dns-sinkhole-school-b:8080/api/blocklist/sync"
    assert [e["domain"] for e in body["entries"]] == ["only-b.example"]
    assert not any("school-c" in c for c in calls)  # DNS off there: not even asked
    assert await api.heal_sinkholes(registry) == []  # repaired: nothing more to send


async def test_the_sinkhole_check_survives_an_unreachable_sinkhole(app, org, sinkholes, monkeypatch):
    give_token(sinkholes.units, "default", "t")

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    monkeypatch.setattr(api, "httpx", SimpleNamespace(
        AsyncClient=lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw),
        Timeout=httpx.Timeout, HTTPError=httpx.HTTPError))
    assert await api.heal_sinkholes(app.state.registry) == []


async def test_a_unit_without_a_sinkhole_does_not_stop_the_check_of_the_others(app, org, sinkholes, monkeypatch):
    """A unit with no sinkhole of its own (no token file) is skipped; the others are still checked and repaired."""
    registry = app.state.registry
    await add_org("school-b")  # no token: no sinkhole of its own
    c = await add_org("school-c")
    for slug in ("default", "school-c"):
        give_token(sinkholes.units, slug, f"token-of-{slug}")
    broken = {"dns-sinkhole-school-c"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            broken.discard(request.url.host)
            return httpx.Response(200, json={})
        body = {"loadError": "damaged"} if request.url.host in broken else {"entries": 0}
        return httpx.Response(200, json=body)

    monkeypatch.setattr(api, "httpx", SimpleNamespace(
        AsyncClient=lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw),
        Timeout=httpx.Timeout, HTTPError=httpx.HTTPError))
    assert await api.heal_sinkholes(registry) == [c.id]
