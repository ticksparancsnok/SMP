# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The DNS server settings of agentdns (dns_primary / dns_secondary / unfiltered_upstream), edited through the
generic settings route: validation (IPv4 and IPv6), per-unit values, and what the sinkhole is sent."""

import json

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.models import Organization
from smp.modules.agentdns import AgentDnsSettings, parse_dns_server, parse_dns_target
from smp.modules.dns import api as dns_api

SETTINGS = "/api/v1/modules/agentdns/settings"


@pytest.fixture(autouse=True)
async def pushed(app, monkeypatch):
    """Every body sent to the sinkhole, parsed (a settings change syncs it in the background)."""
    sent: list[dict] = []

    async def push(payload, target=None):
        sent.append(json.loads(payload.body))

    monkeypatch.setattr(dns_api, "push_to_sinkhole", push)
    yield sent
    await app.state.bus.drain()  # no handler still running when the next test resets the database


async def org_id():
    async with db.sessionmaker()() as s:
        return await s.scalar(select(Organization.id).limit(1))


async def payload(org) -> dict:
    async with db.sessionmaker()() as s:
        return json.loads((await dns_api.sync_payload(s, org)).body)


async def put(admin, **fields):
    return await admin.put(SETTINGS, json=fields)


async def test_defaults_and_normalisation(admin):
    s = (await admin.get(SETTINGS)).json()
    assert s["dns_primary"] == "" and s["dns_secondary"] == ""
    r = await put(admin, dns_primary=" 10.0.0.5 ", dns_secondary="10.0.0.6:5353")
    assert r.status_code == 200 and r.json()["dns_primary"] == "10.0.0.5:53" and r.json()["dns_secondary"] == "10.0.0.6:5353"
    r = await put(admin, dns_primary="2001:DB8::1", dns_secondary="[2001:db8::2]:5353", unfiltered_upstream="[fd00::53]")
    assert (r.json()["dns_primary"], r.json()["dns_secondary"], r.json()["unfiltered_upstream"]) == (
        "[2001:db8::1]:53", "[2001:db8::2]:5353", "[fd00::53]:53")
    assert (await put(admin)).json()["dns_primary"] == "[2001:db8::1]:53"  # left out: kept
    assert (await put(admin, dns_primary="", dns_secondary="")).json()["dns_primary"] == ""  # empty = default


def test_parse_dns_server():
    assert parse_dns_server("192.168.1.10") == ("192.168.1.10", 53)
    assert parse_dns_server("192.168.1.10:5353") == ("192.168.1.10", 5353)
    assert parse_dns_server("[2001:db8::1]:5353") == ("2001:db8::1", 5353)
    assert parse_dns_server("[2001:db8::1]") == ("2001:db8::1", 53)
    assert parse_dns_server("2001:db8::1") == ("2001:db8::1", 53)
    for bad in ("dc.school.local", "[1.2.3.4]:53", "[2001:db8::1", "[2001:db8::1]x", "[2001:db8::1]:", "1.2.3.4:",
                "1.2.3.4:0", "[::1]:99999", "::", "[::]:53", "ff02::1", "fe80::1%eth0", "255.255.255.255", "0.0.0.0", ""):
        with pytest.raises(ValueError):
            parse_dns_server(bad)


def test_parse_dns_target_takes_names_and_addresses():
    assert parse_dns_target("192.168.1.10:5353") == ("192.168.1.10", 5353)
    assert parse_dns_target("[2001:db8::1]") == ("2001:db8::1", 53)
    assert parse_dns_target("Resolver.School.Local") == ("resolver.school.local", 53)
    assert parse_dns_target("host.docker.internal:5353") == ("host.docker.internal", 5353)
    assert parse_dns_target("resolver") == ("resolver", 53)
    for bad in ("", "1.2.3", "1.2.3.4:0", "resolver:99999", "resolver:", "a:b:c", "[resolver]:53", "-x.local", "x" * 64 + ".local", "ff02::1"):
        with pytest.raises(ValueError):
            parse_dns_target(bad)


async def test_unfiltered_upstream_keeps_a_host_name(admin):
    assert (await put(admin, unfiltered_upstream=" Resolver.School.Local ")).json()["unfiltered_upstream"] == "resolver.school.local:53"
    assert (await put(admin, unfiltered_upstream="dns.lan:5353")).json()["unfiltered_upstream"] == "dns.lan:5353"
    assert (await put(admin, unfiltered_upstream="10.0.0.53")).json()["unfiltered_upstream"] == "10.0.0.53:53"  # addresses as before


async def test_validation_never_saves_a_bad_value(admin):
    ok = (await put(admin, dns_primary="10.0.0.5")).json()
    bad = [
        {"dns_primary": "dc.school.local"}, {"dns_primary": "10.0.0.5:0"}, {"dns_primary": "10.0.0.5:99999"},
        {"dns_primary": "1.2.3"}, {"dns_primary": "::1"}, {"dns_primary": "[::1]:53"}, {"dns_primary": "0.0.0.0"},
        {"dns_primary": "::"}, {"dns_primary": "224.0.0.1"}, {"dns_primary": "ff02::1"},
        {"dns_primary": "127.0.0.1"},  # the sinkhole would ask itself
        {"dns_primary": "10.0.0.5", "dns_secondary": "dc2"},
        {"dns_primary": "10.0.0.5", "dns_secondary": "[::1]:53"},
        {"dns_primary": "", "dns_secondary": "10.0.0.6"},  # a secondary needs a primary
        {"unfiltered_upstream": "[ff02::1]:53"}, {"unfiltered_upstream": "::"}, {"unfiltered_upstream": "bad_name!"},
        {"unfiltered_upstream": "resolver.local:0"}, {"unfiltered_upstream": "a:b:c"}, {"dns_primary": "resolver.local"},
    ]
    for body in bad:
        r = await put(admin, **body)
        assert r.status_code == 422, (body, r.status_code, r.text)  # never a 500
    assert (await admin.get(SETTINGS)).json() == ok
    # Loopback is fine for the unfiltered upstream (it is not the sinkhole's own address).
    assert (await put(admin, unfiltered_upstream="[::1]:5353")).json()["unfiltered_upstream"] == "[::1]:5353"


async def test_the_sinkhole_gets_them_with_the_lists(app, admin, pushed):
    org = await org_id()
    assert "upstreams" not in await payload(org)  # unset: the payload is what it always was

    await put(admin, dns_primary="10.0.0.5", dns_secondary="[2001:db8::2]:5353")
    await app.state.bus.drain()  # the settings event is handled as a task
    assert pushed and pushed[-1]["upstreams"] == ["10.0.0.5:53", "[2001:db8::2]:5353"]  # [v6]:port is what Go's SplitHostPort wants
    assert "entries" in pushed[-1] and "blockPageLanguage" in pushed[-1]

    await put(admin, dns_primary="10.0.0.5", dns_secondary="")
    await app.state.bus.drain()
    assert pushed[-1]["upstreams"] == ["10.0.0.5:53"]

    n = len(pushed)
    await put(admin, dns_primary="", dns_secondary="")
    await app.state.bus.drain()
    assert len(pushed) == n + 1 and "upstreams" not in pushed[-1]  # cleared: back to the sinkhole's default


async def test_other_agentdns_settings_do_not_push_the_lists(app, admin, pushed):
    await put(admin, dns_primary="10.0.0.5")
    await app.state.bus.drain()
    n = len(pushed)
    for fields in ({"dns_primary": "10.0.0.5", "lan_port": 5353}, {"dns_primary": "10.0.0.5:53", "block_ip": "10.1.1.1"},
                   {"dns_primary": "10.0.0.5", "unfiltered_upstream": "8.8.8.8"}):
        assert (await put(admin, **fields)).status_code == 200
        await app.state.bus.drain()
    assert len(pushed) == n  # the servers did not change: nothing sent
    await put(admin, dns_primary="10.0.0.9")
    await app.state.bus.drain()
    assert len(pushed) == n + 1 and pushed[-1]["upstreams"] == ["10.0.0.9:53"]
    # A push for any other reason (the lists, the block page language) is remembered too.
    await admin.put("/api/v1/modules/dns/settings", json={"block_page_language": "en"})
    await app.state.bus.drain()
    assert len(pushed) == n + 2 and pushed[-1]["upstreams"] == ["10.0.0.9:53"]
    await put(admin, dns_primary="10.0.0.9", lan_port=53)
    await app.state.bus.drain()
    assert len(pushed) == n + 2


async def test_a_restart_costs_one_push(app, admin, pushed):
    await put(admin, dns_primary="10.0.0.5")
    await app.state.bus.drain()
    dns_api._pushed.clear()  # what a restart does
    n = len(pushed)
    await put(admin, dns_primary="10.0.0.5", lan_port=5353)
    await app.state.bus.drain()
    assert len(pushed) == n + 1


async def test_each_unit_gets_its_own(admin, pushed):
    await put(admin, dns_primary="10.0.0.5")
    async with db.sessionmaker()() as s:
        other = Organization(slug="up-other", name="Other")
        s.add(other)
        await s.commit()
        other_id = other.id
    assert (await payload(await org_id())).get("upstreams") == ["10.0.0.5:53"]
    assert "upstreams" not in await payload(other_id)


def test_internet_dns_lists_the_normalised_servers():
    s = AgentDnsSettings(dns_primary="2001:db8::1", dns_secondary="10.0.0.6")
    assert s.internet_dns() == ["[2001:db8::1]:53", "10.0.0.6:53"]
