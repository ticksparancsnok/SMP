# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Agent DNS (server side): settings, the per-target policy, the "agentdns" section of
the agent's config, and the DNS-over-HTTPS endpoint (signed query in, the sinkhole's answer out)
against a fake sinkhole (UDP and TCP) running in the test."""

import asyncio
import socket
import time
import uuid
from datetime import UTC, datetime

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select, update

from smp.core import db
from smp.core.config import get_settings
from smp.core.models import Device, Organization
from smp.core.orgs import School, the_school
from smp.modules.agent import AgentModule
from smp.modules.agent.api import agent_config
from smp.modules.agent.crypto import MAX_SKEW_SECONDS
from smp.modules.agentdns import DOH_PATH, ad_rule
from smp.modules.dns.browser import browser_blocklist
from smp.modules.dns.imports import IMPORTED_BY
from smp.modules.dns.models import DnsBlocklistEntry
from tests.conftest import login_as, login_scoped, make_building, make_client
from tests.test_agent import FakeAgent, approve

SETTINGS = "/api/v1/modules/agentdns/settings"
STATUS = "/api/v1/agentdns/status"
CT = "application/dns-message"
_n = iter(range(1, 10_000))


# --------------------------------------------------------------------------- helpers


def make_query(name: str = "example.com", qid: int = 0x1234, *, flags: int = 0x0100, qdcount: int = 1) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return qid.to_bytes(2, "big") + flags.to_bytes(2, "big") + qdcount.to_bytes(2, "big") + b"\0\0\0\0\0\0" + qname + b"\0\1\0\1"


def make_answer(query: bytes, ip: str = "192.0.2.7", *, truncated: bool = False) -> bytes:
    """What a resolver says to `query`: one A record, or an empty answer with TC=1."""
    flags = 0x8180 | (0x0200 if truncated else 0)
    header = query[:2] + flags.to_bytes(2, "big") + query[4:6] + (0 if truncated else 1).to_bytes(2, "big") + b"\0\0\0\0"
    record = b"" if truncated else b"\xc0\x0c\0\1\0\1" + (60).to_bytes(4, "big") + b"\0\4" + socket.inet_aton(ip)
    return header + query[12:] + record


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, fake: FakeDns) -> None:
        self.fake = fake

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        self.fake.udp.append(data)
        if self.fake.mode == "answer":
            self.transport.sendto(make_answer(data), addr)
        elif self.fake.mode == "truncate":
            self.transport.sendto(make_answer(data, truncated=True), addr)
        elif self.fake.mode == "wrong_id":  # not an answer to this query: must be ignored
            self.transport.sendto(bytes([data[0] ^ 0xFF]) + data[1:2] + make_answer(data)[2:], addr)
        # "silent": no answer


class FakeDns:
    """A sinkhole on 127.0.0.1: UDP and TCP on one port. mode: answer | truncate | silent | wrong_id."""

    TCP_IP = "198.51.100.9"

    def __init__(self) -> None:
        self.mode = "answer"
        self.udp: list[bytes] = []
        self.tcp: list[bytes] = []
        self.port = 0

    async def start(self) -> FakeDns:
        loop = asyncio.get_running_loop()
        for _ in range(20):
            transport, _ = await loop.create_datagram_endpoint(lambda: _Udp(self), local_addr=("127.0.0.1", 0))
            port = transport.get_extra_info("sockname")[1]
            try:
                self.server = await asyncio.start_server(self._serve_tcp, "127.0.0.1", port)
            except OSError:
                transport.close()
                continue
            self.transport, self.port = transport, port
            return self
        raise RuntimeError("no free port for the fake DNS server")

    async def _serve_tcp(self, reader, writer) -> None:
        try:
            size = int.from_bytes(await reader.readexactly(2), "big")
            query = await reader.readexactly(size)
            self.tcp.append(query)
            answer = make_answer(query, self.TCP_IP)
            writer.write(len(answer).to_bytes(2, "big") + answer)
            await writer.drain()
        finally:
            writer.close()

    def stop(self) -> None:
        self.transport.close()
        self.server.close()


@pytest.fixture(autouse=True)
def fresh_proxy(app, monkeypatch):
    """The proxy remembers devices and tunables between tests (the app lives for the whole run)."""
    proxy = app.state.registry.get("agentdns").proxy
    proxy._devices.clear()
    proxy._unknown.clear()
    proxy._addresses.clear()
    proxy.ttl, proxy.negative_ttl, proxy.max_entries = 60.0, 10.0, 8192
    proxy.udp_timeout, proxy.tcp_timeout, proxy.retries, proxy.max_inflight = 3.0, 3.0, 1, 256
    proxy.inflight = 0
    proxy.unfiltered_timeout, proxy.dead_ttl = 1.0, 20.0
    proxy._dead.clear()
    proxy.clock = time.monotonic
    app.state.registry.get("agentdns").browser_lists.invalidate()
    settings = get_settings()
    monkeypatch.setattr(settings, "sinkhole_ip", "")
    monkeypatch.setattr(settings, "dns_port", 53)
    monkeypatch.setattr(settings, "dns_upstream", "dns-sinkhole:1053")

    async def no_sync(org_id) -> None:  # a settings change syncs the sinkhole in the background (dns module)
        return None

    monkeypatch.setattr("smp.modules.dns.api.sync_org", no_sync)
    return proxy


@pytest.fixture
async def dns():
    fake = await FakeDns().start()
    yield fake
    fake.stop()


async def settle(app) -> None:
    await app.state.bus.drain()


async def configure(admin, **kw) -> dict:
    r = await admin.put(SETTINGS, json=kw)
    assert r.status_code == 200, r.text
    return r.json()


async def switch(admin, target_type: str, target_id: str | None = None, enabled: bool = True, priority: int = 0,
                 failure_mode: str | None = None, kind: str = "agentdns", **more) -> str:
    data: dict = {"enabled": enabled, **more}
    if failure_mode:
        data["failure_mode"] = failure_mode
    pol = await admin.post("/api/v1/policies", json={"kind": kind, "name": f"d-{uuid.uuid4().hex[:8]}", "data": data})
    assert pol.status_code == 201, pol.text
    body = {"policy_id": pol.json()["id"], "target_type": target_type, "priority": priority}
    if target_id:
        body["target_id"] = target_id
    r = await admin.post("/api/v1/policy-assignments", json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def pc(app, admin, room_id: str | None = None) -> tuple[FakeAgent, str]:
    n = next(_n)
    agent = FakeAgent(app, hostname=f"DNS-PC{n:03}", mac=f"aa:bb:cc:0e:{n >> 8:02x}:{n & 255:02x}", ip=f"10.30.0.{n % 250 + 1}")
    await agent.join()
    device_id = await approve(admin, agent, room_mode="fixed", **({"room_id": room_id} if room_id else {}))
    return agent, device_id


async def section(app, agent: FakeAgent) -> dict | None:
    async with db.sessionmaker()() as s:
        device = (await s.execute(select(Device).where(Device.agent_id == agent.fingerprint))).scalar_one()
        return (await agent_config(app.state.registry, s, device))[0].get("agentdns")


async def section_of(app, agent: FakeAgent) -> dict:
    """section() for a PC that must have one."""
    s = await section(app, agent)
    assert s is not None
    return s


async def doh(agent: FakeAgent, wire: bytes, *, sign: bool = True, content_type: str = CT, ts: int | None = None,
              key=None, headers: dict | None = None) -> httpx.Response:
    h = {**agent.headers(DOH_PATH, wire, ts=ts, key=key)} if sign else {}
    h.update(headers or {})
    h["content-type"] = content_type
    transport = httpx.ASGITransport(app=agent.app, client=(agent.ip, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        return await c.post(DOH_PATH, content=wire, headers=h)


async def ready(app, admin, dns: FakeDns) -> tuple[FakeAgent, str]:
    """The resolver on for the school, the sinkhole at the fake server, one approved PC."""
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    agent, device_id = await pc(app, admin)
    await settle(app)
    return agent, device_id


async def status_of(client) -> dict[str, dict]:
    r = await client.get(STATUS)
    assert r.status_code == 200, r.text
    return {e["device_id"]: e for e in r.json()}


# --------------------------------------------------------------------------- settings


async def test_settings_defaults_and_validation(admin):
    assert (await admin.get(SETTINGS)).json() == {"lan_address": "", "lan_port": 0, "block_ip": "", "upstream": "", "unfiltered_upstream": "",
                                                   "dns_primary": "", "dns_secondary": ""}

    ok = await configure(admin, lan_address=" 192.168.1.10 ", lan_port=5353, block_ip="0.0.0.0", upstream="DNS-Sinkhole:1053")
    assert ok == {"lan_address": "192.168.1.10", "lan_port": 5353, "block_ip": "0.0.0.0", "upstream": "dns-sinkhole:1053",
                  "unfiltered_upstream": "", "dns_primary": "", "dns_secondary": ""}

    bad = [
        {"lan_address": "dns.local"}, {"lan_address": "0.0.0.0"}, {"lan_address": "127.0.0.1"}, {"lan_address": "169.254.1.1"},
        {"lan_address": "224.0.0.1"}, {"lan_address": "192.168.1.10:53"}, {"lan_address": "::1"}, {"lan_address": "1.2.3"},
        {"lan_port": -1}, {"lan_port": 70000},
        {"block_ip": "block.local"}, {"block_ip": "224.0.0.1"}, {"block_ip": "255.255.255.255"}, {"block_ip": "fe80::1"},
        {"upstream": "dns-sinkhole"}, {"upstream": "host:0"}, {"upstream": "host:99999"}, {"upstream": "bad host:53"},
        {"upstream": ":53"}, {"upstream": "1.2.3:53"}, {"upstream": "http://dns:53"}, {"upstream": "dns:port"},
    ]
    for body in bad:
        r = await admin.put(SETTINGS, json=body)
        assert r.status_code == 422, (body, r.status_code, r.text)  # never a 500
    assert (await admin.get(SETTINGS)).json() == ok  # nothing of that was saved


async def test_only_admins_and_unit_managers_edit_the_settings(app, admin):
    async with login_as(app, admin, "teacher1", [{"role": "teacher"}]) as teacher:
        assert (await teacher.put(SETTINGS, json={"lan_port": 53})).status_code == 403
        assert (await teacher.get(SETTINGS)).status_code == 403
    async with login_scoped(app, "unit1", [{"role": "unit_manager"}]) as school_mgr:  # agentdns.settings.manage
        assert (await school_mgr.put(SETTINGS, json={"lan_port": 53})).status_code == 200
        assert (await school_mgr.get(SETTINGS)).status_code == 200


# --------------------------------------------------------------------------- the policy


async def test_policy_off_without_an_assignment_and_resolution(app, admin):
    room = (await admin.post("/api/v1/rooms", json={"name": "Lab D"})).json()
    in_room_agent, in_room = await pc(app, admin, room["id"])
    outside_agent, outside = await pc(app, admin)

    async def states() -> dict[str, tuple[object, object]]:
        return {d: (e["enabled"], e["failure_mode"]) for d, e in (await status_of(admin)).items()}

    assert await states() == {in_room: (False, None), outside: (False, None)}
    assert await section(app, in_room_agent) is None

    org = await switch(admin, "org")  # on for the school, fail-open by default
    assert await states() == {in_room: (True, "fail_open"), outside: (True, "fail_open")}
    await switch(admin, "room", room["id"], failure_mode="fail_closed")  # an exam room
    assert await states() == {in_room: (True, "fail_closed"), outside: (True, "fail_open")}
    await switch(admin, "device", in_room, enabled=False)  # ... except this computer
    assert await states() == {in_room: (False, None), outside: (True, "fail_open")}
    assert await section(app, in_room_agent) is None and (await section_of(app, outside_agent))["failure_mode"] == "fail_open"

    assert (await admin.delete(f"/api/v1/policy-assignments/{org}")).status_code == 204
    assert await states() == {in_room: (False, None), outside: (False, None)}

    # priority wins before the target's specificity (same as the tunnel): a device assignment
    # does not beat an org assignment of a higher priority
    await switch(admin, "org", priority=10, failure_mode="fail_closed")
    await switch(admin, "device", outside, enabled=False, priority=0)
    assert (await states())[outside] == (True, "fail_closed")

    # the policy data is validated like any module's
    for data in ({"enabled": "maybe"}, {"failure_mode": "sometimes"}):
        r = await admin.post("/api/v1/policies", json={"kind": "agentdns", "name": "bad", "data": data})
        assert r.status_code == 422, data


# --------------------------------------------------------------------------- the config the PC gets


async def test_agent_config_shapes(app, admin, monkeypatch):
    settings = get_settings()
    agent, device_id = await pc(app, admin)
    assert await section(app, agent) is None  # no policy: no section
    assert "agentdns" not in (await agent.heartbeat()).json()["config"]

    await switch(admin, "org")
    # on, but the sinkhole's address is known nowhere: no lan route, no block address
    s0 = await section_of(app, agent)
    assert await section(app, agent) == {
        "enabled": True, "failure_mode": "fail_open", "stop_port_holders": True, "doh": {"path": "/api/v1/agentdns/agent/query"},
        "block_ip": "", "block_ttl": 10, "lists_version": s0["lists_version"],
    }

    monkeypatch.setattr(settings, "sinkhole_ip", "192.168.1.10")  # the environment's address and port
    monkeypatch.setattr(settings, "dns_port", 1053)
    s = await section_of(app, agent)
    assert s["lan"] == {"host": "192.168.1.10", "port": 1053} and s["block_ip"] == "192.168.1.10" and "tunnel" not in s

    await configure(admin, lan_address="10.1.2.3", lan_port=5300, block_ip="10.1.2.99")  # the settings win
    s = await section_of(app, agent)
    assert s["lan"] == {"host": "10.1.2.3", "port": 5300} and s["block_ip"] == "10.1.2.99"
    await configure(admin, lan_port=0, block_ip="")  # port 0: the environment's (a field left out keeps its value)
    assert (await section_of(app, agent))["lan"] == {"host": "10.1.2.3", "port": 1053}

    monkeypatch.setattr(settings, "sinkhole_ip", "not an ip")  # a bad environment value is ignored
    await configure(admin, lan_address="")
    assert "lan" not in await section_of(app, agent)

    # the tunnel route appears only while the tunnel is on for this PC
    await configure(admin, lan_address="10.1.2.3")
    t = await switch(admin, "device", device_id, kind="tunnel")
    s = await section_of(app, agent)
    assert s["tunnel"] == {"host": "10.77.0.1", "port": 53}
    monkeypatch.setattr(settings, "enabled_modules", "agentdns,agent")  # an install without the tunnel module
    assert "tunnel" not in await section_of(app, agent)
    monkeypatch.setattr(settings, "enabled_modules", "")
    assert (await admin.delete(f"/api/v1/policy-assignments/{t}")).status_code == 204
    assert "tunnel" not in await section_of(app, agent)

    # deterministic: the same state, the same section and the same config version
    first, second = await section_of(app, agent), await section_of(app, agent)
    assert first == second
    a, b = (await agent.heartbeat()).json(), (await agent.heartbeat()).json()
    assert a["config_version"] == b["config_version"] and a["config"]["agentdns"] == first
    assert list(first) == ["enabled", "failure_mode", "stop_port_holders", "lan", "doh", "block_ip", "block_ttl", "lists_version"]

    # stopping programs that hold the agent's DNS port is on unless the policy turns it off (then it isn't sent)
    await switch(admin, "device", device_id, stop_port_holders=False)
    assert "stop_port_holders" not in await section_of(app, agent)

    # switched off for this one computer: the section goes
    await switch(admin, "device", device_id, enabled=False)
    assert "agentdns" not in (await agent.heartbeat()).json()["config"]


async def test_the_ad_zone_goes_to_the_domain_controller(app, admin, monkeypatch):
    settings = get_settings()
    agent, device_id = await pc(app, admin)
    await switch(admin, "org")
    monkeypatch.setattr(settings, "ad_domain", "AD.Iskola.hu.")
    assert "rules" not in await section_of(app, agent)  # no DC address: no rule
    monkeypatch.setattr(settings, "dc_ip", "10.77.0.2")
    assert (await section_of(app, agent))["rules"] == [{"zone": "ad.iskola.hu", "servers": ["10.77.0.2"]}]
    # a second DC: LAN PCs get both, a PC with the tunnel on only the first (DC2's LAN address never off the LAN)
    monkeypatch.setattr(settings, "dc2_ip", "192.168.1.9")
    assert (await section_of(app, agent))["rules"] == [{"zone": "ad.iskola.hu", "servers": ["10.77.0.2", "192.168.1.9"]}]
    t = await switch(admin, "device", device_id, kind="tunnel")
    assert (await section_of(app, agent))["rules"] == [{"zone": "ad.iskola.hu", "servers": ["10.77.0.2"]}]
    assert (await admin.delete(f"/api/v1/policy-assignments/{t}")).status_code == 204
    assert (await section_of(app, agent))["rules"][0]["servers"] == ["10.77.0.2", "192.168.1.9"]
    monkeypatch.setattr(settings, "dc2_ip", "")
    for domain, ip in (("local", "10.77.0.2"), ("a..b", "10.77.0.2"), ("ad.iskola.hu", "127.0.0.1"), ("ad.iskola.hu", "dc")):
        monkeypatch.setattr(settings, "ad_domain", domain)
        monkeypatch.setattr(settings, "dc_ip", ip)
        assert "rules" not in await section_of(app, agent), (domain, ip)


def test_changes_wake_the_agents():
    assert {"core.policy.changed", "core.settings.changed"} <= set(AgentModule.WAKE_ON)


# --------------------------------------------------------------------------- the browsers' block list

BLOCK = "/api/v1/dns/blocklist"
ALLOW = "/api/v1/dns/allowlist"


@pytest.fixture
def no_sinkhole_sync(monkeypatch):
    async def nothing(org_id) -> None:
        return None

    monkeypatch.setattr("smp.modules.dns.api.sync_org", nothing)


async def block(admin, domain: str, include_subdomains: bool = True) -> None:
    r = await admin.post(BLOCK, json={"domain": domain, "include_subdomains": include_subdomains})
    assert r.status_code == 201, r.text


async def allow(admin, domain: str, include_subdomains: bool = True) -> None:
    r = await admin.post(ALLOW, json={"domain": domain, "include_subdomains": include_subdomains})
    assert r.status_code == 201, r.text


async def insert(device_id: str, *domains: str, imported: bool = False, include_subdomains: bool = True) -> uuid.UUID:
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        org_id = device.org_id
        for d in domains:
            s.add(DnsBlocklistEntry(org_id=org_id, domain=d, include_subdomains=include_subdomains, reason="imported" if imported else "",
                                    added_by=IMPORTED_BY + "someone" if imported else "someone", added_at=datetime.now(UTC)))
        await s.commit()
        return org_id


async def test_the_browser_list_is_the_effective_block_list(app, admin, no_sinkhole_sync):
    agent, device_id = await pc(app, admin)
    await switch(admin, "org")
    assert "browser_blocklist" not in await section_of(app, agent), "nothing blocked: no field"

    await block(admin, "friv.com")
    await block(admin, "poki.com")
    await block(admin, "Only.Example.org", include_subdomains=False)
    await block(admin, "carved.com")
    await block(admin, "reallowed.net")
    await allow(admin, "poki.com")  # a hole in the list: allowlist wins
    await allow(admin, "sub.carved.com")  # an exception below a blocked name: the policy can't say that
    await allow(admin, "reallowed.net", include_subdomains=False)
    await insert(device_id, "ads.example.net", "x.imported.org", imported=True)
    await settle(app)
    s = await section_of(app, agent)
    assert s["browser_blocklist"] == [".only.example.org", "ads.example.net", "friv.com", "x.imported.org"]
    assert "browser_blocklist_truncated" not in s

    # the same state, the same section and version (deterministic)
    assert await section(app, agent) == s
    a, b = (await agent.heartbeat()).json(), (await agent.heartbeat()).json()
    assert a["config_version"] == b["config_version"] and a["config"]["agentdns"]["browser_blocklist"] == s["browser_blocklist"]

    # the policy off for this PC: the whole section (and with it the list) is gone
    await switch(admin, "device", device_id, enabled=False)
    assert await section(app, agent) is None


async def test_a_list_change_changes_the_config_and_wakes_the_agents(app, admin, no_sinkhole_sync):
    agent, _ = await pc(app, admin)
    await switch(admin, "org")
    hub = app.state.registry.get("agent").hub
    first = (await agent.heartbeat()).json()
    before = first["config_version"]
    v_before = first["config"]["agentdns"]["lists_version"]
    assert (await section_of(app, agent))["lists_version"] == v_before, "stable without a list change"
    generation = hub.generation

    await block(admin, "friv.com")
    await settle(app)
    assert hub.generation > generation, "the blocklist event woke the agents"
    after = (await agent.heartbeat()).json()
    assert after["config_version"] != before and after["config"]["agentdns"]["browser_blocklist"] == ["friv.com"]
    v_block = after["config"]["agentdns"]["lists_version"]
    assert v_block != v_before

    generation = hub.generation
    await allow(admin, "friv.com")
    await settle(app)
    assert hub.generation > generation, "so did the allowlist event"
    third = (await agent.heartbeat()).json()
    assert "browser_blocklist" not in third["config"]["agentdns"]  # empty again, but the lists changed twice:
    assert third["config"]["agentdns"]["lists_version"] not in (v_before, v_block) and third["config_version"] != before

    generation = hub.generation
    entries = (await admin.get(BLOCK)).json()["items"]
    assert (await admin.delete(f"{BLOCK}/{entries[0]['id']}")).status_code == 204
    await settle(app)
    assert hub.generation > generation, "and a deletion"


async def test_the_browser_list_is_capped_and_the_hand_added_entries_come_first(app, admin, monkeypatch):
    agent, device_id = await pc(app, admin)
    await switch(admin, "org")
    manual = [f"m{i}.example.org" for i in range(3)]
    imported = [f"i{i}.example.net" for i in range(4)]
    org_id = await insert(device_id, *manual)
    await insert(device_id, *imported, imported=True)

    async def listed(limit: int):
        async with db.sessionmaker()() as s:
            return await browser_blocklist(s, org_id, limit)

    full = await listed(7)  # everything fits exactly
    assert (list(full.entries), full.truncated) == (sorted(manual + imported), False)
    short = await listed(6)  # the imports don't fit: none of them is sent
    assert (list(short.entries), short.truncated) == (manual, True)
    cut = await listed(2)  # even the hand-added ones don't: the first ones, in order
    assert (list(cut.entries), cut.truncated) == (manual[:2], True)
    only = await listed(3)  # the hand-added ones fill it: still no imports
    assert (list(only.entries), only.truncated) == (manual, True)

    # through the config: the flag travels, the cache is used and cleared
    monkeypatch.setattr("smp.modules.agentdns.BROWSER_LIST_MAX", 6)
    app.state.registry.get("agentdns").browser_lists.invalidate()
    s = await section_of(app, agent)
    assert s["browser_blocklist"] == manual and s["browser_blocklist_truncated"] is True


async def test_the_browser_list_is_remembered_until_the_lists_change(app, admin, monkeypatch, no_sinkhole_sync):
    agent, device_id = await pc(app, admin)
    await switch(admin, "org")
    await block(admin, "friv.com")
    await settle(app)
    calls = []
    real = browser_blocklist

    async def counting(*a, **kw):
        calls.append(1)
        return await real(*a, **kw)

    monkeypatch.setattr("smp.modules.agentdns.browser_blocklist", counting)
    cache = app.state.registry.get("agentdns").browser_lists
    cache.invalidate()
    for _ in range(3):
        assert (await section_of(app, agent))["browser_blocklist"] == ["friv.com"]
    assert len(calls) == 1, "computed once for three configs"
    await block(admin, "poki.com")
    await settle(app)
    assert (await section_of(app, agent))["browser_blocklist"] == ["friv.com", "poki.com"]
    assert len(calls) == 2

    # Many heartbeats at once, each with its connection: computing the list must not need one more.
    from smp.core import db
    from smp.core.orgs import the_org

    async with db.sessionmaker()() as s:
        org = await the_org(s)
        assert org is not None
        cache.invalidate()
        with monkeypatch.context() as m:
            m.setattr("smp.modules.agentdns.database.sessionmaker", None)
            assert list((await cache.get(s, org.id)).entries) == ["friv.com", "poki.com"]


# --------------------------------------------------------------------------- DNS over HTTPS


async def test_a_signed_query_is_forwarded_and_the_answer_comes_back_unchanged(app, admin, dns):
    agent, _ = await ready(app, admin, dns)
    query = make_query("blocked.example")
    r = await doh(agent, query)
    assert r.status_code == 200, r.text
    assert r.content == make_answer(query) and r.headers["content-type"] == CT
    assert r.headers["cache-control"] == "no-store"
    assert dns.udp == [query]  # forwarded byte for byte, once


async def test_a_truncated_udp_answer_is_asked_again_over_tcp(app, admin, dns):
    agent, _ = await ready(app, admin, dns)
    dns.mode = "truncate"
    query = make_query("big.example")
    r = await doh(agent, query)
    assert r.status_code == 200
    assert r.content == make_answer(query, FakeDns.TCP_IP)  # the TCP answer, not the truncated one
    assert dns.udp == [query] and dns.tcp == [query]


async def test_an_answer_to_another_query_is_ignored(app, admin, dns, fresh_proxy):
    agent, _ = await ready(app, admin, dns)
    dns.mode = "wrong_id"
    fresh_proxy.udp_timeout = 0.1
    assert (await doh(agent, make_query())).status_code == 504


async def test_bad_queries_are_refused(app, admin, dns):
    agent, _ = await ready(app, admin, dns)
    good = make_query()
    bad = {
        "too short": good[:11],
        "empty": b"",
        "too long": good + b"\0" * 1300,
        "a response": make_query(flags=0x8180),
        "an update": make_query(flags=0x2800),
        "no question": make_query(qdcount=0),
        "two questions": make_query(qdcount=2),
    }
    for why, wire in bad.items():
        r = await doh(agent, wire)
        assert r.status_code == 400, (why, r.status_code, r.text)
    assert (await doh(agent, good)).status_code == 200
    assert (await doh(agent, good, content_type="application/json")).status_code == 415
    assert (await doh(agent, good, content_type=CT + "; charset=x")).status_code == 200
    assert len(dns.udp) == 2  # nothing refused reached the sinkhole


async def test_unsigned_and_wrongly_signed_requests_are_refused(app, admin, dns):
    agent, _ = await ready(app, admin, dns)
    other = FakeAgent(app)  # a key nobody enrolled
    query = make_query()
    cases = {
        "unsigned": await doh(agent, query, sign=False),
        "someone else's signature": await doh(agent, query, key=ec.generate_private_key(ec.SECP256R1())),
        "an old request": await doh(agent, query, ts=int(time.time()) - MAX_SKEW_SECONDS - 60),
        "a future request": await doh(agent, query, ts=int(time.time()) + MAX_SKEW_SECONDS + 60),
        "unknown device": await doh(other, query),
        "bad time": await doh(agent, query, headers={"x-smp-time": "yesterday"}),
        "key header of a stranger": await doh(agent, query, headers={"x-smp-key": other.fingerprint}),
        "malformed key header": await doh(agent, query, headers={"x-smp-key": "1' or '1'='1"}),
        "another body": await doh(agent, query, headers=agent.headers(DOH_PATH, make_query("other.example"))),
    }
    for why, r in cases.items():
        assert r.status_code == 401, (why, r.status_code, r.text)
    assert dns.udp == []


async def test_disabled_for_the_computer_is_refused(app, admin, dns):
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    agent, device_id = await pc(app, admin)
    assert (await doh(agent, make_query())).status_code == 403  # no policy
    await switch(admin, "org")
    await switch(admin, "device", device_id, enabled=False)
    await settle(app)
    assert (await doh(agent, make_query())).status_code == 403
    assert dns.udp == []


async def test_upstream_down_or_silent(app, admin, dns, fresh_proxy):
    agent, _ = await ready(app, admin, dns)
    fresh_proxy.udp_timeout = 0.15

    dns.mode = "silent"
    r = await doh(agent, make_query())
    assert r.status_code == 504 and len(dns.udp) == 2  # one retry

    dns.stop()  # nothing listens any more: the port answers with "unreachable"
    r = await doh(agent, make_query())
    assert r.status_code == 502, r.text
    dns.transport = dns.server = type("Closed", (), {"close": lambda self: None})()  # stopped already

    await configure(admin, upstream="no-such-host.invalid:53")
    await settle(app)
    assert (await doh(agent, make_query())).status_code == 502


async def test_too_many_queries_at_once_get_a_503(app, admin, dns, fresh_proxy):
    agent, _ = await ready(app, admin, dns)
    dns.mode = "silent"
    fresh_proxy.udp_timeout, fresh_proxy.retries, fresh_proxy.max_inflight = 0.4, 0, 2
    results = await asyncio.gather(*(doh(agent, make_query(f"q{i}.example", qid=i)) for i in range(5)))
    codes = sorted(r.status_code for r in results)
    assert codes == [503, 503, 503, 504, 504], codes
    assert fresh_proxy.inflight == 0  # every query let go of its place
    dns.mode = "answer"
    assert (await doh(agent, make_query())).status_code == 200


async def test_a_known_device_costs_no_database_lookup(app, admin, dns, fresh_proxy, monkeypatch):
    agent, _ = await ready(app, admin, dns)
    loads = []
    real = fresh_proxy._load

    async def spy(fp):
        loads.append(fp)
        return await real(fp)

    monkeypatch.setattr(fresh_proxy, "_load", spy)
    for i in range(5):
        assert (await doh(agent, make_query(qid=i))).status_code == 200
    assert loads == [agent.fingerprint]

    for _ in range(3):  # an unknown device is remembered too (for less time)
        assert (await doh(FakeAgent(app), make_query())).status_code == 401
    assert len(loads) == 4  # three different strangers, one lookup each


async def test_a_retired_device_is_refused_once_the_cache_expires(app, admin, dns, fresh_proxy):
    agent, device_id = await ready(app, admin, dns)
    now = [1000.0]
    fresh_proxy.clock = lambda: now[0]
    fresh_proxy.ttl = 30.0
    assert (await doh(agent, make_query())).status_code == 200

    async with db.sessionmaker()() as s:  # retired behind the cache's back (no event)
        await s.execute(update(Device).where(Device.id == uuid.UUID(device_id)).values(status="retired"))
        await s.commit()
    now[0] += 29
    assert (await doh(agent, make_query())).status_code == 200  # still remembered: up to ttl late
    now[0] += 2
    assert (await doh(agent, make_query())).status_code == 401


async def test_changes_through_the_api_take_effect_at_once(app, admin, dns):
    agent, device_id = await ready(app, admin, dns)
    assert (await doh(agent, make_query())).status_code == 200
    off = await switch(admin, "device", device_id, enabled=False, priority=5)
    await settle(app)
    assert (await doh(agent, make_query())).status_code == 403  # the cache was cleared by the policy event
    assert (await admin.delete(f"/api/v1/policy-assignments/{off}")).status_code == 204
    await settle(app)
    assert (await doh(agent, make_query())).status_code == 200
    assert (await admin.post(f"/api/v1/devices/{device_id}/retire")).status_code == 200
    await settle(app)
    assert (await doh(agent, make_query())).status_code == 401


async def test_a_replayed_request_is_accepted(app, admin, dns):
    """By design (see the module docstring): the answer is public DNS, and a replay guard entry per
    query would cost more than the lookup. The signature and the clock skew are still checked."""
    agent, _ = await ready(app, admin, dns)
    query = make_query()
    headers = agent.headers(DOH_PATH, query)
    for _ in range(3):
        assert (await doh(agent, query, headers=headers)).status_code == 200


# --------------------------------------------------------------------------- scope of the status list


async def test_status_list_follows_the_devices_list(app, admin):
    b1, (r1,) = await make_building("Main", ["A1"])
    b2, (r2,) = await make_building("Annex", ["B1"])
    await switch(admin, "org")
    _, d1 = await pc(app, admin, r1)
    _, d2 = await pc(app, admin, r2)
    _, d0 = await pc(app, admin)  # in no room

    assert set(await status_of(admin)) == {d1, d2, d0}
    async with login_scoped(app, "mgr1", [{"role": "manager", "building_id": b1}]) as manager:
        st = await status_of(manager)
        assert set(st) == {d1} and st[d1]["enabled"] is True and st[d1]["failure_mode"] == "fail_open"
    async with login_scoped(app, "mgr2", [{"role": "manager", "building_id": b2}]) as manager:
        assert set(await status_of(manager)) == {d2}
    async with login_scoped(app, "teacher1", [{"role": "teacher", "room_id": r1}]) as teacher:
        assert set(await status_of(teacher)) == {d1}
    async with login_scoped(app, "unit1", [{"role": "unit_manager"}]) as school_mgr:
        assert set(await status_of(school_mgr)) == {d1, d2, d0}
    async with login_scoped(app, "student1", [{"role": "student"}]) as student:
        assert (await student.get(STATUS)).status_code == 403
    async with make_client(app) as anon:
        assert (await anon.get(STATUS)).status_code == 401


async def test_no_timed_agent_dns_while_computers_join_the_domain(app, admin):
    """A joined PC needs the agent's resolver for the AD zone at all times: a schedule or an end date on Agent DNS is
    refused while Domain join is assigned, and Domain join is refused while such an Agent DNS assignment exists."""
    from datetime import timedelta


    schedule = await admin.post("/api/v1/schedules", json={
        "name": "School hours", "windows": [{"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "16:00"}]})
    assert schedule.status_code == 201, schedule.text
    agentdns = (await admin.post("/api/v1/policies", json={"kind": "agentdns", "name": "a", "data": {}})).json()["id"]
    join = (await admin.post("/api/v1/policies", json={"kind": "domainjoin", "name": "j", "data": {}})).json()["id"]
    soon = (datetime.now(UTC) + timedelta(days=30)).isoformat()

    async def assign(policy_id: str, **more):
        return await admin.post("/api/v1/policy-assignments", json={"policy_id": policy_id, "target_type": "org", **more})

    timed = await assign(agentdns, schedule_id=schedule.json()["id"])  # no domain join yet: fine
    assert timed.status_code == 201, timed.text
    r = await assign(join)
    assert r.status_code == 422 and r.json()["code"] == "agentdns.timed_with_domain_join"
    assert (await admin.delete(f"/api/v1/policy-assignments/{timed.json()['id']}")).status_code == 204
    assert (await assign(agentdns)).status_code == 201  # always on
    assert (await assign(join)).status_code == 201
    for more in ({"schedule_id": schedule.json()["id"]}, {"ends_at": soon}, {"during_lessons": True}):
        r = await assign(agentdns, **more)
        assert r.status_code == 422 and r.json()["code"] == "agentdns.timed_with_domain_join", more

    async with db.sessionmaker()() as s:  # the Domain feature switched off: nothing to protect
        org = (await s.execute(select(Organization))).scalars().first()
        assert org is not None
        org.disabled_modules = [*(org.disabled_modules or []), "domainjoin"]
        await s.commit()
    assert (await assign(agentdns, ends_at=soon)).status_code == 201


async def test_status_for_the_computers_asked_for(app, admin):
    """The Devices page asks for the rows it shows: only those come back (never one the caller can't read); a
    retired computer is not looked up."""
    b1, (r1,) = await make_building("Main", ["A1"])
    b2, (r2,) = await make_building("Annex", ["B1"])
    await switch(admin, "org")
    _, d1 = await pc(app, admin, r1)
    _, d2 = await pc(app, admin, r2)
    _, d3 = await pc(app, admin, r1)

    async def asked(client, *ids):
        r = await client.get(STATUS, params={"device_id": list(ids)})
        assert r.status_code == 200, r.text
        return {e["device_id"]: e for e in r.json()}

    assert set(await asked(admin, d1, d2)) == {d1, d2}
    assert set(await asked(admin)) == {d1, d2, d3}  # none named: every one, as before
    async with login_scoped(app, "mgr.asked", [{"role": "manager", "building_id": b1}]) as manager:
        assert set(await asked(manager, d1, d2)) == {d1}
    assert (await admin.get(STATUS, params={"device_id": [str(uuid.uuid4()) for _ in range(201)]})).status_code == 422
    assert (await asked(admin, d3))[d3]["enabled"] is True
    assert (await admin.post(f"/api/v1/devices/{d3}/retire", params={"force": "true"})).status_code == 200
    assert (await asked(admin, d3))[d3]["enabled"] is False


# --------------------------------------------------------------------------- the AD rule (SMP_AD_DOMAIN, SMP_DC_IP, SMP_DC2_IP)


async def school() -> School:
    async with db.sessionmaker()() as s:
        found = await the_school(s)
    assert found is not None
    return found


async def test_the_rule_lists_both_dcs_of_the_school(org, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "ad_domain", "AD.School.hu.")
    monkeypatch.setattr(s, "dc_ip", "10.77.0.2")
    monkeypatch.setattr(s, "dc2_ip", "")
    assert ad_rule(await school()) == {"zone": "ad.school.hu", "servers": ["10.77.0.2"]}
    monkeypatch.setattr(s, "dc2_ip", "192.168.1.9")
    assert ad_rule(await school()) == {"zone": "ad.school.hu", "servers": ["10.77.0.2", "192.168.1.9"]}
    assert ad_rule(await school(), tunnel=True) == {"zone": "ad.school.hu", "servers": ["10.77.0.2"]}  # the tunnel's DC only
    monkeypatch.setattr(s, "dc2_ip", "10.77.0.2")  # the same twice: once
    rule = ad_rule(await school())
    assert rule is not None and rule["servers"] == ["10.77.0.2"]
    monkeypatch.setattr(s, "dc2_ip", "not an ip")  # a bad one is dropped, the good one stays
    rule = ad_rule(await school())
    assert rule is not None and rule["servers"] == ["10.77.0.2"]
    monkeypatch.setattr(s, "dc_ip", "")  # only the second: still a rule
    monkeypatch.setattr(s, "dc2_ip", "192.168.1.9")
    rule = ad_rule(await school())
    assert rule is not None and rule["servers"] == ["192.168.1.9"]


async def test_several_replicas_are_listed_in_order_up_to_the_agents_limit(org, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "ad_domain", "ad.school.hu")
    monkeypatch.setattr(s, "dc_ip", "10.77.0.2")
    monkeypatch.setattr(s, "dc2_ip", " 192.168.1.9, 192.168.1.10,,")  # spaces and stray commas are fine
    assert ad_rule(await school())["servers"] == ["10.77.0.2", "192.168.1.9", "192.168.1.10"]  # type: ignore[index]
    assert ad_rule(await school(), tunnel=True)["servers"] == ["10.77.0.2"]  # type: ignore[index]
    monkeypatch.setattr(s, "dc2_ip", "192.168.1.9,192.168.1.10,192.168.1.11,192.168.1.12")
    assert ad_rule(await school())["servers"] == ["10.77.0.2", "192.168.1.9", "192.168.1.10", "192.168.1.11"]  # type: ignore[index]


async def test_no_usable_domain_or_dc_means_no_rule(org, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "dc2_ip", "")
    for domain, ip in (("", "10.77.0.2"), ("ad.school.hu", ""), ("local", "10.77.0.2"), ("a..b", "10.77.0.2"),
                       ("ad.school.hu", "127.0.0.1"), ("ad.school.hu", "dc")):
        monkeypatch.setattr(s, "ad_domain", domain)
        monkeypatch.setattr(s, "dc_ip", ip)
        assert ad_rule(await school()) is None, (domain, ip)
