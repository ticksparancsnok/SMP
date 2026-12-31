# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Device tunnel (server side): settings, the per-target switch, a PC registering its
WireGuard key, the config it gets, and the peers.json the gateway reads (revocation by
regeneration). The gateway itself is simulated with files in a temporary directory."""

import asyncio
import base64
import json
import os
import secrets
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select

from smp.core import db
from smp.core.config import get_settings
from smp.core.models import AuditLog, Device
from smp.core.orgs import the_school
from smp.modules.agent.api import agent_config
from smp.modules.tunnel import TunnelSettings, allocator, allowed_destinations, destinations, service, wg
from smp.modules.tunnel.models import TunnelPeer
from tests.conftest import login_scoped, make_building, make_client
from tests.test_agent import FakeAgent, approve

# The module's timer must not tick in the middle of a test (the app lives for the whole run).
service.TICK_S = 3600.0

SETTINGS = "/api/v1/modules/tunnel/settings"
REGISTER = "/api/v1/tunnel/agent/register"


def wg_key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


GATEWAY_KEY = wg_key()


@pytest_asyncio.fixture(autouse=True, loop_scope="session")
async def gateway_dir(tmp_path, monkeypatch, app):
    """An empty shared directory for the test, and a server that remembers nothing of the last one."""
    await settle(app)  # a render the last test started would otherwise end after the reset
    d = tmp_path / "wg-shared"
    d.mkdir()
    monkeypatch.setenv("SMP_WG_SHARED_DIR", str(d))
    wg.forget_status()
    svc(app).reset()
    return d


def svc(app) -> service.TunnelService:
    return app.state.registry.get("tunnel").service


async def settle(app) -> None:
    """Wait for the handlers of events published so far (they render in the background)."""
    await app.state.bus.drain()


def gateway_status(d: Path, key: str | None = GATEWAY_KEY, peers: dict | None = None, updated: int | None = None,
                   ports: dict | None = None) -> None:
    """What the gateway container writes (`updated` now, unless given; `ports` only when given: older gateways have none)."""
    doc = {"gateway_public_key": key, "updated": int(time.time()) if updated is None else updated, "peers": peers or {}}
    if ports is not None:
        doc["ports"] = ports
    (d / "status.json").write_text(json.dumps(doc))


def peers_json(d: Path) -> dict:
    return json.loads((d / "peers.json").read_text())


async def configure(admin, **kw) -> dict:
    body = {"endpoint_lan": "192.168.1.10", "endpoint_public": "iskola.example.org", **kw}
    r = await admin.put(SETTINGS, json=body)
    assert r.status_code == 200, r.text
    return r.json()


async def switch(admin, target_type: str, target_id: str | None = None, enabled: bool = True, priority: int = 0) -> str:
    """Assign a tunnel policy (on or off) to a target. Returns the assignment's id."""
    pol = await admin.post("/api/v1/policies", json={"kind": "tunnel", "name": f"t-{uuid.uuid4().hex[:8]}",
                                                     "data": {"enabled": enabled}})
    assert pol.status_code == 201, pol.text
    body = {"policy_id": pol.json()["id"], "target_type": target_type, "priority": priority}
    if target_id:
        body["target_id"] = target_id
    r = await admin.post("/api/v1/policy-assignments", json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


_n = iter(range(1, 10_000))


async def pc(app, admin, room_id: str | None = None, hostname: str | None = None) -> tuple[FakeAgent, str]:
    """An approved computer (by the admin), optionally in a room."""
    n = next(_n)
    agent = FakeAgent(app, hostname=hostname or f"TUN-PC{n:03}", mac=f"aa:bb:cc:0d:{n >> 8:02x}:{n & 255:02x}", ip=f"10.20.0.{n % 250 + 1}")
    await agent.join()
    device_id = await approve(admin, agent, room_mode="fixed", **({"room_id": room_id} if room_id else {}))
    return agent, device_id


async def tunnel_section(app, agent: FakeAgent) -> dict | None:
    """The tunnel section of the PC's config, built from the database as it is now."""
    async with db.sessionmaker()() as s:
        device = (await s.execute(select(Device).where(Device.agent_id == agent.fingerprint))).scalar_one()
        return (await agent_config(app.state.registry, s, device))[0].get("tunnel")


async def tunnel_section_of(app, agent: FakeAgent) -> dict:
    """tunnel_section() for a PC that must have one."""
    section = await tunnel_section(app, agent)
    assert section is not None
    return section


async def ready(app, admin, d: Path, n: int = 1, **settings) -> tuple[list[FakeAgent], list[str]]:
    """The tunnel on for the whole school, endpoints set, the gateway's key known, n PCs."""
    await configure(admin, **settings)
    await switch(admin, "org")
    gateway_status(d)
    agents, ids = [], []
    for _ in range(n):
        agent, device_id = await pc(app, admin)
        agents.append(agent)
        ids.append(device_id)
    return agents, ids


async def register(agent: FakeAgent, key: str | None = None):
    return await agent.post(REGISTER, {"public_key": wg_key() if key is None else key})


async def audit(admin, action: str) -> list[dict]:
    return (await admin.get("/api/v1/audit", params={"action": action})).json()


async def building_ids(action: str) -> list:
    """The buildings of the audit entries with this action (the audit API doesn't show them)."""
    async with db.sessionmaker()() as s:
        return list((await s.execute(select(AuditLog.building_ids).where(AuditLog.action == action))).scalars())


async def status_of(client) -> dict[str, dict]:
    r = await client.get("/api/v1/tunnel/status")
    assert r.status_code == 200, r.text
    return {e["device_id"]: e for e in r.json()}


# --------------------------------------------------------------------------- settings


async def test_settings_defaults_and_validation(admin):
    defaults = (await admin.get(SETTINGS)).json()
    assert defaults == {"endpoint_lan": "", "endpoint_public": "", "port": None, "public_port": None,
                        "subnet": "10.77.0.0/16", "keepalive": 25, "allowed_destinations": []}

    ok = await configure(admin, endpoint_lan=" 192.168.1.10 ", endpoint_public="Iskola.Example.org", public_port=443,
                         subnet="10.80.4.7/24", allowed_destinations=["10.77.0.2,UDP,53", "192.168.5.0/24", "10.77.0.3,icmp,any"])
    assert ok["endpoint_lan"] == "192.168.1.10" and ok["endpoint_public"] == "iskola.example.org"
    assert ok["subnet"] == "10.80.4.0/24" and ok["public_port"] == 443  # the network, not the typed host
    assert ok["allowed_destinations"] == ["10.77.0.2,udp,53", "192.168.5.0/24", "10.77.0.3,icmp,any"]

    bad = [
        {"port": 0}, {"port": 70000}, {"public_port": 0}, {"keepalive": 0}, {"keepalive": 100000},
        {"endpoint_lan": "https://school.example"}, {"endpoint_lan": "host:51820"}, {"endpoint_public": "bad host"},
        {"endpoint_lan": "0.0.0.0"},
        {"subnet": "fd00::/64"}, {"subnet": "10.0.0.0/8"}, {"subnet": "10.0.0.0/28"}, {"subnet": "8.8.0.0/16"},
        {"subnet": "nonsense"},
        {"allowed_destinations": ["10.0.0.1,gre,1"]}, {"allowed_destinations": ["10.0.0.1,tcp"]},
        {"allowed_destinations": ["10.0.0.1,tcp,0"]}, {"allowed_destinations": ["10.0.0.1,icmp,8"]},
        {"allowed_destinations": ["0.0.0.0/0"]}, {"allowed_destinations": ["fd00::1"]}, {"allowed_destinations": ["dc.local"]},
        {"allowed_destinations": ["10.0.0.1,udp,53,extra"]},
        # the whole Internet in pieces, with or without the protocol
        {"allowed_destinations": ["0.0.0.0/1", "128.0.0.0/1"]}, {"allowed_destinations": ["0.0.0.0/1,tcp,443"]},
        {"allowed_destinations": ["8.0.0.0/8", "9.0.0.0/8"]},
    ]
    for body in bad:
        r = await admin.put(SETTINGS, json=body)
        assert r.status_code == 422, (body, r.text)
    assert (await admin.get(SETTINGS)).json() == ok  # nothing of that was saved


async def test_only_admins_edit_the_settings(app, admin):
    async with login_scoped(app, "unit1", [{"role": "unit_manager"}]) as school_mgr:
        assert (await school_mgr.put(SETTINGS, json={"port": 1234})).status_code == 403
        assert (await school_mgr.get("/api/v1/tunnel/gateway")).status_code == 403


def test_pool_arithmetic():
    net = allocator.parse_subnet("10.77.0.0/16")
    assert str(allocator.gateway_address(net)) == "10.77.0.1"
    assert allocator.first_free(net, []) == "10.77.0.16"  # .2-.15 are kept for infrastructure
    assert allocator.first_free(net, ["10.77.0.16", "10.77.0.18", "10.77.9.9", "192.168.0.1", "junk"]) == "10.77.0.17"
    assert allocator.in_pool(net, "10.77.0.16") and allocator.in_pool(net, "10.77.255.254")
    for outside in ("10.77.0.1", "10.77.0.15", "10.77.255.255", "10.78.0.20", "x"):
        assert not allocator.in_pool(net, outside)
    tiny = allocator.parse_subnet("10.0.0.0/27")  # .16 - .30
    full = [f"10.0.0.{i}" for i in range(16, 31)]
    assert allocator.first_free(tiny, full) is None and allocator.first_free(tiny, full[:-1]) == "10.0.0.30"
    assert destinations.rules(["10.0.0.5", "10.0.0.5,any,any", "10.1.0.0/24,TCP,0443"]) == ["10.0.0.5,any,any", "10.1.0.0/24,tcp,443"]
    assert destinations.routes(["10.0.0.5", "10.0.0.5,udp,53", "10.1.0.0/24"]) == ["10.0.0.5/32", "10.1.0.0/24"]


async def test_the_domain_controller_is_always_a_destination(org, monkeypatch):
    assert destinations.with_domain_controller(["10.0.0.5"], "") == ["10.0.0.5"]
    assert destinations.with_domain_controller(["10.0.0.5"], " 10.77.0.2 ") == ["10.0.0.5", "10.77.0.2"]
    for bad in ("10.77.0.0/24", "dc.example", "fd00::2", "10.77.0.2,tcp,389"):
        assert destinations.with_domain_controller([], bad) == []
    monkeypatch.setattr(get_settings(), "dc_ip", "10.77.0.2")  # SMP_DC_IP: in the gateway's allow list and the PCs' routes
    s = TunnelSettings(allowed_destinations=["10.77.0.2,udp,53"])
    async with db.sessionmaker()() as session:
        school = await the_school(session)
    assert school is not None
    assert destinations.rules(allowed_destinations(s, school)) == ["10.77.0.2,any,any", "10.77.0.2,udp,53"]
    assert destinations.routes(allowed_destinations(s, school)) == ["10.77.0.2/32"]
    monkeypatch.setattr(get_settings(), "dc2_ip", "192.168.1.9")  # tunnel PCs use the first DC only
    async with db.sessionmaker()() as session:
        school = await the_school(session)
    assert school is not None
    assert destinations.routes(allowed_destinations(s, school)) == ["10.77.0.2/32"]


# --------------------------------------------------------------------------- the switch (policy)


async def test_tunnel_is_off_without_a_policy_and_most_specific_wins(app, admin):
    room = (await admin.post("/api/v1/rooms", json={"name": "Lab T"})).json()
    _, in_room = await pc(app, admin, room["id"])
    _, outside = await pc(app, admin)
    assert {d: e["enabled"] for d, e in (await status_of(admin)).items()} == {in_room: False, outside: False}

    org = await switch(admin, "org")  # on for the school
    assert {e["enabled"] for e in (await status_of(admin)).values()} == {True}
    await switch(admin, "room", room["id"], enabled=False)  # ... except one room
    st = await status_of(admin)
    assert st[in_room]["enabled"] is False and st[outside]["enabled"] is True
    await switch(admin, "device", in_room, enabled=True)  # ... but this computer of it
    assert (await status_of(admin))[in_room]["enabled"] is True

    assert (await admin.delete(f"/api/v1/policy-assignments/{org}")).status_code == 204
    st = await status_of(admin)
    assert st[outside]["enabled"] is False and st[in_room]["enabled"] is True

    # the policy data is validated like any module's
    r = await admin.post("/api/v1/policies", json={"kind": "tunnel", "name": "bad", "data": {"enabled": "maybe"}})
    assert r.status_code == 422


# --------------------------------------------------------------------------- the config the PC gets


async def test_agent_config_shapes(app, admin, gateway_dir):
    agent, _ = await pc(app, admin)
    assert await tunnel_section(app, agent) is None  # no policy: no section

    await switch(admin, "org")
    assert await tunnel_section(app, agent) is None  # on, but no endpoint is set
    await configure(admin)
    assert await tunnel_section(app, agent) is None  # endpoints, but the gateway hasn't told its key
    gateway_status(gateway_dir)

    section = await tunnel_section(app, agent)
    assert section == {
        "enabled": True, "gateway_public_key": GATEWAY_KEY, "keepalive": 25,
        "endpoints": [{"kind": "lan", "host": "192.168.1.10", "port": 51820},
                      {"kind": "public", "host": "iskola.example.org", "port": 51820}],
        "allowed_ips": ["10.77.0.1/32"],
    }  # no "address" before it registered

    await configure(admin, endpoint_lan="", public_port=443, keepalive=40, allowed_destinations=["10.77.0.2,udp,53", "10.77.0.1"])
    section = await tunnel_section_of(app, agent)
    assert section["endpoints"] == [{"kind": "public", "host": "iskola.example.org", "port": 443}]  # empty host: omitted
    assert section["allowed_ips"] == ["10.77.0.1/32", "10.77.0.2/32"] and section["keepalive"] == 40

    key = wg_key()
    assert (await register(agent, key)).status_code == 200
    registered = await tunnel_section_of(app, agent)
    assert registered["address"] == "10.77.0.16" and registered["peer_public_key"] == key  # the key the server holds
    assert {k: v for k, v in registered.items() if k not in ("address", "peer_public_key")} == section

    # the same state gives the same config, so the heartbeat's version doesn't move
    assert await tunnel_section(app, agent) == registered
    a = (await agent.heartbeat()).json()
    b = (await agent.heartbeat()).json()
    assert a["config_version"] == b["config_version"] and a["config"]["tunnel"] == registered

    # switching it off removes the section again
    await switch(admin, "device", a["device_id"], enabled=False)
    assert "tunnel" not in (await agent.heartbeat()).json()["config"]


# --------------------------------------------------------------------------- registration


async def test_register_is_idempotent_and_rotation_keeps_the_address(app, admin, gateway_dir):
    (a, b), (ida, idb) = await ready(app, admin, gateway_dir, n=2)
    key_a, key_b = wg_key(), wg_key()
    r = await register(a, key_a)
    assert r.status_code == 200 and r.json() == {"address": "10.77.0.16"}
    assert (await register(a, key_a)).json() == {"address": "10.77.0.16"}  # same key, same address
    assert (await register(b, key_b)).json() == {"address": "10.77.0.17"}
    assert len(await audit(admin, "tunnel.peer.register")) == 2  # the repeat wasn't audited

    new_key = wg_key()
    assert (await register(a, new_key)).json() == {"address": "10.77.0.16"}  # rotation
    async with db.sessionmaker()() as s:
        rows = {p.device_id: p for p in (await s.execute(select(TunnelPeer))).scalars()}
    assert rows[uuid.UUID(ida)].public_key == new_key and rows[uuid.UUID(idb)].public_key == key_b
    (entry,) = await audit(admin, "tunnel.peer.rotate")
    assert entry["target_id"] == ida and entry["details"]["old_public_key"] == key_a and entry["details"]["address"] == "10.77.0.16"

    # the old key no longer exists: another PC can't take over a key in use, but the freed key can be reused
    assert (await register(b, new_key)).status_code == 409
    assert (await register(b, new_key)).json()["code"] == "tunnel.key_in_use"
    assert (await register(b, key_a)).json() == {"address": "10.77.0.17"}


async def test_concurrent_registrations_get_distinct_addresses(app, admin, gateway_dir):
    agents, _ = await ready(app, admin, gateway_dir, n=6)
    results = await asyncio.gather(*(register(a) for a in agents))
    assert [r.status_code for r in results] == [200] * 6
    addresses = sorted(r.json()["address"] for r in results)
    assert addresses == [f"10.77.0.{i}" for i in range(16, 22)]  # no duplicates, no gaps (clashes were retried)
    assert len(peers_json(gateway_dir)["peers"]) == 6


async def test_register_is_refused_unless_the_tunnel_is_on_for_that_pc(app, admin, gateway_dir):
    agent, device_id = await pc(app, admin)
    r = await register(agent)
    assert r.status_code == 403 and r.json()["code"] == "tunnel.not_enabled"
    await switch(admin, "org")
    await switch(admin, "device", device_id, enabled=False)  # this one is switched off
    assert (await register(agent)).json()["code"] == "tunnel.not_enabled"
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(TunnelPeer))).first() is None


async def test_register_needs_a_signed_request_and_a_proper_key(app, admin, gateway_dir):
    (agent,), _ = await ready(app, admin, gateway_dir)
    stranger = FakeAgent(app, hostname="NOT-APPROVED", mac="aa:bb:cc:0d:ff:ff")
    await stranger.join()
    assert (await stranger.post(REGISTER, {"public_key": wg_key()})).status_code == 401  # not approved
    unsigned = await agent.post(REGISTER, {"public_key": wg_key()}, headers={"content-type": "application/json"})
    assert unsigned.status_code == 401
    assert (await agent.post(REGISTER, {"public_key": wg_key()}, ts=1)).status_code == 401  # old timestamp

    for bad in ("", "not base64!", base64.b64encode(b"x" * 31).decode(), base64.b64encode(b"x" * 33).decode(),
                base64.b64encode(bytes(32)).decode(), base64.urlsafe_b64encode(b"\xfb" * 32).decode(),
                wg_key()[:-1]):
        r = await register(agent, bad)
        assert r.status_code == 422 and r.json()["code"] == "tunnel.bad_key", bad
    assert (await agent.post(REGISTER, {})).status_code == 422
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(TunnelPeer))).first() is None


async def test_pool_exhausted(app, admin, gateway_dir):
    (agent,), _ = await ready(app, admin, gateway_dir, subnet="10.9.0.0/27")  # .16 - .30: 15 addresses
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Device.org_id))).scalars().first()
        for i in range(16, 30):  # all but .30 are taken by other (pre-registered) computers
            d = Device(org_id=org_id, hostname=f"PRE-{i}")
            s.add(d)
            await s.flush()
            s.add(TunnelPeer(org_id=org_id, device_id=d.id, public_key=wg_key(), address=f"10.9.0.{i}"))
        await s.commit()
    assert (await register(agent)).json() == {"address": "10.9.0.30"}  # the last one
    other, _ = await pc(app, admin)
    r = await register(other)
    assert r.status_code == 409 and r.json()["code"] == "tunnel.pool_exhausted"


async def test_changing_the_subnet_readdresses_on_the_next_registration(app, admin, gateway_dir):
    (agent,), (device_id,) = await ready(app, admin, gateway_dir)
    key = wg_key()
    assert (await register(agent, key)).json() == {"address": "10.77.0.16"}
    await settle(app)
    assert peers_json(gateway_dir)["peers"] == [{"public_key": key, "address": "10.77.0.16"}]

    await configure(admin, subnet="10.88.0.0/16")  # allowed: the old address is not valid there
    await settle(app)
    doc = peers_json(gateway_dir)
    assert doc["subnet"] == "10.88.0.0/16" and doc["gateway_address"] == "10.88.0.1" and doc["peers"] == []
    assert "address" not in await tunnel_section_of(app, agent)  # the PC must register again
    st = (await status_of(admin))[device_id]
    assert st["registered"] is False and st["address"] is None

    assert (await register(agent, key)).json() == {"address": "10.88.0.16"}  # the same key, a new address
    assert peers_json(gateway_dir)["peers"] == [{"public_key": key, "address": "10.88.0.16"}]
    (entry,) = await audit(admin, "tunnel.peer.revoke")
    assert entry["details"]["reason"] == "address outside the tunnel network"


async def test_a_peer_the_server_lost_leaves_no_address_and_registers_again(app, admin, gateway_dir):
    """What the agent reacts to: the config stops carrying the address (and its version moves), and the
    same key registers again for a fresh address."""
    (agent,), (device_id,) = await ready(app, admin, gateway_dir)
    key = wg_key()
    assert (await register(agent, key)).json() == {"address": "10.77.0.16"}
    before = (await agent.heartbeat()).json()
    assert before["config"]["tunnel"]["address"] == "10.77.0.16"

    async with db.sessionmaker()() as s:  # the row is gone (a restored backup, say)
        peer = (await s.execute(select(TunnelPeer).where(TunnelPeer.device_id == uuid.UUID(device_id)))).scalar_one()
        await s.delete(peer)
        await s.commit()
    after = (await agent.heartbeat()).json()
    assert "address" not in after["config"]["tunnel"] and after["config_version"] != before["config_version"]
    assert (await register(agent, key)).json() == {"address": "10.77.0.16"}
    assert (await agent.heartbeat()).json()["config"]["tunnel"]["address"] == "10.77.0.16"


# --------------------------------------------------------------------------- peers.json


async def test_peers_json_rendering_and_versions(app, admin, gateway_dir):
    (a, b, c), (ida, idb, idc) = await ready(app, admin, gateway_dir, n=3, port=51999,
                                             allowed_destinations=["10.77.0.2,udp,53", "10.77.0.5", "10.77.0.2,udp,53"])
    await settle(app)  # the settings change rendered the (still empty) list
    first = peers_json(gateway_dir)
    assert first["version"] == 1 and first["peers"] == []
    assert first["subnet"] == "10.77.0.0/16" and first["gateway_address"] == "10.77.0.1" and first["port"] == 51999
    assert first["allow"] == ["10.77.0.2,udp,53", "10.77.0.5,any,any"]
    assert await svc(app).render() is False and peers_json(gateway_dir) == first  # same content: no new version

    ka, kb, kc = wg_key(), wg_key(), wg_key()
    for agent, key in ((c, kc), (a, ka), (b, kb)):  # registered in this order: addresses .16 .17 .18
        assert (await register(agent, key)).status_code == 200
    doc = peers_json(gateway_dir)  # registering renders before it answers
    assert doc["version"] > first["version"]
    assert doc["peers"] == [{"public_key": kc, "address": "10.77.0.16"}, {"public_key": ka, "address": "10.77.0.17"},
                            {"public_key": kb, "address": "10.77.0.18"}]  # sorted by address
    assert sorted(os.listdir(gateway_dir)) == ["peers.json", "status.json"]  # no temporary file left

    version = doc["version"]
    await configure(admin, port=51999, allowed_destinations=["10.77.0.5"])
    await settle(app)
    assert peers_json(gateway_dir)["version"] == version + 1 and peers_json(gateway_dir)["allow"] == ["10.77.0.5,any,any"]


async def test_revocation_by_regeneration(app, admin, gateway_dir):
    (a, b, c, d), (ida, idb, idc, idd) = await ready(app, admin, gateway_dir, n=4)
    keys = {x: wg_key() for x in (ida, idb, idc, idd)}
    for agent, device_id in zip((a, b, c, d), (ida, idb, idc, idd), strict=True):
        assert (await register(agent, keys[device_id])).status_code == 200

    def listed() -> set[str]:
        return {p["public_key"] for p in peers_json(gateway_dir)["peers"]}

    assert listed() == set(keys.values())

    # 1. identity reset (the key is forgotten, the computer must join again)
    assert (await admin.post(f"/api/v1/agent/devices/{ida}/reset-identity")).status_code == 204
    await settle(app)
    assert listed() == set(keys.values()) - {keys[ida]}
    # 2. the device is deleted
    assert (await admin.delete(f"/api/v1/devices/{idb}")).status_code == 204
    await settle(app)
    assert listed() == {keys[idc], keys[idd]}
    # 3. un-approved (not active any more)
    assert (await admin.post(f"/api/v1/devices/{idc}/retire")).status_code == 200
    await settle(app)
    assert listed() == {keys[idd]}
    # 4. the policy is switched off for it
    await switch(admin, "device", idd, enabled=False)
    await settle(app)
    assert listed() == set()
    # ... and on again: the peer is back with the same address
    await switch(admin, "device", idd, enabled=True, priority=5)
    await settle(app)
    assert peers_json(gateway_dir)["peers"] == [{"public_key": keys[idd], "address": "10.77.0.19"}]

    revoked = {e["details"]["public_key"]: e for e in await audit(admin, "tunnel.peer.revoke")}
    assert set(revoked) == {keys[ida], keys[idb], keys[idc], keys[idd]}
    assert revoked[keys[ida]]["details"]["reason"] == "identity reset or computer not approved"
    assert revoked[keys[idc]]["details"]["reason"] == "identity reset or computer not approved"
    assert revoked[keys[idd]]["details"]["reason"] == "tunnel switched off"
    assert revoked[keys[idb]]["details"]["reason"].startswith("computer removed")
    assert revoked[keys[ida]]["target_id"] == ida and revoked[keys[ida]]["actor_type"] == "system"


async def test_revocation_audit_lists_the_buildings(app, admin, gateway_dir):
    b1, (r1,) = await make_building("Main", ["A1"])
    await configure(admin)
    await switch(admin, "org")
    gateway_status(gateway_dir)
    agent, device_id = await pc(app, admin, r1)
    assert (await register(agent)).status_code == 200
    assert await building_ids("tunnel.peer.register") == [[uuid.UUID(b1)]]
    assert (await admin.delete(f"/api/v1/devices/{device_id}")).status_code == 204
    await settle(app)
    (entry,) = await audit(admin, "tunnel.peer.revoke")
    assert entry["target_id"] == device_id
    assert await building_ids("tunnel.peer.revoke") == [[uuid.UUID(b1)]]  # remembered from the last render

    async with login_scoped(app, "mgr", [{"role": "manager", "building_id": b1}]) as manager:
        actions = {e["action"] for e in (await manager.get("/api/v1/audit", params={"action": "tunnel."})).json()}
    assert actions == {"tunnel.peer.register", "tunnel.peer.revoke"}


async def test_a_rotation_is_not_a_revocation(app, admin, gateway_dir):
    (agent,), _ = await ready(app, admin, gateway_dir)
    await register(agent, wg_key())
    await register(agent, wg_key())
    assert len(peers_json(gateway_dir)["peers"]) == 1
    assert await audit(admin, "tunnel.peer.revoke") == []
    assert len(await audit(admin, "tunnel.peer.rotate")) == 1


async def test_nothing_is_written_without_the_shared_directory(app, admin, gateway_dir, tmp_path, monkeypatch):
    absent = tmp_path / "no-such-dir"
    monkeypatch.setenv("SMP_WG_SHARED_DIR", str(absent))
    assert not wg.dir_present()
    await configure(admin)
    await switch(admin, "org")
    agent, _ = await pc(app, admin)
    await settle(app)
    assert await svc(app).render() is False
    await svc(app).tick(force_sync=True)  # the timer does nothing either
    assert not absent.exists()  # not even created
    assert (await admin.get("/api/v1/tunnel/gateway")).json() == {
        "gateway_public_key": None, "peers_total": 0, "peers_with_handshake": 0, "problem": "no_gateway",
        "warnings": [], "ports": None,
        "auto": {"endpoint_lan": {"value": None, "source": None}, "endpoint_public": {"value": None, "source": None},
                 "port": {"value": 51820, "source": "default"}, "public_port": {"value": 51820, "source": "port"}}}
    # ... and the database side keeps working (the PC just has no gateway to connect to)
    assert await tunnel_section(app, agent) is None  # no key known
    assert (await register(agent)).status_code == 200


async def test_the_gateway_status_says_when_no_endpoint_is_set(app, admin, gateway_dir):
    """Without an endpoint no PC gets a tunnel section: Settings shows why (lab 2026-12-06)."""
    gateway_status(gateway_dir)
    assert (await admin.get("/api/v1/tunnel/gateway")).json()["problem"] == "no_endpoint"
    await configure(admin, endpoint_public="")
    assert (await admin.get("/api/v1/tunnel/gateway")).json()["problem"] is None  # one endpoint is enough


def test_writes_are_atomic(tmp_path, monkeypatch):
    d = tmp_path / "shared"
    d.mkdir()
    wg.write_peers({"version": 1, "peers": []}, d)
    assert json.loads((d / "peers.json").read_text()) == {"version": 1, "peers": []}
    assert oct((d / "peers.json").stat().st_mode & 0o777) == "0o644"

    def broken(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", broken)
    with pytest.raises(OSError):
        wg.write_peers({"version": 2, "peers": [{"public_key": "x", "address": "y"}]}, d)
    monkeypatch.undo()
    assert json.loads((d / "peers.json").read_text())["version"] == 1  # the old file is untouched, whole
    assert os.listdir(d) == ["peers.json"]  # and the temporary file is gone


async def test_a_failing_handler_is_logged_not_raised(app, admin, gateway_dir, monkeypatch, caplog):
    async def boom(*_a, **_k):
        raise RuntimeError("database gone")

    monkeypatch.setattr(service, "make_plan", boom)
    await svc(app).render_soon()  # must not raise
    assert await svc(app).render() is False
    assert "rendering the peer list failed" in caplog.text


# --------------------------------------------------------------------------- the gateway's status.json


async def test_gateway_status_is_read_cached_and_tolerates_garbage(app, admin, gateway_dir):
    assert wg.read_status() == wg.GatewayStatus()  # no file
    peer = wg_key()
    gateway_status(gateway_dir, peers={peer: {"last_handshake": 1_800_000_100, "rx": 5, "tx": 7}, "junk": {}, wg_key(): "x"},
                   updated=1_800_000_000)
    st = wg.read_status()
    assert st.public_key == GATEWAY_KEY and st.updated == 1_800_000_000
    assert st.peers == {peer: wg.PeerStat(1_800_000_100, 5, 7)}  # entries that aren't peers are ignored
    assert wg.read_status() is st  # unchanged file: the cached answer

    (gateway_dir / "status.json").write_text("{ half a file")
    assert wg.read_status() is st  # a broken file keeps the last good answer
    new_key = wg_key()
    gateway_status(gateway_dir, key=new_key)
    assert wg.read_status().public_key == new_key and wg.read_status().peers == {}

    gateway_status(gateway_dir, key="not-a-key")
    assert wg.read_status().public_key is None  # an invalid key is no key
    (agent,), _ = await ready(app, admin, gateway_dir)
    gateway_status(gateway_dir, key="not-a-key")
    assert await tunnel_section(app, agent) is None


async def test_handshakes_are_stored_and_the_gateway_summary(app, admin, gateway_dir):
    (a, b), (ida, idb) = await ready(app, admin, gateway_dir, n=2)
    ka, kb = wg_key(), wg_key()
    await register(a, ka)
    await register(b, kb)
    hs = int(time.time()) - 100
    gateway_status(gateway_dir, peers={ka: {"last_handshake": hs, "rx": 1, "tx": 2},
                                       kb: {"last_handshake": 0, "rx": 0, "tx": 0}})
    assert await svc(app).sync_handshakes() == 1
    assert await svc(app).sync_handshakes() == 0  # nothing new
    st = await status_of(admin)
    assert datetime.fromtimestamp(hs, UTC) == datetime.fromisoformat(st[ida]["last_handshake_at"]) and st[idb]["last_handshake_at"] is None
    assert st[ida] | {"last_handshake_at": None} == {
        "device_id": ida, "enabled": True, "registered": True, "address": "10.77.0.16", "last_handshake_at": None, "route": None,
        "state": "connected"}  # no route reported

    gateway_status(gateway_dir, peers={ka: {"last_handshake": hs - 50}})  # an older time never overwrites
    assert await svc(app).sync_handshakes() == 0

    assert (await admin.get("/api/v1/tunnel/gateway")).json() == {
        "gateway_public_key": GATEWAY_KEY, "peers_total": 2, "peers_with_handshake": 1, "problem": None,
        "warnings": [], "ports": None,
        "auto": {"endpoint_lan": {"value": None, "source": None}, "endpoint_public": {"value": None, "source": None},
                 "port": {"value": 51820, "source": "default"}, "public_port": {"value": 51820, "source": "port"}}}


async def test_a_new_gateway_key_wakes_the_agents(app, admin, gateway_dir):
    from smp.core.events import Event

    seen: list[Event] = []

    async def collect(event: Event) -> None:
        seen.append(event)

    app.state.bus.subscribe("agent.config.changed", collect)
    svc(app).reset()
    await svc(app).check_gateway_key()
    assert seen == []  # no key yet, nothing changed
    gateway_status(gateway_dir)
    await svc(app).check_gateway_key()
    await svc(app).check_gateway_key()  # the same key again: no second wake-up
    gateway_status(gateway_dir, key=wg_key())
    await svc(app).check_gateway_key()
    await settle(app)
    assert [e.payload["reason"] for e in seen if e.payload.get("reason") == "tunnel gateway key changed"] == ["tunnel gateway key changed"] * 2


# --------------------------------------------------------------------------- scope of the status list


async def test_status_list_follows_the_devices_list(app, admin, gateway_dir):
    b1, (r1,) = await make_building("Main", ["A1"])
    b2, (r2,) = await make_building("Annex", ["B1"])
    await configure(admin)
    await switch(admin, "org")
    gateway_status(gateway_dir)
    a1, d1 = await pc(app, admin, r1)
    a2, d2 = await pc(app, admin, r2)
    _, d0 = await pc(app, admin)  # in no room
    await register(a1)
    await register(a2)

    assert set(await status_of(admin)) == {d1, d2, d0}
    async with login_scoped(app, "mgr1", [{"role": "manager", "building_id": b1}]) as manager:
        st = await status_of(manager)
        assert set(st) == {d1} and st[d1]["registered"] is True and st[d1]["address"] == "10.77.0.16"
        assert (await manager.get("/api/v1/tunnel/gateway")).status_code == 403
    async with login_scoped(app, "mgr2", [{"role": "manager", "building_id": b2}]) as manager:
        assert set(await status_of(manager)) == {d2}
    async with login_scoped(app, "teacher1", [{"role": "teacher", "room_id": r1}]) as teacher:
        assert set(await status_of(teacher)) == {d1}
    async with login_scoped(app, "unit1", [{"role": "unit_manager"}]) as school_mgr:
        assert set(await status_of(school_mgr)) == {d1, d2, d0}
    async with login_scoped(app, "student1", [{"role": "student"}]) as student:
        assert (await student.get("/api/v1/tunnel/status")).status_code == 403
    async with make_client(app) as anon:
        assert (await anon.get("/api/v1/tunnel/status")).status_code == 401


async def test_status_list_for_the_computers_asked_for(app, admin, gateway_dir):
    """The Devices page asks for the rows it shows: only those come back (and never one the caller can't read);
    a retired computer is not looked up."""
    b1, (r1,) = await make_building("Main", ["A1"])
    b2, (r2,) = await make_building("Annex", ["B1"])
    await configure(admin)
    await switch(admin, "org")
    gateway_status(gateway_dir)
    _, d1 = await pc(app, admin, r1)
    _, d2 = await pc(app, admin, r2)
    _, d3 = await pc(app, admin, r1)

    async def asked(client, *ids):
        r = await client.get("/api/v1/tunnel/status", params={"device_id": list(ids)})
        assert r.status_code == 200, r.text
        return {e["device_id"]: e for e in r.json()}

    assert set(await asked(admin, d1, d2)) == {d1, d2}
    assert set(await asked(admin)) == {d1, d2, d3}  # none named: every one, as before
    async with login_scoped(app, "mgr.asked", [{"role": "manager", "building_id": b1}]) as manager:
        assert set(await asked(manager, d1, d2)) == {d1}
    r = await admin.get("/api/v1/tunnel/status", params={"device_id": [str(uuid.uuid4()) for _ in range(201)]})
    assert r.status_code == 422
    assert (await asked(admin, d3))[d3]["enabled"] is True
    assert (await admin.post(f"/api/v1/devices/{d3}/retire", params={"force": "true"})).status_code == 200
    assert (await asked(admin, d3))[d3] | {"route": None} == {
        "device_id": d3, "enabled": False, "registered": False, "address": None, "last_handshake_at": None,
        "route": None, "state": "off",
    }


async def test_peers_go_with_their_device(app, admin, gateway_dir):
    (agent,), (device_id,) = await ready(app, admin, gateway_dir)
    await register(agent)
    assert (await admin.delete(f"/api/v1/devices/{device_id}")).status_code == 204
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(TunnelPeer))).first() is None  # the foreign key cascades
    # its address is free again
    other, _ = await pc(app, admin)
    assert (await register(other)).json() == {"address": "10.77.0.16"}


async def test_the_status_shows_the_route_the_pc_reported(app, admin, gateway_dir):
    (a, b), (ida, idb) = await ready(app, admin, gateway_dir, n=2)
    assert {e["route"] for e in (await status_of(admin)).values()} == {None}
    await a.heartbeat(route="lan")
    await b.heartbeat(route="public")
    st = await status_of(admin)
    assert (st[ida]["route"], st[idb]["route"]) == ("lan", "public")
    await a.heartbeat(route="bogus")  # ignored: no route
    assert (await status_of(admin))[ida]["route"] is None
