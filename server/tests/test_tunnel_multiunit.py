# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The device tunnel with several units on one gateway (phase 11, wave 2b): peers.json v1 for one unit
(byte for byte as before), v2 for several (docs/tunnel-gateway.md, "Several units on one gateway"),
a unit's own subnet, DC and sinkhole, refused overlaps, and `smp unit add --tunnel-subnet`."""

import asyncio
import json
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.config import get_settings
from smp.core.errors import AppError
from smp.core.models import (
    Device,
    DeviceStatus,
    ModuleSetting,
    Organization,
    Policy,
    PolicyAssignment,
    Role,
    RoleAssignment,
    User,
)
from smp.core.security import hash_password
from smp.modules.tunnel import effective_subnet, wg
from smp.modules.tunnel.models import TunnelPeer
from smp.modules.tunnel.service import unit_problem
from tests.conftest import ADMIN_PW
from tests.test_cli import smp
from tests.test_multiunit import at, login
from tests.test_tunnel import gateway_status, peers_json, ready, register, svc, wg_key

WG = Path(__file__).resolve().parents[2] / "wg"


@pytest.fixture(autouse=True)
def gateway_dir(tmp_path, monkeypatch, app):
    """An empty shared directory for the test, and a server that remembers nothing of the last one."""
    d = tmp_path / "wg-shared"
    d.mkdir()
    monkeypatch.setenv("SMP_WG_SHARED_DIR", str(d))
    wg.forget_status()
    svc(app).reset()
    return d


async def add_unit(slug: str, *, subnet: str | None = None, dc_ip: str | None = None, peers: int = 0,
                   tunnel_on: bool = True, base: Organization | None = None, **settings) -> tuple[uuid.UUID, list[str]]:
    """A unit (or `base`, an existing one) with its tunnel settings, a tunnel policy for the whole unit and
    `peers` approved PCs that registered; the rows are written directly. Returns the org id and the peers' keys."""
    keys: list[str] = []
    async with db.sessionmaker()() as s:
        org = base or Organization(slug=slug, name=slug.upper(), hostname=f"{slug}.smp.tools")
        if dc_ip:
            org.dc_ip = dc_ip
        s.add(org)
        await s.flush()
        data = {"endpoint_lan": "192.168.1.10", **settings, **({"subnet": subnet} if subnet else {})}
        row = await s.get(ModuleSetting, (org.id, "tunnel"))
        if row is None:
            s.add(ModuleSetting(org_id=org.id, module="tunnel", data=data))
        else:
            row.data = data
        if tunnel_on:
            pol = Policy(org_id=org.id, kind="tunnel", name="on", data={"enabled": True})
            s.add(pol)
            await s.flush()
            s.add(PolicyAssignment(org_id=org.id, policy_id=pol.id, target_type="org"))
        for n in range(peers):
            dev = Device(org_id=org.id, hostname=f"{slug}-pc{n}", status=DeviceStatus.ACTIVE, agent_id=uuid.uuid4().hex * 2,
                         agent_public_key="x")
            s.add(dev)
            await s.flush()
            keys.append(wg_key())
            net = subnet or "10.77.0.0/16"
            base_ip = net.split("/")[0].rsplit(".", 1)[0] if net.endswith("/24") else "10.77.0"
            s.add(TunnelPeer(org_id=org.id, device_id=dev.id, public_key=keys[-1], address=f"{base_ip}.{16 + n}"))
        await s.commit()
        return org.id, keys


# --------------------------------------------------------------------------- one unit: v1, unchanged


async def test_one_unit_writes_the_v1_file_byte_for_byte_as_before(app, admin, gateway_dir, monkeypatch):
    monkeypatch.setattr(get_settings(), "dc_ip", "10.77.0.2")
    monkeypatch.setattr(get_settings(), "dc2_ip", "192.168.1.9")  # the LAN's second DC is not a tunnel destination
    agents, _ = await ready(app, admin, gateway_dir, n=2)
    keys = [wg_key(), wg_key()]
    addresses = []
    for agent, key in zip(agents, keys, strict=True):
        r = await register(agent, key)
        assert r.status_code == 200, r.text
        addresses.append(r.json()["address"])
    await app.state.bus.drain()
    peers = sorted(zip(addresses, keys, strict=True), key=lambda p: tuple(int(x) for x in p[0].split(".")))
    expected = {
        "version": peers_json(gateway_dir)["version"], "subnet": "10.77.0.0/16", "gateway_address": "10.77.0.1", "port": 51820,
        "peers": [{"public_key": k, "address": a} for a, k in peers], "allow": ["10.77.0.2,any,any"],
    }
    # the exact text the renderer always produced: json.dump(indent=2), keys in this order, a final newline
    assert (gateway_dir / "peers.json").read_text() == json.dumps(expected, indent=2) + "\n"
    assert "units" not in expected


# --------------------------------------------------------------------------- several units: v2


@pytest.fixture
async def two_units(app, org, gateway_dir):
    """Unit "default" (A) and unit "b", each with its own subnet and DC; a third, "c", has no subnet of its own."""
    async with db.sessionmaker()() as s:
        a = await s.get(Organization, org.id)
        assert a is not None
        a.hostname = "a.smp.tools"
        await s.commit()
    a_id, a_keys = await add_unit("default", subnet="10.77.1.0/24", dc_ip="10.77.1.2", peers=2, base=a,
                                  allowed_destinations=["10.77.1.2,udp,53"])
    b_id, b_keys = await add_unit("b", subnet="10.77.2.0/24", dc_ip="10.77.2.2", peers=1)
    c_id, _ = await add_unit("c", peers=1)
    gateway_status(gateway_dir)
    return {"a": (a_id, a_keys), "b": (b_id, b_keys), "c": (c_id, [])}


async def test_several_units_write_a_v2_file(app, two_units, gateway_dir):
    a_keys, b_keys = two_units["a"][1], two_units["b"][1]
    assert await svc(app).render() is True
    doc = peers_json(gateway_dir)
    assert list(doc) == ["version", "port", "units"] and doc["version"] == 1 and doc["port"] == 51820
    assert "subnet" not in doc and "peers" not in doc  # v2: nothing at the top level the gateway would have to ignore
    by_id = {u["id"]: u for u in doc["units"]}
    assert set(by_id) == {"default", "b"}  # "c" has no subnet of its own: no tunnel
    assert by_id["default"] == {
        "id": "default", "subnet": "10.77.1.0/24", "gateway_address": "10.77.1.1",
        "peers": [{"public_key": k, "address": f"10.77.1.{16 + i}"} for i, k in enumerate(a_keys)],
        "allow": ["10.77.1.2,any,any", "10.77.1.2,udp,53"], "dc_ip": "10.77.1.2", "dc_host": "samba-dc",  # .env's DC
    }
    assert by_id["b"] == {
        "id": "b", "subnet": "10.77.2.0/24", "gateway_address": "10.77.2.1",
        "peers": [{"public_key": b_keys[0], "address": "10.77.2.16"}],
        "allow": ["10.77.2.2,any,any"], "dc_ip": "10.77.2.2", "dc_host": "samba-dc-b",
    }  # no sinkhole token file: no dns_upstream
    assert await svc(app).render() is False  # nothing changed, nothing written
    assert peers_json(gateway_dir)["version"] == 1


async def test_a_unit_with_a_sinkhole_gets_its_dns_upstream(app, two_units, gateway_dir, tmp_path, monkeypatch):
    units = tmp_path / "units"
    (units / "b").mkdir(parents=True)
    (units / "b" / "dns-sync-token").write_text("secret\n")
    monkeypatch.setattr(get_settings(), "dns_units_dir", str(units))
    await svc(app).render()
    by_id = {u["id"]: u for u in peers_json(gateway_dir)["units"]}
    assert by_id["b"]["dns_upstream"] == "dns-sinkhole-b:1053" and "dns_upstream" not in by_id["default"]


async def test_a_dc_outside_the_unit_subnet_is_left_out_of_the_route_only(app, two_units, gateway_dir):
    async with db.sessionmaker()() as s:
        unit_b = await s.get(Organization, two_units["b"][0])
        assert unit_b is not None
        unit_b.dc_ip = "10.77.2.99"  # not .2-.15
        await s.commit()
    await svc(app).render()
    b = {u["id"]: u for u in peers_json(gateway_dir)["units"]}["b"]
    assert "dc_ip" not in b and "dc_host" not in b


async def test_the_v2_file_passes_the_gateways_own_ruleset(app, two_units, gateway_dir, tmp_path):
    if shutil.which("sh") is None or not (WG / "nft-ruleset.sh").exists():
        pytest.skip("no sh or no wg/nft-ruleset.sh")
    await svc(app).render()
    lines = []
    for u in peers_json(gateway_dir)["units"]:
        (tmp_path / f"{u['id']}.peers").write_text("".join(p["address"] + "\n" for p in u["peers"]))
        (tmp_path / f"{u['id']}.allow").write_text("".join(a + "\n" for a in u["allow"]))
        # the units file entrypoint.sh builds: ID|GW|SUBNET|PEERS|ALLOW|DNS_TARGET|DC_IP|DC_ROUTE
        lines.append(f"{u['id']}|{u['gateway_address']}|{u['subnet']}|{tmp_path / (u['id'] + '.peers')}|"
                     f"{tmp_path / (u['id'] + '.allow')}||{u.get('dc_ip', '')}|")
    spec = tmp_path / "units.spec"
    spec.write_text("\n".join(lines) + "\n")
    r = await asyncio.to_thread(
        subprocess.run, ["sh", str(WG / "nft-ruleset.sh"), "--units", str(spec)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    # each unit's DC is allowed to its own peers only
    assert "ip saddr @peers_1 ip daddr 10.77.1.2" in r.stdout and "ip saddr @peers_2 ip daddr 10.77.2.2" in r.stdout
    assert "ip saddr @peers_1 ip daddr 10.77.2.2 accept" not in r.stdout


async def test_overlapping_subnets_are_refused_and_the_last_file_stays(app, two_units, gateway_dir):
    await svc(app).render()
    before = (gateway_dir / "peers.json").read_text()
    b_id = two_units["b"][0]
    async with db.sessionmaker()() as s:
        setting = await s.get(ModuleSetting, (b_id, "tunnel"))
        assert setting is not None
        setting.data = {"endpoint_lan": "192.168.1.10", "subnet": "10.77.0.0/22"}
        await s.commit()
        # 10.77.0.0/22 holds 10.77.1.0/24: both overlap
        assert await unit_problem(s, b_id) == "subnet_overlap"
        assert await unit_problem(s, two_units["a"][0]) == "subnet_overlap"
        assert await unit_problem(s, two_units["c"][0]) == "no_subnet"
    assert await svc(app).render() is False
    assert (gateway_dir / "peers.json").read_text() == before


async def test_a_unit_without_its_own_subnet_has_no_tunnel(app, two_units, gateway_dir):
    async with db.sessionmaker()() as s:
        assert await effective_subnet(s, two_units["c"][0]) is None
        assert str(await effective_subnet(s, two_units["a"][0])) == "10.77.1.0/24"
        module = app.state.registry.get("tunnel")
        dev_c = (await s.execute(select(Device).where(Device.org_id == two_units["c"][0]))).scalar_one()
        dev_a = (await s.execute(select(Device).where(Device.org_id == two_units["a"][0]).limit(1))).scalar_one()
        assert await module.agent_config(s, dev_c) is None
        section = await module.agent_config(s, dev_a)
        assert section is not None
        # the gateway's address in the unit's own network and its DC (and the admin's entry), no other unit's
        assert section["allowed_ips"] == ["10.77.1.1/32", "10.77.1.2/32"]


async def test_one_unit_keeps_the_default_subnet(app, org):
    async with db.sessionmaker()() as s:
        assert str(await effective_subnet(s, org.id)) == "10.77.0.0/16"
        assert await unit_problem(s, org.id) is None


# --------------------------------------------------------------------------- saving the settings


async def test_saving_the_settings_needs_a_subnet_of_its_own_with_several_units(app, two_units):
    module = app.state.registry.get("tunnel")
    c_id = two_units["c"][0]
    async with db.sessionmaker()() as s:
        for body in ({}, {"subnet": ""}, {"subnet": "  "}, {"endpoint_lan": "1.2.3.4", "subnet": None}):
            with pytest.raises(AppError) as e:
                await module.validate_settings(s, c_id, body)
            assert (e.value.status_code, e.value.code) == (422, "tunnel.subnet_required")
        await module.validate_settings(s, c_id, {"subnet": "10.77.3.0/24"})
        await module.validate_settings(s, c_id, {"subnet": "not a network"})  # the settings model reports this one


async def test_saving_an_overlapping_subnet_is_refused_with_several_units(app, two_units):
    module = app.state.registry.get("tunnel")
    c_id = two_units["c"][0]
    async with db.sessionmaker()() as s:
        for subnet in ("10.77.0.0/16", "10.77.0.0/22", "10.77.2.0/25"):  # the default, and ones that hold/lie in A or B
            with pytest.raises(AppError) as e:
                await module.validate_settings(s, c_id, {"subnet": subnet})
            assert (e.value.status_code, e.value.code) == (422, "tunnel.subnet_overlap")
            assert e.value.params["subnet"] == subnet
        # a unit keeps its own subnet when it saves again
        await module.validate_settings(s, two_units["b"][0], {"subnet": "10.77.2.0/24"})


async def test_the_settings_endpoint_refuses_a_missing_or_overlapping_subnet(app, two_units):
    c_id = two_units["c"][0]
    async with db.sessionmaker()() as s:
        unit_c = await s.get(Organization, c_id)
        assert unit_c is not None
        unit_c.hostname = "c.smp.tools"
        s.add(User(org_id=c_id, username="admin", password_hash=hash_password(ADMIN_PW),
                   roles=[RoleAssignment(org_id=c_id, role=Role.ADMIN)]))
        await s.commit()
    async with at(app, "c.smp.tools") as c:
        assert (await login(c, "admin", ADMIN_PW)).status_code == 200
        url = "/api/v1/modules/tunnel/settings"
        for body, code in (({"endpoint_lan": "192.168.1.10"}, "tunnel.subnet_required"),
                           ({"subnet": ""}, "tunnel.subnet_required"),
                           ({"subnet": "10.77.0.0/16"}, "tunnel.subnet_overlap"),
                           ({"subnet": "10.77.1.0/25"}, "tunnel.subnet_overlap")):
            r = await c.put(url, json=body)
            assert (r.status_code, r.json()["code"]) == (422, code), r.text
        r = await c.put(url, json={"endpoint_lan": "192.168.1.10", "subnet": "10.77.3.0/24"})
        assert r.status_code == 200, r.text
        assert r.json()["subnet"] == "10.77.3.0/24"
    async with db.sessionmaker()() as s:
        assert str(await effective_subnet(s, c_id)) == "10.77.3.0/24"
        assert await unit_problem(s, c_id) is None


async def test_saving_the_settings_is_unchanged_with_one_unit(app, org):
    module = app.state.registry.get("tunnel")
    async with db.sessionmaker()() as s:
        await module.validate_settings(s, org.id, {})
        await module.validate_settings(s, org.id, {"subnet": "10.77.0.0/16"})


async def test_a_subnet_overlapping_smps_own_docker_networks_is_refused(app, org, monkeypatch):
    """The gateway ignores every later peer list (for every unit) when a tunnel subnet overlaps one of its docker
    networks, so the settings refuse it: SMP's own network with any number of units, the units' range with several."""
    module = app.state.registry.get("tunnel")
    monkeypatch.delenv("SMP_DOCKER_SUBNET", raising=False)
    async with db.sessionmaker()() as s:
        for subnet in ("172.31.0.0/16", "172.31.255.0/27"):
            with pytest.raises(AppError) as e:
                await module.validate_settings(s, org.id, {"subnet": subnet})
            assert (e.value.code, e.value.params) == ("tunnel.subnet_reserved", {"subnet": subnet, "other": "172.31.255.0/24"})
        await module.validate_settings(s, org.id, {"subnet": "172.30.0.0/24"})  # one unit: no unit networks
        monkeypatch.setenv("SMP_DOCKER_SUBNET", "10.200.0.0/24")  # moved in .env: that one counts
        await module.validate_settings(s, org.id, {"subnet": "172.31.0.0/16"})
        with pytest.raises(AppError):
            await module.validate_settings(s, org.id, {"subnet": "10.200.0.0/16"})


async def test_with_several_units_the_unit_network_range_is_reserved_too(app, two_units, gateway_dir, monkeypatch):
    monkeypatch.delenv("SMP_UNIT_NETWORK_BASE", raising=False)
    module = app.state.registry.get("tunnel")
    c_id, b_id = two_units["c"][0], two_units["b"][0]
    async with db.sessionmaker()() as s:
        with pytest.raises(AppError) as e:
            await module.validate_settings(s, c_id, {"subnet": "172.30.0.0/24"})
        assert e.value.code == "tunnel.subnet_reserved" and e.value.params["other"] == "172.30.0.0/16"
    # Saved before this check: only that unit is left out of the gateway's list, the others still get theirs.
    await svc(app).render()
    async with db.sessionmaker()() as s:
        setting = await s.get(ModuleSetting, (b_id, "tunnel"))
        assert setting is not None
        setting.data = {"endpoint_lan": "192.168.1.10", "subnet": "172.30.0.0/24"}
        await s.commit()
        assert await unit_problem(s, b_id) == "subnet_reserved"
        assert await unit_problem(s, two_units["a"][0]) is None
    assert await svc(app).render() is True
    assert [u["id"] for u in peers_json(gateway_dir)["units"]] == ["default"]


# --------------------------------------------------------------------------- the CLI


async def test_cli_unit_add_with_a_tunnel_subnet(org):
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "a.smp.tools").returncode == 0  # needed before a second unit
    r = smp("unit", "add", "--slug", "b", "--name", "B", "--hostname", "b.smp.tools", "--tunnel-subnet", "10.77.5.0/24")
    assert r.returncode == 0, r.stderr
    assert "default" in r.stderr  # the other unit has no subnet of its own: told so
    rows = [line.split("\t") for line in smp("unit", "list").stdout.splitlines()]
    assert ["b", "b.smp.tools", "-", "10.77.5.2", "10.77.5.0/24", "B"] in rows  # the DC defaults to the subnet's .2

    async def stored():
        async with db.sessionmaker()() as s:
            return (await s.execute(select(ModuleSetting.data).join(Organization, Organization.id == ModuleSetting.org_id)
                                    .where(Organization.slug == "b", ModuleSetting.module == "tunnel"))).scalar_one()

    assert await stored() == {"subnet": "10.77.5.0/24"}

    r = smp("unit", "add", "--slug", "c", "--name", "C", "--hostname", "c.smp.tools", "--tunnel-subnet", "10.77.5.128/25")
    assert r.returncode != 0 and "overlaps" in r.stderr and "'b'" in r.stderr
    r = smp("unit", "add", "--slug", "d", "--name", "D", "--hostname", "d.smp.tools", "--tunnel-subnet", "10.77.6.0/24",
            "--dc-ip", "10.77.6.40")
    assert r.returncode != 0 and "--dc-ip" in r.stderr
    r = smp("unit", "add", "--slug", "e", "--name", "E", "--hostname", "e.smp.tools", "--tunnel-subnet", "8.8.8.0/24")
    assert r.returncode != 0 and "--tunnel-subnet" in r.stderr
    r = smp("unit", "add", "--slug", "f", "--name", "F", "--hostname", "f.smp.tools", "--tunnel-subnet", "10.77.6.0/24",
            "--dc-ip", "10.77.6.5")
    assert r.returncode == 0, r.stderr
    assert ["f", "f.smp.tools", "-", "10.77.6.5", "10.77.6.0/24", "F"] in [line.split("\t") for line in smp("unit", "list").stdout.splitlines()]


async def test_the_unit_configured_in_env_routes_to_the_main_dc(app, two_units, gateway_dir):
    """The oldest unit without a domain of its own is the .env one: its DC is the main file's samba-dc; a unit with a
    domain of its own has samba-dc-<slug>, and so does any other (no such container: no route rather than a wrong one)."""
    async with db.sessionmaker()() as s:
        unit_b = await s.get(Organization, two_units["b"][0])
        assert unit_b is not None
        unit_b.ad_domain = "ad.b.smp.tools"
        await s.commit()
    await svc(app).render()
    by_id = {u["id"]: u for u in peers_json(gateway_dir)["units"]}
    assert by_id["default"]["dc_host"] == "samba-dc" and by_id["b"]["dc_host"] == "samba-dc-b"


async def test_a_key_registered_in_one_unit_is_refused_in_another(app, two_units, gateway_dir):
    """The gateway serves every unit: another unit's computer must not take (and so cut off) a key in use."""
    import httpx

    from tests.test_agent import FakeAgent

    class UnitBAgent(FakeAgent):
        async def post(self, path: str, body: dict, **kw) -> httpx.Response:
            raw = json.dumps(body).encode()
            transport = httpx.ASGITransport(app=self.app, client=(self.ip, 50000))
            async with httpx.AsyncClient(transport=transport, base_url="http://b.smp.tools") as c:
                return await c.post(path, content=raw, headers=self.headers(path, raw))

    a_keys = two_units["a"][1]
    agent = UnitBAgent(app)
    async with db.sessionmaker()() as s:
        b = await s.get(Organization, two_units["b"][0])
        assert b is not None
        b.hostname = "b.smp.tools"
        s.add(Device(org_id=b.id, hostname="b-new", status=DeviceStatus.ACTIVE, agent_id=agent.fingerprint,
                     agent_public_key=agent.public_key))
        await s.commit()
    r = await register(agent, a_keys[0])
    assert (r.status_code, r.json()["code"]) == (409, "tunnel.key_in_use"), r.text
    assert (await register(agent)).status_code == 200  # a key of its own is fine
    await svc(app).render()
    by_id = {u["id"]: u for u in peers_json(gateway_dir)["units"]}
    assert a_keys[0] in [p["public_key"] for p in by_id["default"]["peers"]]


async def test_a_key_stored_in_two_units_before_stays_with_the_first(app, two_units, gateway_dir):
    a_keys = two_units["a"][1]
    async with db.sessionmaker()() as s:  # registered twice before registration refused it
        peer = (await s.execute(select(TunnelPeer).where(TunnelPeer.org_id == two_units["b"][0]))).scalar_one()
        peer.public_key = a_keys[0]
        await s.commit()
    await svc(app).render()
    by_id = {u["id"]: u for u in peers_json(gateway_dir)["units"]}
    assert a_keys[0] in [p["public_key"] for p in by_id["default"]["peers"]]
    assert a_keys[0] not in [p["public_key"] for p in by_id["b"]["peers"]]


async def test_the_overlap_error_does_not_name_the_other_unit(app, two_units):
    module = app.state.registry.get("tunnel")
    async with db.sessionmaker()() as s:
        with pytest.raises(AppError) as e:
            await module.validate_settings(s, two_units["c"][0], {"subnet": "10.77.2.0/25"})
    assert e.value.code == "tunnel.subnet_overlap" and e.value.params == {"subnet": "10.77.2.0/25"}
    assert "b" not in str(e.value.detail).split() and "10.77.2.0/24" not in str(e.value.detail)


async def test_a_subnet_no_tunnel_can_use_is_refused(app, org):
    module = app.state.registry.get("tunnel")
    async with db.sessionmaker()() as s:
        for subnet in ("127.77.0.0/16", "169.254.0.0/16", "198.18.0.0/16", "240.0.0.0/16", "0.77.0.0/16"):
            with pytest.raises(AppError) as e:
                await module.validate_settings(s, org.id, {"subnet": subnet})
            assert (e.value.status_code, e.value.code) == (422, "tunnel.subnet_unusable"), subnet
        for subnet in ("10.77.0.0/16", "172.20.0.0/16", "192.168.50.0/24", "100.100.0.0/16"):
            await module.validate_settings(s, org.id, {"subnet": subnet})
