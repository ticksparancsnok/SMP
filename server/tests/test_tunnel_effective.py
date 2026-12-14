# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The tunnel's endpoints and ports are overrides (issue #55): an empty setting is automatic (.env's LAN
address and public name, the gateway's ports), a set one wins. What PCs are told, the warnings and the
API's `auto` block all follow the effective values."""

import uuid
from pathlib import Path

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.config import get_settings
from smp.core.models import ModuleSetting, Organization
from smp.core.orgs import Unit
from smp.modules.tunnel import TunnelSettings, resolve, resolved_values, wg
from tests.test_tunnel import SETTINGS, gateway_status, pc, svc, switch, tunnel_section, tunnel_section_of
from tests.test_tunnel_multiunit import add_unit
from tests.test_tunnel_problems import FRP, gw

LAN_IP = "192.168.7.20"


@pytest.fixture(autouse=True)
def gateway_dir(tmp_path, monkeypatch, app):
    d = tmp_path / "wg-shared"
    d.mkdir()
    monkeypatch.setenv("SMP_WG_SHARED_DIR", str(d))
    for var in ("SMP_ACCESS_MODE", "SMP_WG_PORT"):
        monkeypatch.delenv(var, raising=False)
    wg.forget_status()
    svc(app).reset()
    return d


async def no_own_hostname() -> None:
    async with db.sessionmaker()() as s:
        for org in (await s.execute(select(Organization))).scalars():
            org.hostname = None
        await s.commit()


def unit(hostname: str = "smp.school.hu") -> Unit:
    return Unit(uuid.uuid4(), "main", hostname, "", "", [], Path("/dc-share"), Path("/dc-jobs"))


def status(lan: int | None = None, public_udp: int | None = None, route: str | None = None) -> wg.GatewayStatus:
    return wg.GatewayStatus("k", 0, {}, wg.GatewayPorts(lan, public_udp, route))


# --------------------------------------------------------------------------- resolve(): each fallback


def test_nothing_known_gives_no_endpoints_and_the_default_port(monkeypatch):
    monkeypatch.setattr(get_settings(), "sinkhole_ip", "")
    v = resolve(TunnelSettings(), unit(), wg.GatewayStatus())
    assert (v.lan, v.public, v.port, v.public_port) == ("", "", 51820, 51820)
    assert (v.auto_lan_source, v.auto_public_source, v.auto_port_source, v.auto_public_port_source) == (None, None, "default", "port")


def test_the_lan_endpoint_is_the_servers_address_from_env(monkeypatch):
    monkeypatch.setattr(get_settings(), "sinkhole_ip", f" {LAN_IP} ")
    v = resolve(TunnelSettings(), unit(), wg.GatewayStatus())
    assert v.lan == v.auto_lan == LAN_IP and v.auto_lan_source == "env"
    assert resolve(TunnelSettings(endpoint_lan="10.1.1.1"), unit(), wg.GatewayStatus()).lan == "10.1.1.1"  # an override wins
    monkeypatch.setattr(get_settings(), "sinkhole_ip", "not an address!")  # a bad .env value is ignored, not fatal
    assert resolve(TunnelSettings(), unit(), wg.GatewayStatus()).lan == ""


@pytest.mark.parametrize("mode, public", [("", ""), ("local", ""), ("hybrid", "smp.school.hu"), ("ONLINE", "smp.school.hu")])
def test_the_public_endpoint_needs_a_public_route(monkeypatch, mode, public):
    monkeypatch.setenv("SMP_ACCESS_MODE", mode)
    v = resolve(TunnelSettings(), unit(), wg.GatewayStatus())
    assert v.public == public and v.auto_public == public
    assert resolve(TunnelSettings(endpoint_public="Other.Example.org"), unit(), wg.GatewayStatus()).public == "other.example.org"


def test_the_public_endpoint_is_the_units_own_name(monkeypatch):
    monkeypatch.setenv("SMP_ACCESS_MODE", "hybrid")
    monkeypatch.setattr(get_settings(), "public_hostname", "base.smp.tools")
    assert resolve(TunnelSettings(), unit("base.smp.tools"), wg.GatewayStatus()).auto_public_source == "env"
    own = resolve(TunnelSettings(), unit("b.smp.tools"), wg.GatewayStatus())
    assert own.public == "b.smp.tools" and own.auto_public_source == "unit"  # not the base's name
    assert resolve(TunnelSettings(), unit(""), wg.GatewayStatus()).public == ""  # no name known: no public route


def test_the_port_is_the_gateways_then_env_then_the_default(monkeypatch):
    assert resolve(TunnelSettings(), unit(), status(lan=41820)).port == 41820
    assert resolve(TunnelSettings(), unit(), status(lan=41820)).auto_port_source == "gateway"
    monkeypatch.setenv("SMP_WG_PORT", "42000")
    assert resolve(TunnelSettings(), unit(), wg.GatewayStatus()).port == 42000  # an old gateway tells nothing
    assert resolve(TunnelSettings(), unit(), status(lan=41820)).port == 41820  # the gateway wins over .env
    assert resolve(TunnelSettings(port=40000), unit(), status(lan=41820)).port == 40000  # an override wins
    monkeypatch.setenv("SMP_WG_PORT", "70000")  # unusable: ignored
    v = resolve(TunnelSettings(), unit(), wg.GatewayStatus())
    assert (v.port, v.auto_port_source) == (51820, "default")


def test_the_public_port_follows_the_frp_route_else_the_port():
    frp = status(lan=51820, public_udp=41820, route="frp")
    v = resolve(TunnelSettings(), unit(), frp)
    assert (v.public_port, v.auto_public_port_source) == (41820, "gateway")
    assert resolve(TunnelSettings(public_port=443), unit(), frp).public_port == 443  # an override wins
    for route in ("direct", "local", None):  # the router forwards what it likes: the same as the port
        v = resolve(TunnelSettings(), unit(), status(lan=51820, public_udp=41820, route=route))
        assert (v.public_port, v.auto_public_port_source) == (51820, "port")
    # without a public UDP port the public side uses the (effective) port, an overridden one included
    assert resolve(TunnelSettings(port=40000), unit(), status(lan=51820, route="frp")).public_port == 40000


def test_settings_stored_before_keep_their_values_as_overrides():
    # a row saved by the old form or the installer holds every field, the default port included
    row = {"endpoint_lan": "192.168.1.10", "endpoint_public": "x.example.org", "port": 51820, "public_port": None,
           "subnet": "10.77.0.0/16", "keepalive": 25, "allowed_destinations": []}
    v = resolve(TunnelSettings.model_validate(row), unit(), status(lan=41820, public_udp=41821, route="frp"))
    assert (v.lan, v.public, v.port, v.public_port) == ("192.168.1.10", "x.example.org", 51820, 41821)
    assert TunnelSettings.model_validate({}).port is None  # no stored value: automatic


# --------------------------------------------------------------------------- what PCs are told


async def test_agent_config_follows_env_and_gateway_and_keeps_its_shape(app, admin, gateway_dir, monkeypatch):
    monkeypatch.setattr(get_settings(), "sinkhole_ip", LAN_IP)
    monkeypatch.setenv("SMP_ACCESS_MODE", "hybrid")
    monkeypatch.setattr(get_settings(), "public_hostname", "smp.school.hu")
    await no_own_hostname()  # the first unit has no public name of its own: .env's
    r = await admin.put(SETTINGS, json={})  # nothing set: everything automatic
    assert r.status_code == 200 and r.json()["port"] is None
    await switch(admin, "org")
    gateway_status(gateway_dir, ports=FRP | {"public_udp": 41820})
    agent, _ = await pc(app, admin)
    section = await tunnel_section_of(app, agent)
    assert section["endpoints"] == [{"kind": "lan", "host": LAN_IP, "port": 51820},
                                    {"kind": "public", "host": "smp.school.hu", "port": 41820}]
    assert set(section) == {"enabled", "gateway_public_key", "endpoints", "allowed_ips", "keepalive"}
    assert all(set(e) == {"kind", "host", "port"} and isinstance(e["port"], int) for e in section["endpoints"])

    gateway_status(gateway_dir, ports={"lan": 42000, "public_udp": None, "route": "direct"})  # the gateway moved
    assert [e["port"] for e in (await tunnel_section_of(app, agent))["endpoints"]] == [42000, 42000]

    r = await admin.put(SETTINGS, json={"endpoint_lan": "10.9.9.9", "port": 40000, "public_port": 443})  # overrides
    assert r.status_code == 200
    assert (await tunnel_section_of(app, agent))["endpoints"] == [
        {"kind": "lan", "host": "10.9.9.9", "port": 40000}, {"kind": "public", "host": "smp.school.hu", "port": 443}]


async def test_no_tunnel_section_without_any_endpoint(app, admin, gateway_dir, monkeypatch):
    monkeypatch.setattr(get_settings(), "sinkhole_ip", "")
    await admin.put(SETTINGS, json={})
    await switch(admin, "org")
    gateway_status(gateway_dir, ports=FRP)
    agent, _ = await pc(app, admin)
    assert await tunnel_section(app, agent) is None
    monkeypatch.setattr(get_settings(), "sinkhole_ip", LAN_IP)  # .env gives one
    assert (await tunnel_section_of(app, agent))["endpoints"] == [{"kind": "lan", "host": LAN_IP, "port": 51820}]


async def test_two_units_each_get_their_own_public_name(monkeypatch):
    monkeypatch.setenv("SMP_ACCESS_MODE", "online")
    monkeypatch.setattr(get_settings(), "public_hostname", "smp.tools")
    org_b, _ = await add_unit("bee", subnet="10.78.0.0/24")
    async with db.sessionmaker()() as s:
        base = (await s.execute(select(Organization).where(Organization.slug != "bee"))).scalars().first()
        assert base is not None
        base.hostname = None
        await s.commit()
        assert (await resolved_values(s, org_b)).public == "bee.smp.tools"
        assert (await resolved_values(s, base.id)).public == "smp.tools"


# --------------------------------------------------------------------------- the API and the warnings


async def test_the_gateway_endpoint_reports_the_automatic_values(admin, gateway_dir, monkeypatch):
    monkeypatch.setattr(get_settings(), "sinkhole_ip", LAN_IP)
    monkeypatch.setenv("SMP_ACCESS_MODE", "hybrid")
    monkeypatch.setattr(get_settings(), "public_hostname", "smp.school.hu")
    await no_own_hostname()
    gateway_status(gateway_dir, ports={"lan": 41820, "public_udp": 41821, "route": "frp"})
    auto = (await gw(admin))["auto"]
    assert auto["endpoint_lan"] == {"value": LAN_IP, "source": "env"}
    assert auto["endpoint_public"] == {"value": "smp.school.hu", "source": "env"}
    assert auto["port"] == {"value": 41820, "source": "gateway"}
    assert auto["public_port"] == {"value": 41821, "source": "gateway"}
    await admin.put(SETTINGS, json={"port": 1234})  # an override leaves the automatic values as they are
    assert (await gw(admin))["auto"]["port"] == {"value": 41820, "source": "gateway"}


async def test_automatic_values_never_warn_and_overrides_that_differ_do(admin, gateway_dir, monkeypatch):
    monkeypatch.setattr(get_settings(), "sinkhole_ip", LAN_IP)
    monkeypatch.setenv("SMP_ACCESS_MODE", "hybrid")
    monkeypatch.setattr(get_settings(), "public_hostname", "smp.school.hu")
    await no_own_hostname()
    gateway_status(gateway_dir, ports={"lan": 41820, "public_udp": 41821, "route": "frp"})
    await admin.put(SETTINGS, json={})
    body = await gw(admin)
    assert body["problem"] is None and body["warnings"] == []
    await admin.put(SETTINGS, json={"port": 51820})  # an override that differs from the gateway
    assert (await gw(admin))["warnings"] == ["port_mismatch"]  # the public port stays the one frpc forwards


async def test_a_public_name_from_env_with_no_frp_udp_port_warns(admin, gateway_dir, monkeypatch):
    monkeypatch.setenv("SMP_ACCESS_MODE", "online")
    monkeypatch.setattr(get_settings(), "public_hostname", "smp.school.hu")
    await no_own_hostname()
    gateway_status(gateway_dir, ports={"lan": 51820, "public_udp": None, "route": "frp"})
    await admin.put(SETTINGS, json={})
    assert (await gw(admin))["warnings"] == ["no_public_udp"]


async def test_no_endpoint_only_when_neither_setting_nor_env_gives_one(admin, gateway_dir, monkeypatch):
    monkeypatch.setattr(get_settings(), "sinkhole_ip", "")
    gateway_status(gateway_dir, ports=FRP)
    await admin.put(SETTINGS, json={})
    assert (await gw(admin))["problem"] == "no_endpoint"
    monkeypatch.setattr(get_settings(), "sinkhole_ip", LAN_IP)
    assert (await gw(admin))["problem"] is None



async def test_a_stored_row_with_explicit_values_keeps_them(app, admin, gateway_dir, monkeypatch):
    monkeypatch.setattr(get_settings(), "sinkhole_ip", LAN_IP)
    gateway_status(gateway_dir, ports={"lan": 41820, "public_udp": None, "route": "local"})
    async with db.sessionmaker()() as s:
        org = (await s.execute(select(Organization))).scalars().one()
        s.add(ModuleSetting(org_id=org.id, module="tunnel", data={"endpoint_lan": "192.168.1.10", "port": 51820}))
        await s.commit()
    assert (await admin.get(SETTINGS)).json()["port"] == 51820
    body = await gw(admin)
    assert body["warnings"] == ["port_mismatch"] and body["auto"]["endpoint_lan"]["value"] == LAN_IP
