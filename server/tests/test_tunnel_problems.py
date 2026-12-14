# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Tunnel parameters that silently did not take effect (issue #56): what Settings and the Devices page
say when there is no gateway, when its published ports differ from what PCs are told, and when a
registered computer never connects. The gateway is simulated with a status.json in a temporary directory."""

import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.models import Device
from smp.modules.tunnel import wg
from smp.modules.tunnel.api import HANDSHAKE_GRACE_S, handshake_grace, tunnel_state
from smp.modules.tunnel.models import TunnelPeer
from tests.test_tunnel import configure, gateway_status, pc, ready, register, status_of, svc, switch

GATEWAY = "/api/v1/tunnel/gateway"
FRP = {"lan": 51820, "public_udp": 51820, "route": "frp"}


@pytest.fixture(autouse=True)
def gateway_dir(tmp_path, monkeypatch, app):
    d = tmp_path / "wg-shared"
    d.mkdir()
    monkeypatch.setenv("SMP_WG_SHARED_DIR", str(d))
    wg.forget_status()
    svc(app).reset()
    return d


async def gw(admin) -> dict:
    r = await admin.get(GATEWAY)
    assert r.status_code == 200, r.text
    return r.json()


# --------------------------------------------------------------------------- no gateway


async def test_no_gateway_missing_file_no_key_or_stale(admin, gateway_dir):
    await configure(admin)
    assert (await gw(admin))["problem"] == "no_gateway"  # no status.json at all
    gateway_status(gateway_dir, key=None)
    assert (await gw(admin))["problem"] == "no_gateway"  # it has not told its key
    gateway_status(gateway_dir, updated=int(time.time()) - 120)
    body = await gw(admin)
    assert body["problem"] == "no_gateway" and body["ports"] is None and body["warnings"] == []  # not updated for 2 minutes
    gateway_status(gateway_dir, updated=int(time.time()) - 20, ports=FRP)
    assert (await gw(admin))["problem"] is None  # a status 20 s old is a running gateway


async def test_no_gateway_comes_before_the_other_problems(admin, gateway_dir):
    await configure(admin, endpoint_lan="", endpoint_public="")  # no endpoint either
    assert (await gw(admin))["problem"] == "no_gateway"
    gateway_status(gateway_dir)
    assert (await gw(admin))["problem"] == "no_endpoint"


async def test_the_old_field_is_gone(admin, gateway_dir):
    gateway_status(gateway_dir)
    assert "shared_dir_present" not in await gw(admin)


# --------------------------------------------------------------------------- ports


async def test_ports_of_an_old_gateway_are_unknown_and_not_checked(admin, gateway_dir):
    await configure(admin, port=51999, public_port=51888)
    gateway_status(gateway_dir)  # no "ports" member (a gateway from before this check)
    body = await gw(admin)
    assert body["ports"] is None and body["warnings"] == [] and body["problem"] is None


async def test_port_mismatch(admin, gateway_dir):
    gateway_status(gateway_dir, ports={"lan": 51820, "public_udp": None, "route": "local"})
    await configure(admin, port=51999, endpoint_public="")
    body = await gw(admin)
    assert body["warnings"] == ["port_mismatch"]
    assert body["ports"] == {"lan": 51820, "public_udp": None, "route": "local"}
    await configure(admin, port=51820, endpoint_public="")
    assert (await gw(admin))["warnings"] == []


async def test_frp_route_without_a_public_udp_port(admin, gateway_dir):
    gateway_status(gateway_dir, ports={"lan": 51820, "public_udp": None, "route": "frp"})
    await configure(admin)  # public endpoint set
    assert (await gw(admin))["warnings"] == ["no_public_udp"]
    await configure(admin, endpoint_public="")  # nobody is told a public endpoint: nothing to forward
    assert (await gw(admin))["warnings"] == []


async def test_public_port_mismatch(admin, gateway_dir):
    gateway_status(gateway_dir, ports={"lan": 51820, "public_udp": 41820, "route": "frp"})
    await configure(admin, public_port=51820)
    assert (await gw(admin))["warnings"] == ["public_port_mismatch"]
    await configure(admin, public_port=41820)
    assert (await gw(admin))["warnings"] == []
    # no public port set: automatic, the one frpc forwards (never a mismatch)
    await configure(admin, public_port=None, port=51820)
    assert (await gw(admin))["warnings"] == []
    # ... and an overridden port does not change what the public side is told
    await configure(admin, public_port=None, port=41820)
    assert (await gw(admin))["warnings"] == ["port_mismatch"]


async def test_both_mismatches_at_once(admin, gateway_dir):
    gateway_status(gateway_dir, ports={"lan": 51820, "public_udp": 41820, "route": "frp"})
    await configure(admin, port=1234, public_port=5678)
    assert (await gw(admin))["warnings"] == ["port_mismatch", "public_port_mismatch"]


async def test_direct_route_skips_the_public_checks(admin, gateway_dir):
    # the router forwards whatever public port it likes: only the LAN port can be compared
    gateway_status(gateway_dir, ports={"lan": 51820, "public_udp": None, "route": "direct"})
    await configure(admin, public_port=443)
    assert (await gw(admin))["warnings"] == []
    gateway_status(gateway_dir, ports={"lan": 51820, "public_udp": 41820, "route": "local"})
    assert (await gw(admin))["warnings"] == []


async def test_ports_in_status_json_are_read_defensively(gateway_dir):
    gateway_status(gateway_dir, ports={"lan": "51820", "public_udp": 99999, "route": 7})
    assert wg.read_status().ports == wg.GatewayPorts(None, None, None)
    gateway_status(gateway_dir, ports="x")  # type: ignore[arg-type]  # a broken status.json on purpose
    assert wg.read_status().ports is None
    gateway_status(gateway_dir, ports={"lan": 51820, "public_udp": None, "route": "frp"})
    assert wg.read_status().ports == wg.GatewayPorts(51820, None, "frp")


# --------------------------------------------------------------------------- the Devices page


def test_the_state_of_a_tunnel_pc():
    now = datetime.now(UTC)
    grace = handshake_grace(25)
    assert grace == timedelta(seconds=HANDSHAKE_GRACE_S) == timedelta(minutes=10)
    assert handshake_grace(600) == timedelta(seconds=900)  # a slow keep-alive widens it

    def state(**kw):
        args = {"gateway_running": True, "registered": True, "online": True, "last_handshake": None,
                "changed_at": now - timedelta(hours=1), "grace": grace, "now": now} | kw
        return tunnel_state(**args)

    assert state(gateway_running=False, registered=False) == "gateway_down"
    assert state(gateway_running=False, last_handshake=now) == "gateway_down"
    assert state(registered=False) == "unregistered"
    assert state(last_handshake=now - timedelta(minutes=9)) == "connected"
    assert state(last_handshake=now - timedelta(minutes=9), online=False) == "connected"
    # registered, never connected: info for the first 10 minutes, then a warning (online only)
    assert state(changed_at=now - timedelta(minutes=9)) == "registered"
    assert state(changed_at=now - timedelta(minutes=11)) == "no_handshake"
    assert state(changed_at=now - timedelta(minutes=11), online=False) == "registered"
    # connected before, no handshake for a long time
    old = now - timedelta(hours=2)
    assert state(last_handshake=old, changed_at=old) == "no_handshake"
    assert state(last_handshake=old, changed_at=old, online=False) == "offline"
    assert state(last_handshake=old, changed_at=now - timedelta(minutes=1)) == "registered"  # registered again just now


async def set_peer(device_id: str, **cols) -> None:
    async with db.sessionmaker()() as s:
        peer = (await s.execute(select(TunnelPeer).where(TunnelPeer.device_id == device_id))).scalar_one()
        for k, v in cols.items():
            setattr(peer, k, v)
        await s.commit()


async def set_seen(device_id: str, seen: datetime | None) -> None:
    async with db.sessionmaker()() as s:
        device = await s.get(Device, device_id)
        assert device is not None
        device.last_seen_at = seen
        await s.commit()


async def test_device_states_through_the_status_api(app, admin, gateway_dir):
    (a, b, c), (ida, idb, idc) = await ready(app, admin, gateway_dir, n=3)
    now = datetime.now(UTC)
    for agent in (a, b):
        await agent.heartbeat()  # online
    await register(a)
    await register(b)  # c never registers
    await set_seen(idc, now)

    st = await status_of(admin)
    assert (st[ida]["state"], st[idb]["state"], st[idc]["state"]) == ("registered", "registered", "unregistered")

    # b registered long ago and never connected, a is fine
    await set_peer(idb, updated_at=now - timedelta(minutes=30))
    await set_peer(ida, last_handshake_at=now - timedelta(minutes=1))
    st = await status_of(admin)
    assert (st[ida]["state"], st[idb]["state"]) == ("connected", "no_handshake")

    # b's PC is off: nothing to warn about
    await set_seen(idb, now - timedelta(hours=3))
    assert (await status_of(admin))[idb]["state"] == "registered"
    await set_seen(idb, now)

    # a's last handshake is an hour old (and the PC online): the tunnel stopped working
    await set_peer(ida, last_handshake_at=now - timedelta(hours=1), updated_at=now - timedelta(hours=1))
    assert (await status_of(admin))[ida]["state"] == "no_handshake"

    # no gateway running: that is the reason, for every computer whose tunnel is on
    gateway_status(gateway_dir, updated=int(time.time()) - 300)
    st = await status_of(admin)
    assert {e["state"] for e in st.values()} == {"gateway_down"}
    (gateway_dir / "status.json").unlink()
    assert {e["state"] for e in (await status_of(admin)).values()} == {"gateway_down"}


async def test_a_pc_without_the_tunnel_is_off(app, admin, gateway_dir):
    await configure(admin)
    gateway_status(gateway_dir)
    _, device_id = await pc(app, admin)  # no policy at all
    assert (await status_of(admin))[device_id]["state"] == "off"
    await switch(admin, "org")
    assert (await status_of(admin))[device_id]["state"] == "unregistered"
