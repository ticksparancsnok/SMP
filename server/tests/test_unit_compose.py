# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""`smp unit compose`: docker-compose.units.yml for the units after the first (smp/cli.py), each unit's network by its number."""

import ipaddress
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from sqlalchemy import select

from smp.cli import UnitFacts, plan_units, render_units_compose
from smp.core import db
from smp.core.models import Organization
from smp.core.orgs import fill_net_indexes
from tests.test_cli import smp


def facts(slug, *, domain="", netbios="", dc_ip="", tunnel=None, host=None) -> UnitFacts:
    return UnitFacts(slug, host or f"{slug}.smp.tools", domain, netbios, dc_ip, tunnel)


# a: the install's own unit (no domain of its own: the main file's DC); b: everything; c: no domain (sinkhole
# only, tunnel); d: a domain but no tunnel subnet (no DC)
UNITS = [
    facts("a", tunnel="10.77.0.0/24"),
    facts("b", domain="ad.b.smp.tools", netbios="bschool", dc_ip="10.77.1.2", tunnel="10.77.1.0/24"),
    facts("c", tunnel="10.77.2.0/24"),
    facts("d", domain="ad.d.smp.tools", netbios="dschool"),
]


def test_two_units_make_sinkholes_for_both_and_a_dc_for_the_second():
    plans, warnings = plan_units([UNITS[0], UNITS[1]])
    assert [(p.slug, bool(p.dc_ip)) for p in plans] == [("a", False), ("b", True)]
    assert warnings == []
    doc = render_units_compose(plans)
    assert set(doc["services"]) == {"server", "wg", "dns-sinkhole-a", "dns-sinkhole-b", "samba-dc-b"}

    dc = doc["services"]["samba-dc-b"]
    assert dc["hostname"] == "dc" and dc["profiles"] == ["domain"] and dc["build"] == "./samba-dc"
    env = dc["environment"]
    assert (env["SMP_AD_DOMAIN"], env["SMP_AD_NETBIOS"], env["SMP_DC_IP"]) == ("ad.b.smp.tools", "BSCHOOL", "10.77.1.2")
    assert env["SMP_WG_SUBNET"] == "10.77.1.0/24" and env["SMP_DC_LAN_ACCESS"] == "off"
    assert env["SMP_PUBLIC_HOSTNAME"] == "b.smp.tools"
    # its own network, with the name the server reaches LDAPS at; the firewall's "docker network" is that network
    net = ipaddress.ip_network(env["SMP_DOCKER_SUBNET"])
    assert doc["networks"]["unit-b"]["ipam"]["config"] == [{"subnet": str(net)}]
    assert dc["networks"] == {"unit-b": {"aliases": ["dc.ad.b.smp.tools"]}}
    assert not net.overlaps(ipaddress.ip_network("10.77.1.0/24"))
    assert dc["secrets"] == [{"source": "ad_admin_password_b", "target": "ad_admin_password"}]
    assert doc["secrets"]["ad_admin_password_b"] == {"file": "./secrets/units/b/ad_admin_password"}
    assert doc["secrets"]["dns_sync_token_b"] == {"file": "./secrets/units/b/dns-sync-token"}
    assert dc["volumes"] == ["sambadata-b:/var/lib/samba", "dcshare-b:/dc-share", "dcjobs-tmpfs-b:/dc-jobs"]
    assert {"sambadata-b", "dcshare-b", "dcjobs-tmpfs-b", "dnsdata-b", "dnsdata-a"} <= set(doc["volumes"])
    assert doc["volumes"]["dcjobs-tmpfs-b"]["driver_opts"]["type"] == "tmpfs"  # machine passwords stay in memory

    sink = doc["services"]["dns-sinkhole-b"]
    assert sink["environment"]["SINKHOLE_IP"] == "0.0.0.0" and "ports" not in sink
    assert sink["networks"] == ["unit-b"] and sink["volumes"] == ["dnsdata-b:/app/data"]
    assert "$$(cat /run/secrets/dns_sync_token)" in sink["command"][2]  # `$$`: compose's escape for one `$`

    # the server joins every unit network and sees what the server's code reads; wg joins the tunnel units' networks
    server = doc["services"]["server"]
    assert server["networks"] == ["default", "unit-a", "unit-b"]
    assert "dcshare:/dc-share" not in server["volumes"]  # the main file's read-only mount stays as it is
    assert "dcshare-b:/dc-share-b:ro" in server["volumes"] and "dcjobs-tmpfs-b:/dc-jobs-b" in server["volumes"]
    token = next(v for v in server["volumes"] if isinstance(v, dict))
    assert next(v for v in server["volumes"] if isinstance(v, dict) and v["target"] == "/units/b/dns-sync-token")["read_only"]
    assert {v["target"] for v in server["volumes"] if isinstance(v, dict)} == {"/units/a/dns-sync-token", "/units/b/dns-sync-token"}
    assert token["bind"] == {"create_host_path": False}
    assert doc["services"]["wg"] == {"environment": {"SMP_WG_DNS_UPSTREAM": ""}, "networks": ["default", "unit-a", "unit-b"]}
    # the units' own services rotate their logs like the main file's (x-logging there)
    main_logging = yaml.safe_load((Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text())["x-logging"]
    for name in ("dns-sinkhole-a", "dns-sinkhole-b", "samba-dc-b"):
        assert doc["services"][name]["logging"] == main_logging, name


def test_unit_without_domain_gets_only_a_sinkhole_and_one_without_tunnel_no_dc():
    plans, warnings = plan_units(UNITS)
    assert [(p.slug, bool(p.dc_ip)) for p in plans] == [("a", False), ("b", True), ("c", False), ("d", False)]
    assert any("unit d" in w and "no tunnel subnet" in w for w in warnings) and len(warnings) == 1
    doc = render_units_compose(plans)
    assert {s for s in doc["services"] if s.startswith("dns-sinkhole-")} == {f"dns-sinkhole-{x}" for x in "abcd"}
    assert {s for s in doc["services"] if s.startswith("samba-dc-")} == {"samba-dc-b"}
    # d has no tunnel: wg does not join its network (the server does, to sync its sinkhole)
    assert doc["services"]["wg"]["networks"] == ["default", "unit-a", "unit-b", "unit-c"]
    assert "unit-d" in doc["services"]["server"]["networks"] and "unit-d" in doc["networks"]
    assert "dcshare-c:/dc-share-c:ro" not in doc["services"]["server"]["volumes"]
    # one /28 each, in order, none overlapping (unit i keeps its network when units are appended)
    nets = [ipaddress.ip_network(doc["networks"][f"unit-{x}"]["ipam"]["config"][0]["subnet"]) for x in "abcd"]
    assert [str(n) for n in nets] == ["172.30.0.0/28", "172.30.0.16/28", "172.30.0.32/28", "172.30.0.48/28"]
    assert plan_units(UNITS[:2])[0][1].network == plans[1].network


def test_the_env_unit_is_the_oldest_without_a_domain_of_its_own():
    # the first unit has its own domain: the main samba-dc serves none of them, it gets a DC like the others
    own = [facts("a", domain="ad.a.smp.tools", netbios="aschool", tunnel="10.77.0.0/24"), facts("b", tunnel="10.77.1.0/24"),
           facts("c", domain="ad.c.smp.tools", netbios="cschool", tunnel="10.77.2.0/24")]
    plans, _ = plan_units(own)
    assert [(p.slug, bool(p.dc_ip)) for p in plans] == [("a", True), ("b", False), ("c", True)]
    assert plans[0].dc_ip == "10.77.0.2"  # default: .2 of its tunnel subnet


def test_a_single_unit_makes_nothing_and_output_is_deterministic():
    assert plan_units([UNITS[0]]) == ([], [])
    assert render_units_compose([]) == {"services": {}}
    one = render_units_compose(plan_units(UNITS)[0])
    assert one == render_units_compose(plan_units(UNITS)[0])
    assert yaml.safe_dump(one, sort_keys=False) == yaml.safe_dump(render_units_compose(plan_units(UNITS)[0]), sort_keys=False)


@pytest.mark.parametrize("slug", ["Not-Ok", "a_b", "-a", "a-", "a.b", "x" * 51, "", "a b", "../x"])
def test_a_bad_slug_stops_the_generator(slug):
    with pytest.raises(ValueError, match="slug"):
        plan_units([facts("a"), facts(slug)])


def test_bad_inputs_are_refused_or_skipped():
    # no NetBIOS name, a DC address outside the tunnel subnet, an unusable subnet: no DC, a warning
    plans, warnings = plan_units([
        facts("a"),
        facts("b", domain="ad.b.smp.tools", tunnel="10.77.1.0/24"),
        facts("c", domain="ad.c.smp.tools", netbios="c", dc_ip="10.99.0.2", tunnel="10.77.2.0/24"),
        facts("d", domain="ad.d.smp.tools", netbios="d", dc_ip="10.77.3.20", tunnel="10.77.3.0/24"),
        facts("e", domain="ad.e.smp.tools", netbios="e", tunnel="not-a-net"),
    ])
    assert not any(p.dc_ip for p in plans) and len(warnings) == 4
    assert [w.split(":")[0] for w in warnings] == ["unit b", "unit c", "unit d", "unit e"]
    for kwargs, why in (
        ({"tunnel": "10.77.0.128/25"}, "overlap"),                   # inside a's 10.77.0.0/24
        ({"tunnel": "172.30.0.0/24", "domain": "", "netbios": ""}, "unit network"),  # inside the unit networks
    ):
        with pytest.raises(ValueError, match=why):
            plan_units([facts("a", tunnel="10.77.0.0/24"), facts("b", **kwargs)])
    with pytest.raises(ValueError, match="same domain"):
        plan_units([facts("a"), facts("b", domain="ad.x.smp.tools", netbios="b", tunnel="10.77.1.0/24"),
                    facts("c", domain="ad.x.smp.tools", netbios="c", tunnel="10.77.2.0/24")])
    for base in ("not-a-net", "8.8.8.0/24", "172.30.0.0/30", "172.30.0.1/16"):
        with pytest.raises(ValueError, match="network-base"):
            plan_units(UNITS, base)
    with pytest.raises(ValueError, match="room"):
        plan_units(UNITS, "172.30.0.0/27")  # two /28s for four units


def test_cli_compose_and_list(org):
    # one unit: nothing to make
    r = smp("unit", "compose")
    assert r.returncode == 0 and yaml.safe_load(r.stdout) == {"services": {}} and smp("unit", "compose", "--list").stdout == ""
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "a.smp.tools").returncode == 0
    assert smp("unit", "add", "--slug", "b", "--name", "School B", "--hostname", "b.smp.tools", "--ad-domain", "ad.b.smp.tools",
               "--netbios", "bschool", "--tunnel-subnet", "10.77.1.0/24").returncode == 0
    assert smp("unit", "add", "--slug", "c", "--name", "School C", "--hostname", "c.smp.tools").returncode == 0
    r = smp("unit", "compose")
    assert r.returncode == 0, r.stderr
    doc = yaml.safe_load(r.stdout)
    assert set(doc["services"]) == {"server", "wg", "dns-sinkhole-default", "dns-sinkhole-b", "dns-sinkhole-c", "samba-dc-b"}
    assert doc["services"]["samba-dc-b"]["environment"]["SMP_DC_IP"] == "10.77.1.2"  # `unit add` put the DC at .2
    assert doc["services"]["server"]["networks"] == ["default", "unit-default", "unit-b", "unit-c"]
    assert smp("unit", "compose").stdout == r.stdout  # the same every time
    assert smp("unit", "compose", "--list").stdout.splitlines() == ["default\tno\tno", "b\tyes\tyes", "c\tno\tno"]
    r = smp("unit", "compose", "--network-base", "bogus")
    assert r.returncode != 0 and r.stdout == "" and "network-base" in r.stderr


async def test_cli_compose_refuses_a_bad_slug_in_the_database(org):
    async with db.sessionmaker()() as s:
        s.add(Organization(slug="Bad_Slug", name="Bad", hostname="bad.smp.tools"))
        await s.commit()
    r = smp("unit", "compose")
    assert r.returncode != 0 and r.stdout == "" and "Bad_Slug" in r.stderr


def test_fill_net_indexes_keeps_stored_numbers_and_fills_the_lowest_free():
    assert fill_net_indexes([None, None, None]) == [0, 1, 2]  # never numbered: their position, as before
    assert fill_net_indexes([0, 2, None, None]) == [0, 2, 1, 3]
    assert fill_net_indexes([None, 0]) == [1, 0]
    assert fill_net_indexes([]) == []


def test_each_unit_keeps_its_numbered_network_whatever_its_position():
    # b (number 1) was removed: a and c keep theirs, the gap stays until a new unit takes it
    a, c, d = (replace(u, net_index=i) for u, i in ((UNITS[0], 0), (UNITS[2], 2), (UNITS[3], 3)))
    plans, _ = plan_units([a, c, d])
    assert [(p.slug, str(p.network)) for p in plans] == [("a", "172.30.0.0/28"), ("c", "172.30.0.32/28"), ("d", "172.30.0.48/28")]
    full, _ = plan_units(UNITS)  # the same units numbered by position: identical networks
    assert {p.slug: p.network for p in full if p.slug != "b"} == {p.slug: p.network for p in plans}
    # a unit without a number takes the lowest free one (what the CLI stores for it)
    plans, _ = plan_units([a, c, replace(UNITS[1], net_index=None)])
    assert [str(p.network) for p in plans] == ["172.30.0.0/28", "172.30.0.32/28", "172.30.0.16/28"]
    # the rendered compose file: each network where its number puts it
    doc = render_units_compose(plan_units([a, c, d])[0])
    assert doc["networks"]["unit-c"]["ipam"]["config"] == [{"subnet": "172.30.0.32/28"}]


def test_a_number_outside_the_network_base_or_twice_is_refused():
    with pytest.raises(ValueError, match="number 2 .* room for 2"):
        plan_units([replace(UNITS[0], net_index=0), replace(UNITS[1], net_index=2)], "172.30.0.0/27")
    with pytest.raises(ValueError, match="same network number"):
        plan_units([replace(UNITS[0], net_index=1), replace(UNITS[1], net_index=1)])
    assert len(plan_units([replace(UNITS[0], net_index=0), replace(UNITS[1], net_index=1)], "172.30.0.0/27")[0]) == 2


async def test_cli_compose_numbers_a_unit_that_has_none(org):
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "a.smp.tools").returncode == 0
    assert smp("unit", "add", "--slug", "b", "--name", "School B", "--hostname", "b.smp.tools").returncode == 0
    async with db.sessionmaker()() as s:  # made by another path, which numbered nothing
        s.add(Organization(slug="c", name="C", hostname="c.smp.tools"))
        await s.commit()
    r = smp("unit", "compose")
    assert r.returncode == 0, r.stderr
    assert yaml.safe_load(r.stdout)["networks"]["unit-c"]["ipam"]["config"] == [{"subnet": "172.30.0.32/28"}]
    async with db.sessionmaker()() as s:  # stored, so it stays
        assert (await s.execute(select(Organization.unit_net_index).where(Organization.slug == "c"))).scalar_one() == 2
