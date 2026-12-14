# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Agent DNS per unit (phase 11, wave 2b): the AD rule from the unit's own domain and DC list (both DCs of a
single-unit install, DC2 only on the school LAN), and a unit's own sinkhole: the DoH upstream and the
address its blocked names get."""

import uuid

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.config import get_settings
from smp.core.models import Organization
from smp.modules.agentdns import UNIT_BLOCK_IP, ad_rule, load_settings, unit_sinkhole, upstream_of
from tests.test_agentdns import configure, fresh_proxy, pc, section, section_of, settle, switch  # noqa: F401


def unit(**kw) -> Organization:
    return Organization(id=uuid.uuid4(), slug=kw.pop("slug", "b"), name="B", **kw)


def test_the_rule_lists_both_dcs_of_a_single_unit_install(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "ad_domain", "AD.School.hu.")
    monkeypatch.setattr(s, "dc_ip", "10.77.0.2")
    monkeypatch.setattr(s, "dc2_ip", "")
    assert ad_rule(unit()) == {"zone": "ad.school.hu", "servers": ["10.77.0.2"]}
    monkeypatch.setattr(s, "dc2_ip", "192.168.1.9")
    assert ad_rule(unit()) == {"zone": "ad.school.hu", "servers": ["10.77.0.2", "192.168.1.9"]}
    assert ad_rule(unit(), tunnel=True) == {"zone": "ad.school.hu", "servers": ["10.77.0.2"]}  # the tunnel's DC only
    monkeypatch.setattr(s, "dc2_ip", "10.77.0.2")  # the same twice: once
    rule = ad_rule(unit())
    assert rule is not None and rule["servers"] == ["10.77.0.2"]
    monkeypatch.setattr(s, "dc2_ip", "not an ip")  # a bad one is dropped, the good one stays
    rule = ad_rule(unit())
    assert rule is not None and rule["servers"] == ["10.77.0.2"]
    monkeypatch.setattr(s, "dc_ip", "")  # only the second: still a rule
    monkeypatch.setattr(s, "dc2_ip", "192.168.1.9")
    rule = ad_rule(unit())
    assert rule is not None and rule["servers"] == ["192.168.1.9"]


def test_several_replicas_are_listed_in_order_up_to_the_agents_limit(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "ad_domain", "ad.school.hu")
    monkeypatch.setattr(s, "dc_ip", "10.77.0.2")
    monkeypatch.setattr(s, "dc2_ip", " 192.168.1.9, 192.168.1.10,,")  # spaces and stray commas are fine
    assert ad_rule(unit())["servers"] == ["10.77.0.2", "192.168.1.9", "192.168.1.10"]  # type: ignore[index]
    assert ad_rule(unit(), tunnel=True)["servers"] == ["10.77.0.2"]  # type: ignore[index]
    monkeypatch.setattr(s, "dc2_ip", "192.168.1.9,192.168.1.10,192.168.1.11,192.168.1.12")
    assert ad_rule(unit())["servers"] == ["10.77.0.2", "192.168.1.9", "192.168.1.10", "192.168.1.11"]  # type: ignore[index]


def test_a_unit_has_its_own_domain_and_one_dc(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "ad_domain", "ad.school.hu")
    monkeypatch.setattr(s, "dc_ip", "10.77.0.2")
    monkeypatch.setattr(s, "dc2_ip", "192.168.1.9")  # the install's second DC is not the unit's
    b = unit(ad_domain="ad.b.smp.tools", dc_ip="10.77.2.2")
    assert ad_rule(b) == {"zone": "ad.b.smp.tools", "servers": ["10.77.2.2"]}
    assert ad_rule(unit(ad_domain="ad.c.smp.tools")) == {"zone": "ad.c.smp.tools", "servers": ["10.77.0.2", "192.168.1.9"]}


def test_no_usable_domain_or_dc_means_no_rule(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "dc2_ip", "")
    for domain, ip in (("", "10.77.0.2"), ("ad.school.hu", ""), ("local", "10.77.0.2"), ("a..b", "10.77.0.2"),
                       ("ad.school.hu", "127.0.0.1"), ("ad.school.hu", "dc")):
        monkeypatch.setattr(s, "ad_domain", domain)
        monkeypatch.setattr(s, "dc_ip", ip)
        assert ad_rule(unit()) is None, (domain, ip)


@pytest.fixture
def units_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "dns_units_dir", str(tmp_path))
    return tmp_path


def give_sinkhole(units_dir, slug: str) -> None:
    (units_dir / slug).mkdir(exist_ok=True)
    (units_dir / slug / "dns-sync-token").write_text("secret\n")


def test_unit_sinkhole_exists_with_its_token_file(units_dir):
    assert unit_sinkhole("default") is None
    give_sinkhole(units_dir, "default")
    assert unit_sinkhole("default") == "dns-sinkhole-default:1053"  # the port of SMP_DNS_UPSTREAM
    assert unit_sinkhole("../etc") is None  # not a slug


async def test_the_doh_upstream_follows_the_units_sinkhole(app, admin, units_dir):
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        assert upstream_of(await load_settings(s, org_id)) == ("dns-sinkhole", 1053)  # no token file: the environment's
        give_sinkhole(units_dir, "default")
        assert upstream_of(await load_settings(s, org_id)) == ("dns-sinkhole-default", 1053)
    await configure(admin, upstream="10.9.9.9:5353")  # the school's own setting wins
    async with db.sessionmaker()() as s:
        assert upstream_of(await load_settings(s, org_id)) == ("10.9.9.9", 5353)
    assert (await admin.get("/api/v1/modules/agentdns/settings")).json()["upstream"] == "10.9.9.9:5353"


async def test_a_unit_with_its_own_sinkhole_blocks_to_the_documented_address(app, admin, units_dir):
    agent, _ = await pc(app, admin)
    await switch(admin, "org")
    assert (await section_of(app, agent))["block_ip"] == ""  # as before: no sinkhole of its own, no LAN address
    give_sinkhole(units_dir, "default")
    assert UNIT_BLOCK_IP == "0.0.0.0"
    assert (await section_of(app, agent))["block_ip"] == UNIT_BLOCK_IP
    await configure(admin, block_ip="10.1.2.99")  # an explicit setting still wins
    assert (await section_of(app, agent))["block_ip"] == "10.1.2.99"
    # the settings API shows what the admin set, not the unit's default
    assert (await admin.get("/api/v1/modules/agentdns/settings")).json()["upstream"] == ""


async def test_with_several_units_the_dns_settings_cannot_point_at_another_units_services(app, units_dir):
    """A unit's DoH upstream can only be its own sinkhole, and its unfiltered server an outside address: not a name,
    not SMP's docker networks, not another unit's DC. Values saved before that are not used for the upstream."""
    from smp.core.errors import AppError
    from smp.core.models import ModuleSetting

    module = app.state.registry.get("agentdns")
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        await module.validate_settings(s, org_id, {"upstream": "10.9.9.9:5353", "unfiltered_upstream": "samba-dc"})  # one unit
        s.add(Organization(slug="b", name="B", dc_ip="10.77.2.2"))
        await s.commit()
        for body, code in (({"upstream": "dns-sinkhole-b:1053"}, "agentdns.upstream_not_own"),
                           ({"upstream": "samba-dc-b:53"}, "agentdns.upstream_not_own"),
                           ({"upstream": "10.9.9.9:5353"}, "agentdns.upstream_not_own"),
                           ({"unfiltered_upstream": "samba-dc-b"}, "agentdns.unfiltered_upstream_internal"),
                           ({"unfiltered_upstream": "172.31.255.5"}, "agentdns.unfiltered_upstream_internal"),
                           ({"unfiltered_upstream": "172.30.0.18:53"}, "agentdns.unfiltered_upstream_internal"),
                           ({"unfiltered_upstream": "[::1]:53"}, "agentdns.unfiltered_upstream_internal"),
                           ({"unfiltered_upstream": "10.77.2.2"}, "agentdns.unfiltered_upstream_internal")):
            with pytest.raises(AppError) as e:
                await module.validate_settings(s, org_id, body)
            assert (e.value.status_code, e.value.code) == (422, code), body
        await module.validate_settings(s, org_id, {"upstream": "dns-sinkhole-default:1053", "unfiltered_upstream": "1.1.1.1",
                                                   "dns_primary": "192.168.1.2"})
        await module.validate_settings(s, org_id, {"upstream": "not a host:port", "unfiltered_upstream": "a b"})  # the model's

        give_sinkhole(units_dir, "default")  # saved before the check: ignored, the unit's own sinkhole is used
        row = await s.get(ModuleSetting, (org_id, "agentdns"))
        if row is None:
            s.add(ModuleSetting(org_id=org_id, module="agentdns", data={"upstream": "samba-dc-b:53"}))
        else:
            row.data = {**row.data, "upstream": "samba-dc-b:53"}
        await s.commit()
        assert upstream_of(await load_settings(s, org_id)) == ("dns-sinkhole-default", 1053)
