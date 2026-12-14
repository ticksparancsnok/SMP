# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The extra DNS block lists of a building / room / device (policy kind `dns`, DnsListPolicy), applied in the DoH
path (agentdns/proxy.py blocked_answer, api.py query) and in the browsers' list of the agent config."""

import uuid
from datetime import UTC, datetime

import dns.flags as dflags  # `dns` is also the fake resolver's fixture below
import dns.message as dmsg
import dns.rdatatype as drdtype
import dns.rrset as drrset
import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.models import Device, Organization
from smp.modules.agentdns import BLOCK_TTL, extra_filter
from smp.modules.agentdns.proxy import blocked_answer
from smp.modules.dns.browser import BROWSER_LIST_MAX
from tests.conftest import make_building
from tests.test_agentdns import (  # noqa: F401, F811 (the fixtures)
    FakeDns,
    configure,
    dns,
    doh,
    fresh_proxy,
    make_query,
    no_sinkhole_sync,
    pc,
    ready,
    settle,
    switch,
)
from tests.test_agentdns_staff import config, login, staff_school


def wire(name: str, rdtype: str = "A", *, rd: bool = True) -> bytes:
    q = dmsg.make_query(name, rdtype, id=0x4242)
    if not rd:
        q.flags &= ~dflags.RD
    return q.to_wire()


def expected_block(query: bytes, answer_ip: str | None) -> bytes:
    """What the sinkhole's schoolfilter plugin answers (SetReply, authoritative, recursion available), built by dnspython."""
    q = dmsg.from_wire(query)
    r = dmsg.make_response(q)
    r.flags |= dflags.AA | dflags.RA
    if answer_ip is not None:
        rdtype = q.question[0].rdtype
        r.answer.append(drrset.from_text(q.question[0].name, BLOCK_TTL, "IN", drdtype.to_text(rdtype), answer_ip))
    return r.to_wire()


async def extra(admin, target_type: str, target_id: str | None, *domains: str, priority: int = 0) -> tuple[str, str]:
    """A dns policy with these domains, assigned. Returns (policy id, assignment id)."""
    pol = await admin.post("/api/v1/policies", json={"kind": "dns", "name": f"x-{uuid.uuid4().hex[:8]}", "data": {"blocked": list(domains)}})
    assert pol.status_code == 201, pol.text
    body = {"policy_id": pol.json()["id"], "target_type": target_type, "priority": priority}
    if target_id:
        body["target_id"] = target_id
    r = await admin.post("/api/v1/policy-assignments", json=body)
    assert r.status_code == 201, r.text
    return pol.json()["id"], r.json()["id"]


# --------------------------------------------------------------------------- the policy model


async def test_the_policy_normalises_and_validates_the_domains(admin):
    r = await admin.post("/api/v1/policies", json={"kind": "dns", "name": "n", "data": {"blocked": [" Ads.Example.COM. ", "ads.example.com", "tiktok.com"]}})
    assert r.status_code == 201, r.text
    assert r.json()["data"] == {"mode": "block", "blocked": ["ads.example.com", "tiktok.com"], "allowed": []}
    for bad in (["com"], ["co.uk"], ["10.0.0.1"], ["*.example.com"], ["a b.example.com"], ["localhost"], [""]):
        r = await admin.post("/api/v1/policies", json={"kind": "dns", "name": "b", "data": {"blocked": bad}})
        assert r.status_code == 422, bad
    too_many = [f"d{i}.example.com" for i in range(501)]
    assert (await admin.post("/api/v1/policies", json={"kind": "dns", "name": "m", "data": {"blocked": too_many}})).status_code == 422


# --------------------------------------------------------------------------- the wire answer


def test_the_answer_is_the_sinkholes_block_answer():
    blocked = frozenset({"example.com"})
    for name in ("example.com", "WWW.Example.com", "a.b.example.com"):  # the name itself and any subdomain
        q = wire(name)
        assert blocked_answer(q, blocked) == expected_block(q, "0.0.0.0")
    q = wire("example.com", "AAAA")
    assert blocked_answer(q, blocked) == expected_block(q, "::")
    for rdtype in ("HTTPS", "SVCB", "MX", "TXT", "NS", "CNAME", "ANY"):  # an empty NOERROR, as the sinkhole does
        q = wire("example.com", rdtype)
        assert blocked_answer(q, blocked) == expected_block(q, None)
    q = wire("example.com", rd=False)
    assert blocked_answer(q, blocked) == expected_block(q, "0.0.0.0")  # RD is copied


def test_other_names_go_on_to_the_resolver():
    blocked = frozenset({"example.com", "www.other.org"})
    for name, rdtype in (("example.org", "A"), ("notexample.com", "A"), ("com", "A"), ("other.org", "A"),
                         ("example.org", "MX"), ("other.org", "TXT")):
        assert blocked_answer(wire(name, rdtype), blocked) is None, (name, rdtype)
    assert blocked_answer(wire("www.other.org"), blocked) is not None
    assert blocked_answer(b"\0" * 12, blocked) is None  # no question at all
    assert blocked_answer(wire("example.com")[:-3], blocked) is None  # cut short


# --------------------------------------------------------------------------- through the DoH endpoint


async def ask(agent, name: str = "example.com", rdtype: str = "A") -> bytes:
    r = await doh(agent, wire(name, rdtype))
    assert r.status_code == 200, r.text
    return r.content


async def test_a_rooms_list_blocks_for_a_pc_in_that_room_only(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    _, (lab, other) = await make_building("B1", ["Lab", "Other"])
    in_lab, _ = await pc(app, admin, lab)
    in_other, _ = await pc(app, admin, other)
    nowhere, _ = await pc(app, admin)
    await extra(admin, "room", lab, "example.com")
    await settle(app)

    q = wire("www.example.com")
    assert await ask(in_lab, "www.example.com") == expected_block(q, "0.0.0.0")
    assert len(dns.udp) == 0  # answered here, the sinkhole was not asked
    for agent in (in_other, nowhere):
        await ask(agent, "www.example.com")
    assert len(dns.udp) == 2  # the others go to the sinkhole as before


async def test_building_list_and_the_more_specific_list_replaces_it(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    building, (lab, other) = await make_building("B2", ["Lab", "Other"])
    in_lab, _ = await pc(app, admin, lab)
    in_other, _ = await pc(app, admin, other)
    await extra(admin, "building", building, "games.example", "social.example")
    await settle(app)
    assert await ask(in_lab, "games.example") == await ask(in_other, "games.example") == expected_block(wire("games.example"), "0.0.0.0")

    # A room's list replaces the building's (the winning policy, no merging): here the room has a higher priority.
    await extra(admin, "room", lab, "video.example", priority=5)
    await settle(app)
    assert await ask(in_lab, "video.example") == expected_block(wire("video.example"), "0.0.0.0")
    assert len(dns.udp) == 0
    await ask(in_lab, "games.example")  # no longer blocked in the lab
    assert len(dns.udp) == 1
    assert await ask(in_other, "games.example") == expected_block(wire("games.example"), "0.0.0.0")  # the building's list stays there


async def test_a_device_list_and_the_cache_follow_the_policy_changes_at_once(app, admin, dns):  # noqa: F811
    agent, device_id = await ready(app, admin, dns)
    await ask(agent)
    assert len(dns.udp) == 1
    _, assignment = await extra(admin, "device", device_id, "example.com")
    await settle(app)  # no waiting for the cache's ttl: the policy event clears it
    assert await ask(agent) == expected_block(wire("example.com"), "0.0.0.0")
    assert (await admin.delete(f"/api/v1/policy-assignments/{assignment}")).status_code == 204
    await settle(app)
    await ask(agent)
    assert len(dns.udp) == 2

    # a policy edited in place
    policy, _ = await extra(admin, "device", device_id, "example.com")
    await settle(app)
    assert await ask(agent) == expected_block(wire("example.com"), "0.0.0.0")
    r = await admin.patch(f"/api/v1/policies/{policy}", json={"data": {"blocked": ["other.example"]}})
    assert r.status_code == 200, r.text
    await settle(app)
    await ask(agent)
    assert len(dns.udp) == 3


async def test_moving_a_device_to_another_room_changes_its_list(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    _, (lab, other) = await make_building("B3", ["Lab", "Other"])
    agent, device_id = await pc(app, admin, lab)
    await extra(admin, "room", lab, "example.com")
    await settle(app)
    assert await ask(agent) == expected_block(wire("example.com"), "0.0.0.0")
    r = await admin.patch(f"/api/v1/devices/{device_id}", json={"room_id": other})
    assert r.status_code == 200, r.text
    await settle(app)
    await ask(agent)
    assert len(dns.udp) == 1


async def test_no_resolver_policy_means_no_extra_list(app, admin, dns):  # noqa: F811
    """The list is applied by the agent's resolver only: without the agentdns policy the DoH endpoint refuses."""
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    agent, device_id = await pc(app, admin)
    await extra(admin, "device", device_id, "example.com")
    await settle(app)
    assert (await doh(agent, wire("example.com"))).status_code == 403


async def test_a_switched_off_dns_module_ignores_the_lists(app, admin, dns):  # noqa: F811
    agent, device_id = await ready(app, admin, dns)
    await extra(admin, "device", device_id, "example.com")
    await settle(app)
    assert await ask(agent) == expected_block(wire("example.com"), "0.0.0.0")
    async with db.sessionmaker()() as s:
        device = (await s.execute(select(Device).where(Device.agent_id == agent.fingerprint))).scalar_one()
        assert (await extra_filter(s, device)).blocked == {"example.com"}
        org = await s.get(Organization, device.org_id)
        assert org is not None
        org.disabled_modules = [*(org.disabled_modules or []), "dns"]  # the generic gate of effective_policies
        assert (await extra_filter(s, device)).blocked == frozenset()
        await s.rollback()


# --------------------------------------------------------------------------- staff and the browsers


async def test_a_staff_session_resolving_unfiltered_skips_the_lists(app, admin, monkeypatch, dns):  # noqa: F811
    host = await FakeDns().start()
    try:
        agent, device_id = await staff_school(app, admin, monkeypatch)
        await configure(admin, lan_address="10.1.2.3", upstream=f"127.0.0.1:{dns.port}", unfiltered_upstream=f"127.0.0.1:{host.port}")
        await extra(admin, "device", device_id, "example.com")
        await settle(app)
        await login(agent, "student")
        await settle(app)
        assert await ask(agent) == expected_block(wire("example.com"), "0.0.0.0")  # a student: filtered, with the list
        assert (len(dns.udp), len(host.udp)) == (0, 0)
        cfg = await login(agent, "teacher")
        await settle(app)
        assert "browser_blocklist" not in cfg and cfg["unfiltered"] is True
        await ask(agent)
        assert (len(dns.udp), len(host.udp)) == (0, 1)  # the host's resolver answered: unfiltered is unfiltered
    finally:
        host.stop()


@pytest.mark.usefixtures("no_sinkhole_sync")
async def test_the_pcs_extra_domains_join_its_browser_list(app, admin):
    await configure(admin, lan_address="10.1.2.3")
    await switch(admin, "org")
    _, (lab, other) = await make_building("B4", ["Lab", "Other"])
    in_lab, _ = await pc(app, admin, lab)
    in_other, _ = await pc(app, admin, other)
    r = await admin.post("/api/v1/dns/blocklist", json={"domain": "school.example"})
    assert r.status_code in (200, 201), r.text
    await extra(admin, "room", lab, "z-games.example", "a-video.example")
    await settle(app)
    cfg = await config(app, in_lab)
    other_cfg = await config(app, in_other)
    assert cfg["agentdns"]["browser_blocklist"] == ["a-video.example", "z-games.example", "school.example"]
    assert other_cfg["agentdns"]["browser_blocklist"] == ["school.example"]
    # the place's own names also on their own: the agent blocks aliases of them (the sinkhole doesn't know them)
    assert cfg["agentdns"]["place_blocklist"] == ["a-video.example", "z-games.example"]
    assert "place_blocklist" not in other_cfg["agentdns"]
    assert cfg["agentdns"]["lists_version"] != other_cfg["agentdns"]["lists_version"]
    assert len(cfg["agentdns"]["browser_blocklist"]) <= BROWSER_LIST_MAX


@pytest.mark.usefixtures("no_sinkhole_sync")
async def test_a_host_on_both_lists_is_sent_to_the_browsers_once(app, admin):
    """The school blocks games.example without subdomains, the room with them: the agent refuses a list naming a host
    twice ("x" and ".x"), so only the room's entry (the broader one) is sent."""
    await configure(admin, lan_address="10.1.2.3")
    await switch(admin, "org")
    _, (lab,) = await make_building("B6", ["Lab"])
    in_lab, _ = await pc(app, admin, lab)
    for body in ({"domain": "games.example", "include_subdomains": False}, {"domain": "school.example"}):
        assert (await admin.post("/api/v1/dns/blocklist", json=body)).status_code == 201
    await extra(admin, "room", lab, "games.example")
    await settle(app)
    assert (await config(app, in_lab))["agentdns"]["browser_blocklist"] == ["games.example", "school.example"]


def test_merge_extra_keeps_one_entry_per_host_and_the_agents_names():
    from smp.modules.dns.browser import merge_extra

    assert merge_extra({"b.example", "x.123"}, [".b.example", "a.example", "c.example"], 3) == (
        ["b.example", "a.example", "c.example"], False)
    assert merge_extra({"b.example"}, ["a.example", "c.example", "d.example"], 3) == (
        ["b.example", "a.example", "c.example"], True)


async def test_old_school_rows_the_agent_refuses_stay_out_of_the_browser_list(app, admin):
    """A name with an all-digit last label is refused now; a row saved before that is left out of the browsers' list."""
    from smp.modules.dns.browser import browser_blocklist
    from smp.modules.dns.models import DnsBlocklistEntry

    assert (await admin.post("/api/v1/dns/blocklist", json={"domain": "foo.123"})).status_code == 422
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalars().first()
        assert org_id is not None
        s.add(DnsBlocklistEntry(org_id=org_id, domain="1.2.3.4.5", added_by="old", added_at=datetime.now(UTC)))
        s.add(DnsBlocklistEntry(org_id=org_id, domain="ok-old.example", added_by="old", added_at=datetime.now(UTC)))
        await s.commit()
        assert (await browser_blocklist(s, org_id)).entries == ("ok-old.example",)


async def test_a_saved_list_with_a_now_refused_name_keeps_its_other_domains(app, admin):
    from smp.core.models import Policy

    agent, device_id = await pc(app, admin)
    policy_id, _ = await extra(admin, "device", device_id, "keep.example")
    async with db.sessionmaker()() as s:
        policy = await s.get(Policy, uuid.UUID(policy_id))
        assert policy is not None
        policy.data = {"blocked": ["keep.example", "old.123"]}  # saved before the rule
        await s.commit()
        device = (await s.execute(select(Device).where(Device.agent_id == agent.fingerprint))).scalar_one()
        assert (await extra_filter(s, device)).blocked == frozenset({"keep.example"})


@pytest.mark.usefixtures("no_sinkhole_sync")
async def test_a_rooms_policy_changes_only_that_rooms_lists_version(app, admin):
    await configure(admin, lan_address="10.1.2.3")
    await switch(admin, "org")
    _, (lab, other) = await make_building("B5", ["Lab", "Other"])
    in_lab, _ = await pc(app, admin, lab)
    in_other, _ = await pc(app, admin, other)

    async def versions() -> tuple[str, str]:
        a = (await config(app, in_lab))["agentdns"]["lists_version"]
        b = (await config(app, in_other))["agentdns"]["lists_version"]
        return a, b

    lab0, other0 = await versions()
    policy_id, assignment_id = await extra(admin, "room", lab, "example-blocked-test.com")
    await settle(app)
    lab1, other1 = await versions()
    assert lab1 != lab0 and other1 == other0, "only the room's PC sees a new version"

    assert (await admin.delete(f"/api/v1/policy-assignments/{assignment_id}")).status_code == 204
    assert (await admin.delete(f"/api/v1/policies/{policy_id}")).status_code == 204
    await settle(app)
    assert await versions() == (lab0, other0), "deleting it restores both"
