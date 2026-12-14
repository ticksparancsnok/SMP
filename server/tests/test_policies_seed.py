# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""`smp policies-seed` (install.sh's first-time setup): the whole-school policies the chosen features need.

Run as a real subprocess against the test database, like tests/test_cli.py."""

from sqlalchemy import select, update

from smp.core import db
from smp.core.models import AuditLog, Organization, Policy, PolicyAssignment
from tests.test_cli import smp


async def _policies() -> dict[str, tuple[Policy, list[PolicyAssignment]]]:
    async with db.sessionmaker()() as s:
        rows = list((await s.execute(select(Policy).order_by(Policy.kind))).scalars())
        out = {}
        for p in rows:
            assigned = list((await s.execute(select(PolicyAssignment).where(PolicyAssignment.policy_id == p.id))).scalars())
            out[p.kind] = (p, assigned)
        return out


async def test_requires_a_choice(org):
    r = smp("policies-seed")
    assert r.returncode != 0 and "--domain-join and/or --tunnel" in r.stderr


async def test_domain_join_makes_agentdns_and_domainjoin_for_the_whole_school(org):
    r = smp("policies-seed", "--domain-join")
    assert r.returncode == 0, r.stderr
    got = await _policies()
    assert set(got) == {"agentdns", "domainjoin"}
    dns, dns_assigned = got["agentdns"]
    assert dns.name == "Whole school: Agent DNS" and dns.building_id is None
    assert dns.data["enabled"] is True and dns.data["failure_mode"] == "fail_open"
    join, join_assigned = got["domainjoin"]
    assert join.name == "Whole school: Domain join" and join.data["enabled"] is True and join.data["nightly_reboot"] == "02:00"
    for assigned in (dns_assigned, join_assigned):
        (a,) = assigned
        assert (a.target_type, a.target_id, a.priority, a.enabled, a.schedule_id) == ("org", None, 0, True, None)
    async with db.sessionmaker()() as s:
        actions = list((await s.execute(select(AuditLog.action, AuditLog.actor_name).where(AuditLog.action.like("core.policy.%")))).all())
    assert sorted(actions) == [("core.policy.assign", "cli")] * 2 + [("core.policy.create", "cli")] * 2


async def test_tunnel_policy_only_when_asked(org):
    assert smp("policies-seed", "--tunnel").returncode == 0
    got = await _policies()
    assert set(got) == {"tunnel"} and got["tunnel"][0].name == "Whole school: Tunnel" and got["tunnel"][0].data == {"enabled": True}
    assert [a.target_type for a in got["tunnel"][1]] == ["org"]


async def test_a_kind_the_school_already_has_is_left_alone_and_a_rerun_changes_nothing(org):
    async with db.sessionmaker()() as s:
        s.add(Policy(org_id=org.id, kind="agentdns", name="Mine", data={"enabled": True, "failure_mode": "fail_closed"}))
        await s.commit()
    r = smp("policies-seed", "--domain-join", "--tunnel")
    assert r.returncode == 0, r.stderr
    assert "agentdns: the school has a policy of this kind already" in r.stdout
    got = await _policies()
    assert set(got) == {"agentdns", "domainjoin", "tunnel"}
    assert got["agentdns"][0].name == "Mine" and got["agentdns"][1] == []  # not touched, not assigned
    ids = {k: p.id for k, (p, _) in got.items()}
    again = smp("policies-seed", "--domain-join", "--tunnel")
    assert again.returncode == 0 and "made" not in again.stdout
    assert {k: p.id for k, (p, _) in (await _policies()).items()} == ids
    assert all(len(a) == 1 for k, (_, a) in (await _policies()).items() if k != "agentdns")


async def test_each_unit_gets_its_own_and_needs_a_choice_with_several(org):
    async with db.sessionmaker()() as s:
        await s.execute(update(Organization).where(Organization.id == org.id).values(hostname="default.example"))
        s.add(Organization(slug="b", name="School B", hostname="b.example"))
        await s.commit()
    r = smp("policies-seed", "--domain-join")
    assert r.returncode != 0 and "--org-slug is required" in r.stderr
    assert smp("policies-seed", "--domain-join", "--unit", "b").returncode == 0
    async with db.sessionmaker()() as s:
        orgs = {o.slug: o.id for o in (await s.execute(select(Organization))).scalars()}
        mine = (await s.execute(select(Policy.org_id).where(Policy.kind == "domainjoin"))).scalars().all()
    assert mine == [orgs["b"]]


async def test_a_unit_with_the_feature_off_gets_no_policy(org):
    async with db.sessionmaker()() as s:
        await s.execute(update(Organization).where(Organization.id == org.id).values(disabled_modules=["tunnel"]))
        await s.commit()
    r = smp("policies-seed", "--tunnel")
    assert r.returncode == 0 and "not on for this school" in r.stdout
    assert await _policies() == {}
