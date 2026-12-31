# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Staff exempt from DNS filtering: the dns switch `staff_unfiltered`, the setting `unfiltered_upstream`, the permission
agentdns.unfiltered, the PC's config, the proxy's choice of upstream and the audit entry."""

import socket
import time
import uuid

import pytest
from sqlalchemy import delete, select

from smp.core import db
from smp.core.models import AuditLog, Organization
from tests.conftest import make_building
from tests.test_agentdns import (  # noqa: F401
    FakeDns,
    block,
    configure,
    dns,
    doh,
    fresh_proxy,
    make_query,
    no_sinkhole_sync,
    pc,
    settle,
    status_of,
)
from tests.test_staff_session import DOM, FakeDirectory, make_user, set_exemption, staff_flag

SID = f"{DOM}-2001"
STUDENT_SID = f"{DOM}-2002"


async def staff_school(app, admin, monkeypatch, *, switch: bool = True, upstream: str = "127.0.0.1:5353", room_id=None):
    """A school with the resolver on and the dns switch staff_unfiltered as asked, a teacher and a student whose domain SIDs
    the directory knows, and one PC. Returns (agent, device_id)."""
    await configure(admin, lan_address="10.1.2.3", unfiltered_upstream=upstream)
    pol = await admin.post("/api/v1/policies", json={
        "kind": "agentdns", "name": "staff-dns", "data": {"enabled": True}})
    assert pol.status_code == 201, pol.text
    r = await admin.put("/api/v1/modules/dns/settings", json={"staff_unfiltered": switch})
    assert r.status_code == 200, r.text
    r = await admin.post("/api/v1/policy-assignments", json={"policy_id": pol.json()["id"], "target_type": "org", "priority": 0})
    assert r.status_code == 201, r.text
    for name, role in (("staff.teacher", "teacher"), ("staff.student", "student")):
        await make_user(admin, name, role)
    FakeDirectory(monkeypatch, {SID: "staff.teacher", STUDENT_SID: "staff.student"})
    agent, device_id = await pc(app, admin, room_id)
    await settle(app)
    return agent, device_id


async def config(app, agent) -> dict:
    return (await agent.heartbeat(user=None)).json()["config"]  # nobody logged on: only for the section


async def login(agent, who: str) -> dict:
    sid = SID if who == "teacher" else STUDENT_SID
    return (await agent.heartbeat(user=f"staff.{who}", user_sid=sid)).json()["config"]["agentdns"]


async def test_staff_config_is_doh_only_and_students_see_the_same_as_before(app, admin, monkeypatch):
    agent, device_id = await staff_school(app, admin, monkeypatch)
    student = await login(agent, "student")
    assert "unfiltered" not in student and "session_user" not in student and student["lan"]["host"] == "10.1.2.3"
    assert (await status_of(admin))[device_id]["unfiltered"] is False

    teacher = await login(agent, "teacher")
    assert teacher["unfiltered"] is True and teacher["session_user"] == "staff.teacher"
    assert "lan" not in teacher and "tunnel" not in teacher and teacher["doh"] == student["doh"]
    assert teacher["block_ip"] == student["block_ip"]  # the rest (rules) stays
    # a student's program holding the DNS port is stopped; a teacher's never is (nothing to protect)
    assert student["stop_port_holders"] is True and "stop_port_holders" not in teacher
    assert (await status_of(admin))[device_id]["unfiltered"] is True


@pytest.mark.usefixtures("no_sinkhole_sync")
async def test_a_staff_session_lifts_the_browsers_block_list(app, admin, monkeypatch):
    """The browser policy blocks before DNS is asked, so staff go without it; it is back after the logoff."""
    agent, _ = await staff_school(app, admin, monkeypatch)
    await block(admin, "friv.com")
    await settle(app)
    assert (await login(agent, "student"))["browser_blocklist"] == ["friv.com"]
    assert "browser_blocklist" not in await login(agent, "teacher")
    assert (await config(app, agent))["agentdns"]["browser_blocklist"] == ["friv.com"]


async def test_a_local_administrator_counted_as_staff_resolves_unfiltered(app, admin, monkeypatch):
    """directory setting local_admins_are_staff: no SMP user behind the session, so the staff flag alone decides
    (the dns switch and the unfiltered upstream still have to be on)."""
    agent, device_id = await staff_school(app, admin, monkeypatch)
    local_sid = "S-1-5-21-9-8-7-1001"
    r = await admin.put("/api/v1/modules/directory/settings", json={"local_admins_are_staff": True})
    assert r.status_code == 200, r.text
    await settle(app)

    async def local_login(**kw) -> dict:
        return (await agent.heartbeat(user="pcadmin", user_sid=local_sid, **kw)).json()["config"]["agentdns"]

    cfg = await local_login(user_local_admin=True)
    assert cfg["unfiltered"] is True and "lan" not in cfg and "browser_blocklist" not in cfg
    assert (await status_of(admin))[device_id]["unfiltered"] is True
    assert "unfiltered" not in await local_login(user_local_admin=False)  # a plain local account: filtered
    assert (await status_of(admin))[device_id]["unfiltered"] is False

    await local_login(user_local_admin=True)
    r = await admin.put("/api/v1/modules/dns/settings", json={"staff_unfiltered": False})  # the switch still decides
    assert r.status_code == 200, r.text
    await settle(app)
    assert "unfiltered" not in await local_login(user_local_admin=True)


async def test_the_switch_is_off_by_default(app, admin, monkeypatch):
    assert (await admin.get("/api/v1/modules/dns/settings")).json()["staff_unfiltered"] is False
    agent, device_id = await staff_school(app, admin, monkeypatch, switch=False)
    assert "unfiltered" not in await login(agent, "teacher")
    assert (await status_of(admin))[device_id]["unfiltered"] is False


async def test_no_unfiltered_upstream_means_everybody_is_filtered(app, admin, monkeypatch):
    agent, device_id = await staff_school(app, admin, monkeypatch, upstream="")
    assert "unfiltered" not in await login(agent, "teacher")
    assert (await status_of(admin))[device_id]["unfiltered"] is False


async def test_a_staff_user_without_the_permission_is_filtered(app, admin, monkeypatch):
    registry = app.state.registry
    monkeypatch.setitem(registry._role_perms, "teacher", registry._role_perms["teacher"] - {"agentdns.unfiltered"})
    assert "directory.staff_session" in registry.role_permissions("teacher")  # still staff, just not unfiltered
    agent, _ = await staff_school(app, admin, monkeypatch)
    cfg = await login(agent, "teacher")
    assert "unfiltered" not in cfg and "lan" in cfg


async def test_setting_validation(admin):
    ok = await configure(admin, unfiltered_upstream=" 10.0.0.53 ")
    assert ok["unfiltered_upstream"] == "10.0.0.53:53"
    assert (await configure(admin, unfiltered_upstream="10.0.0.53:5353"))["unfiltered_upstream"] == "10.0.0.53:5353"
    for bad in ("resolver.local:0", "resolver.local:99999", "10.0.0.53:0", "10.0.0.53:99999", "224.0.0.1", "1.2.3"):
        r = await admin.put("/api/v1/modules/agentdns/settings", json={"unfiltered_upstream": bad})
        assert r.status_code == 422, bad  # never a 500
    assert (await configure(admin, unfiltered_upstream=""))["unfiltered_upstream"] == ""


async def test_proxy_flips_upstream_with_the_staff_session_and_falls_back(app, admin, monkeypatch, dns):  # noqa: F811 (the fixture)
    host = await FakeDns().start()  # the host's resolver, the unfiltered upstream
    try:
        agent, _ = await staff_school(app, admin, monkeypatch)
        await configure(admin, lan_address="10.1.2.3", upstream=f"127.0.0.1:{dns.port}", unfiltered_upstream=f"127.0.0.1:{host.port}")
        await settle(app)
        proxy = app.state.registry.get("agentdns").proxy
        proxy.udp_timeout, proxy.retries = 0.3, 0

        async def ask() -> tuple[int, int]:
            assert (await doh(agent, make_query())).status_code == 200
            return len(dns.udp), len(host.udp)

        await login(agent, "student")
        await settle(app)
        assert await ask() == (1, 0)  # the sinkhole
        await login(agent, "teacher")
        await settle(app)  # the heartbeat's event cleared the cached device: no config round trip is needed
        assert await ask() == (1, 1)  # the host's resolver
        host.mode = "silent"
        assert await ask() == (2, 2)  # it did not answer: the filtered path (fails closed)
        await login(agent, "student")
        await settle(app)
        host.mode = "answer"
        assert await ask() == (3, 2)
    finally:
        host.stop()


async def test_a_dead_unfiltered_upstream_costs_one_short_try_then_nothing(app, admin, monkeypatch, dns):  # noqa: F811
    host = await FakeDns().start()
    try:
        agent, _ = await staff_school(app, admin, monkeypatch)
        await configure(admin, lan_address="10.1.2.3", upstream=f"127.0.0.1:{dns.port}", unfiltered_upstream=f"127.0.0.1:{host.port}")
        await settle(app)
        proxy = app.state.registry.get("agentdns").proxy  # udp_timeout stays 3 s: the unfiltered try must be cut short by itself
        proxy.unfiltered_timeout, proxy.dead_ttl = 0.3, 20.0
        now = [1000.0]
        proxy.clock = lambda: now[0]
        await login(agent, "teacher")
        await settle(app)
        host.mode = "silent"

        started = time.monotonic()
        assert (await doh(agent, make_query())).status_code == 200  # the filtered answer
        assert time.monotonic() - started < 1.5 and (len(dns.udp), len(host.udp)) == (1, 1)
        assert (await doh(agent, make_query())).status_code == 200
        assert (len(dns.udp), len(host.udp)) == (2, 1)  # marked dead: not asked again, filtered at once

        now[0] += 21  # the mark expires; a resolver that is back is used again
        host.mode = "answer"
        assert (await doh(agent, make_query())).status_code == 200
        assert (len(dns.udp), len(host.udp)) == (2, 2)
    finally:
        host.stop()


async def test_the_unfiltered_upstream_may_be_a_host_name(app, admin, monkeypatch, dns):  # noqa: F811
    host = await FakeDns().start()
    real = socket.getaddrinfo
    broken = [False]

    def getaddrinfo(name, port, *a, **kw):  # the system resolver: resolver.test is the fake host's resolver
        if name == "resolver.test":
            if broken[0]:
                raise socket.gaierror(socket.EAI_NONAME, "unknown")
            return [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("127.0.0.1", port))]
        return real(name, port, *a, **kw)

    try:
        agent, device_id = await staff_school(app, admin, monkeypatch)
        cfg = await configure(admin, lan_address="10.1.2.3", upstream=f"127.0.0.1:{dns.port}", unfiltered_upstream=f"Resolver.Test:{host.port}")
        assert cfg["unfiltered_upstream"] == f"resolver.test:{host.port}"
        await settle(app)
        monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
        await login(agent, "teacher")
        await settle(app)
        assert (await doh(agent, make_query())).status_code == 200
        assert (len(dns.udp), len(host.udp)) == (0, 1)  # forwarded to what the name resolves to
        assert (await status_of(admin))[device_id]["unfiltered"] is True

        broken[0] = True  # the name no longer resolves: filtered, once, then not tried again for a while
        proxy = app.state.registry.get("agentdns").proxy
        proxy._addresses.clear()
        assert (await doh(agent, make_query())).status_code == 200
        assert (len(dns.udp), len(host.udp)) == (1, 1)
        assert any(t > proxy.clock() for t in proxy._dead.values())
    finally:
        host.stop()


@pytest.mark.usefixtures("no_sinkhole_sync")
async def test_switching_dns_off_clears_what_the_module_remembers_for_the_school(app, admin, monkeypatch):
    agent, device_id = await staff_school(app, admin, monkeypatch)
    module = app.state.registry.get("agentdns")
    module._unfiltered.clear()  # the module outlives the tests: what earlier ones left is another school's
    module.reports.clear()
    await login(agent, "teacher")
    assert (await agent.post("/api/v1/agentdns/agent/state", {"state": "active", "route": "doh"})).status_code == 204
    async with db.sessionmaker()() as s:
        await module.browser_lists.get(s, await _org_id())
    assert [str(d) for d in module._unfiltered] == [device_id] and module.reports and module.browser_lists._cached

    await switch(admin, "dns", False)
    await settle(app)
    assert not module._unfiltered and not module.reports and not module.browser_lists._cached
    async with db.sessionmaker()() as s:  # the unfiltered period ends in the audit log, as a logoff would
        actions = (await s.execute(select(AuditLog.action).where(
            AuditLog.target_id == device_id, AuditLog.action.like("agentdns.unfiltered.%")).order_by(AuditLog.id))).scalars().all()
    assert actions == ["agentdns.unfiltered.start", "agentdns.unfiltered.stop"]


async def _org_id():
    async with db.sessionmaker()() as s:
        return await s.scalar(select(Organization.id).limit(1))


async def test_audit_entry_when_a_pc_switches_to_or_from_unfiltered(app, admin, monkeypatch):
    building, (room,) = await make_building("Main", ["A1"])
    agent, device_id = await staff_school(app, admin, monkeypatch, room_id=room)

    async def entries() -> list[AuditLog]:
        async with db.sessionmaker()() as s:
            return list((await s.execute(select(AuditLog).where(
                AuditLog.target_id == device_id, AuditLog.action.like("agentdns.unfiltered.%")).order_by(AuditLog.id))).scalars())

    await login(agent, "student")
    assert await entries() == []
    await login(agent, "teacher")
    await login(agent, "teacher")  # no change: no second entry
    (start,) = await entries()
    assert start.building_ids is not None
    assert start.action == "agentdns.unfiltered.start" and [str(b) for b in start.building_ids] == [building]
    assert start.details["user"] == "staff.teacher"
    await login(agent, "student")
    assert [e.action for e in await entries()] == ["agentdns.unfiltered.start", "agentdns.unfiltered.stop"]


# --------------------------------------------------------------------------- independent of Monitoring

FEATURES = "/api/v1/modules/features"


async def switch(admin, feature: str, enabled: bool) -> None:
    r = await admin.put(f"{FEATURES}/{feature}", json={"enabled": enabled})
    assert r.status_code == 200, r.text


async def test_dns_staff_exemption_works_with_monitoring_off(app, admin, monkeypatch):
    agent, device_id = await staff_school(app, admin, monkeypatch)
    await set_exemption(admin, True)  # a classroom setting left on makes no difference either
    await switch(admin, "monitoring", False)
    assert (await login(agent, "teacher"))["unfiltered"] is True
    assert await staff_flag(agent) is True
    assert (await status_of(admin))[device_id]["unfiltered"] is True
    assert "unfiltered" not in await login(agent, "student") and await staff_flag(agent) is False


async def test_dns_staff_exemption_works_with_the_classroom_setting_off(app, admin, monkeypatch):
    agent, device_id = await staff_school(app, admin, monkeypatch)
    await set_exemption(admin, False)
    assert (await login(agent, "teacher"))["unfiltered"] is True and await staff_flag(agent) is True
    # the classroom side still ignores the flag: nothing of the staff exemption in its config
    assert (await agent.heartbeat(user="staff.teacher", user_sid=SID)).json()["config"]["classroom"] == {"active": False}


async def test_the_flag_is_computed_only_when_a_consumer_wants_it(app, admin, monkeypatch):
    agent, _ = await staff_school(app, admin, monkeypatch, upstream="")  # DNS doesn't want it; classroom's setting is off
    await login(agent, "teacher")
    assert await staff_flag(agent) is False
    await set_exemption(admin, True)  # Monitoring wants it
    await login(agent, "teacher")
    assert await staff_flag(agent) is True
    await switch(admin, "monitoring", False)  # ... but Monitoring is off for the school
    await login(agent, "teacher")
    assert await staff_flag(agent) is False
    await configure(admin, lan_address="10.1.2.3", unfiltered_upstream="127.0.0.1:5353")  # DNS wants it
    await login(agent, "teacher")
    assert await staff_flag(agent) is True
    await switch(admin, "dns", False)  # DNS off for the school, Monitoring off too: nobody wants it
    await agent.heartbeat(user="staff.teacher", user_sid=SID)
    assert await staff_flag(agent) is False


# --------------------------------------------------------------------------- the permission rename


async def test_the_permission_is_the_directorys(app):
    reg = app.state.registry
    assert "directory.staff_session" in reg.permissions and "classroom.staff_session" not in reg.permissions
    assert "directory.staff_session" in reg.role_permissions("teacher")
    assert "directory.staff_session" not in reg.role_permissions("student")


async def test_migration_0027_renames_the_permission_in_tokens(app, admin):
    import importlib

    from smp.core.models import ApiToken, Organization

    mig = importlib.import_module("smp.migrations.versions.20261205_0027_staff_permission")
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalars().first()
        for name, token_perms in (("old", ["core.rooms.read", "classroom.staff_session"]), ("new", ["directory.staff_session"]),
                            ("both", ["classroom.staff_session", "directory.staff_session"]), ("none", ["core.rooms.read"]),
                            ("empty", [])):
            s.add(ApiToken(org_id=org_id, name=name, prefix=name.ljust(12, "x"), token_hash=name, permissions=token_perms))
        await s.commit()

        async def perms() -> dict[str, list[str]]:
            s.expire_all()
            return {t.name: t.permissions for t in (await s.execute(select(ApiToken))).scalars()}

        await s.run_sync(lambda ss: mig.rename_permission(ss.connection(), mig.OLD, mig.NEW))
        assert await perms() == {"old": ["core.rooms.read", "directory.staff_session"], "new": ["directory.staff_session"],
                                 "both": ["directory.staff_session"], "none": ["core.rooms.read"], "empty": []}
        await s.run_sync(lambda ss: mig.rename_permission(ss.connection(), mig.NEW, mig.OLD))
        assert (await perms())["old"] == ["core.rooms.read", "classroom.staff_session"]


async def test_migration_0028_turns_the_switch_on_where_a_policy_had_the_flag(app, admin):
    """On only where the flag counted for every PC (a flagged policy for the whole school, no unflagged one in use);
    a flag on some places only leaves it off, with an audit notice."""
    import importlib

    from smp.core.models import ModuleSetting, Policy, PolicyAssignment, TargetType

    mig = importlib.import_module("smp.migrations.versions.20261206_0028_dns_staff_switch")
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalars().first()
        flagged = Policy(org_id=org_id, kind="agentdns", name="old", data={"enabled": True, "staff_unfiltered": True})
        plain = Policy(org_id=org_id, kind="agentdns", name="plain", data={"enabled": True})
        s.add_all([flagged, plain])
        await s.commit()
        flagged_id, plain_id = flagged.id, plain.id  # the rows expire below

        async def migrate() -> dict | None:
            await s.run_sync(lambda ss: mig.switch_on_where_a_policy_had_it(ss.connection()))
            await s.commit()
            s.expire_all()
            row = await s.get(ModuleSetting, (org_id, "dns"))
            return row.data if row is not None else None

        async def notices() -> int:
            return len((await s.execute(select(AuditLog).where(AuditLog.action == "core.upgrade.notice"))).scalars().all())

        assert await migrate() is None  # the flagged policy is assigned nowhere: off, and said so
        assert await notices() == 1
        s.add(PolicyAssignment(org_id=org_id, policy_id=flagged_id, target_type=TargetType.ORG))
        s.add(PolicyAssignment(org_id=org_id, policy_id=plain_id, target_type=TargetType.ROOM, target_id=uuid.uuid4()))
        await s.commit()
        assert await migrate() is None  # the room's unflagged policy won there: still off
        assert await notices() == 2
        await s.execute(delete(PolicyAssignment).where(PolicyAssignment.policy_id == plain_id))
        await s.commit()
        assert await migrate() == {"staff_unfiltered": True}  # the whole school had it: on, a row of its own
        setting = await s.get(ModuleSetting, (org_id, "dns"))
        assert setting is not None
        setting.data = {"block_page_language": "en"}
        await s.commit()
        assert await migrate() == {"block_page_language": "en", "staff_unfiltered": True}  # the other settings stay


async def test_old_unfiltered_periods_are_deleted_after_the_audit_retention(app, admin):
    from datetime import UTC, datetime, timedelta

    from smp.core.models import ModuleSetting
    from smp.modules.agentdns import purge_unfiltered_history

    org_id = await _org_id()
    now = datetime.now(UTC)

    async def add(action: str, days: int) -> None:
        async with db.sessionmaker()() as s:
            s.add(AuditLog(org_id=org_id, actor_type="system", actor_name="agentdns", action=action,
                           target_type="device", target_id=f"purge-{action}-{days}", at=now - timedelta(days=days)))
            await s.commit()

    async def left() -> list[str]:
        async with db.sessionmaker()() as s:
            return sorted(str(t) for t in (await s.execute(select(AuditLog.target_id).where(
                AuditLog.target_id.like("purge-%")))).scalars())

    await add("agentdns.unfiltered.start", 400)
    await add("agentdns.unfiltered.stop", 40)
    await add("core.user.created", 400)  # other entries are not this module's to delete
    await purge_unfiltered_history()
    assert await left() == ["purge-agentdns.unfiltered.stop-40", "purge-core.user.created-400"]

    async with db.sessionmaker()() as s:  # a shorter retention set for the school
        row = await s.scalar(select(ModuleSetting).where(ModuleSetting.org_id == org_id, ModuleSetting.module == "core"))
        if row is None:
            s.add(ModuleSetting(org_id=org_id, module="core", data={"audit_retention_days": 30}))
        else:
            row.data = {**(row.data or {}), "audit_retention_days": 30}
        await s.commit()
    assert await purge_unfiltered_history() == 1
    assert await left() == ["purge-core.user.created-400"]
