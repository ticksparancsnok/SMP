# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Staff exempt from DNS filtering: the policy flag, the setting `unfiltered_upstream`, the permission
agentdns.unfiltered, the PC's config, the proxy's choice of upstream and the audit entry."""

from sqlalchemy import select

from smp.core import db
from smp.core.models import AuditLog
from tests.conftest import make_building
from tests.test_agentdns import FakeDns, configure, dns, doh, fresh_proxy, make_query, pc, settle, status_of  # noqa: F401
from tests.test_staff_session import DOM, FakeDirectory, make_user

SID = f"{DOM}-2001"
STUDENT_SID = f"{DOM}-2002"


async def staff_school(app, admin, monkeypatch, *, policy: bool = True, upstream: str = "127.0.0.1:5353", room_id=None):
    """A school with the resolver on (policy staff_unfiltered as asked), a teacher and a student whose domain SIDs
    the directory knows, and one PC. Returns (agent, device_id)."""
    await configure(admin, lan_address="10.1.2.3", unfiltered_upstream=upstream)
    pol = await admin.post("/api/v1/policies", json={
        "kind": "agentdns", "name": "staff-dns", "data": {"enabled": True, "staff_unfiltered": policy}})
    assert pol.status_code == 201, pol.text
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
    assert teacher["block_ip"] == student["block_ip"]  # the rest (rules, browser lists) stays
    assert (await status_of(admin))[device_id]["unfiltered"] is True


async def test_the_policy_flag_is_off_by_default(app, admin, monkeypatch):
    agent, device_id = await staff_school(app, admin, monkeypatch, policy=False)
    assert "unfiltered" not in await login(agent, "teacher")
    assert (await status_of(admin))[device_id]["unfiltered"] is False


async def test_no_unfiltered_upstream_means_everybody_is_filtered(app, admin, monkeypatch):
    agent, device_id = await staff_school(app, admin, monkeypatch, upstream="")
    assert "unfiltered" not in await login(agent, "teacher")
    assert (await status_of(admin))[device_id]["unfiltered"] is False


async def test_a_staff_user_without_the_permission_is_filtered(app, admin, monkeypatch):
    registry = app.state.registry
    monkeypatch.setitem(registry._role_perms, "teacher", registry._role_perms["teacher"] - {"agentdns.unfiltered"})
    assert "classroom.staff_session" in registry.role_permissions("teacher")  # still staff, just not unfiltered
    agent, _ = await staff_school(app, admin, monkeypatch)
    cfg = await login(agent, "teacher")
    assert "unfiltered" not in cfg and "lan" in cfg


async def test_setting_validation(admin):
    ok = await configure(admin, unfiltered_upstream=" 10.0.0.53 ")
    assert ok["unfiltered_upstream"] == "10.0.0.53:53"
    assert (await configure(admin, unfiltered_upstream="10.0.0.53:5353"))["unfiltered_upstream"] == "10.0.0.53:5353"
    for bad in ("resolver.local", "resolver.local:53", "10.0.0.53:0", "10.0.0.53:99999", "224.0.0.1", "1.2.3"):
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
    assert start.action == "agentdns.unfiltered.start" and [str(b) for b in start.building_ids] == [building]
    assert start.details["user"] == "staff.teacher"
    await login(agent, "student")
    assert [e.action for e in await entries()] == ["agentdns.unfiltered.start", "agentdns.unfiltered.stop"]
