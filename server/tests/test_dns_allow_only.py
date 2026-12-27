# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The "allow only" DNS mode (issue #3): DnsListPolicy.mode, the allowed set, the agentdns config key `allow_only`,
the DoH relay and the teachers' quick add for a room (dns/allowed.py)."""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import asyncpg
import pytest

from smp.core import db
from smp.core.models import Device, Policy
from smp.modules.agentdns import DnsFilter, extra_filter
from smp.modules.agentdns.proxy import blocked_answer
from smp.modules.dns.allowed import CAPABILITY, MAX_BOOKMARKS, MAX_MINUTES, base_names
from smp.modules.dns.domains import is_public_suffix, normalize_domain
from smp.modules.dns.essentials import ESSENTIALS
from smp.modules.dns.models import DnsRoomAllowed
from tests.conftest import TEST_DB_URL, login_as, make_building
from tests.test_agentdns import FakeDns, configure, dns, doh, no_sinkhole_sync, pc, settle, switch  # noqa: F401, F811
from tests.test_agentdns_extra import ask, expected_block, wire
from tests.test_agentdns_staff import config, login, staff_school
from tests.test_scopes import MIG_DB, _alembic, _dsn, _sql

CAPS = ["dns", CAPABILITY]


async def allow_policy(admin, target_type: str, target_id: str | None, *allowed: str, priority: int = 0,
                       ends_at: datetime | None = None, mode: str = "allow_only", blocked: tuple[str, ...] = ()) -> tuple[str, str]:
    """A dns policy in `mode`, assigned. Returns (policy id, assignment id)."""
    pol = await admin.post("/api/v1/policies", json={"kind": "dns", "name": f"a-{uuid.uuid4().hex[:8]}", "data": {
        "mode": mode, "allowed": list(allowed), "blocked": list(blocked)}})
    assert pol.status_code == 201, pol.text
    body = {"policy_id": pol.json()["id"], "target_type": target_type, "priority": priority}
    if target_id:
        body["target_id"] = target_id
    if ends_at:
        body["ends_at"] = ends_at.isoformat()
    r = await admin.post("/api/v1/policy-assignments", json=body)
    assert r.status_code == 201, r.text
    return pol.json()["id"], r.json()["id"]


async def section(app, agent) -> dict:
    return (await config(app, agent))["agentdns"]


# --------------------------------------------------------------------------- the policy model and the constants


def test_the_essentials_are_valid_names_and_no_public_suffix():
    assert len(set(ESSENTIALS)) == len(ESSENTIALS)
    for name in ESSENTIALS:
        assert normalize_domain(name) == name and not is_public_suffix(name), name
    for needed in ("windowsupdate.com", "time.windows.com", "msftconnecttest.com", "login.microsoftonline.com", "login.live.com",
                   "msftauth.net", "ocsp.digicert.com", "o.lencr.org"):
        assert needed in ESSENTIALS


async def test_the_policy_modes_and_the_allowed_names_are_validated(admin):
    r = await admin.post("/api/v1/policies", json={"kind": "dns", "name": "ok", "data": {"mode": "allow_only", "allowed": [" Wikipedia.ORG. ", "wikipedia.org", "khanacademy.org"]}})
    assert r.status_code == 201, r.text
    assert r.json()["data"] == {"mode": "allow_only", "blocked": [], "allowed": ["wikipedia.org", "khanacademy.org"]}
    assert (await admin.post("/api/v1/policies", json={"kind": "dns", "name": "d", "data": {}})).json()["data"]["mode"] == "block"
    for data in ({"mode": "allowlist"}, {"mode": "allow_only", "allowed": ["com"]}, {"allowed": ["a b.example.com"]},
                 {"allowed": ["10.0.0.1"]}, {"allowed": [f"d{i}.example.com" for i in range(5001)]}):
        r = await admin.post("/api/v1/policies", json={"kind": "dns", "name": "bad", "data": data})
        assert r.status_code == 422, data
    big = [f"d{i}.example.com" for i in range(5000)]
    assert (await admin.post("/api/v1/policies", json={"kind": "dns", "name": "big", "data": {"mode": "allow_only", "allowed": big}})).status_code == 201


# --------------------------------------------------------------------------- the allowed set


@pytest.mark.usefixtures("no_sinkhole_sync")
async def test_the_allowed_set_is_the_union_of_policy_allowlist_essentials_and_quick_adds(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    _, (lab, other) = await make_building("A1", ["Lab", "Other"])
    in_lab, lab_device = await pc(app, admin, lab)
    in_other, other_device = await pc(app, admin, other)
    assert (await admin.post("/api/v1/dns/allowlist", json={"domain": "school.example"})).status_code == 201
    await allow_policy(admin, "org", None, "policy.example")
    async with login_as(app, admin, "teacher.u", [{"role": "teacher", "room_id": lab}]) as t:
        assert (await t.post(f"/api/v1/dns/rooms/{lab}/allowed", json={"name": "Quick.Example"})).status_code == 201
    expired = datetime.now(UTC) - timedelta(minutes=1)
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(lab_device))
        assert device is not None
        org_id = device.org_id
        s.add(DnsRoomAllowed(org_id=org_id, room_id=uuid.UUID(lab), name="old.example", expires_at=expired, created_by="x"))
        await s.commit()
        got, marks = {}, {}
        for key, device_id in (("lab", lab_device), ("other", other_device)):
            device = await s.get(Device, uuid.UUID(device_id))
            assert device is not None
            flt = await extra_filter(s, device)
            assert flt.blocked == frozenset() and flt.allowed is not None
            got[key], marks[key] = flt.allowed, flt.bookmarks
        base = set(base_names(None))
    assert got["lab"] == base | {"school.example", "policy.example", "quick.example"}  # the expired one is not in it
    assert got["other"] == base | {"school.example", "policy.example"}  # the quick add is for the lab only
    # the bookmarks: the policy's sites, then the room's quick adds; not the essentials, the school allowlist or the school
    assert marks == {"lab": ("policy.example", "quick.example"), "other": ("policy.example",)}


async def test_the_tunnel_endpoint_names_are_allowed(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    _, device_id = await pc(app, admin)
    r = await admin.put("/api/v1/modules/tunnel/settings", json={"endpoint_lan": "10.1.2.3", "endpoint_public": "vpn.school.example"})
    assert r.status_code == 200, r.text
    await allow_policy(admin, "device", device_id, "ok.example")
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        flt = await extra_filter(s, device)
    assert flt.allowed == frozenset(base_names(None)) | {"ok.example", "vpn.school.example"} and flt.bookmarks == ("ok.example",)


async def test_block_mode_and_blocked_in_allow_only_mode(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    _, device_id = await pc(app, admin)
    _, assignment = await allow_policy(admin, "device", device_id, mode="block", blocked=("x.example",))
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        flt = await extra_filter(s, device)
        assert (flt.blocked, flt.allowed) == ({"x.example"}, None)
    await admin.delete(f"/api/v1/policy-assignments/{assignment}")
    await allow_policy(admin, "device", device_id, "ok.example", blocked=("x.example",))
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        flt = await extra_filter(s, device)
        assert flt.blocked == frozenset() and flt.allowed is not None and "ok.example" in flt.allowed  # `blocked` is ignored


@pytest.mark.usefixtures("no_sinkhole_sync")
async def test_invalid_allow_only_data_fails_closed_to_the_essentials(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    agent, device_id = await pc(app, admin)
    assert (await admin.post("/api/v1/dns/allowlist", json={"domain": "school.example"})).status_code == 201
    policy, _ = await allow_policy(admin, "device", device_id, "ok.example")
    async with db.sessionmaker()() as s:
        row = await s.get(Policy, uuid.UUID(policy))
        assert row is not None
        row.data = {"mode": "allow_only", "allowed": ["not a name", "ok.example"]}
        await s.commit()
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        flt = await extra_filter(s, device)
        assert flt.allowed == frozenset(base_names(None)) and flt.blocked == frozenset() and flt.bookmarks == ()
        row.data = {"mode": "block", "blocked": ["not a name"]}  # block mode with bad data: fail open, as before
        await s.commit()
        assert await extra_filter(s, device) == DnsFilter()
    await settle(app)


# --------------------------------------------------------------------------- the config key


@pytest.mark.usefixtures("no_sinkhole_sync")
async def test_a_change_of_the_bookmarks_alone_changes_the_version(app, admin):
    await configure(admin, lan_address="10.1.2.3")
    await switch(admin, "org")
    _, (lab,) = await make_building("A9", ["Lab"])
    agent, _ = await pc(app, admin, lab)
    await agent.heartbeat(capabilities=CAPS)
    assert (await admin.post("/api/v1/dns/allowlist", json={"domain": "quick.example"})).status_code == 201  # already allowed
    await allow_policy(admin, "room", lab, "a.example")
    await settle(app)
    before = (await section(app, agent))
    async with login_as(app, admin, "teacher.bm", [{"role": "teacher", "room_id": lab}]) as t:
        assert (await t.post(f"/api/v1/dns/rooms/{lab}/allowed", json={"name": "quick.example"})).status_code == 201
    await settle(app)
    after = await section(app, agent)
    assert after["allow_only"]["names"] == before["allow_only"]["names"]
    assert (before["allow_only"]["bookmarks"], after["allow_only"]["bookmarks"]) == (["a.example"], ["a.example", "quick.example"])
    assert after["lists_version"] != before["lists_version"]


async def test_bookmarks_are_deduplicated_and_capped(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    _, device_id = await pc(app, admin)
    names = [f"s{i}.example" for i in range(MAX_BOOKMARKS + 20)]
    await allow_policy(admin, "device", device_id, *names)
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        flt = await extra_filter(s, device)
    assert flt.bookmarks == tuple(names[:MAX_BOOKMARKS]) and MAX_BOOKMARKS == 100
    assert flt.allowed is not None and set(names) <= flt.allowed  # the cap is for the bookmarks only


@pytest.mark.usefixtures("no_sinkhole_sync")
async def test_the_config_key_goes_to_capable_agents_only_and_bumps_the_version(app, admin):
    await configure(admin, lan_address="10.1.2.3")
    await switch(admin, "org")
    _, (lab,) = await make_building("A2", ["Lab"])
    new, new_id = await pc(app, admin, lab)
    old, _ = await pc(app, admin, lab)
    await admin.post("/api/v1/dns/blocklist", json={"domain": "school-blocked.example"})
    await new.heartbeat(capabilities=CAPS)
    await old.heartbeat(capabilities=["dns"])
    before = await section(app, new)
    assert "allow_only" not in before

    _, assignment = await allow_policy(admin, "room", lab, "b.example", "a.example")
    await settle(app)
    cfg, old_cfg = await section(app, new), await section(app, old)
    names = cfg["allow_only"]["names"]
    assert set(cfg["allow_only"]) == {"names", "bookmarks"} and names == sorted(names)
    assert cfg["allow_only"]["bookmarks"] == ["b.example", "a.example"]  # the policy's own order, no essentials
    assert {"a.example", "b.example", "windowsupdate.com", "login.microsoftonline.com"} <= set(names)
    assert cfg["lists_version"] != before["lists_version"] and cfg["lists_version"].startswith(before["lists_version"])
    assert cfg["browser_blocklist"] == ["school-blocked.example"]  # the block list keeps its meaning
    assert "allow_only" not in old_cfg and old_cfg["browser_blocklist"] == ["school-blocked.example"]
    assert "lan" in old_cfg  # the old agent filters as it always did

    await new.heartbeat(capabilities=["dns"])  # an agent that lost the feature gets no key either
    assert "allow_only" not in await section(app, new)
    await new.heartbeat(capabilities=CAPS)
    assert (await admin.delete(f"/api/v1/policy-assignments/{assignment}")).status_code == 204
    await settle(app)
    assert await section(app, new) == before


async def test_a_staff_session_gets_no_allow_only_key(app, admin, monkeypatch):
    _, (lab,) = await make_building("A3", ["Lab"])
    agent, _ = await staff_school(app, admin, monkeypatch, room_id=lab)
    await agent.heartbeat(capabilities=CAPS)
    await allow_policy(admin, "room", lab, "a.example")
    await settle(app)
    assert "allow_only" in await login(agent, "student")
    teacher = await login(agent, "teacher")
    assert teacher["unfiltered"] is True and "allow_only" not in teacher


# --------------------------------------------------------------------------- the DoH relay


def test_blocked_answer_in_allow_only_mode():
    allowed = frozenset({"example.com"})
    for name in ("example.org", "notexample.com", "com", "a.b.org"):
        q = wire(name)
        assert blocked_answer(q, allowed, allow_only=True) == expected_block(q, "0.0.0.0"), name
    for name in ("example.com", "www.Example.com"):
        assert blocked_answer(wire(name), allowed, allow_only=True) is None
    mx = blocked_answer(wire("example.org", "MX"), allowed, allow_only=True)  # other types: an empty NOERROR, as with the block list
    assert mx is not None and mx[3] & 0x0F == 0 and mx[6:8] == b"\x00\x00"
    assert blocked_answer(wire("example.com", "MX"), allowed, allow_only=True) is None
    assert blocked_answer(wire("example.org", "AAAA"), allowed, allow_only=True) == expected_block(wire("example.org", "AAAA"), "::")


async def test_the_relay_enforces_allow_only_even_for_an_agent_without_the_feature(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    _, (lab,) = await make_building("A4", ["Lab"])
    agent, _ = await pc(app, admin, lab)
    await allow_policy(admin, "room", lab, "ok.example", blocked=("blocked.example",))
    await settle(app)
    assert await ask(agent, "www.nope.example") == expected_block(wire("www.nope.example"), "0.0.0.0")
    assert await ask(agent, "blocked.example") == expected_block(wire("blocked.example"), "0.0.0.0")  # not in the set
    assert len(dns.udp) == 0
    await ask(agent, "sub.ok.example")
    await ask(agent, "ctldl.windowsupdate.com")  # an essential
    assert len(dns.udp) == 2


async def test_staff_fall_back_to_the_normal_filter_never_to_allow_only(app, admin, monkeypatch, dns):  # noqa: F811
    host = await FakeDns().start()
    try:
        _, (lab,) = await make_building("A5", ["Lab"])
        agent, _ = await staff_school(app, admin, monkeypatch, room_id=lab)
        await configure(admin, lan_address="10.1.2.3", upstream=f"127.0.0.1:{dns.port}", unfiltered_upstream=f"127.0.0.1:{host.port}")
        await allow_policy(admin, "room", lab, "ok.example")
        await settle(app)
        proxy = app.state.registry.get("agentdns").proxy
        proxy.udp_timeout, proxy.retries = 0.3, 0
        await login(agent, "student")
        await settle(app)
        assert await ask(agent, "nope.example") == expected_block(wire("nope.example"), "0.0.0.0")  # a student: allow-only
        assert (len(dns.udp), len(host.udp)) == (0, 0)
        await login(agent, "teacher")
        await settle(app)
        await ask(agent, "nope.example")
        assert (len(dns.udp), len(host.udp)) == (0, 1)  # unfiltered
        host.mode = "silent"
        await ask(agent, "nope.example")  # the host's resolver is down: the normal filter (the sinkhole), not allow-only
        assert (len(dns.udp), len(host.udp)) == (1, 2)
    finally:
        host.stop()


# --------------------------------------------------------------------------- the quick add


async def test_quick_add_expiry_follows_the_window_or_the_minutes(app, admin):
    _, (lab,) = await make_building("A6", ["Lab"])
    url = f"/api/v1/dns/rooms/{lab}/allowed"
    async with login_as(app, admin, "teacher.q", [{"role": "teacher", "room_id": lab}]) as t:
        empty = (await t.get(url)).json()
        assert empty == {"allow_only": False, "ends_at": None, "items": [], "too_old": []}

        now = datetime.now(UTC)
        r = await t.post(url, json={"name": "Free.Example"})  # no window: 45 minutes
        assert r.status_code == 201, r.text
        item = r.json()
        assert item["name"] == "free.example" and item["created_by"] == "teacher.q"
        assert abs(datetime.fromisoformat(item["expires_at"]) - (now + timedelta(minutes=45))) < timedelta(seconds=30)
        r = await t.post(url, json={"name": "free.example", "minutes": 10})  # the same name again renews it
        assert r.json()["id"] == item["id"]
        assert abs(datetime.fromisoformat(r.json()["expires_at"]) - (now + timedelta(minutes=10))) < timedelta(seconds=30)
        assert len((await t.get(url)).json()["items"]) == 1

        for bad in ({"name": "com"}, {"name": "a b.example"}, {"name": "x.example", "minutes": 0}, {"name": "x.example", "minutes": MAX_MINUTES + 1}):
            assert (await t.post(url, json=bad)).status_code == 422, bad

        ends = now + timedelta(minutes=90)
        await allow_policy(admin, "room", lab, "ok.example", priority=100, ends_at=ends)
        view = (await t.get(url)).json()
        assert view["allow_only"] is True and abs(datetime.fromisoformat(view["ends_at"]) - ends) < timedelta(seconds=1)
        r = await t.post(url, json={"name": "lesson.example", "minutes": 5})  # the window's end wins over `minutes`
        assert datetime.fromisoformat(r.json()["expires_at"]) == ends

        assert (await t.delete(f"{url}/{item['id']}")).status_code == 204
        assert [i["name"] for i in (await t.get(url)).json()["items"]] == ["lesson.example"]
        assert (await t.delete(f"{url}/{item['id']}")).status_code == 404
    actions = [(e["action"], e["details"].get("name")) for e in (await admin.get("/api/v1/audit", params={"action": "dns.room_allowed."})).json()]
    assert ("dns.room_allowed.add", "free.example") in actions and ("dns.room_allowed.remove", "free.example") in actions
    assert ("dns.room_allowed.add", "lesson.example") in actions


async def test_quick_add_is_room_scoped(app, admin):
    _, (a, b) = await make_building("A7", ["A", "B"])
    async with login_as(app, admin, "teacher.a", [{"role": "teacher", "room_id": a}]) as t:
        assert (await t.post(f"/api/v1/dns/rooms/{a}/allowed", json={"name": "ok.example"})).status_code == 201
        for call in (t.get(f"/api/v1/dns/rooms/{b}/allowed"), t.post(f"/api/v1/dns/rooms/{b}/allowed", json={"name": "x.example"})):
            r = await call
            assert r.status_code == 403 and r.json()["code"] == "permission.missing"
        item = (await admin.post(f"/api/v1/dns/rooms/{b}/allowed", json={"name": "b.example"})).json()
        assert (await t.delete(f"/api/v1/dns/rooms/{b}/allowed/{item['id']}")).status_code == 403
        assert (await t.delete(f"/api/v1/dns/rooms/{a}/allowed/{item['id']}")).status_code == 404  # B's row through A's door
    async with login_as(app, admin, "student.a", [{"role": "student"}]) as s:
        assert (await s.get(f"/api/v1/dns/rooms/{a}/allowed")).status_code == 403
    assert (await admin.get(f"/api/v1/dns/rooms/{uuid.uuid4()}/allowed")).status_code == 404


async def test_quick_add_wakes_the_room_and_opens_the_relay_at_once(app, admin, dns):  # noqa: F811
    await configure(admin, upstream=f"127.0.0.1:{dns.port}")
    await switch(admin, "org")
    _, (lab, other) = await make_building("A8", ["Lab", "Other"])
    in_lab, _ = await pc(app, admin, lab)
    in_other, _ = await pc(app, admin, other)
    await allow_policy(admin, "org", None, "ok.example")
    await settle(app)
    for agent in (in_lab, in_other):
        assert await ask(agent, "quick.example") == expected_block(wire("quick.example"), "0.0.0.0")
    await in_lab.heartbeat(capabilities=CAPS)
    version = in_lab.config_version
    async with login_as(app, admin, "teacher.w", [{"role": "teacher", "room_id": lab}]) as t:
        item = (await t.post(f"/api/v1/dns/rooms/{lab}/allowed", json={"name": "quick.example"})).json()
        await settle(app)  # the event cleared the relay's cache: no waiting for its ttl
        await ask(in_lab, "www.quick.example")
        assert len(dns.udp) == 1
        assert await ask(in_other, "quick.example") == expected_block(wire("quick.example"), "0.0.0.0")
        assert "quick.example" in (await section(app, in_lab))["allow_only"]["names"]
        assert in_lab.config_version != version
        assert (await t.delete(f"/api/v1/dns/rooms/{lab}/allowed/{item['id']}")).status_code == 204
        await settle(app)
        assert await ask(in_lab, "quick.example") == expected_block(wire("quick.example"), "0.0.0.0")


async def test_too_old_lists_the_rooms_pcs_without_the_feature(app, admin):
    _, (lab, other) = await make_building("A9", ["Lab", "Other"])
    new, new_id = await pc(app, admin, lab)
    old, old_id = await pc(app, admin, lab)
    unknown, unknown_id = await pc(app, admin, lab)  # never reported its capabilities: counts as too old
    away, _ = await pc(app, admin, other)
    await new.heartbeat(capabilities=CAPS)
    await old.heartbeat(capabilities=["dns"])
    await away.heartbeat(capabilities=["dns"])
    names = {}
    for device_id in (new_id, old_id, unknown_id):
        names[device_id] = (await admin.get(f"/api/v1/devices/{device_id}")).json()["hostname"]
    async with login_as(app, admin, "teacher.o", [{"role": "teacher", "room_id": lab}]) as t:
        assert (await t.get(f"/api/v1/dns/rooms/{lab}/allowed")).json()["too_old"] == []  # only while allow_only is on
        await allow_policy(admin, "room", lab, "ok.example", priority=100)
        assert (await t.get(f"/api/v1/dns/rooms/{lab}/allowed")).json()["too_old"] == sorted([names[old_id], names[unknown_id]])


# --------------------------------------------------------------------------- the migration

@pytest.mark.skipif(not TEST_DB_URL, reason="needs the test database")
def test_0036_creates_and_drops_the_table():
    async def recreate():
        conn = await asyncpg.connect(_dsn("postgres"))
        try:
            await conn.execute(f'DROP DATABASE IF EXISTS "{MIG_DB}" WITH (FORCE)')
            await conn.execute(f'CREATE DATABASE "{MIG_DB}"')
        finally:
            await conn.close()

    asyncio.run(recreate())
    _alembic("upgrade", "0035_audit_sw_update_backfill")

    async def exists(c) -> bool:
        return await c.fetchval("SELECT to_regclass('public.dns_room_allowed')") is not None

    assert _sql(exists) is False
    _alembic("upgrade", "head")
    assert _sql(exists) is True
    _alembic("downgrade", "0035_audit_sw_update_backfill")
    assert _sql(exists) is False
    _alembic("upgrade", "head")
