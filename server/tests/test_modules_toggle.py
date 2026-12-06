# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Per-unit module switches (Modules page): a switched-off module looks absent for that unit."""

import httpx
import pytest
from sqlalchemy import Table, select

from smp.core import db
from smp.core.models import ApiToken, AuditLog, Organization, Role, RoleAssignment, User
from smp.core.orgs import module_on
from smp.core.security import hash_password, new_token
from tests.conftest import login_scoped, make_building
from tests.test_agent import FakeAgent, approve

FEATURES = "/api/v1/modules/features"


@pytest.fixture(autouse=True)
def _dc_and_sinkhole(monkeypatch):
    """A unit with a domain controller and a DNS sinkhole that answers: every feature can be switched both ways
    (the Domain switch needs a domain, switching DNS on needs the sinkhole)."""
    from smp.modules.directory import ldapconn
    from smp.modules.directory.ldapconn import Readiness
    from smp.modules.dns import api as dns_api
    from tests.test_domainjoin import INFO

    async def answers(target):
        return True

    monkeypatch.setattr(ldapconn, "readiness", lambda unit=None: Readiness("ok", INFO))
    monkeypatch.setattr(dns_api, "sinkhole_answers", answers)


async def toggle(c: httpx.AsyncClient, feature: str, enabled: bool, **extra) -> httpx.Response:
    return await c.put(f"{FEATURES}/{feature}", json={"enabled": enabled, **extra})


async def disabled(org_id) -> list[str]:
    async with db.sessionmaker()() as s:
        org = await s.get(Organization, org_id)
        assert org is not None
        return list(org.disabled_modules)


async def test_off_dns_is_absent_everywhere_and_on_restores_it(app, org, admin):
    me = (await admin.get("/api/v1/auth/me")).json()
    assert "dns.blocklist.write" in me["permissions"]
    assert (await admin.get("/api/v1/dns/blocklist")).status_code != 404

    r = await toggle(admin, "dns", False)
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] is False and set(r.json()["modules"]) == {"dns", "agentdns"}
    assert await disabled(org.id) == ["agentdns", "dns"]

    # routes
    r = await admin.get("/api/v1/dns/blocklist")
    assert r.status_code == 404 and r.json()["code"] == "module.disabled"
    # the module manifests, the settings endpoints and the permissions (the admin's "*" too)
    assert {m["name"] for m in (await admin.get("/api/v1/modules")).json()} & {"dns", "agentdns"} == set()
    r = await admin.get("/api/v1/modules/dns/settings")
    assert r.status_code == 404 and r.json()["code"] == "module.disabled"
    perms = (await admin.get("/api/v1/auth/me")).json()["permissions"]
    assert not [p for p in perms if p.startswith(("dns.", "agentdns."))]
    assert "classroom.screens.view" in perms  # other features are untouched

    # back on: everything returns
    assert (await toggle(admin, "dns", True)).status_code == 200
    assert await disabled(org.id) == []
    assert (await admin.get("/api/v1/dns/blocklist")).status_code != 404
    assert "dns.blocklist.write" in (await admin.get("/api/v1/auth/me")).json()["permissions"]


async def test_off_module_leaves_dashboard_policies_and_agent_config(app, org, admin):
    room = (await admin.post("/api/v1/rooms", json={"name": "Lab"})).json()
    pc = FakeAgent(app)
    await pc.join()
    await approve(admin, pc, room_mode="fixed", room_id=room["id"])
    assert "classroom" in (await pc.heartbeat()).json()["config"]
    pol = await admin.post("/api/v1/policies", json={"kind": "classroom", "name": "mon", "data": {}})
    assert pol.status_code == 201, pol.text

    assert (await toggle(admin, "monitoring", False)).status_code == 200

    config = (await pc.heartbeat()).json()["config"]
    assert "classroom" not in config and "agent" in config
    assert not any(w["id"].startswith("classroom.") for w in (await admin.get("/api/v1/dashboard")).json())
    r = await admin.post("/api/v1/policies", json={"kind": "classroom", "name": "mon2", "data": {}})
    assert r.status_code == 422
    assert (await admin.patch(f"/api/v1/policies/{pol.json()['id']}", json={"name": "renamed"})).status_code == 422
    assert pol.json()["id"] not in [p["id"] for p in (await admin.get("/api/v1/policies")).json()]
    assert (await admin.get("/api/v1/classroom/rooms")).status_code == 404

    # the row was kept, and comes back
    assert (await toggle(admin, "monitoring", True)).status_code == 200
    assert pol.json()["id"] in [p["id"] for p in (await admin.get("/api/v1/policies")).json()]
    assert "classroom" in (await pc.heartbeat()).json()["config"]


async def test_off_public_routes_and_tokens_lose_the_module(app, org, admin, anon):
    r = await admin.post("/api/v1/shortlinks/links", json={"target_url": "https://moodle.example/1", "code": "abc12"})
    assert r.status_code == 201, r.text
    assert (await anon.get("/s/abc12")).status_code in (302, 307)

    plain, digest = new_token("smpt")
    async with db.sessionmaker()() as s:
        s.add(ApiToken(org_id=org.id, name="t", prefix=plain[:12], token_hash=digest,
                       permissions=["shortlinks.links.manage_all", "core.rooms.read"]))
        await s.commit()
    bearer = {"authorization": f"Bearer {plain}"}
    assert "shortlinks.links.manage_all" in (await anon.get("/api/v1/auth/me", headers=bearer)).json()["permissions"]

    assert (await toggle(admin, "shortlinks", False)).status_code == 200
    r = await anon.get("/s/abc12")
    assert r.status_code == 404 and r.json()["code"] == "module.disabled"
    perms = (await anon.get("/api/v1/auth/me", headers=bearer)).json()["permissions"]
    assert perms == ["core.rooms.read"]

    assert (await toggle(admin, "shortlinks", True)).status_code == 200
    assert (await anon.get("/s/abc12")).status_code in (302, 307)  # the data was kept


async def test_always_open_path_stays_reachable(app, org, admin, anon):
    assert (await toggle(admin, "domain", False)).status_code == 200
    r = await anon.post("/api/v1/domainjoin/devices/00000000-0000-0000-0000-000000000000/retry")
    assert r.status_code == 404 and r.json()["code"] == "module.disabled"
    # the leave progress stays visible to the Devices page (read-only, still needs a login)
    assert (await anon.get("/api/v1/domainjoin/status")).status_code == 401
    assert (await admin.get("/api/v1/domainjoin/status")).status_code == 200
    # the leave report is answered by the module itself (an unsigned call is refused there, not as "absent")
    r = await anon.post("/api/v1/domainjoin/agent/report", json={})
    assert r.json().get("code") != "module.disabled"


async def test_unit_manager_toggles_only_their_unit_and_manager_cannot(app, org, admin):
    building, _ = await make_building("Main")
    async with login_scoped(app, "mgr", [{"role": "manager", "building_id": building}]) as mgr:  # before a second unit makes "test" unknown
        assert (await mgr.get(FEATURES)).status_code == 403
        assert (await toggle(mgr, "dns", False)).status_code == 403

    async with db.sessionmaker()() as s:
        b = Organization(slug="b", name="School B", hostname="b.smp.tools")
        s.add(b)
        await s.flush()
        for o in (org.id, b.id):
            s.add(User(org_id=o, username="umgr", password_hash=hash_password("pw-umgr-123456"),
                       roles=[RoleAssignment(org_id=o, role=Role.UNIT_MANAGER)]))
        table = Organization.__table__
        assert isinstance(table, Table)
        await s.execute(table.update().where(Organization.id == org.id).values(hostname="a.smp.tools"))
        await s.commit()
        b_id = b.id

    def at(host: str) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.1.1.1", 40000)), base_url=f"http://{host}")

    async with at("a.smp.tools") as a, at("b.smp.tools") as bc:
        for c in (a, bc):
            r = await c.post("/api/v1/auth/login", json={"username": "umgr", "password": "pw-umgr-123456"})
            assert r.status_code == 200, r.text
        assert (await toggle(a, "software", False)).status_code == 200
        assert [f["enabled"] for f in (await bc.get(FEATURES)).json() if f["feature"] == "software"] == [True]
        assert [f["enabled"] for f in (await a.get(FEATURES)).json() if f["feature"] == "software"] == [False]
        assert (await bc.get("/api/v1/software/packages")).status_code != 404
        assert (await a.get("/api/v1/software/packages")).status_code == 404
    assert await disabled(org.id) == ["software"] and await disabled(b_id) == []
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(AuditLog).where(AuditLog.action == "core.modules.toggle"))).scalar_one()
        assert row.org_id == org.id and row.details == {"feature": "software", "enabled": False}


async def test_requires_dry_run_unknown_and_listing(app, org, admin):
    r = await admin.get(FEATURES)
    assert r.status_code == 200
    by = {f["feature"]: f for f in r.json()}
    assert set(by) == {"dns", "monitoring", "domain", "software", "shortlinks"}
    assert all(f["enabled"] and f["available"] and f["reason"] is None for f in by.values())

    assert (await toggle(admin, "nope", False)).status_code == 404

    # dry run: the checks run, nothing changes, nothing is audited
    r = await toggle(admin, "dns", False, dry_run=True)
    assert r.status_code == 200 and r.json()["details"] == {}
    assert await disabled(org.id) == []
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(AuditLog).where(AuditLog.action == "core.modules.toggle"))).first() is None

    # a required module that is switched off or absent refuses the switch-on
    async with db.sessionmaker()() as s:
        o = await s.get(Organization, org.id)
        assert o is not None
        o.disabled_modules = ["directory"]
        await s.commit()
    r = await toggle(admin, "domain", True)
    assert r.status_code == 422 and r.json()["code"] == "module.requires"
    assert [f["available"] for f in (await admin.get(FEATURES)).json() if f["feature"] == "domain"] == [False]


async def test_hooks_refuse_and_report(app, org, admin, monkeypatch):
    from smp.core.errors import AppError
    from smp.modules.software import SoftwareModule

    async def unavailable(self, db, org):
        return "no thanks"

    monkeypatch.setattr(SoftwareModule, "feature_available", unavailable)
    assert (await toggle(admin, "software", False)).status_code == 200  # only switching ON needs it
    r = await toggle(admin, "software", True)
    assert r.status_code == 409 and r.json()["detail"] == "no thanks"
    monkeypatch.undo()

    async def counts(self, db, org, enabled):
        if enabled:
            raise AppError(409, "x.refused", "refused")
        return {"pcs": 3}

    monkeypatch.setattr(SoftwareModule, "toggle_check", counts)
    r = await toggle(admin, "software", True, dry_run=True)
    assert r.status_code == 409 and r.json()["code"] == "x.refused"
    r = await toggle(admin, "software", False, dry_run=True)
    assert r.json()["details"] == {"pcs": 3}


@pytest.mark.parametrize("name,on", [("dns", True), ("nonexistent", False)])
async def test_module_on_is_a_plain_function(app, org, name, on):
    async with db.sessionmaker()() as s:
        unit = await s.get(Organization, org.id)
        assert unit is not None
        assert module_on(app.state.registry, unit, name) is on
