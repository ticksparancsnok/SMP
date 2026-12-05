# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""A module can name a permission (`settings_permission`) that lets a unit manager read and change THAT
module's settings of their own unit (dns, agentdns), and nothing else of /settings."""

import httpx
import pytest

from smp.core import db
from smp.core.models import Organization, Role, RoleAssignment, User
from smp.core.security import hash_password
from smp.modules.dns import api as dns_api
from tests.conftest import login_as, login_scoped, make_building

_n = iter(range(1, 10_000))


def url(module: str) -> str:
    return f"/api/v1/modules/{module}/settings"


@pytest.fixture(autouse=True)
async def _no_sinkhole(app, monkeypatch):
    async def push(payload, target=None):
        pass

    monkeypatch.setattr(dns_api, "push_to_sinkhole", push)
    yield
    await app.state.bus.drain()


async def test_a_unit_manager_reads_and_writes_dns_and_agentdns_settings(app, admin):
    async with login_as(app, admin, f"sc.um{next(_n)}", [{"role": "unit_manager"}]) as um:
        for module, body in (("dns", {"block_page_language": "en"}), ("agentdns", {"dns_primary": "10.0.0.5"})):
            before = (await um.get(url(module))).json()
            assert (await um.get(url(module))).status_code == 200
            r = await um.put(url(module), json=body)
            assert r.status_code == 200, r.text
            assert (await um.get(url(module))).json() == r.json() != before
        assert (await um.get(url("agentdns"))).json()["dns_primary"] == "10.0.0.5:53"
        # The same data the admin sees.
        assert (await admin.get(url("agentdns"))).json()["dns_primary"] == "10.0.0.5:53"
        # The change is audited and attributed to the unit manager.
        entries = (await admin.get("/api/v1/audit", params={"action": "core.settings.update"})).json()
        assert {e["target_id"] for e in entries} >= {"dns", "agentdns"}
        # The page itself is open to them: manifest names the permissions, /auth/me lists the route permission.
        me = (await um.get("/api/v1/auth/me")).json()
        assert {"core.settings.view", "dns.settings.manage", "agentdns.settings.manage"} <= set(me["permissions"])
        mods = {m["name"]: m for m in (await um.get("/api/v1/modules")).json()}
        assert mods["dns"]["settings_permission"] == "dns.settings.manage"
        assert mods["agentdns"]["settings_permission"] == "agentdns.settings.manage"
        assert mods["classroom"]["settings_permission"] is None
        settings_route = next(r for r in mods["core"]["ui_routes"] if r["path"] == "/settings")
        assert settings_route["permission"] == "core.settings.view"
    await admin.put(url("dns"), json={})
    await admin.put(url("agentdns"), json={})


async def test_a_unit_manager_cannot_reach_other_modules_settings(app, admin):
    async with login_as(app, admin, f"sc.um{next(_n)}", [{"role": "unit_manager"}]) as um:
        mods = (await admin.get("/api/v1/modules")).json()
        others = [m["name"] for m in mods if m["settings_schema"] and not m["settings_permission"]]
        assert {"core", "directory", "classroom"} <= set(others)
        for name in others:
            assert (await um.get(url(name))).status_code == 403, name
            assert (await um.put(url(name), json={})).status_code == 403, name
        # An unknown module is still a 404 for who may see settings, a 403 for who may not (as before).
        assert (await admin.get(url("nosuch"))).status_code == 404
        assert (await um.get(url("nosuch"))).status_code == 403


async def test_managers_and_teachers_get_403_and_admin_is_unchanged(app, admin):
    b1, _ = await make_building(f"Sc {next(_n)}", ["R1"])
    async with login_scoped(app, f"sc.mgr{next(_n)}", [{"role": "manager", "building_id": b1}]) as mgr:
        for module in ("dns", "agentdns"):
            assert (await mgr.get(url(module))).status_code == 403
            assert (await mgr.put(url(module), json={})).status_code == 403
    async with login_as(app, admin, f"sc.teacher{next(_n)}", [{"role": "teacher"}]) as c:
        for module in ("dns", "agentdns"):
            assert (await c.get(url(module))).status_code == 403
            assert (await c.put(url(module), json={})).status_code == 403
        assert "core.settings.view" not in (await c.get("/api/v1/auth/me")).json()["permissions"]
    for module in ("dns", "agentdns", "directory", "classroom"):
        assert (await admin.get(url(module))).status_code == 200
        assert (await admin.put(url(module), json=(await admin.get(url(module))).json())).status_code == 200


async def test_a_unit_manager_only_changes_their_own_unit(app, org, tmp_path):
    host_a, host_b = "a.smp.tools", "b.smp.tools"
    async with db.sessionmaker()() as s:
        await s.merge(Organization(id=org.id, slug=org.slug, name=org.name, hostname=host_a))
        b = Organization(slug="b", name="School B", hostname=host_b)
        s.add(b)
        await s.flush()
        for o in (org.id, b.id):
            s.add(User(org_id=o, username="umgr", password_hash=hash_password("pw-umgr-123456"),
                       roles=[RoleAssignment(org_id=o, role=Role.UNIT_MANAGER)]))
        await s.commit()
        b_id = b.id

    def at(host: str) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.1.1.1", 40000)), base_url=f"http://{host}")

    async with at(host_a) as a, at(host_b) as bc:
        for c in (a, bc):
            r = await c.post("/api/v1/auth/login", json={"username": "umgr", "password": "pw-umgr-123456"})
            assert r.status_code == 200, r.text
        assert (await a.put(url("agentdns"), json={"dns_primary": "10.0.0.5"})).status_code == 200
        assert (await bc.get(url("agentdns"))).json()["dns_primary"] == ""  # B's own, untouched
        assert (await bc.put(url("dns"), json={"block_page_language": "en"})).status_code == 200
        assert (await a.get(url("dns"))).json()["block_page_language"] == "hu"
        assert (await a.get(url("agentdns"))).json()["dns_primary"] == "10.0.0.5:53"
    async with db.sessionmaker()() as s:
        from smp.core.models import ModuleSetting

        assert (await s.get(ModuleSetting, (b_id, "agentdns"))) is None
