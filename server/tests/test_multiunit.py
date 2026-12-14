# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Several units (schools) on one server: the Host picks the school (smp/core/orgs.py).

(tests/test_units.py is an older file of pure unit tests; this one is the multi-unit work.)"""

import json
import time
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text, update
from sqlalchemy.exc import IntegrityError

from smp.core import db
from smp.core.config import get_settings
from smp.core.models import ApiToken, Device, Organization, Role, RoleAssignment, User
from smp.core.orgs import host_name, iter_orgs, require_org, resolve_org, unit_of
from smp.core.security import hash_password, new_token
from smp.core.throttle import LoginThrottle
from tests.conftest import ADMIN_PW
from tests.test_agent import FakeAgent
from tests.test_cli import kv, smp

B_PW = "bbbb-password-99"
A_HOST, B_HOST = "a.smp.tools", "b.smp.tools"


def at(app, host: str, ip: str = "10.1.1.1") -> httpx.AsyncClient:
    """A client whose requests carry `host` as their Host header."""
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 40000)), base_url=f"http://{host}")


async def login(c: httpx.AsyncClient, username: str, password: str, **extra) -> httpx.Response:
    return await c.post("/api/v1/auth/login", json={"username": username, "password": password, **extra})


@pytest.fixture(autouse=True)
def _fast_failures(monkeypatch):
    monkeypatch.setattr("smp.core.api.auth.LOGIN_PENALTY_SECONDS", 0.0)


@pytest.fixture
async def units(app, org):
    """Unit A (the `org` fixture's school, admin/ADMIN_PW) on a.smp.tools, and unit B on b.smp.tools
    with its own "admin" (B_PW), a user only B has ("bob") and a "reader" token's worth of rooms."""
    async with db.sessionmaker()() as s:
        await s.execute(update(Organization).where(Organization.id == org.id).values(hostname=A_HOST))
        b = Organization(slug="b", name="School B", hostname=B_HOST)
        s.add(b)
        await s.flush()
        for name in ("admin", "bob"):
            s.add(User(org_id=b.id, username=name, password_hash=hash_password(B_PW),
                       roles=[RoleAssignment(org_id=b.id, role=Role.ADMIN)]))
        await s.commit()
        return org.id, b.id


# --------------------------------------------------------------------------- resolving the unit


def test_host_names_are_compared_without_port_case_and_brackets():
    assert host_name("A.SMP.Tools:8443") == "a.smp.tools"
    assert host_name("a.smp.tools.") == "a.smp.tools"
    assert host_name("[::1]:8000") == "::1"
    assert host_name("::1") == "::1"
    assert host_name("10.0.0.5:80") == "10.0.0.5"
    assert host_name(None) == "" and host_name("") == ""


async def test_one_unit_answers_on_any_host_or_none(app, org):
    async with db.sessionmaker()() as s:
        for host in (None, "", "localhost:8000", "10.0.0.5", "whatever.example"):
            found = await resolve_org(s, host)
            assert found is not None and found.id == org.id
        await s.execute(update(Organization).values(hostname=A_HOST))
        await s.commit()
        for host in ("a.smp.tools", "LOCALHOST", None):  # still the only unit
            resolved = await resolve_org(s, host)
            assert resolved is not None and resolved.id == org.id
    # and a login on a host nobody named works, as before
    async with at(app, "10.0.0.5:8000") as c:
        assert (await login(c, "admin", ADMIN_PW)).status_code == 200
        assert (await c.get("/api/v1/auth/me")).status_code == 200


async def test_two_units_resolve_by_host_and_unknown_is_none(app, units):
    a, b = units
    async with db.sessionmaker()() as s:
        unit_a = await resolve_org(s, "a.smp.tools")
        assert unit_a is not None and unit_a.id == a
        unit_b = await resolve_org(s, "B.SMP.TOOLS:443")
        assert unit_b is not None and unit_b.id == b
        assert await resolve_org(s, "c.smp.tools") is None
        assert await resolve_org(s, None) is None  # no silent default once there are several
        assert await resolve_org(s, "localhost") is None
        assert [o.slug for o in await iter_orgs(s)] == ["default", "b"]
        err = None
        try:
            await require_org(s, "c.smp.tools", none_exist=RuntimeError("none"))
        except Exception as e:  # noqa: BLE001
            err = e
        assert getattr(err, "code", None) == "core.unknown_unit" and getattr(err, "status_code", None) == 404


async def test_no_unit_at_all_is_the_callers_answer(app, org):
    async with db.sessionmaker()() as s:
        await s.execute(text("TRUNCATE organizations CASCADE"))
        await s.commit()
        assert await resolve_org(s, "a.smp.tools") is None
        with pytest.raises(RuntimeError, match="none"):
            await require_org(s, "a.smp.tools", none_exist=RuntimeError("none"))


async def test_unknown_host_is_404_on_login_and_agent_join_but_not_healthz(app, units):
    async with at(app, "c.smp.tools") as c:
        r = await login(c, "admin", ADMIN_PW)
        assert r.status_code == 404 and r.json()["code"] == "core.unknown_unit"
        assert (await c.get("/healthz")).status_code == 200
        assert (await c.get("/api/v1/auth/me")).status_code in (401, 404)
    r = await UnitAgent(app, "c.smp.tools").join()
    assert r.status_code == 404 and r.json()["code"] == "core.unknown_unit"
    assert (await UnitAgent(app, "c.smp.tools").status_post()).status_code == 404


# --------------------------------------------------------------------------- login and sessions


async def test_login_uses_the_host_not_the_body(app, units):
    # Same username, two schools, two passwords: each logs in on its own host only.
    async with at(app, A_HOST) as ca, at(app, B_HOST) as cb:
        r = await login(ca, "admin", ADMIN_PW)
        assert r.status_code == 200 and r.json()["org_name"] == "Test School"
        r = await login(cb, "admin", B_PW)
        assert r.status_code == 200 and r.json()["org_name"] == "School B"
        assert (await login(ca, "admin", B_PW)).status_code == 401  # B's password on A's host
        assert (await login(cb, "admin", ADMIN_PW)).status_code == 401
        assert (await login(ca, "bob", B_PW)).status_code == 401  # a user only B has
        assert (await login(cb, "bob", B_PW)).status_code == 200
        # The old `org` field can't pick the school any more: naming B on A's host fails ...
        assert (await login(ca, "admin", B_PW, org="b")).status_code == 401
        assert (await login(ca, "admin", ADMIN_PW, org="b")).status_code == 401
        # ... and naming the host's own school is fine.
        assert (await login(ca, "admin", ADMIN_PW, org="default")).status_code == 200


async def test_a_session_or_token_of_one_unit_is_nothing_on_another(app, units):
    a, b = units
    async with at(app, A_HOST) as ca:
        assert (await login(ca, "admin", ADMIN_PW)).status_code == 200
        cookie = ca.cookies.get(get_settings().session_cookie_name)
        assert cookie and (await ca.get("/api/v1/auth/me")).status_code == 200
    async with at(app, B_HOST) as cb:
        cb.cookies.set(get_settings().session_cookie_name, cookie)
        r = await cb.get("/api/v1/auth/me")
        assert r.status_code == 401 and r.json()["code"] == "auth.not_authenticated"
    async with at(app, "c.smp.tools") as cc:
        cc.cookies.set(get_settings().session_cookie_name, cookie)
        assert (await cc.get("/api/v1/auth/me")).status_code == 404

    plain, digest = new_token("smpt")
    async with db.sessionmaker()() as s:
        s.add(ApiToken(org_id=a, name="t", prefix=plain[:12], token_hash=digest, permissions=["core.rooms.read"]))
        await s.commit()
    bearer = {"authorization": f"Bearer {plain}"}
    async with at(app, A_HOST) as ca, at(app, B_HOST) as cb:
        assert (await ca.get("/api/v1/rooms", headers=bearer)).status_code == 200
        assert (await cb.get("/api/v1/rooms", headers=bearer)).status_code == 401


# --------------------------------------------------------------------------- throttle


def test_throttle_counts_per_unit():
    now = [1000.0]
    t = LoginThrottle(max_failures=3, lockout_seconds=60, ip_per_minute=100, clock=lambda: now[0])
    a, b = uuid.uuid4(), uuid.uuid4()
    for _ in range(3):
        t.record_failure("Anna", org=a)
    assert t.locked("anna", a) and not t.allowed("1.1.1.1", "anna", a)
    assert not t.locked("anna", b) and t.allowed("1.1.1.1", "anna", b)
    t.record_failure("anna", org=b)
    t.record_success("anna", org=b)
    assert not t.locked("anna", b)
    assert t.locked("anna", a)  # B's success doesn't clear A's lockout


async def test_locking_an_account_of_one_unit_leaves_the_same_name_in_the_other(app, units):
    async with at(app, A_HOST) as ca, at(app, B_HOST) as cb:
        for _ in range(5):
            assert (await login(ca, "admin", "wrong")).status_code == 401
        assert (await login(ca, "admin", ADMIN_PW)).status_code == 429  # A's admin is locked
        assert (await login(cb, "admin", B_PW)).status_code == 200  # B's is not


# --------------------------------------------------------------------------- agents


class UnitAgent(FakeAgent):
    """A FakeAgent that reaches the server under a given host name."""

    def __init__(self, app, host: str, **kw):
        super().__init__(app, **kw)
        self.host = host

    async def post(self, path: str, body: dict, **kw) -> httpx.Response:
        raw = json.dumps(body).encode()
        headers = self.headers(path, raw, **kw)
        transport = httpx.ASGITransport(app=self.app, client=(self.ip, 50000))
        async with httpx.AsyncClient(transport=transport, base_url=f"http://{self.host}") as c:
            return await c.post(path, content=raw, headers=headers)

    async def status_post(self) -> httpx.Response:
        return await self.post("/api/v1/agent/join/status", {})


async def approve_on(admin_client: httpx.AsyncClient, agent: FakeAgent, expect: int = 200) -> httpx.Response:
    reqs = (await admin_client.get("/api/v1/agent/join-requests")).json()
    (req,) = [r for r in reqs if r["fingerprint"] == agent.fingerprint]
    r = await admin_client.post(f"/api/v1/agent/join-requests/{req['id']}/approve", json={"room_mode": "fixed"})
    assert r.status_code == expect, r.text
    return r


async def test_a_device_only_talks_on_its_own_units_host(app, units):
    async with at(app, A_HOST) as ca, at(app, B_HOST) as cb:
        assert (await login(ca, "admin", ADMIN_PW)).status_code == 200
        assert (await login(cb, "admin", B_PW)).status_code == 200
        pc = UnitAgent(app, A_HOST)
        assert (await pc.join()).json()["status"] == "pending"
        await approve_on(ca, pc)
        assert (await pc.heartbeat()).status_code == 200  # its own unit

        pc.host = B_HOST  # the same signed request on B's host: refused like an unknown device
        r = await pc.heartbeat()
        assert r.status_code == 401 and r.json()["code"] == "agent.unauthorized"
        r = await pc.post("/api/v1/tunnel/agent/register", {})  # the other modules' signed endpoints (authenticate_agent)
        assert r.status_code == 401 and r.json()["code"] == "agent.unauthorized"

        # B's join answers "rejected" for a key enrolled in A, and its status poll knows nothing of it
        assert (await pc.join()).json()["status"] == "rejected"
        assert await pc.status() == "unknown"
        assert (await cb.get("/api/v1/agent/join-requests")).json() == []

        pc.host = A_HOST
        assert await pc.status() == "approved" and (await pc.join()).json()["status"] == "approved"


async def test_a_key_pending_in_two_units_is_approved_in_only_one(app, units):
    async with at(app, A_HOST) as ca, at(app, B_HOST) as cb:
        assert (await login(ca, "admin", ADMIN_PW)).status_code == 200
        assert (await login(cb, "admin", B_PW)).status_code == 200
        pc = UnitAgent(app, A_HOST)
        assert (await pc.join()).json()["status"] == "pending"
        pc.host = B_HOST
        assert (await pc.join()).json()["status"] == "pending"
        assert await pc.status() == "pending"  # one request per unit: no MultipleResultsFound
        await approve_on(ca, pc)
        r = await approve_on(cb, pc, expect=409)
        assert r.json()["code"] == "agent.key_in_use"


async def test_agent_id_is_unique_across_units(app, units):
    a, b = units
    async with db.sessionmaker()() as s:
        s.add(Device(org_id=a, hostname="pc1", agent_id="f" * 64))
        s.add(Device(org_id=a, hostname="pc-no-key"))
        s.add(Device(org_id=b, hostname="pc-no-key"))  # no key yet: any number
        await s.commit()
        s.add(Device(org_id=b, hostname="pc2", agent_id="f" * 64))
        with pytest.raises(IntegrityError):
            await s.commit()


async def test_the_doh_proxy_refuses_another_units_host(app, units):
    from smp.modules.agentdns.proxy import DeviceEntry

    a, _ = units
    proxy = app.state.registry.get("agentdns").proxy
    proxy._devices.clear()
    proxy._units.clear()
    pc = FakeAgent(app)
    proxy._devices[pc.fingerprint] = (time.monotonic() + 60, DeviceEntry(uuid.uuid4(), a, pc.key.public_key(), True, ("x", 53)))
    raw = b"\x00" * 20
    path = "/api/v1/agentdns/agent/query"
    headers = pc.headers(path, raw)
    assert (await proxy.authenticate("POST", path, {**headers, "host": A_HOST}, raw)).org_id == a
    from smp.core.errors import AppError

    for host in (B_HOST, "c.smp.tools", ""):
        with pytest.raises(AppError) as e:
            await proxy.authenticate("POST", path, {**headers, "host": host}, raw)
        assert e.value.status_code == 401
    proxy._devices.clear()
    proxy._units.clear()


# --------------------------------------------------------------------------- unit_of


async def test_unit_of_falls_back_to_the_install_wide_settings(org, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "public_hostname", "Smp.School.hu:443")
    monkeypatch.setattr(settings, "ad_domain", "ad.school.hu")
    monkeypatch.setattr(settings, "dc_ip", "10.77.0.2")
    monkeypatch.setattr(settings, "dc2_ip", "")
    monkeypatch.delenv("SMP_AD_SHARE_DIR", raising=False)
    monkeypatch.delenv("SMP_AD_JOBS_DIR", raising=False)

    u = unit_of(org)
    assert (u.hostname, u.ad_domain, u.ad_netbios, u.dc_ips) == ("smp.school.hu", "ad.school.hu", "", ["10.77.0.2"])
    assert (u.share_dir, u.jobs_dir) == (Path("/dc-share"), Path("/dc-jobs"))
    assert u.org_id == org.id and u.slug == "default"

    monkeypatch.setattr(settings, "dc2_ip", "192.168.1.9")  # the second DC is appended
    assert unit_of(org).dc_ips == ["10.77.0.2", "192.168.1.9"]
    monkeypatch.setattr(settings, "dc_ip", "")
    assert unit_of(org).dc_ips == ["192.168.1.9"]

    monkeypatch.setenv("SMP_AD_SHARE_DIR", "/srv/share")
    monkeypatch.setenv("SMP_AD_JOBS_DIR", "/srv/jobs")
    assert (unit_of(org).share_dir, unit_of(org).jobs_dir) == (Path("/srv/share"), Path("/srv/jobs"))  # still the single unit's


async def test_unit_of_uses_the_units_own_columns(org, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "public_hostname", "smp.school.hu")
    monkeypatch.setattr(settings, "ad_domain", "ad.school.hu")
    monkeypatch.setattr(settings, "dc_ip", "10.77.0.2")
    monkeypatch.setattr(settings, "dc2_ip", "192.168.1.9")
    monkeypatch.setenv("SMP_AD_SHARE_DIR", "/srv/share")
    monkeypatch.setenv("SMP_AD_JOBS_DIR", "/srv/jobs")
    b = Organization(slug="b-school", name="B", hostname=B_HOST, ad_domain="ad.b.smp.tools", ad_netbios="BSCHOOL", dc_ip="10.78.0.2")
    u = unit_of(b)
    assert (u.hostname, u.ad_domain, u.ad_netbios) == (B_HOST, "ad.b.smp.tools", "BSCHOOL")
    assert u.dc_ips == ["10.78.0.2"]  # its own DC; the install's second DC isn't added to it
    assert (u.share_dir, u.jobs_dir) == (Path("/srv/share-b-school"), Path("/srv/jobs-b-school"))

    # no domain of its own: the install-wide folders and domain
    bare = unit_of(Organization(slug="c", name="C", hostname="c.smp.tools"))
    assert (bare.share_dir, bare.jobs_dir, bare.ad_domain) == (Path("/srv/share"), Path("/srv/jobs"), "ad.school.hu")


# --------------------------------------------------------------------------- CLI


def test_cli_unit_add_and_list(org):
    # the first school (made by bootstrap) has no host name: a second unit would leave it answering nothing
    r = smp("unit", "add", "--slug", "b", "--name", "School B", "--hostname", "b.smp.tools", SMP_PUBLIC_HOSTNAME="a.smp.tools")
    assert r.returncode != 0 and "smp unit set-hostname --slug default --hostname a.smp.tools" in r.stderr
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "A.SMP.Tools.").returncode == 0
    r = smp("unit", "add", "--slug", "b", "--name", "School B", "--hostname", "B.SMP.Tools",
            "--ad-domain", "ad.b.smp.tools", "--netbios", "bschool", "--dc-ip", "10.78.0.2")
    assert r.returncode == 0, r.stderr
    assert smp("unit", "add", "--slug", "t", "--name", "School T", "--hostname", "t.smp.tools",
               "--tunnel-subnet", "10.78.1.0/24").returncode == 0
    listing = smp("unit", "list")
    rows = [line.split("\t") for line in listing.stdout.splitlines()]
    assert ["b", "b.smp.tools", "ad.b.smp.tools", "10.78.0.2", "-", "School B"] in rows
    assert ["t", "t.smp.tools", "-", "10.78.1.2", "10.78.1.0/24", "School T"] in rows  # the tunnel subnet column
    assert ["default", "a.smp.tools", "-", "-", "-", "Test School"] in rows

    # slug and host name are unique, and checked
    assert "already exists" in smp("unit", "add", "--slug", "b", "--name", "X", "--hostname", "x.smp.tools").stderr
    assert "already belongs" in smp("unit", "add", "--slug", "x", "--name", "X", "--hostname", "b.smp.tools").stderr
    for bad in (["--slug", "Not Ok"], ["--hostname", "a.smp.tools:8443"], ["--netbios", "WAY-TOO-LONG-NETBIOS"], ["--dc-ip", "x"]):
        args = {"--slug": "y", "--name": "Y", "--hostname": "y.smp.tools"}
        args.update(dict(zip(bad[::2], bad[1::2], strict=True)))
        r = smp("unit", "add", *[v for kv_ in args.items() for v in kv_])
        assert r.returncode != 0 and "unit" not in r.stdout, bad

    # two units: the commands that work on one need --org-slug, there is no silent default
    r = smp("status")
    assert r.returncode != 0 and "--org-slug is required" in r.stderr and "default" in r.stderr and "b" in r.stderr
    assert kv(smp("status", "--org-slug", "b").stdout)["school_name"] == "School B"
    r = smp("create-token", "--name", "t", "--perm", "core.rooms.read")
    assert r.returncode != 0 and "--org-slug is required" in r.stderr
    r = smp("bootstrap", "--otp", "--machine", "--org-name", "Z", "--admin-username", "zed")
    assert r.returncode != 0 and "--org-slug is required" in r.stderr
    r = smp("bootstrap", "--otp", "--machine", "--org-slug", "b", "--org-name", "School B", "--admin-username", "bossz")
    assert r.returncode == 0, r.stderr


async def test_cli_unit_set_hostname(org):
    async def hostname(slug: str) -> str | None:
        async with db.sessionmaker()() as s:
            return (await s.execute(text("SELECT hostname FROM organizations WHERE slug = :s"), {"s": slug})).scalar_one()

    r = smp("unit", "set-hostname", "--slug", "default", "--hostname", "smp.school.hu")
    assert r.returncode == 0 and "- -> smp.school.hu" in r.stdout and await hostname("default") == "smp.school.hu"
    # one unit: the name can be cleared again (it then follows SMP_PUBLIC_HOSTNAME, as on a fresh install)
    assert smp("unit", "set-hostname", "--slug", "default", "--clear").returncode == 0 and await hostname("default") is None
    for bad in (["--slug", "nope", "--hostname", "x.smp.tools"], ["--slug", "default", "--hostname", "x.smp.tools:443"],
                ["--slug", "default"], ["--slug", "default", "--hostname", "x.smp.tools", "--clear"]):
        assert smp("unit", "set-hostname", *bad).returncode != 0, bad
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "a.smp.tools").returncode == 0
    assert smp("unit", "add", "--slug", "b", "--name", "B", "--hostname", "b.smp.tools").returncode == 0
    r = smp("unit", "set-hostname", "--slug", "default", "--hostname", "b.smp.tools")
    assert r.returncode != 0 and "already belongs to unit 'b'" in r.stderr
    r = smp("unit", "set-hostname", "--slug", "default", "--clear")
    assert r.returncode != 0 and "one unit" in r.stderr and await hostname("default") == "a.smp.tools"
    async with db.sessionmaker()() as s:
        rows = (await s.execute(text("SELECT details FROM audit_log WHERE action = 'core.unit.update' ORDER BY id"))).scalars().all()
    assert [d["hostname"] for d in rows] == ["smp.school.hu", None, "a.smp.tools"] and rows[1]["old_hostname"] == "smp.school.hu"


GOOD_SLUGS = ["b", "b2", "school-b", "a" * 32]
BAD_SLUGS = ["", "-b", "b-", "B", "b_c", "b.c", "a" * 33]


def test_one_slug_rule_for_the_server_the_compose_file_and_the_gateway():
    """A new unit's slug fits everything it becomes: the gateway's unit id (wg/units.sh), the compose names and
    tools/units.sh's folder check."""
    import subprocess

    from smp.cli import _COMPOSE_SLUG_RE
    from smp.core.orgs import UNIT_SLUG_RE

    root = Path(__file__).resolve().parents[2]
    gateway = UNIT_SLUG_RE.pattern.replace("(?:", "(")  # jq's test() in wg/units.sh: the same pattern
    assert f'.id | type == "string" and test("{gateway}")' in (root / "wg" / "units.sh").read_text()
    case = "case $1 in '' | *[!a-z0-9-]* | -* | *-) exit 1 ;; esac"
    assert case.split(" in ", 1)[1].split(")")[0] in (root / "tools" / "units.sh").read_text()
    for slug in GOOD_SLUGS:
        assert UNIT_SLUG_RE.fullmatch(slug) and _COMPOSE_SLUG_RE.fullmatch(slug), slug
        assert subprocess.run(["sh", "-c", case, "-", slug]).returncode == 0, slug
    for slug in BAD_SLUGS:
        assert not UNIT_SLUG_RE.fullmatch(slug), slug


def test_cli_unit_add_and_bootstrap_take_only_slugs_that_fit_everywhere(org):
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "a.smp.tools").returncode == 0
    for slug in ("b-", "a" * 33):
        r = smp("unit", "add", "--slug", slug, "--name", "B", "--hostname", "b.smp.tools")
        assert r.returncode != 0 and "1 to 32 lower-case letters" in r.stderr, slug
    assert smp("unit", "add", "--slug", "a" * 32, "--name", "B", "--hostname", "b.smp.tools").returncode == 0
    r = smp("bootstrap", "--otp", "--machine", "--org-slug", "c-", "--org-name", "C", "--admin-username", "cee")
    assert r.returncode != 0 and "1 to 32 lower-case letters" in r.stderr


def test_cli_unit_add_refuses_a_second_unit_in_the_same_domain(org):
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "a.smp.tools").returncode == 0
    # the first school uses the install's domain: a unit without one of its own would share it (its accounts, its DC's share)
    r = smp("unit", "add", "--slug", "b", "--name", "B", "--hostname", "b.smp.tools", SMP_AD_DOMAIN="ad.school.hu")
    assert r.returncode != 0 and "ad.school.hu" in r.stderr and "--ad-domain" in r.stderr
    r = smp("unit", "add", "--slug", "b", "--name", "B", "--hostname", "b.smp.tools", "--ad-domain", "AD.School.hu",
            SMP_AD_DOMAIN="ad.school.hu")
    assert r.returncode != 0 and "used by unit 'default'" in r.stderr
    # without the directory sync there are no accounts to share
    assert smp("unit", "add", "--slug", "b", "--name", "B", "--hostname", "b.smp.tools", SMP_AD_DOMAIN="ad.school.hu",
               SMP_ENABLED_MODULES="dns").returncode == 0
    r = smp("unit", "add", "--slug", "c", "--name", "C", "--hostname", "c.smp.tools", "--ad-domain", "ad.c.school.hu",
            SMP_AD_DOMAIN="ad.school.hu")
    assert r.returncode == 0, r.stderr


def test_cli_with_one_unit_needs_no_org_slug(org):
    assert kv(smp("status").stdout)["school_name"] == "Test School"  # the single unit is the default: nothing to pass
