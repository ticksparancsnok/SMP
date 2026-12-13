# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""An external domain controller (SMP_DC_MODE=external): SMP only reads it. The configuration, the encrypted-only
connection, and every place that would have written to the directory refusing to (the sync, passwords, the domain join)."""

import ipaddress
import uuid

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from smp.core import db
from smp.core.config import Settings, get_settings
from smp.core.events import Event
from smp.core.models import AuthSource, Organization, RoleAssignment, User
from smp.core.orgs import Unit, unit_of
from smp.modules.directory import ldapconn, passwords
from smp.modules.directory import service as dirservice
from smp.modules.directory.identity import LdapIdentityProvider
from smp.modules.directory.ldapclient import Endpoint, LdapConnection, LdapError
from smp.modules.directory.ldapconn import DirectoryError
from smp.modules.domainjoin.service import DomainJoinService
from smp.modules.tunnel.service import Plan, unit_entry
from tests.conftest import make_client
from tests.test_directory_support import SYNC_DN, SYNC_PASSWORD, DirMock, FakeDC

BIND_PW = "read-only-secret"


@pytest.fixture
def ext_env(tmp_path, monkeypatch):
    """The environment of an install with an external DC (ldaps, an IP in the URL, a name for the certificate)."""
    pw = tmp_path / "ext_dc_bind_password"
    pw.write_text(BIND_PW + "\n")
    for k, v in {
        "SMP_DC_MODE": "external", "SMP_AD_DOMAIN": "school.lan", "SMP_DC_IP": "10.0.0.5",
        "SMP_EXT_DC_URL": "ldaps://10.0.0.5", "SMP_EXT_DC_TLS_NAME": "dc1.school.lan",
        "SMP_EXT_DC_BIND_USER": "smp-read@school.lan", "SMP_EXT_DC_BIND_PASSWORD_FILE": str(pw),
    }.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    yield pw
    monkeypatch.undo()
    get_settings.cache_clear()


def reload(monkeypatch, **env) -> None:
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()


# --------------------------------------------------------------------------- configuration


def ready_info() -> ldapconn.DirInfo:
    """The directory's connection details, which the test's settings must yield."""
    info = ldapconn.readiness().info
    assert info is not None
    return info


def test_samba_is_the_default_and_dc_mode_is_checked(monkeypatch):
    s = Settings(dc_mode="")
    assert not s.external_dc and s.ext_dc_problem() is None
    assert Settings(dc_mode=" Samba ").external_dc is False
    assert Settings(dc_mode="EXTERNAL").external_dc is True
    with pytest.raises(ValidationError):
        Settings(dc_mode="extrenal")


def test_external_settings_are_validated(ext_env, tmp_path):
    ok = Settings()
    assert ok.external_dc and ok.ext_dc_problem() is None
    assert "SMP_AD_DOMAIN" in (Settings(ad_domain="").ext_dc_problem() or "")
    for url in ("", "http://10.0.0.5", "10.0.0.5", "ldaps://", "ldaps:// ", "ldaps://10.0.0.5:notaport"):
        assert "SMP_EXT_DC_URL" in (Settings(ext_dc_url=url).ext_dc_problem() or ""), url
    assert "BIND_USER" in (Settings(ext_dc_bind_user=" ").ext_dc_problem() or "")
    assert "PASSWORD_FILE" in (Settings(ext_dc_bind_password_file=str(tmp_path / "nope")).ext_dc_problem() or "")
    assert "CA_FILE" in (Settings(ext_dc_ca_file=str(tmp_path / "nope.pem")).ext_dc_problem() or "")
    assert Settings(ext_dc_url="ldap://dc.school.lan:389").ext_dc_problem() is None  # StartTLS


def test_readiness_is_built_from_the_settings(ext_env, monkeypatch):
    r = ldapconn.readiness()
    assert r.state == "ok" and r.info is not None
    i = r.info
    assert (i.domain, i.base_dn, i.ldap_url, i.bind_user, i.tls_name, i.external) == (
        "school.lan", "DC=school,DC=lan", "ldaps://10.0.0.5", "smp-read@school.lan", "dc1.school.lan", True)
    assert i.sync_upn == "smp-read@school.lan" and i.sync_user == "smp-read" and i.smp_ou == ""
    assert i.password_file == str(ext_env) and ldapconn.read_sync_password(i) == BIND_PW
    reload(monkeypatch, SMP_EXT_DC_BASE_DN="OU=School,DC=school,DC=lan", SMP_EXT_DC_BIND_USER="CN=smp,CN=Users,DC=school,DC=lan")
    i = ready_info()
    assert i.base_dn == "OU=School,DC=school,DC=lan" and i.sync_upn == "CN=smp,CN=Users,DC=school,DC=lan" and i.sync_user == ""
    reload(monkeypatch, SMP_EXT_DC_URL="http://10.0.0.5")  # plain, or anything else: refused, with the reason
    r = ldapconn.readiness()
    assert r.state == "not_configured" and r.info is None and "SMP_EXT_DC_URL" in r.detail
    with pytest.raises(DirectoryError) as e:
        ldapconn.require_ready()
    assert e.value.code == "directory.not_configured"


def test_samba_readiness_is_untouched(tmp_path, monkeypatch):
    monkeypatch.setenv("SMP_AD_DOMAIN", "ad.test")
    monkeypatch.setenv(ldapconn.SHARE_DIR_ENV, str(tmp_path))
    get_settings.cache_clear()
    try:
        assert ldapconn.readiness().state == "dc_not_ready"
        info = FakeDC(tmp_path / "share").info
        assert (info.external, info.bind_user, info.sync_upn) == (False, "", "smp-sync@ad.test")
        assert ldapconn._endpoint(info) == Endpoint("dc.ad.test", 636, starttls=False, ca_file=info.ca_file,
                                                    connect_timeout=info.connect_timeout, timeout=ldapconn.RECEIVE_TIMEOUT_S)
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()


# --------------------------------------------------------------------------- the connection


def test_ldaps_server_checks_the_certificate(ext_env, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    info = ready_info()
    ep = ldapconn._endpoint(info)  # the certificate must carry the name, and chain to the system's CAs
    assert (ep.host, ep.port, ep.starttls, ep.tls_name, ep.ca_file) == ("10.0.0.5", 636, False, "dc1.school.lan", "")
    assert ep.checks_other_name
    from dataclasses import replace

    ep = ldapconn._endpoint(replace(info, ldap_url="ldaps://dc.school.lan:3269", ca_file=str(ca), tls_name=""))
    assert (ep.host, ep.port, ep.ca_file, ep.tls_name) == ("dc.school.lan", 3269, str(ca), "") and not ep.checks_other_name


def test_a_url_without_a_host_is_refused_not_crashed_on(ext_env):
    from dataclasses import replace

    # the settings check refuses such a URL first; this is the guard behind it
    with pytest.raises(DirectoryError) as e:
        ldapconn._endpoint(replace(ready_info(), ldap_url="ldaps://"))
    assert e.value.code == "directory.not_configured"


def test_ldap_url_means_mandatory_starttls(ext_env):
    from dataclasses import replace

    info = replace(ready_info(), ldap_url="ldap://10.0.0.5")
    ep = ldapconn._endpoint(info)
    assert (ep.port, ep.starttls, ep.tls_name) == (389, True, "dc1.school.lan")
    conn = ldapconn._default_factory(info, "u", "p")
    assert type(conn) is LdapConnection and conn.endpoint == ep and (conn.user, conn.password) == ("u", "p")
    assert not ldapconn._endpoint(replace(info, ldap_url="ldaps://10.0.0.5")).starttls


def test_a_tls_failure_fails_closed(ext_env, monkeypatch):
    """(That StartTLS comes before the bind, and the certificate checks: tests/test_ldapclient.py, over real TLS.)"""
    from dataclasses import replace

    info = replace(ready_info(), ldap_url="ldap://10.0.0.5")
    tried: list[Endpoint] = []

    def refuse(self) -> bool:
        tried.append(self.endpoint)
        raise LdapError("StartTLS refused")

    monkeypatch.setattr(LdapConnection, "bind", refuse)
    with pytest.raises(DirectoryError) as e:
        ldapconn._bind(ldapconn._default_factory(info, "u", "p"))
    assert e.value.code == "directory.unavailable" and "StartTLS" in e.value.message
    assert ldapconn.user_bind("alice@school.lan", "pw") == ldapconn.BIND_UNAVAILABLE  # a logon check fails closed too
    assert tried[0].starttls and tried[1].tls_name == "dc1.school.lan"


def test_service_connection_binds_as_the_configured_account(ext_env, tmp_path):
    fake = FakeDC(tmp_path / "unused")
    seen = []

    def factory(info, user, password):
        seen.append((info.external, user, password))
        return DirMock(fake.server, user=SYNC_DN, password=SYNC_PASSWORD)

    previous = ldapconn.set_connection_factory(factory)
    try:
        with ldapconn.service_connection():
            pass
        assert ldapconn.user_bind("alice@school.lan", "pw") == ldapconn.BIND_OK
    finally:
        ldapconn.set_connection_factory(previous)
    assert seen[0] == (True, "smp-read@school.lan", BIND_PW)
    assert seen[1] == (True, "alice@school.lan", "pw")


# --------------------------------------------------------------------------- gates


@pytest.fixture
def ext(app, org, ext_env, monkeypatch):
    """The app with an external DC, and a sync_external that counts its calls."""
    calls: list[str] = []

    async def fake_sync(a, unit):
        calls.append(unit.slug)
        return {"users": 3, "label": "x"}

    monkeypatch.setattr(dirservice, "sync_external", fake_sync)
    monkeypatch.setattr(dirservice, "DEBOUNCE_S", 0)
    dirservice.service.reset()
    old = app.state.identity_providers.get("ldap")
    app.state.identity_providers["ldap"] = LdapIdentityProvider()
    yield calls
    if old is None:
        app.state.identity_providers.pop("ldap", None)
    else:
        app.state.identity_providers["ldap"] = old
    dirservice.service.reset()


async def test_sync_is_read_only(app, admin, org, ext):
    r = await admin.post("/api/v1/directory/sync")
    assert r.status_code == 200, r.text
    assert r.json()["ok"] and r.json()["counts"] == {"users": 3} and r.json()["writes"] == {} and ext == ["default"]
    st = (await admin.get("/api/v1/directory/status")).json()
    assert (st["mode"], st["state"], st["domain"], st["external"]) == ("external", "ok", "school.lan", {"users": 3, "label": "x"})
    assert st["last_run"]["counts"] == {"users": 3} and st["next_run_at"] is not None


async def test_status_says_why_the_settings_are_unusable(app, admin, org, ext, monkeypatch):
    reload(monkeypatch, SMP_EXT_DC_BIND_USER="")
    st = (await admin.get("/api/v1/directory/status")).json()
    assert st["mode"] == "external" and st["state"] == "not_configured" and "BIND_USER" in st["detail"]
    assert (await admin.post("/api/v1/directory/sync")).json()["code"] == "directory.not_configured"
    assert ext == []


async def test_sync_failure_is_shown_and_retried(app, admin, org, ext, monkeypatch):
    async def broken(a, unit):
        raise DirectoryError("directory.unavailable", "cannot reach the domain controller: down")

    monkeypatch.setattr(dirservice, "sync_external", broken)
    r = await admin.post("/api/v1/directory/sync")
    assert r.status_code == 503 and r.json()["code"] == "directory.unavailable"
    st = (await admin.get("/api/v1/directory/status")).json()
    assert st["state"] == "error" and st["last_run"]["error_code"] == "directory.unavailable"


async def test_the_timer_runs_the_read_only_sync_and_events_do_nothing(app, org, ext):
    await dirservice.service.tick()
    assert ext == ["default"]
    await dirservice.service.tick()  # not due again yet
    assert ext == ["default"]
    await dirservice.service.on_event(Event(subject="core.user.created", org_id=org.id, payload={}))
    await dirservice.service.on_settings_changed(Event(subject="core.settings.changed", org_id=org.id, payload={"module": "directory"}))
    await dirservice.service.wait_idle()
    assert ext == ["default"] and not dirservice.service._queued


async def test_writes_to_the_directory_are_refused(app, org, ext):
    async with db.sessionmaker()() as s:
        user = (await s.execute(select(User).where(User.username == "admin"))).scalar_one()
        with pytest.raises(DirectoryError) as e:
            await dirservice.service.ensure_users(s, [user])
        assert (e.value.code, e.value.status) == ("directory.external", 409)
        with pytest.raises(DirectoryError) as e:
            await dirservice.service.run(org.id, reason="x", only_users={user.id})
        assert e.value.code == "directory.external"
        from smp.core.models import Device

        with pytest.raises(DirectoryError) as e:
            await dirservice.service.computer_ou_dn(s, Device(org_id=org.id, hostname="pc", room_id=None))
        assert e.value.code == "directory.external"
        with pytest.raises(DirectoryError) as e:
            await passwords.set_password(s, user, "Tavaszi-Szel-42", must_change=True)
        assert e.value.code == "directory.external"
        with pytest.raises(DirectoryError) as e:
            await passwords.change_password(s, user, "a", "b")
        assert e.value.code == "directory.external"
        failed = await passwords.adopt_users(s, [(user, "x")])
        assert [(u.username, err.code) for u, err in failed] == [("admin", "directory.external")]
        assert user.auth_source == AuthSource.LOCAL
    provider = LdapIdentityProvider()
    async with db.sessionmaker()() as s:
        user = (await s.execute(select(User).where(User.username == "admin"))).scalar_one()
        for call in (provider.set_password(s, user, "pw", must_change=True), provider.change_password(s, user, "a", "b")):
            with pytest.raises(Exception) as raised:  # noqa: PT011
                await call
            assert getattr(raised.value, "code", None) == "directory.external" and getattr(raised.value, "status_code", None) == 409
        assert [err.code for _, err in await provider.adopt(s, [(user, "x")])] == ["directory.external"]


async def test_new_local_users_are_not_pushed_and_domain_users_are_not_reset(app, admin, org, ext, monkeypatch):
    r = await admin.post("/api/v1/users", json={"username": "diak.egy", "roles": [{"role": "student"}]})
    assert r.status_code == 201, r.text
    assert r.json()["auth_source"] == "local" and r.json()["warnings"] == [] and r.json()["one_time_password"]
    local_id = r.json()["id"]
    r = await admin.post("/api/v1/users", json={"username": "diak.ketto", "password": "Tavaszi-Szel-42", "roles": [{"role": "student"}]})
    assert r.status_code == 201 and r.json()["auth_source"] == "local"
    # a user that comes from the directory
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        s.add(User(org_id=org_id, username="ad.diak", auth_source=AuthSource.LDAP, roles=[RoleAssignment(org_id=org_id, role="student")]))
        await s.commit()
        ad_id = (await s.execute(select(User.id).where(User.username == "ad.diak"))).scalar_one()
    r = await admin.post(f"/api/v1/users/{ad_id}/password", json={})
    assert (r.status_code, r.json()["code"]) == (400, "auth.external_password")
    r = await admin.post(f"/api/v1/users/{ad_id}/password", json={"password": "Tavaszi-Szel-42"})
    assert (r.status_code, r.json()["code"]) == (400, "auth.external_password")
    # a local user's reset still works, in SMP only
    r = await admin.post(f"/api/v1/users/{local_id}/password", json={})
    assert r.status_code == 200 and r.json()["one_time_password"] and r.json()["warnings"] == []
    # the directory user logs in with the AD password and cannot change it here
    monkeypatch.setattr(ldapconn, "user_bind", lambda upn, password, unit=None: ldapconn.BIND_OK)
    async with make_client(app) as c:
        r = await c.post("/api/v1/auth/login", json={"username": "ad.diak", "password": "whatever"})
        assert r.status_code == 200, r.text
        r = await c.post("/api/v1/auth/password", json={"current_password": "whatever", "new_password": "Tavaszi-Szel-43"})
        assert (r.status_code, r.json()["code"]) == (400, "auth.external_password")


async def test_a_synced_user_logs_in_as_the_account_found_by_its_guid(app, org, ext, monkeypatch):
    """Not by a logon name built from the SMP username: an account renamed in the domain, or a new one given the old
    name, must not decide who logs in."""
    guid = str(uuid.uuid4())
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        s.add(User(org_id=org_id, username="ad.tanar", auth_source=AuthSource.LDAP, external_id=guid,
                   roles=[RoleAssignment(org_id=org_id, role="teacher")]))
        await s.commit()
    dn = "CN=Tanar Tamas,OU=Staff,DC=school,DC=lan"
    found: dict[str, object] = {guid: dn}
    binds: list[str] = []

    def account_dn(g, unit=None):
        value = found[g]
        if isinstance(value, DirectoryError):
            raise value
        return value

    def user_bind(principal, password, unit=None):
        binds.append(principal)
        return ldapconn.BIND_OK

    monkeypatch.setattr(ldapconn, "account_dn", account_dn)
    monkeypatch.setattr(ldapconn, "user_bind", user_bind)

    async def login() -> int:
        async with make_client(app) as c:
            return (await c.post("/api/v1/auth/login", json={"username": "ad.tanar", "password": "whatever"})).status_code

    assert await login() == 200 and binds == [dn]
    found[guid] = None  # the account is gone from the domain
    assert await login() == 401 and binds == [dn]
    found[guid] = DirectoryError("directory.unavailable", "down")
    assert await login() == 503 and binds == [dn]


async def test_domain_join_provisions_nothing(app, org, ext, monkeypatch):
    service = DomainJoinService()
    planned = []

    async def plan(org_id):
        planned.append(org_id)
        return []

    monkeypatch.setattr(service, "_plan", plan)
    async with db.sessionmaker()() as s:
        unit = unit_of((await s.execute(select(Organization))).scalar_one())
    monkeypatch.setattr("smp.modules.domainjoin.service.dcqueue.dir_present", lambda u: True)
    await service._run_unit(org.id, unit)
    assert planned == []


def test_tunnel_has_no_dc_container_for_an_external_dc(ext_env, monkeypatch):
    unit = Unit(uuid.uuid4(), "default", "", "school.lan", "", ["10.77.0.2"], share_dir=None, jobs_dir=None)  # type: ignore[arg-type]
    net = ipaddress.IPv4Network("10.77.0.0/24")
    plan = Plan({"subnet": "10.77.0.0/24", "gateway_address": "10.77.0.1", "peers": [], "allow": []}, [], {}, unit, net)
    assert "dc_host" not in unit_entry(plan) and "dc_ip" not in unit_entry(plan)
    reload(monkeypatch, SMP_DC_MODE="samba")
    assert unit_entry(plan)["dc_host"] == "samba-dc-default"
