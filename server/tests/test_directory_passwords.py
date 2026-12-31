# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Passwords of domain users live in Samba AD (ldap identity provider, one-time passwords, resets).

The domain controller is the fake of test_directory_support.py. Its password handling is
imitated here: `unicodePwd` as the service account wrote it, `pwdLastSet` 0 = "must change", and a bind as a
user compared with them (and a policy that wants three character classes, like AD's complexity rule).
"""

import io

import pytest
from openpyxl import Workbook
from openpyxl.worksheet.worksheet import Worksheet
from sqlalchemy import select
from sqlalchemy.pool import QueuePool

from smp.core import db
from smp.core.config import get_settings
from smp.core.models import AuditLog, User
from smp.core.security import OTP_ALPHABET, generate_otp
from smp.core.xlsx_users import HEADERS, XLSX_MIME
from smp.modules.directory import ldapconn, passwords
from smp.modules.directory import service as dirservice
from smp.modules.directory.identity import LdapIdentityProvider
from smp.modules.directory.ldapclient import LdapError
from tests.conftest import ADMIN_PW, OWN_PW, login_as, make_client
from tests.test_directory_support import BASE, SYNC_DN, SYNC_PASSWORD, DirMock, FakeDC

STRONG = "Tavaszi-Szel-42"


class PolicyMock(DirMock):
    """DirMock that refuses weak passwords the way AD does (unwillingToPerform), and can be taken down."""

    down = False

    def bind(self):
        if type(self).down:
            raise LdapError("the domain controller is down")
        return super().bind()

    def modify(self, dn, changes):
        if "unicodePwd" in changes:
            pw = changes["unicodePwd"][0][1][0].decode("utf-16-le").strip('"')
            classes = sum([any(c.islower() for c in pw), any(c.isupper() for c in pw), any(c.isdigit() for c in pw),
                           any(not c.isalnum() for c in pw)])
            if len(pw) < 7 or classes < 3:
                return self._done(53, "0000052D: Constraint violation - the password is too weak (check_password_restrictions)")
        return super().modify(dn, changes)


class Dc(FakeDC):
    """The fake domain with the logon check of a domain controller."""

    def __init__(self, share) -> None:
        super().__init__(share)
        self.forced: dict[str, str] = {}  # upn -> what user_bind must answer ("locked", "unavailable", ...)
        self.binds: list[str] = []
        self.unreachable = False  # every logon check answers "unavailable"

    def factory(self, info, user, password):
        return PolicyMock(self.server, user=SYNC_DN, password=SYNC_PASSWORD)

    def user_dn(self, username: str) -> str:
        return self.find(username)[0]

    def attr(self, username: str, name: str) -> list[str]:
        return self.find(username)[1].get(name, [])

    def password_of(self, username: str) -> str | None:
        raw = self.raw(self.user_dn(username)).get("unicodePwd")
        return raw[0].decode("utf-16-le").strip('"') if raw else None

    def set_password_directly(self, username: str, password: str, pwd_last_set: str = "-1") -> None:
        entry = self.raw(self.user_dn(username))
        entry["unicodePwd"] = [f'"{password}"'.encode("utf-16-le")]
        entry["pwdLastSet"] = [pwd_last_set.encode()]

    def user_bind(self, upn: str, password: str, school=None) -> str:
        self.binds.append(upn)
        if self.unreachable:
            return ldapconn.BIND_UNAVAILABLE
        if upn in self.forced:
            return self.forced[upn]
        for dn, attrs in self.entries(BASE).items():
            if upn.lower() in (v.lower() for v in attrs.get("userPrincipalName", [])):
                stored = self.raw(dn).get("unicodePwd")
                if not stored or stored[0].decode("utf-16-le").strip('"') != password:
                    return ldapconn.BIND_BAD
                last = self.raw(dn).get("pwdLastSet")
                return ldapconn.BIND_MUST_CHANGE if last and last[0] in (b"0", "0") else ldapconn.BIND_OK
        return ldapconn.BIND_BAD


@pytest.fixture
def dc(app, org, tmp_path, monkeypatch):
    """A domain that is configured, up, and in use: SMP checks and sets passwords there."""
    fake = Dc(tmp_path / "dc-share")
    monkeypatch.setenv("SMP_AD_DOMAIN", "ad.test")
    monkeypatch.setenv(ldapconn.SHARE_DIR_ENV, str(fake.share))
    get_settings.cache_clear()
    previous = ldapconn.set_connection_factory(fake.factory)
    monkeypatch.setattr(ldapconn, "user_bind", fake.user_bind)
    monkeypatch.setattr(dirservice, "DEBOUNCE_S", 0)
    monkeypatch.setattr(ldapconn, "CONNECT_RETRY_DELAYS_S", ())  # no pauses between tries of a DC that is down
    PolicyMock.down = False
    dirservice.service.reset()
    old_provider = app.state.identity_providers.get("ldap")
    app.state.identity_providers["ldap"] = LdapIdentityProvider()
    yield fake
    PolicyMock.down = False
    ldapconn.set_connection_factory(previous)
    if old_provider is None:
        app.state.identity_providers.pop("ldap", None)
    else:
        app.state.identity_providers["ldap"] = old_provider
    monkeypatch.undo()
    get_settings.cache_clear()
    dirservice.service.reset()


async def settle():
    """The syncs the events started."""
    await dirservice.service.wait_idle()


async def user_row(username: str) -> User:
    async with db.sessionmaker()() as s:
        return (await s.execute(select(User).where(User.username == username))).scalar_one()


async def create(admin, username: str, role="student", **extra):
    r = await admin.post("/api/v1/users", json={"username": username, "roles": [{"role": role}], **extra})
    assert r.status_code == 201, r.text
    return r.json()


_clients: list = []


@pytest.fixture(autouse=True)
async def _close_clients():
    yield
    while _clients:
        await _clients.pop().aclose()


async def login(app, username: str, password: str):
    """(client, login response); the client stays open until the test ends."""
    c = make_client(app)
    _clients.append(c)
    return c, await c.post("/api/v1/auth/login", json={"username": username, "password": password})


# --------------------------------------------------------------------------- one-time passwords


def test_otps_always_have_a_letter_and_a_digit():
    for _ in range(3000):
        otp = generate_otp()
        assert len(otp) == 14 and otp[4] == otp[9] == "-"
        assert set(otp.replace("-", "")) <= set(OTP_ALPHABET)
        assert any(c.isdigit() for c in otp) and any(c.isalpha() for c in otp)


# --------------------------------------------------------------------------- new users


async def test_new_user_gets_a_domain_account_with_the_otp(app, admin, dc):
    created = await create(admin, "diak.egy", display_name="Egy Diák")
    otp = created["one_time_password"]
    assert otp and created["warnings"] == [] and created["auth_source"] == "ldap"
    # the same password is in the domain, and has to be changed at the first logon
    assert dc.password_of("diak.egy") == otp
    assert dc.attr("diak.egy", "pwdLastSet") == ["0"]
    assert dc.attr("diak.egy", "lockoutTime") == ["0"]
    row = await user_row("diak.egy")
    assert row.auth_source == "ldap" and row.password_hash is None and row.must_change_password is True
    assert row.otp_secret is not None  # for the login slips
    # a typed password goes the same way
    typed = await create(admin, "diak.ketto", password=STRONG)
    assert typed["one_time_password"] is None and dc.password_of("diak.ketto") == STRONG
    assert dc.attr("diak.ketto", "pwdLastSet") == ["0"]
    entry = (await admin.get("/api/v1/audit", params={"action": "core.user.create"})).json()[0]
    assert entry["details"]["directory"] is True
    await settle()


async def test_login_slip_shows_the_otp_that_works_in_the_domain(app, admin, dc):
    created = await create(admin, "diak.slip")
    r = await admin.get("/api/v1/users/credentials.xlsx")
    assert r.status_code == 200
    from openpyxl import load_workbook

    ws = load_workbook(io.BytesIO(r.content)).active
    assert isinstance(ws, Worksheet)
    rows = [tuple(c.value for c in row) for row in ws.iter_rows()]
    assert any(created["one_time_password"] in row for row in rows)
    assert dc.password_of("diak.slip") == created["one_time_password"]
    await settle()


async def test_portal_login_with_the_otp_then_the_forced_change_sets_the_domain_password(app, admin, dc):
    created = await create(admin, "diak.valt")
    otp = created["one_time_password"]
    c, r = await login(app, "diak.valt", otp)
    assert r.status_code == 200 and r.json()["must_change_password"] is True
    # SMP's own rules come first ...
    r = await c.post("/api/v1/auth/password", json={"current_password": otp, "new_password": "rovid"})
    assert r.status_code in (400, 422)
    assert dc.password_of("diak.valt") == otp
    # ... then the domain's (letters and digits pass SMP, but are two classes only)
    r = await c.post("/api/v1/auth/password", json={"current_password": otp, "new_password": "kutyaskutya77"})
    assert r.status_code == 422 and r.json()["code"] == "directory.password_rejected"
    assert dc.password_of("diak.valt") == otp
    # wrong current password
    r = await c.post("/api/v1/auth/password", json={"current_password": "nem-ez-az-77", "new_password": OWN_PW})
    assert r.status_code == 400 and r.json()["code"] == "auth.wrong_current_password"
    r = await c.post("/api/v1/auth/password", json={"current_password": otp, "new_password": OWN_PW})
    assert r.status_code == 204, r.text
    assert dc.password_of("diak.valt") == OWN_PW and dc.attr("diak.valt", "pwdLastSet") == ["-1"]
    row = await user_row("diak.valt")
    assert row.must_change_password is False and row.otp_secret is None and row.otp_expires_at is None
    assert row.password_hash is None and row.auth_source == "ldap"
    assert (await c.get("/api/v1/auth/me")).json()["must_change_password"] is False
    # the new password logs in, the one-time one no longer does
    assert (await login(app, "diak.valt", OWN_PW))[1].status_code == 200
    assert (await login(app, "diak.valt", otp))[1].status_code == 401
    entry = (await admin.get("/api/v1/audit", params={"action": "core.auth.password_change"})).json()[0]
    assert entry["details"] == {"forced": True, "directory": True}
    await settle()


async def test_a_normal_password_change_of_a_domain_user(app, admin, dc):
    await create(admin, "diak.sima")
    dc.set_password_directly("diak.sima", OWN_PW)  # chose it at a PC
    c, r = await login(app, "diak.sima", OWN_PW)
    assert r.status_code == 200 and r.json()["must_change_password"] is False
    r = await c.post("/api/v1/auth/password", json={"current_password": OWN_PW, "new_password": STRONG})
    assert r.status_code == 204
    assert dc.password_of("diak.sima") == STRONG
    assert (await login(app, "diak.sima", STRONG))[1].status_code == 200
    await settle()


async def test_a_password_changed_at_the_pc_ends_the_forced_change_and_the_otp(app, admin, dc):
    created = await create(admin, "diak.gep")
    assert (await user_row("diak.gep")).must_change_password
    dc.set_password_directly("diak.gep", "Gepen-Valtoztatott-9")  # Ctrl+Alt+Del at the PC
    c, r = await login(app, "diak.gep", "Gepen-Valtoztatott-9")
    assert r.status_code == 200 and r.json()["must_change_password"] is False
    row = await user_row("diak.gep")
    assert row.otp_secret is None and row.otp_expires_at is None and row.must_change_password is False
    assert (await login(app, "diak.gep", created["one_time_password"]))[1].status_code == 401
    await settle()


async def test_expired_otp_is_refused_for_domain_users_too(app, admin, dc):
    created = await create(admin, "diak.lejart")
    async with db.sessionmaker()() as s:
        u = (await s.execute(select(User).where(User.username == "diak.lejart"))).scalar_one()
        from datetime import timedelta

        from smp.core.db import utcnow

        u.otp_expires_at = utcnow() - timedelta(minutes=1)
        await s.commit()
    r = (await login(app, "diak.lejart", created["one_time_password"]))[1]
    assert r.status_code == 401
    await settle()


def filetime(when) -> str:
    """A time as AD's pwdLastSet has it."""
    from datetime import UTC, datetime

    return str(int((when - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds()) * 10_000_000)


async def test_a_password_set_at_the_pc_after_the_otp_expired_does_not_log_in(app, admin, dc):
    from datetime import timedelta

    from smp.core.db import utcnow

    await create(admin, "diak.keso")
    await create(admin, "diak.idoben")
    await settle()
    expired = utcnow() - timedelta(hours=1)
    async with db.sessionmaker()() as s:
        for u in (await s.execute(select(User).where(User.username.in_(["diak.keso", "diak.idoben"])))).scalars():
            u.otp_expires_at = expired
        await s.commit()
    dc.set_password_directly("diak.keso", OWN_PW, filetime(expired + timedelta(minutes=30)))  # with the expired slip
    dc.set_password_directly("diak.idoben", OWN_PW, filetime(expired - timedelta(days=1)))  # before it expired
    r = (await login(app, "diak.keso", OWN_PW))[1]
    assert r.status_code == 401
    assert (await user_row("diak.keso")).otp_expires_at is not None
    assert (await login(app, "diak.idoben", OWN_PW))[1].status_code == 200
    row = await user_row("diak.idoben")
    assert row.otp_expires_at is None and row.otp_secret is None and not row.must_change_password
    await settle()


# --------------------------------------------------------------------------- logon results


async def test_login_results_of_the_domain(app, admin, dc):
    await create(admin, "diak.bind")
    dc.set_password_directly("diak.bind", OWN_PW)
    upn = "diak.bind@ad.test"
    assert (await login(app, "diak.bind", OWN_PW))[1].status_code == 200
    r = (await login(app, "diak.bind", "rossz-jelszo-1"))[1]
    assert r.status_code == 401 and r.json()["code"] == "auth.invalid_credentials"
    for answer in ("bad", "disabled"):
        dc.forced[upn] = answer
        assert (await login(app, "diak.bind", OWN_PW))[1].status_code == 401
    dc.forced[upn] = "locked"  # answered like a wrong password: "locked" would tell that the name is an account
    r = (await login(app, "diak.bind", OWN_PW))[1]
    assert r.status_code == 401 and r.json()["code"] == "auth.invalid_credentials"
    dc.forced[upn] = "unavailable"
    r = (await login(app, "diak.bind", OWN_PW))[1]
    assert r.status_code == 503 and r.json()["code"] == "auth.directory_unavailable"
    failed = (await admin.get("/api/v1/audit", params={"action": "core.auth.login_failed"})).json()
    assert {e["details"]["reason"] for e in failed} >= {"auth.directory_unavailable", "bad password"}
    del dc.forced[upn]
    app.state.login_throttle.reset()
    assert (await login(app, "diak.bind", OWN_PW))[1].status_code == 200
    await settle()


async def test_while_the_dc_is_down_every_failed_login_gets_the_same_answer(app, org, admin, dc):
    """A domain account, a name that is no account and a local account with a wrong password: all 503 while the DC can't
    be reached (401 against 503 would tell which names are domain accounts), all counted alike, and all 401 again once
    it is back. The DC is asked for the others with an account that cannot exist, never with the typed password."""
    await create(admin, "diak.down")
    dc.set_password_directly("diak.down", OWN_PW)
    dc.unreachable = True
    dc.binds.clear()
    for name, password in (("diak.down", OWN_PW), ("nincs.ilyen", OWN_PW), ("admin", "rossz-jelszo-1")):
        r = (await login(app, name, password))[1]
        assert r.status_code == 503 and r.json()["code"] == "auth.directory_unavailable", name
    assert dc.binds[0] == "diak.down@ad.test" and all(b.startswith("smp-no-account-") and b.endswith("@ad.test") for b in dc.binds[1:])
    assert len(dc.binds) == 3
    throttle = app.state.login_throttle
    assert [len(throttle._failures[throttle._key(n, org.id)]) for n in ("diak.down", "nincs.ilyen", "admin")] == [1, 1, 1]
    failed = (await admin.get("/api/v1/audit", params={"action": "core.auth.login_failed"})).json()
    assert any(e["details"].get("reason", "").endswith("auth.directory_unavailable") and e["target_id"] is None for e in failed)
    dc.unreachable = False
    app.state.login_throttle.reset()
    for name, password in (("diak.down", "rossz-jelszo-1"), ("nincs.ilyen", OWN_PW), ("admin", "rossz-jelszo-1")):
        r = (await login(app, name, password))[1]
        assert r.status_code == 401 and r.json()["code"] == "auth.invalid_credentials", name
    assert (await login(app, "admin", ADMIN_PW))[1].status_code == 200  # no DC is asked for a right local password
    await settle()


async def test_an_ldap_user_cannot_log_in_without_the_directory_module(app, admin, dc):
    await create(admin, "diak.modul")
    dc.set_password_directly("diak.modul", OWN_PW)
    app.state.identity_providers.pop("ldap")
    assert (await login(app, "diak.modul", OWN_PW))[1].status_code == 401
    await settle()


async def test_the_break_glass_admin_logs_in_while_the_domain_is_down(app, admin, dc):
    async with db.sessionmaker()() as s:
        u = (await s.execute(select(User).where(User.username == "admin"))).scalar_one()
        u.local_only = True
        await s.commit()
    PolicyMock.down = True
    (dc.share / "info.json").unlink()  # not ready at all
    r = (await login(app, "admin", ADMIN_PW))[1]
    assert r.status_code == 200
    # a local_only user is never switched, whatever happens
    me = (await admin.get("/api/v1/auth/me")).json()
    r = await admin.post(f"/api/v1/users/{me['id']}/password", json={"password": "Masik-Jelszo-55"})
    assert r.status_code == 200 and r.json()["warnings"] == []
    assert (await user_row("admin")).auth_source == "local"
    await settle()


# --------------------------------------------------------------------------- resets


async def test_domain_down_while_creating_leaves_a_working_local_user(app, admin, dc):
    (dc.share / "info.json").unlink()  # the DC has not published its files
    created = await create(admin, "diak.le")
    assert created["auth_source"] == "local" and created["one_time_password"]
    assert [w["code"] for w in created["warnings"]] == ["directory.account_pending"]
    row = await user_row("diak.le")
    assert row.auth_source == "local" and row.password_hash is not None
    c, r = await login(app, "diak.le", created["one_time_password"])
    assert r.status_code == 200 and r.json()["must_change_password"] is True
    assert (await c.post("/api/v1/auth/password", json={"current_password": created["one_time_password"], "new_password": OWN_PW})).status_code == 204
    # the DC is up again: the next one-time password switches the user
    dc.write_files()
    r = await admin.post(f"/api/v1/users/{created['id']}/password", json={})
    assert r.status_code == 200 and r.json()["warnings"] == []
    assert (await user_row("diak.le")).auth_source == "ldap"
    assert dc.password_of("diak.le") == r.json()["one_time_password"]
    await settle()


async def test_unreachable_domain_controller_while_creating(app, admin, dc):
    PolicyMock.down = True
    created = await create(admin, "diak.nincs")
    assert created["auth_source"] == "local" and [w["code"] for w in created["warnings"]] == ["directory.account_pending"]
    assert (await login(app, "diak.nincs", created["one_time_password"]))[1].status_code == 200
    await settle()


async def test_admin_reset_switches_a_user_from_before_the_domain(app, admin, dc):
    dc.write_files()
    (dc.share / "info.json").unlink()
    old = await create(admin, "diak.regi", password=STRONG)  # made while there was no domain
    assert old["auth_source"] == "local"
    dc.write_files()
    assert (await login(app, "diak.regi", STRONG))[1].status_code == 200  # still local: the SMP password works
    r = await admin.post(f"/api/v1/users/{old['id']}/password", json={})
    assert r.status_code == 200, r.text
    otp = r.json()["one_time_password"]
    assert otp and r.json()["warnings"] == []
    row = await user_row("diak.regi")
    assert row.auth_source == "ldap" and row.password_hash is None and row.must_change_password is True
    assert dc.password_of("diak.regi") == otp and dc.attr("diak.regi", "pwdLastSet") == ["0"]
    assert (await login(app, "diak.regi", STRONG))[1].status_code == 401  # the old SMP password is gone
    assert (await login(app, "diak.regi", otp))[1].status_code == 200
    entry = (await admin.get("/api/v1/audit", params={"action": "core.user.password_reset"})).json()[0]
    assert entry["details"] == {"one_time_password": True, "as": "admin", "directory": True}
    # a typed password on a domain user: set in the domain, to be changed at first logon
    r = await admin.post(f"/api/v1/users/{old['id']}/password", json={"password": "Masik-Jelszo-55"})
    assert r.status_code == 200 and r.json()["one_time_password"] is None
    assert dc.password_of("diak.regi") == "Masik-Jelszo-55" and dc.attr("diak.regi", "pwdLastSet") == ["0"]
    assert (await user_row("diak.regi")).otp_secret is None
    await settle()


async def test_class_teacher_reset_switches_the_student(app, admin, dc):
    (dc.share / "info.json").unlink()
    b10 = (await admin.post("/api/v1/groups", json={"name": "10.B", "kind": "class"})).json()
    mine = await create(admin, "diak.mine", group_ids=[b10["id"]])
    assert mine["auth_source"] == "local"
    dc.write_files()
    async with login_as(app, admin, "osztalyfonok", [{"role": "teacher"}]) as teacher:
        me = (await teacher.get("/api/v1/auth/me")).json()
        await admin.put(f"/api/v1/groups/{b10['id']}/teachers", json=[me["id"]])
        listed = {u["username"]: u for u in (await teacher.get("/api/v1/users")).json()["items"]}
        assert listed["diak.mine"]["can_reset_password"] is True
        r = await teacher.post(f"/api/v1/users/{mine['id']}/password", json={})
        assert r.status_code == 200, r.text
        otp = r.json()["one_time_password"]
        assert dc.password_of("diak.mine") == otp and dc.attr("diak.mine", "pwdLastSet") == ["0"]
        assert (await user_row("diak.mine")).auth_source == "ldap"
        # a domain user stays resettable, by the same rules
        r = await teacher.post(f"/api/v1/users/{mine['id']}/password", json={})
        assert r.status_code == 200 and dc.password_of("diak.mine") == r.json()["one_time_password"]
        assert (await teacher.post(f"/api/v1/users/{me['id']}/password", json={})).status_code == 403
    await settle()


async def test_a_reset_reaches_the_users_own_account_even_when_its_remembered_dn_is_now_anothers(app, admin, dc):
    """A sync moves and renames accounts and stores their new DNs only at its end: the DN remembered for one user can
    name another user's account by then. The password goes to the account with the user's objectGUID."""
    from smp.modules.directory.models import DirectoryObject

    a, b = await create(admin, "diak.a", password=STRONG), await create(admin, "diak.b", password=STRONG)
    await settle()
    b_dn = dc.user_dn("diak.b")
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DirectoryObject).where(DirectoryObject.smp_key == a["id"]))).scalar_one()
        row.dn = b_dn  # A's account moved away and B's took its old place
        await s.commit()
    r = await admin.post(f"/api/v1/users/{a['id']}/password", json={})
    assert r.status_code == 200, r.text
    assert dc.password_of("diak.a") == r.json()["one_time_password"] and dc.password_of("diak.b") == STRONG
    assert b["id"] != a["id"]
    await settle()


async def test_a_reset_waits_for_a_running_sync(app, admin, dc):
    import asyncio

    created = await create(admin, "diak.var")
    await settle()
    row = await user_row("diak.var")
    async with dirservice.directory_lock(row.org_id):  # a sync of the school is running
        task = asyncio.create_task(admin.post(f"/api/v1/users/{created['id']}/password", json={"password": "Masik-Jelszo-55"}))
        await asyncio.sleep(0.5)
        assert not task.done() and dc.password_of("diak.var") != "Masik-Jelszo-55"
    r = await task
    assert r.status_code == 200, r.text
    assert dc.password_of("diak.var") == "Masik-Jelszo-55"
    await settle()


async def test_a_class_changing_passwords_during_a_sync_leaves_connections_for_the_others(app, admin, dc):
    import asyncio

    names = [f"diak.{c}" for c in "abcdef"]
    for name in names:
        await create(admin, name, password=STRONG)
    # nothing may still hold a connection when they are counted below: the syncs, then what these publish
    await settle()
    await app.state.bus.drain()
    await app.state.registry.get("domainjoin").service.idle()
    row = await user_row(names[0])

    async def change(name: str) -> None:
        async with db.sessionmaker()() as s:
            user = (await s.execute(select(User).where(User.username == name))).scalar_one()
            await passwords.change_password(s, user, STRONG, "Masik-Jelszo-55")
            await s.commit()

    pool = db.engine().pool
    assert isinstance(pool, QueuePool)
    before = pool.checkedout()
    async with dirservice.directory_lock(row.org_id):  # a sync of the school is running
        tasks = [asyncio.create_task(change(name)) for name in names]
        # Count once all of them queue for their turn: under load, some still read (with a connection) after a second.
        gate = dirservice._waiting[asyncio.get_running_loop()][row.org_id]
        async with asyncio.timeout(60):
            while len(gate._waiters or ()) < len(tasks):
                assert not any(t.done() for t in tasks)
                await asyncio.sleep(0.01)
        assert not any(t.done() for t in tasks)
        assert pool.checkedout() == before + 1  # the lock's own
    await asyncio.gather(*tasks)
    assert {dc.password_of(name) for name in names} == {"Masik-Jelszo-55"}
    await settle()


async def test_reset_unlocks_the_account(app, admin, dc):
    created = await create(admin, "diak.zar")
    dc.raw(dc.user_dn("diak.zar"))["lockoutTime"] = [b"133000000000000000"]
    r = await admin.post(f"/api/v1/users/{created['id']}/password", json={})
    assert r.status_code == 200
    assert dc.attr("diak.zar", "lockoutTime") == ["0"]
    await settle()


async def test_policy_rejection_of_a_typed_password(app, admin, dc):
    created = await create(admin, "diak.szabaly")
    before = dc.password_of("diak.szabaly")
    # SMP accepts letters + digits; the domain wants three classes
    r = await admin.post(f"/api/v1/users/{created['id']}/password", json={"password": "kutyaskutya77"})
    assert r.status_code == 422 and r.json()["code"] == "directory.password_rejected"
    assert "Constraint violation" in r.json()["params"]["reason"]
    assert dc.password_of("diak.szabaly") == before
    # SMP's own rules come first and have their own codes
    r = await admin.post(f"/api/v1/users/{created['id']}/password", json={"password": "rovid"})
    assert r.status_code == 422 and r.json()["code"] != "directory.password_rejected"
    # creating with such a password is refused too, and nothing is created
    r = await admin.post("/api/v1/users", json={"username": "diak.gyenge", "password": "kutyaskutya77", "roles": [{"role": "student"}]})
    assert r.status_code == 422 and r.json()["code"] == "directory.password_rejected"
    assert (await admin.get("/api/v1/users", params={"q": "diak.gyenge"})).json()["total"] == 0
    await settle()


async def test_reset_of_a_domain_user_needs_the_domain(app, admin, dc):
    created = await create(admin, "diak.le2")
    before = dc.password_of("diak.le2")
    PolicyMock.down = True
    r = await admin.post(f"/api/v1/users/{created['id']}/password", json={})
    assert r.status_code == 503 and r.json()["code"] == "directory.unavailable"
    assert dc.password_of("diak.le2") == before
    (dc.share / "info.json").unlink()
    r = await admin.post(f"/api/v1/users/{created['id']}/password", json={})
    assert r.status_code == 503 and r.json()["code"] == "directory.unavailable"
    # nothing was lost on the SMP side either
    assert (await user_row("diak.le2")).auth_source == "ldap"
    await settle()


async def test_own_password_change_with_the_domain_down_or_locked(app, admin, dc):
    await create(admin, "diak.baj")
    dc.set_password_directly("diak.baj", OWN_PW)
    c, r = await login(app, "diak.baj", OWN_PW)
    assert r.status_code == 200
    body = {"current_password": OWN_PW, "new_password": STRONG}
    dc.forced["diak.baj@ad.test"] = "locked"
    r = await c.post("/api/v1/auth/password", json=body)
    assert r.status_code == 423 and r.json()["code"] == "auth.account_locked"
    dc.forced["diak.baj@ad.test"] = "unavailable"
    r = await c.post("/api/v1/auth/password", json=body)
    assert r.status_code == 503 and r.json()["code"] == "directory.unavailable"
    assert dc.password_of("diak.baj") == OWN_PW
    await settle()


# --------------------------------------------------------------------------- import


def _xlsx(rows) -> bytes:
    wb = Workbook()
    ws = wb.active
    assert isinstance(ws, Worksheet)
    ws.append(list(HEADERS["hu"]))
    for r in rows:
        ws.append(list(r))
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


async def test_import_makes_domain_accounts(app, admin, dc):
    data = _xlsx([("Egy Diák", "imp.egy", "9.A"), ("Két Diák", "imp.ketto", "9.A"), ("Három Diák", "imp.harom", "")])
    r = await admin.post("/api/v1/users/import", content=data, headers={"content-type": XLSX_MIME})
    assert r.status_code == 200, r.text
    assert r.json()["warnings"] == [] and len(r.json()["created"]) == 3
    slips = (await admin.get("/api/v1/users/credentials.xlsx")).content
    from openpyxl import load_workbook

    ws = load_workbook(io.BytesIO(slips)).active
    assert isinstance(ws, Worksheet)
    rows = [tuple(c.value for c in row) for row in ws.iter_rows()]
    for name in ("imp.egy", "imp.ketto", "imp.harom"):
        row = await user_row(name)
        assert row.auth_source == "ldap" and row.password_hash is None
        otp = dc.password_of(name)
        assert otp and any(otp in line for line in rows)  # the slip shows what the domain has
        assert dc.attr(name, "pwdLastSet") == ["0"]
    entry = (await admin.get("/api/v1/audit", params={"action": "core.user.import"})).json()[0]
    assert entry["details"]["directory"] == 3
    await settle()


async def test_import_with_the_domain_down_stays_local(app, admin, dc):
    PolicyMock.down = True
    r = await admin.post("/api/v1/users/import", content=_xlsx([("Egy Diák", "imp.le", "")]), headers={"content-type": XLSX_MIME})
    assert r.status_code == 200
    assert [w["code"] for w in r.json()["warnings"]] == ["directory.account_pending"] and r.json()["warnings"][0]["params"] == {"count": 1}
    row = await user_row("imp.le")
    assert row.auth_source == "local" and row.password_hash is not None
    await settle()


# --------------------------------------------------------------------------- nothing changes without a domain


async def test_without_a_domain_everything_stays_local(app, admin, org):
    assert get_settings().ad_domain == ""
    created = await create(admin, "diak.helyi")
    assert created["auth_source"] == "local" and created["warnings"] == []
    assert (await login(app, "diak.helyi", created["one_time_password"]))[1].status_code == 200
    r = await admin.post(f"/api/v1/users/{created['id']}/password", json={})
    assert r.status_code == 200 and r.json()["warnings"] == []
    assert (await user_row("diak.helyi")).auth_source == "local"
    assert not await db_audit("directory.password_set")


async def db_audit(action: str):
    async with db.sessionmaker()() as s:
        return (await s.execute(select(AuditLog).where(AuditLog.action == action))).scalars().all()
