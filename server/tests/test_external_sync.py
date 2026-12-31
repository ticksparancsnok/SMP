# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The read-only sync from an external domain controller (modules/directory/external.py).

The fake DC of test_directory_support.py does not know the transitive-membership matching rule the sync asks the DC
for, so the directory is a hand-made stand-in for the connection: it answers the three searches the sync makes (a group by name, a group by DN,
the users in a group, nested groups included)."""

from __future__ import annotations

import re
import uuid
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.models import AuditLog, AuthSession, ModuleSetting, RoleAssignment, User
from smp.core.orgs import the_school
from smp.modules.directory import ldapconn, lookup
from smp.modules.directory.external import sync_external
from smp.modules.directory.ldapclient import Entry
from smp.modules.directory.ldapconn import DirectoryError, DirInfo, Readiness
from smp.modules.directory.ldapdir import norm_dn
from smp.modules.directory.models import KIND_ROLEGROUP, KIND_USER, DirectoryObject
from tests.conftest import make_building
from tests.test_directory_support import BASE, sid_bytes

STUDENTS_DN = f"CN=Students,OU=Groups,{BASE}"
STAFF_DN = f"CN=Staff\\, All,OU=Groups,{BASE}"  # a comma in the CN: the DN needs escaping in a filter and in a path
ONE_YEAR_DN = f"CN=Year 1,OU=Groups,{BASE}"  # nested in Students


class FakeAD:
    """Groups and users of an external domain; users are added with `user()`, groups with `group()`."""

    def __init__(self) -> None:
        self.groups: dict[str, dict] = {}
        self.users: dict[str, dict] = {}
        self.guid_searches: list[str] = []  # the objects looked up by objectGUID (does it still exist?)
        self.search_fails = False  # those lookups are refused
        self._rid = 1000
        self.group(STUDENTS_DN, "Students")
        self.group(STAFF_DN, "Staff")
        self.group(ONE_YEAR_DN, "Year1")
        self.groups[STUDENTS_DN]["members"].append(ONE_YEAR_DN)  # a nested group

    def _next(self) -> int:
        self._rid += 1
        return self._rid

    def group(self, dn: str, sam: str) -> None:
        self.groups[dn] = {"sam": sam, "guid": uuid.uuid4(), "rid": self._next(), "members": []}

    def user(self, sam: str, *groups: str, name: str = "", mail: str = "", uac: int = 512) -> str:
        dn = f"CN={sam},OU=People,{BASE}"
        self.users[dn] = {"sam": sam, "guid": uuid.uuid4(), "rid": self._next(), "name": name or sam.title(), "mail": mail,
                          "uac": uac}
        for g in groups:
            self.groups[g]["members"].append(dn)
        return dn

    def reachable(self, group_dn: str) -> set[str]:
        out: set[str] = set()
        todo = [group_dn]
        while todo:
            g = todo.pop()
            for m in self.groups.get(g, {}).get("members", []):
                if m in self.groups:
                    todo.append(m)
                else:
                    out.add(m)
        return out

    # -- the connection the sync sees
    def entry(self, dn: str, d: dict, attrs: dict[str, str]) -> Entry:
        raw = {k: [v.encode()] for k, v in attrs.items() if v != ""}
        raw["objectGUID"] = [d["guid"].bytes_le]
        raw["objectSid"] = [sid_bytes(d["rid"])]
        return Entry(dn, raw)

    def search(self, conn: SimpleNamespace, base: str, flt: str) -> list[Entry]:
        conn.result = {"result": 0}
        if self.search_fails and flt.startswith("(objectGUID="):
            conn.result = {"result": 50, "description": "insufficientAccessRights"}
            return []
        if m := re.fullmatch(r"\(&\(objectClass=group\)\(sAMAccountName=(.*)\)\)", flt):
            return [self.entry(dn, g, {"sAMAccountName": g["sam"]}) for dn, g in self.groups.items()
                    if g["sam"].lower() == m.group(1).lower()]
        if flt == "(objectClass=group)":
            hit = [dn for dn in self.groups if norm_dn(dn) == norm_dn(base)]
            if not hit:
                conn.result = {"result": 32, "description": "noSuchObject"}
            return [self.entry(dn, self.groups[dn], {"sAMAccountName": self.groups[dn]["sam"]}) for dn in hit]
        if m := re.fullmatch(r"\(&\(objectCategory=person\)\(objectClass=user\)\(memberOf:1\.2\.840\.113556\.1\.4\.1941:=(.*)\)\)", flt):
            gdn = m.group(1).replace("\\28", "(").replace("\\29", ")").replace("\\2a", "*").replace("\\5c", "\\")
            return [self.entry(dn, u, {"sAMAccountName": u["sam"], "displayName": u["name"], "mail": u["mail"],
                                       "userAccountControl": str(u["uac"])})
                    for dn, u in self.users.items() if dn in self.reachable(gdn)]
        if m := re.fullmatch(r"\(objectGUID=((?:\\[0-9a-f]{2}){16})\)", flt):  # one object, by its GUID
            want = uuid.UUID(bytes_le=bytes.fromhex(m.group(1).replace("\\", "")))
            self.guid_searches.append(str(want))
            return [self.entry(dn, d, {"userAccountControl": str(d.get("uac", ""))}) for dn, d in [*self.users.items(), *self.groups.items()] if d["guid"] == want]
        raise AssertionError(f"unexpected search {flt!r}")

    def connection(self) -> SimpleNamespace:
        conn = SimpleNamespace(result={"result": 0})
        conn.paged_search = lambda base, flt, attributes, page_size: self.search(conn, base, flt)
        return conn


@pytest.fixture
def ad(monkeypatch, tmp_path):
    fake = FakeAD()
    info = DirInfo("ad.test", BASE, "AD", "smp-sync", f"OU=SMP,{BASE}", "ldaps://dc.ad.test:636", str(tmp_path / "ca"), str(tmp_path / "pw"))
    monkeypatch.setattr(ldapconn, "readiness", lambda school=None: Readiness("ok", info))

    @contextmanager
    def connect(school=None, *, patient=False):
        yield fake.connection()

    monkeypatch.setattr(ldapconn, "service_connection", connect)
    lookup._staff_group_sids.clear()
    yield fake
    lookup._staff_group_sids.clear()


class Bus:
    def __init__(self) -> None:
        self.events: list = []

    async def publish(self, ev) -> None:
        self.events.append(ev)


async def settings(org, student: str = "Students", staff: str = "Staff") -> None:
    async with db.sessionmaker()() as s:
        await s.merge(ModuleSetting(org_id=org.id, module="directory",
                                    data={"external_student_group": student, "external_staff_group": staff}))
        await s.commit()


async def sync(org, bus: Bus | None = None) -> dict:
    async with db.sessionmaker()() as s:
        school = await the_school(s)
    assert school is not None
    return await sync_external(SimpleNamespace(bus=bus), school)


async def get_user(name: str) -> User | None:
    async with db.sessionmaker()() as s:
        return (await s.execute(select(User).where(User.username == name))).scalar_one_or_none()


async def stored_user(name: str) -> User:
    """get_user() for a user that must exist."""
    u = await get_user(name)
    assert u is not None
    return u


def roles_of(u: User) -> set[tuple[str, bool]]:
    return {(r.role, r.building_id is None and r.room_id is None) for r in u.roles}


async def mk_local(org, name: str, *, auth="local", external_id=None, local_only=False, roles=()) -> User:
    async with db.sessionmaker()() as s:
        u = User(org_id=org.id, username=name, display_name=name, auth_source=auth, external_id=external_id,
                 local_only=local_only, password_hash="x" if auth == "local" else None,
                 roles=[RoleAssignment(org_id=org.id, role=r, building_id=b) for r, b in roles])
        s.add(u)
        await s.commit()
        return u


async def test_creates_users_with_roles_and_mapping(app, org, ad):
    ad.user("Anna", STUDENTS_DN, name="Kiss Anna", mail="anna@ad.test")
    ad.user("bela", ONE_YEAR_DN)  # a student through the nested group
    ad.user("Tanar1", STAFF_DN, name="Nagy Tanar")
    await settings(org)
    bus = Bus()
    counts = await sync(org, bus)
    assert counts | {"errors": []} == {"users": 3, "created": 3, "updated": 0, "disabled": 0, "enabled": 0, "skipped": 0,
                                       "students": 2, "staff": 1, "errors": []}
    anna, bela, tanar = await stored_user("anna"), await stored_user("bela"), await stored_user("tanar1")
    assert (anna.auth_source, anna.password_hash, anna.must_change_password, anna.otp_secret) == ("ldap", None, False, None)
    assert (anna.display_name, anna.email, anna.disabled) == ("Kiss Anna", "anna@ad.test", False)
    assert anna.external_id == str(ad.users[f"CN=Anna,OU=People,{BASE}"]["guid"])
    assert roles_of(anna) == {("student", True)} == roles_of(bela)
    assert roles_of(tanar) == {("teacher", True)}
    assert sorted(e.subject for e in bus.events) == ["core.user.created"] * 3

    async with db.sessionmaker()() as s:
        rows = {r.sam_account_name: r for r in (await s.execute(select(DirectoryObject).where(DirectoryObject.kind == KIND_USER))).scalars()}
        found = await lookup.user_by_sid(s, org.id, "S-1-5-21-111-222-333-" + str(ad.users[f"CN=Anna,OU=People,{BASE}"]["rid"]))
    assert set(rows) == {"Anna", "bela", "Tanar1"} and rows["Anna"].smp_key == str(anna.id)
    assert found is not None and found.username == "anna"


async def test_env_groups_stand_in_while_the_settings_are_empty(app, org, ad, monkeypatch):
    from smp.core.config import get_settings
    ad.user("anna", STUDENTS_DN)
    ad.user("tom", STAFF_DN)
    monkeypatch.setattr(get_settings(), "ext_dc_student_group", "Students")
    monkeypatch.setattr(get_settings(), "ext_dc_staff_group", "Staff")
    await settings(org, "", "")  # nothing set in Settings -> Directory
    counts = await sync(org)
    assert counts["students"] == 1 and counts["staff"] == 1
    await settings(org, "Students", "")  # a Settings value wins; the empty staff field still takes the env group
    assert (await sync(org))["staff"] == 1


async def test_second_run_changes_nothing_and_a_change_is_picked_up(app, org, ad):
    ad.user("anna", STUDENTS_DN, name="Kiss Anna")
    await settings(org)
    await sync(org)
    bus = Bus()
    assert (await sync(org, bus)) | {"errors": []} == {"users": 1, "created": 0, "updated": 0, "disabled": 0, "enabled": 0,
                                                       "skipped": 0, "students": 1, "staff": 0, "errors": []}
    assert bus.events == []
    ad.users[f"CN=anna,OU=People,{BASE}"]["name"] = "Kiss Anna Maria"
    assert (await sync(org, bus))["updated"] == 1
    assert (await stored_user("anna")).display_name == "Kiss Anna Maria"
    assert [e.subject for e in bus.events] == ["core.user.updated"]


async def test_roles_follow_the_groups_and_only_those_roles(app, org, ad):
    b, _ = await make_building("Main")
    u1 = ad.user("anna", STUDENTS_DN)
    ad.user("bela", STUDENTS_DN)
    ad.user("tanar2", STAFF_DN)  # keeps the staff group from being empty
    await settings(org)
    await sync(org)
    # anna gets, besides her synced role, assignments the sync must never touch
    async with db.sessionmaker()() as s:
        anna = (await s.execute(select(User).where(User.username == "anna"))).scalar_one()
        s.add_all([RoleAssignment(org_id=org.id, user_id=anna.id, role="manager", building_id=uuid.UUID(b)),
                   RoleAssignment(org_id=org.id, user_id=anna.id, role="student", building_id=uuid.UUID(b))])
        await s.commit()
    # anna moves from the students to the staff
    ad.groups[STUDENTS_DN]["members"].remove(u1)
    ad.groups[STAFF_DN]["members"].append(u1)
    counts = await sync(org)
    assert counts["updated"] == 1 and counts["disabled"] == 0
    anna = await stored_user("anna")
    assert roles_of(anna) == {("teacher", True), ("manager", False), ("student", False)}  # school-wide student gone
    assert roles_of(await stored_user("bela")) == {("student", True)}

    # she leaves the staff group too: the teacher role goes; she has other roles, so she stays enabled
    ad.groups[STAFF_DN]["members"].remove(u1)
    await sync(org)
    anna = await stored_user("anna")
    assert roles_of(anna) == {("manager", False), ("student", False)} and anna.disabled is False


async def audits(action: str) -> list[AuditLog]:
    async with db.sessionmaker()() as s:
        return list((await s.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))).scalars())


async def test_the_audit_names_what_changed_for_each_user(app, org, ad):
    anna = ad.user("anna", STUDENTS_DN)
    bela = ad.user("bela", STUDENTS_DN)
    ad.user("tanar3", STAFF_DN)
    await settings(org)
    await sync(org)
    ad.groups[STUDENTS_DN]["members"].remove(anna)
    ad.groups[STAFF_DN]["members"].append(anna)
    ad.users[bela]["sam"] = "bela.k"
    assert (await sync(org))["updated"] == 2
    entry = (await audits("directory.external_sync"))[-1]
    assert entry.details is not None and entry.details["updated"] == 2
    assert sorted(entry.details["changes"], key=lambda c: c["user"]) == [
        {"user": "anna", "roles_added": ["teacher"], "roles_removed": ["student"]},
        {"user": "bela.k", "fields": ["username"], "old_username": "bela"},
    ]


async def test_a_reused_logon_name_does_not_take_over_the_old_user(app, org, ad):
    """A user bound to a directory object that was deleted keeps nothing for a new account of the same name: the new one is
    skipped (audited once), and the old user, kept enabled only by a role SMP gave it, is disabled and logged out."""
    boss_dn = ad.user("boss", STAFF_DN)
    ad.user("keeper", STUDENTS_DN)  # a group that returns nobody removes nothing: keep one member in each
    ad.user("tanar", STAFF_DN)
    await settings(org)
    await sync(org)
    old_guid = str(ad.users[boss_dn]["guid"])
    async with db.sessionmaker()() as s:
        boss = (await s.execute(select(User).where(User.username == "boss"))).scalar_one()
        s.add(RoleAssignment(org_id=org.id, user_id=boss.id, role="unit_manager"))
        s.add(AuthSession(org_id=org.id, user_id=boss.id, token_hash="b" * 64, expires_at=boss.created_at))
        await s.commit()
    # the account is deleted in the directory; someone new gets the logon name, as a student
    del ad.users[boss_dn]
    ad.groups[STAFF_DN]["members"].remove(boss_dn)
    new_dn = ad.user("boss", STUDENTS_DN)
    new_guid = str(ad.users[new_dn]["guid"])
    counts = await sync(org)
    boss = await stored_user("boss")
    assert boss.external_id == old_guid and boss.disabled is True and counts["disabled"] == 1 and counts["skipped"] == 1
    assert roles_of(boss) == {("unit_manager", True)}  # nothing of the student's, and the SMP role is not touched
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(AuthSession))).first() is None  # logged out
    assert not await audits("directory.external_rebind")
    (entry,) = await audits("directory.external_rebind_refused")
    assert (entry.target_type, entry.target_id, entry.actor_name) == ("user", str(boss.id), "directory")
    assert entry.details == {"user": "boss", "bound_guid": old_guid, "new_guid": new_guid, "dn": new_dn,
                             "roles": ["teacher", "unit_manager"]}  # what it held when the new account showed up
    assert "boss" in (await audits("directory.external_sync"))[-1].details["disabled"]
    await sync(org)
    assert len(await audits("directory.external_rebind_refused")) == 1  # once, not at every run
    assert (await stored_user("boss")).disabled is True


async def test_a_domain_user_bound_to_no_object_yet_is_found_by_name(app, org, ad):
    boss = await mk_local(org, "boss", auth="ldap", roles=[("unit_manager", None)])  # a domain user, not bound yet
    dn = ad.user("boss", STAFF_DN)
    await settings(org)
    await sync(org)
    u = await stored_user("boss")
    assert (u.id, u.external_id, u.disabled) == (boss.id, str(ad.users[dn]["guid"]), False)
    assert roles_of(u) == {("unit_manager", True), ("teacher", True)}


async def test_a_user_with_an_smp_role_who_left_the_groups_stays_while_the_object_exists(app, org, ad):
    dn = ad.user("it.admin", STAFF_DN)
    ad.user("tanar", STAFF_DN)
    await settings(org)
    await sync(org)
    async with db.sessionmaker()() as s:
        u = (await s.execute(select(User).where(User.username == "it.admin"))).scalar_one()
        s.add(RoleAssignment(org_id=org.id, user_id=u.id, role="admin"))
        await s.commit()
    ad.groups[STAFF_DN]["members"].remove(dn)  # out of the groups, but the account still exists
    counts = await sync(org)
    u = await stored_user("it.admin")
    assert (u.disabled, counts["disabled"], roles_of(u)) == (False, 0, {("admin", True)})
    assert ad.guid_searches == [str(ad.users[dn]["guid"])]  # asked whether it still exists, and it does
    # disabled there: disabled here too, though it is in no group any more
    ad.users[dn]["uac"] = 514
    assert (await sync(org))["disabled"] == 1 and (await stored_user("it.admin")).disabled is True
    ad.users[dn]["uac"] = 512
    async with db.sessionmaker()() as s:  # an admin lets the user in again
        (await s.execute(select(User).where(User.username == "it.admin"))).scalar_one().disabled = False
        await s.commit()
    assert (await sync(org))["disabled"] == 0
    # a failed lookup concludes nothing
    del ad.users[dn]
    ad.search_fails = True
    assert (await sync(org))["disabled"] == 0 and (await stored_user("it.admin")).disabled is False
    ad.search_fails = False
    assert (await sync(org))["disabled"] == 1 and (await stored_user("it.admin")).disabled is True


async def test_a_user_who_left_both_groups_is_disabled_and_enabled_again(app, org, ad):
    dn = ad.user("anna", STUDENTS_DN)
    ad.user("keeper", STUDENTS_DN)  # a group that returns nobody removes nothing, so keep one member
    await settings(org)
    await sync(org)
    async with db.sessionmaker()() as s:
        anna = await stored_user("anna")
        s.add(AuthSession(org_id=org.id, user_id=anna.id, token_hash="h" * 64, expires_at=anna.created_at))
        await s.commit()
    ad.groups[STUDENTS_DN]["members"].remove(dn)
    counts = await sync(org)
    anna = await stored_user("anna")
    assert (counts["disabled"], anna.disabled, anna.roles) == (1, True, [])
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(AuthSession))).first() is None  # logged out
    assert (await sync(org))["disabled"] == 0  # not again

    ad.groups[STUDENTS_DN]["members"].append(dn)  # back
    counts = await sync(org)
    anna = await stored_user("anna")
    assert (counts["enabled"], anna.disabled, roles_of(anna)) == (1, False, {("student", True)})


async def test_a_user_disabled_in_the_directory_is_disabled(app, org, ad):
    ad.user("anna", STUDENTS_DN)
    ad.user("bela", STUDENTS_DN)
    await settings(org)
    await sync(org)
    ad.users[f"CN=anna,OU=People,{BASE}"]["uac"] = 512 | 2
    counts = await sync(org)
    assert counts["disabled"] == 1 and (await stored_user("anna")).disabled and not (await stored_user("bela")).disabled
    ad.users[f"CN=anna,OU=People,{BASE}"]["uac"] = 512
    assert (await sync(org))["enabled"] == 1 and not (await stored_user("anna")).disabled


async def test_an_admin_disabled_user_is_not_enabled_by_the_sync_and_a_new_disabled_one_is_not_made(app, org, ad):
    ad.user("anna", STUDENTS_DN)
    ad.user("old", STUDENTS_DN, uac=514)  # disabled in the directory from the start
    await settings(org)
    counts = await sync(org)
    assert counts["created"] == 1 and counts["skipped"] == 1 and await get_user("old") is None
    async with db.sessionmaker()() as s:
        anna = (await s.execute(select(User).where(User.username == "anna"))).scalar_one()
        anna.disabled = True  # by hand
        await s.commit()
    await sync(org)
    assert (await stored_user("anna")).disabled is True


async def test_a_local_user_with_the_same_name_is_not_taken_over(app, org, ad):
    local = await mk_local(org, "anna", roles=[("student", None)])
    ad.user("anna", STAFF_DN)
    ad.user("bela", STUDENTS_DN)
    await settings(org)
    counts = await sync(org)
    assert (counts["skipped"], counts["created"]) == (1, 1)
    anna = await stored_user("anna")
    assert (anna.id, anna.auth_source, anna.external_id, anna.password_hash) == (local.id, "local", None, "x")
    assert roles_of(anna) == {("student", True)}  # no teacher role from the directory
    await sync(org)
    assert (await stored_user("anna")).external_id is None


async def test_a_domain_user_is_found_by_name_and_local_only_users_are_never_touched(app, org, ad):
    await mk_local(org, "anna", auth="ldap", roles=[("student", None)])  # a domain user from before, no external id yet
    bg = ad.user("breakglass", STUDENTS_DN)
    ad.user("anna", STUDENTS_DN)
    await mk_local(org, "breakglass", auth="ldap", local_only=True, external_id=str(ad.users[bg]["guid"]))
    await mk_local(org, "gone", auth="ldap", local_only=True, external_id=str(uuid.uuid4()), roles=[])
    await settings(org)
    counts = await sync(org)
    assert (counts["created"], counts["skipped"]) == (0, 1)
    assert (await stored_user("anna")).external_id == str(ad.users[f"CN=anna,OU=People,{BASE}"]["guid"])
    for name in ("breakglass", "gone"):
        u = await stored_user(name)
        assert u.local_only and u.disabled is False and u.display_name == name
    assert roles_of(await stored_user("breakglass")) == set()


async def test_a_missing_group_changes_nothing_for_its_role(app, org, ad):
    anna = ad.user("anna", STUDENTS_DN)
    ad.user("keeper", STUDENTS_DN)
    ad.user("tanar1", STAFF_DN)
    await settings(org)
    await sync(org)
    await settings(org, staff="Stafff")  # a typo
    ad.groups[STUDENTS_DN]["members"].remove(anna)  # anna left the students; the staff group is unknown
    counts = await sync(org)
    assert len(counts["errors"]) == 1 and "Stafff" in counts["errors"][0]
    tanar = await stored_user("tanar1")
    assert roles_of(tanar) == {("teacher", True)} and tanar.disabled is False  # not stripped, not disabled
    anna = await stored_user("anna")
    assert anna.roles == [] and anna.disabled is False  # the student role followed; nobody is disabled while a group is missing

    await settings(org, student="Nope", staff="Nope2")
    counts = await sync(org)
    assert len(counts["errors"]) == 2 and counts["users"] == 0
    assert roles_of(await stored_user("tanar1")) == {("teacher", True)}


async def test_groups_by_dn_and_only_what_is_configured(app, org, ad):
    ad.user("anna", STUDENTS_DN)
    ad.user("tanar1", STAFF_DN)
    await settings(org, student="", staff=STAFF_DN)  # the staff group by DN (with an escaped comma), no student mapping
    counts = await sync(org)
    assert (counts["users"], counts["students"], counts["staff"], counts["errors"]) == (1, 0, 1, [])
    assert await get_user("anna") is None and roles_of(await stored_user("tanar1")) == {("teacher", True)}
    await settings(org, student="", staff="")
    assert (await sync(org))["users"] == 0


async def test_unusable_names_and_a_taken_address_are_skipped_not_fatal(app, org, ad):
    ad.user("bad name", STUDENTS_DN)
    ad.user("anna", STUDENTS_DN, mail="Shared@ad.test")
    ad.user("bela", STUDENTS_DN, mail="shared@ad.test")
    await settings(org)
    counts = await sync(org)
    assert (counts["skipped"], counts["created"]) == (1, 2)
    mails = {(await stored_user(n)).email for n in ("anna", "bela")}
    assert mails == {None, "Shared@ad.test"} or mails == {None, "shared@ad.test"}  # one account per address


async def test_the_staff_group_sid_is_stored_for_the_agents(app, org, ad):
    ad.user("tanar1", STAFF_DN)
    await settings(org)
    await sync(org)
    sid = "S-1-5-21-111-222-333-" + str(ad.groups[STAFF_DN]["rid"])
    async with db.sessionmaker()() as s:
        assert await lookup.staff_group_sid(s, org.id) == sid
        row = (await s.execute(select(DirectoryObject).where(DirectoryObject.kind == KIND_ROLEGROUP))).scalar_one()
        assert (row.smp_key, row.object_sid) == ("staff", sid)
    await sync(org)  # idempotent
    # the staff mapping is switched off: the SID is gone
    await settings(org, staff="")
    await sync(org)
    async with db.sessionmaker()() as s:
        assert await lookup.staff_group_sid(s, org.id) is None


async def test_an_unreachable_directory_raises_and_changes_nothing(app, org, ad, monkeypatch):
    ad.user("anna", STUDENTS_DN)
    await settings(org)
    await sync(org)

    @contextmanager
    def down(school=None, *, patient=False):
        raise DirectoryError("directory.unavailable", "cannot reach the domain controller")
        yield

    monkeypatch.setattr(ldapconn, "service_connection", down)
    with pytest.raises(DirectoryError):
        await sync(org)
    assert roles_of(await stored_user("anna")) == {("student", True)}


async def test_a_group_that_returns_no_members_removes_nothing(app, org, ad):
    ad.user("anna", STUDENTS_DN)
    ad.user("tanar1", STAFF_DN)
    await settings(org)
    await sync(org)
    ad.groups[STAFF_DN]["members"].clear()  # e.g. the bind account cannot read the members
    counts = await sync(org)
    assert len(counts["errors"]) == 1 and "no members" in counts["errors"][0] and "Staff" in counts["errors"][0]
    tanar = await stored_user("tanar1")
    assert roles_of(tanar) == {("teacher", True)} and tanar.disabled is False
    ad.groups[STUDENTS_DN]["members"].clear()
    ad.groups[ONE_YEAR_DN]["members"].clear()
    assert len((await sync(org))["errors"]) == 2
    assert roles_of(await stored_user("anna")) == {("student", True)}


async def test_an_empty_group_nobody_holds_the_role_of_is_no_error(app, org, ad):
    ad.user("anna", STUDENTS_DN)
    await settings(org)
    assert (await sync(org))["errors"] == []  # the staff group is empty and nobody is staff yet
