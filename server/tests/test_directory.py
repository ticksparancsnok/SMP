# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Directory sync, the parts that need no database: names, the desired state, and the reconcile against a fake
domain controller (tests/test_directory_support.py). The database, API, CLI and service tests
are in test_directory_service.py."""

from __future__ import annotations

import copy
import itertools
import threading
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from smp.core.config import get_settings
from smp.modules.directory import desired, ldapconn, naming
from smp.modules.directory.ldapclient import MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, Entry, LdapError
from smp.modules.directory.ldapconn import DirectoryError
from smp.modules.directory.ldapdir import LdapDir, WriteRefused, is_below, norm_dn, parse_guid, parse_sid
from smp.modules.directory.service import _work
from smp.modules.directory.snapshot import SBuilding, SComputer, SGroup, Snapshot, SRoom, SUser
from smp.modules.directory.sync import MapEntry, Outcome
from tests.test_directory_support import BASE, SMP_OU, SYNC_DN, SYNC_PASSWORD, DirMock, FakeDC, UnreachableMock, sid_bytes

USERS = f"OU=Users,{SMP_OU}"
STAFF = f"OU=Staff,{USERS}"
STUDENTS = f"OU=Students,{USERS}"
DISABLED = f"OU=Disabled,{USERS}"
GROUPS = f"OU=Groups,{SMP_OU}"
ROLES = f"OU=Roles,{SMP_OU}"
COMPUTERS = f"OU=Computers,{SMP_OU}"
STAFF_ROLES = frozenset({"admin", "unit_manager", "manager", "teacher"})
T0 = datetime(2026, 1, 1, tzinfo=UTC)
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
_clock = itertools.count()


def _created() -> datetime:
    return T0 + timedelta(seconds=next(_clock))


def su(username: str, *roles, display: str = "", disabled: bool = False, local_only: bool = False) -> SUser:
    """A user of the snapshot. Each role is "teacher" or (role, room_id, building_id)."""
    assignments = tuple((r, None, None) if isinstance(r, str) else r for r in (roles or ("student",)))
    if roles == ((),):
        assignments = ()
    return SUser(uuid.uuid4(), username, display or username.title(), None, disabled, local_only, _created(), assignments)


def norole(username: str) -> SUser:
    return SUser(uuid.uuid4(), username, username.title(), None, False, False, _created(), ())


def building(name: str) -> SBuilding:
    return SBuilding(uuid.uuid4(), name, _created())


def room(name: str, b: SBuilding | None) -> SRoom:
    return SRoom(uuid.uuid4(), name, b.id if b else None, _created())


def group(name: str, *members: SUser, description: str = "") -> SGroup:
    return SGroup(uuid.uuid4(), name, description, _created(), frozenset(m.id for m in members))


# --------------------------------------------------------------------------- the fake DC and the plumbing


@pytest.fixture
def dc(tmp_path, monkeypatch):
    """A fake domain controller, published in a share directory, and the module pointed at it."""
    from smp.modules.directory.service import service

    if service._loop_task is not None:  # the app's own timer must not run a real sync while a domain is "configured"
        service._loop_task.cancel()
        service._loop_task = None
    fake = FakeDC(tmp_path / "dc-share")
    monkeypatch.setenv(ldapconn.SHARE_DIR_ENV, str(fake.share))
    monkeypatch.setattr(get_settings(), "ad_domain", "ad.test")
    previous = ldapconn.set_connection_factory(fake.factory)
    monkeypatch.setattr(ldapconn, "CONNECT_RETRY_DELAYS_S", ())
    yield fake
    ldapconn.set_connection_factory(previous)


class Sim:
    """Runs the sync (service._work, what the service runs in its thread) over plain data."""

    def __init__(self, dc: FakeDC, snap: Snapshot | None = None) -> None:
        self.dc = dc
        self.snap = snap or Snapshot()
        self.mapping: dict[tuple[str, str], MapEntry] = {}
        self.now = NOW
        self.retention = 30
        self.elsewhere: dict[str, str] = {}  # objectGUID -> the other unit (same domain) that has it mapped

    def run(self, only: set[uuid.UUID] | None = None) -> Outcome:
        self.dc.clear_writes()
        out = _work(self.dc.info, self.snap, self.mapping, STAFF_ROLES, self.retention,
                    {str(u) for u in only} if only is not None else None, self.now, elsewhere=self.elsewhere)
        self.mapping = {k: m for k, m in self.mapping.items() if not m.drop}
        return out

    def clean(self) -> Outcome:
        out = self.run()
        assert out.fatal is None and not out.errors, (out.fatal, [e.message for e in out.errors])
        return out

    def user(self, username: str) -> SUser:
        return next(u for u in self.snap.users if u.username == username)

    def entry(self, kind: str, key) -> MapEntry:
        return self.mapping[(kind, str(key))]


def outside(dc: FakeDC) -> dict:
    """Everything that is not strictly below OU=SMP, to compare before and after."""
    return {dn: copy.deepcopy(e) for dn, e in dc.server.dit.items() if not is_below(dn, SMP_OU)}


def school() -> Snapshot:
    """A small school: two buildings, rooms, a teacher, a manager, two students, a class."""
    main, annex = building("Main"), building("Annex")
    r1, r2 = room("Lab 1", main), room("Gym", None)
    teacher = su("tanar", "teacher", display="Tanar Tamas")
    manager = su("vezeto", ("manager", None, main.id), display="Vezeto Viktor")
    anna, bela = su("anna", "student", display="Anna Kiss"), su("bela", "student", display="Bela Nagy")
    cls = group("10.B", anna, bela, description="Tenth grade")
    return Snapshot([teacher, manager, anna, bela], [cls], [main, annex], [r1, r2])


# --------------------------------------------------------------------------- names


def test_sam_valid():
    assert naming.sam_valid("anna") and naming.sam_valid("a" * 20) and naming.sam_valid("a.b-c_d")
    assert not naming.sam_valid("a" * 21)
    for bad in ("", " a", "a ", "a.", "...", "a@b", 'a"b', "a/b", "a\\b", "a[b", "a:b", "a;b", "a|b", "a=b", "a,b", "a+b",
                "a*b", "a?b", "a<b", "a>b", "a\x01b"):
        assert not naming.sam_valid(bad), bad
    assert naming.sam_valid("a" * 18 + "😀") and not naming.sam_valid("a" * 19 + "😀")  # the emoji is two UTF-16 units


def test_names_are_cut_to_the_domains_limits_in_utf16_units():
    """Samba counts a CN's 64, a displayName's 256 and a description's 1024 in UTF-16 units: an emoji is two."""
    assert naming.utf16_len("aé😀") == 4 and naming.cut_utf16("😀" * 40, 64) == "😀" * 32
    assert naming.cut_utf16("a" + "😀" * 40, 64) == "a" + "😀" * 31  # never half a character
    assert naming.cut_utf16("short", 64) == "short" and naming.cut_utf16("ab", 0) == ""
    cn = naming.clean_rdn("Kiss Anna " + "🎉" * 60)
    assert naming.utf16_len(cn) <= naming.RDN_MAX and cn.startswith("Kiss Anna 🎉")
    long = naming.suffixed("🎉" * 60, "key")
    assert naming.utf16_len(long) <= naming.RDN_MAX and long.endswith(")")
    snap = school()
    snap.users.append(su("emoji", "student", display="🎉" * 300))
    out = desired.build(snap, desired.BuildContext(domain="ad.test", staff_roles=STAFF_ROLES))
    u = next(d for d in out.users if d.username == "emoji")
    assert naming.utf16_len(u.display_name) <= 256 and naming.utf16_len(u.name) <= naming.RDN_MAX


def test_generated_sam_is_short_valid_stable_and_avoids_taken():
    key = str(uuid.uuid4())
    sam = naming.generated_sam("a.very.long.username.indeed", key, set())
    assert sam and len(sam) <= 20 and naming.sam_valid(sam) and naming.is_generated_sam(sam)
    assert naming.generated_sam("a.very.long.username.indeed", key, set()) == sam  # same every run
    other = naming.generated_sam("a.very.long.username.indeed", key, {sam.lower()})
    assert other and other != sam and naming.sam_valid(other)
    forbidden = naming.generated_sam("kiss@iskola,hu", key, set())
    assert forbidden and naming.sam_valid(forbidden) and "@" not in forbidden and "," not in forbidden
    assert naming.generated_sam("...", key, set()) and naming.sam_valid(naming.generated_sam("...", key, set()) or "")
    assert not naming.is_generated_sam("anna") and not naming.is_generated_sam(naming.deleted_sam("x"))


def test_upn_and_group_names():
    assert naming.upn_of_username("anna", "ad.test") == "anna@ad.test"
    assert naming.upn_of_username("a b@c", "ad.test") == "a_b_c@ad.test"  # an old name with an @ is made safe
    assert naming.role_group_sam("unit_manager") == "SMP-UnitManagers"
    bid = uuid.UUID("0123456789abcdef0123456789abcdef")
    assert naming.building_group_sam(bid, "teacher") == "B012345-Teachers"
    assert naming.class_group_sam(bid) == "G-01234567"
    assert len(naming.clean_rdn("x" * 100)) == naming.RDN_MAX and naming.clean_rdn("  \x01 ") == "_"


def test_name_allocator_is_deterministic_and_case_insensitive():
    a = naming.NameAllocator(("No building",))
    assert a.take("Main", "1") == "Main"
    second = a.take("MAIN", "2")
    assert second != "MAIN" and second.startswith("MAIN (") and len(second) <= naming.RDN_MAX
    assert a.take("no building", "3") != "no building"
    b = naming.NameAllocator(("No building",))
    b.take("Main", "1")
    assert b.take("MAIN", "2") == second  # same key, same suffix
    long = naming.NameAllocator()
    long.take("x" * 64, "1")
    assert len(long.take("x" * 64, "2")) <= 64


def test_names_samba_treats_as_equal():
    assert naming.clean_rdn("  Kiss \t  Anna  ") == "Kiss Anna"
    same = [("Kiss Anna", "Kiss  Anna"), ("Kiss Anna", "kiss anna "), ("Σίσυφος", "σίσυφοσ"), ("Ügyeletes", "ÜGYELETES")]
    for one, other_name in same:
        assert naming.rdn_key(one) == naming.rdn_key(other_name), (one, other_name)
    assert naming.rdn_key("Straße") != naming.rdn_key("STRASSE")  # one character each: Samba does not make ß "SS"
    assert naming.same_rdn_but_spacing("Kiss  Anna", "Kiss Anna") and not naming.same_rdn_but_spacing("Kiss Anna", "Kiss Anna")
    assert not naming.same_rdn_but_spacing("kiss anna", "Kiss Anna") and not naming.same_rdn_but_spacing(None, "x")
    a = naming.NameAllocator()
    assert a.take("Kiss Anna", "1") == "Kiss Anna"
    for n, other in enumerate(("Kiss  Anna", "KISS ANNA", "kiss anna ")):
        assert a.take(other, str(n + 2)).startswith(f"{other.rstrip()} (")
    sigma = naming.NameAllocator()
    sigma.take("Informatika σ", "1")
    assert sigma.take("Informatika ς", "2") != "Informatika ς"


def test_name_allocator_lets_a_claimed_name_stay_with_its_holder():
    a = naming.NameAllocator()
    a.claim("Kiss Anna", "newer")  # has it in the directory already
    first = a.take("Kiss  Anna", "older")  # comes first in the order, but the name is taken
    assert first != "Kiss  Anna" and first.startswith("Kiss  Anna (")
    assert a.take("Kiss Anna", "newer") == "Kiss Anna"


# --------------------------------------------------------------------------- the desired state


def build(snap: Snapshot, **kw) -> desired.Desired:
    return desired.build(snap, desired.BuildContext(domain="ad.test", staff_roles=STAFF_ROLES, **kw))


def test_placement_staff_students_disabled():
    main = building("Main")
    r = room("Lab", main)
    users = {
        "t": su("t", "teacher"),
        "tr": su("tr", ("teacher", r.id, None)),  # a teacher only in one room is staff too
        "m": su("m", ("manager", None, main.id)),
        "a": su("a", "admin"),
        "s": su("s", "student"),
        "sm": su("sm", "student", "teacher"),  # any staff role makes staff
        "n": norole("n"),
    }
    d = build(Snapshot(list(users.values()), [], [main], [r]))
    where = {u.username: u for u in d.users}
    assert [where[k].ou for k in ("t", "tr", "m", "a", "s", "sm", "n")] == [
        "staff", "staff", "staff", "staff", "students", "staff", "disabled"]
    assert where["n"].disabled and not where["s"].disabled and not where["t"].disabled


def test_a_user_named_like_a_builtin_account_is_skipped_with_a_warning():
    guest, ok = su("Guest", "teacher"), su("anna", "teacher")
    d = build(Snapshot([guest, ok], [], [], []))
    assert [u.username for u in d.users] == ["anna"]
    assert d.skipped[str(guest.id)] and str(guest.id) in d.present_users
    assert any("'Guest'" in w and "built-in" in w for w in d.warnings)


def test_local_only_is_excluded_and_a_disabled_user_has_a_disabled_account():
    keep, local, off = su("keep", "teacher"), su("admin", "admin", local_only=True), su("off", "teacher", disabled=True)
    d = build(Snapshot([keep, local, off], [], [], []))
    assert {u.username for u in d.users} == {"keep", "off"}
    assert str(local.id) not in d.present_users
    assert next(u for u in d.users if u.username == "off").disabled
    assert next(u for u in d.users if u.username == "off").ou == "staff"  # its OU still follows its roles
    assert all(str(local.id) not in g.members for g in d.groups)


def test_role_groups_staff_group_and_building_groups():
    main, annex = building("Main"), building("Annex")
    r = room("Lab", main)
    t_room = su("t1", ("teacher", r.id, None))
    t_org = su("t2", "teacher")
    mgr = su("m1", ("manager", None, main.id))
    stu = su("s1", ("student", None, annex.id))
    d = build(Snapshot([t_room, t_org, mgr, stu], [], [main, annex], [r]))
    groups = {g.sam: g for g in d.groups}
    for sam in ("SMP-Admins", "SMP-UnitManagers", "SMP-Managers", "SMP-Teachers", "SMP-Students", "SMP-Staff"):
        assert groups[sam].ou == "roles" and groups[sam].kind == "rolegroup"
    assert groups["SMP-Teachers"].members == {str(t_room.id), str(t_org.id)}
    assert groups["SMP-Managers"].members == {str(mgr.id)}
    assert groups["SMP-Staff"].members == {str(t_room.id), str(t_org.id), str(mgr.id)}  # everyone in OU=Staff
    assert groups["SMP-Students"].members == {str(stu.id)}
    # per building: only the roles that can be assigned at building or room scope; a room counts for its building
    b = lambda bld, role: groups[naming.building_group_sam(bld.id, role)]  # noqa: E731
    assert b(main, "teacher").members == {str(t_room.id)}  # the org-wide teacher is in no building group
    assert b(main, "manager").members == {str(mgr.id)}
    assert b(annex, "student").members == {str(stu.id)}
    assert b(main, "student").members == frozenset()
    assert naming.building_group_sam(main.id, "admin") not in groups  # admin is org-only
    assert b(main, "manager").name == "Main - Managers"
    assert len({g.sam.lower() for g in d.groups}) == len(d.groups)


def test_class_groups_and_members():
    anna, bela = su("anna"), su("bela")
    gone = su("local", "admin", local_only=True)
    g = group("10.B", anna, bela, gone, description="x")
    d = build(Snapshot([anna, bela, gone], [g], [], []))
    cg = next(x for x in d.groups if x.kind == "group")
    assert cg.ou == "groups" and cg.name == "10.B" and cg.sam == f"G-{g.id.hex[:8]}"
    assert cg.members == {str(anna.id), str(bela.id)} and cg.description == "10.B: x"


def test_room_ous_and_name_clashes():
    main = building("Main")
    twin = building("main")  # the same name, case-insensitively
    clash = building("No building")
    r1, r2, r3 = room("Lab", main), room("lab", main), room("Gym", None)
    d = build(Snapshot([], [], [main, twin, clash], [r1, r2, r3]))
    ous = {o.key: o for o in d.ous}
    names = [ous[f"b:{b.id}"].name for b in (main, twin, clash)]
    assert names[0] == "Main" and len({n.lower() for n in names}) == 3 and "No building" not in names
    assert ous[f"r:{r1.id}"].parent == f"b:{main.id}" and ous[f"r:{r3.id}"].parent == "nobuilding"
    assert ous[f"r:{r1.id}"].name != ous[f"r:{r2.id}"].name
    assert [o.key for o in d.ous][:10] == ["users", "staff", "students", "guests", "disabled", "groups", "roles", "computers",
                                           "nobuilding", "unassigned"]


def test_user_names_collisions_and_stability():
    long_a, long_b = su("a.very.long.username.1"), su("a.very.long.username.1x")
    plain, dup = su("Anna"), su("anna")
    outside_sam, outside_upn = su("kovacs"), su("szabo")
    snap = Snapshot([long_a, long_b, plain, dup, outside_sam, outside_upn], [], [], [])
    ctx = dict(taken_sam={"kovacs"}, taken_upn={"szabo@ad.test"})
    d = build(snap, **ctx)
    by = {u.username: u for u in d.users}
    assert by["Anna"].sam == "Anna"  # first come, first served
    assert "anna" not in by and str(dup.id) in d.skipped and str(dup.id) in d.present_users  # the same UPN, case-insensitively
    assert len(by["a.very.long.username.1"].sam) <= 20 and by["a.very.long.username.1"].sam != by["a.very.long.username.1x"].sam
    assert by["kovacs"].sam != "kovacs"  # taken outside OU=SMP: a generated name, still logs on by UPN
    assert by["kovacs"].upn == "kovacs@ad.test"
    assert "szabo" not in by and d.skipped[str(outside_upn.id)] and str(outside_upn.id) in d.present_users
    sams = [u.sam.lower() for u in d.users] + [g.sam.lower() for g in d.groups]
    assert len(sams) == len(set(sams))
    # stable: with the names the accounts have now, nothing changes, even when the plain name would be free again
    kept = {u.key: u.sam for u in d.users}
    again = desired.build(snap, desired.BuildContext(domain="ad.test", staff_roles=STAFF_ROLES, mapped_sam=kept,
                                                     taken_sam={"kovacs"}, taken_upn={"szabo@ad.test"}))
    assert {u.key: u.sam for u in again.users} == kept


def test_a_group_name_taken_in_the_domain_skips_the_group_not_the_run():
    snap = school()
    cls_sam = naming.class_group_sam(snap.groups[0].id)
    d = build(snap, taken_sam={cls_sam.lower(), "smp-staff"})
    assert f"g:{snap.groups[0].id}" in d.skipped_groups and "staff" in d.skipped_groups
    assert not any(g.sam in (cls_sam, "SMP-Staff") for g in d.groups) and len(d.warnings) == 2


def test_a_user_cannot_take_a_group_name():
    snap = Snapshot([su("SMP-Staff", "teacher")], [], [], [])
    d = build(snap)
    assert d.users[0].sam != "SMP-Staff" and any(g.sam == "SMP-Staff" for g in d.groups)


# --------------------------------------------------------------------------- DN helpers and the write guard


def test_is_below_is_not_fooled_by_escaped_commas():
    assert is_below(f"CN=x,{SMP_OU}", SMP_OU) and is_below("CN=x, OU=SMP, DC=ad,DC=test", SMP_OU)
    assert not is_below(SMP_OU, SMP_OU) and not is_below(BASE, SMP_OU)
    assert not is_below(f"CN=x\\,OU=SMP,{BASE}", SMP_OU)  # one RDN whose value contains "OU=SMP"
    assert not is_below(f"CN=x,OU=SMP2,{BASE}", SMP_OU) and not is_below(f"CN=x,CN=Users,{BASE}", SMP_OU)
    assert norm_dn("CN=A\\, B , OU=X") == "cn=a\\, b,ou=x"


def test_the_adapter_refuses_every_write_outside_the_managed_ou(dc):
    with ldapconn.service_connection() as conn:
        ld = LdapDir(conn, dc.info)
        before = outside(dc)
        outsider = f"CN=Administrator,CN=Users,{BASE}"
        for call in (
            lambda: ld.add(f"CN=x,CN=Users,{BASE}", ["top", "user"], {"sAMAccountName": "x"}),
            lambda: ld.add(f"CN=x\\,OU=SMP,{BASE}", ["top", "user"], {"sAMAccountName": "x"}),
            lambda: ld.add(SMP_OU, ["top", "organizationalUnit"], {}),  # the root itself is not below itself
            lambda: ld.modify(outsider, {"description": ["x"]}),
            lambda: ld.change_members(f"CN=Domain Admins,CN=Users,{BASE}", [outsider], []),
            lambda: ld.rename(outsider, "CN=other", None),
            lambda: ld.delete(outsider),
            lambda: ld.delete(SMP_OU),
        ):
            with pytest.raises(WriteRefused):
                call()
        # moving something of ours out of OU=SMP is refused as well
        ld.add(f"OU=A,{SMP_OU}", ["top", "organizationalUnit"], {"ou": "A"})
        with pytest.raises(WriteRefused):
            ld.rename(f"OU=A,{SMP_OU}", "OU=A", f"CN=Users,{BASE}")
        assert ld.writes == {"add": 1}  # only the legitimate one was counted
        assert outside(dc) == before


# --------------------------------------------------------------------------- the reconcile


def test_full_sync_builds_the_layout(dc):
    sim = Sim(dc, school())
    out = sim.clean()
    assert out.writes["add"] > 20 and out.counts["users"] == 4
    assert dc.names_under(USERS) == ["OU=Disabled", "OU=Guests", "OU=Staff", "OU=Students"]
    assert dc.names_under(STAFF) == ["CN=Tanar Tamas", "CN=Vezeto Viktor"]
    assert dc.names_under(STUDENTS) == ["CN=Anna Kiss", "CN=Bela Nagy"]
    assert dc.names_under(GROUPS) == ["CN=10.B"]
    assert dc.names_under(COMPUTERS) == ["OU=Annex", "OU=Main", "OU=No building", "OU=Unassigned"]
    main = next(b for b in sim.snap.buildings if b.name == "Main")
    lab = next(r for r in sim.snap.rooms if r.name == "Lab 1")
    assert dc.names_under(f"OU=Main,{COMPUTERS}") == ["OU=Lab 1"]
    assert dc.has(f"OU=Gym,OU=No building,{COMPUTERS}")
    roles = dc.names_under(ROLES)
    for cn in ("CN=SMP-Admins", "CN=SMP-Teachers", "CN=SMP-Staff", "CN=Main - Managers", "CN=Annex - Students"):
        assert cn in roles
    assert len(roles) == 7 + 2 * 3
    dn, attrs = dc.find("anna")
    assert dn == f"CN=Anna Kiss,{STUDENTS}" and attrs["userPrincipalName"] == ["anna@ad.test"]
    assert attrs["displayName"] == ["Anna Kiss"] and attrs["userAccountControl"] == ["512"]
    assert dc.raw(dn)["unicodePwd"] and dc.raw(dn)["pwdLastSet"] == [b"0"]  # an unusable password, must change at logon
    # the mapping has the GUID and SID of what was made
    m = sim.entry("user", sim.user("anna").id)
    assert m.guid and m.sid is not None and m.sid.startswith("S-1-5-21-111-222-333-") and m.sam == "anna" and m.dn == dn
    assert (("ou", f"r:{lab.id}") in sim.mapping) and ("ou", f"b:{main.id}") in sim.mapping
    # memberships
    assert dc.members("G-" + sim.snap.groups[0].id.hex[:8]) == {f"CN=Anna Kiss,{STUDENTS}", f"CN=Bela Nagy,{STUDENTS}"}
    assert dc.members("SMP-Staff") == {f"CN=Tanar Tamas,{STAFF}", f"CN=Vezeto Viktor,{STAFF}"}
    assert dc.members(naming.building_group_sam(main.id, "manager")) == {f"CN=Vezeto Viktor,{STAFF}"}
    assert dc.members("SMP-Students") == {f"CN=Anna Kiss,{STUDENTS}", f"CN=Bela Nagy,{STUDENTS}"}


def test_second_run_writes_nothing(dc):
    sim = Sim(dc, school())
    sim.clean()
    out = sim.run()
    assert out.total_writes == 0 and not out.errors and dc.writes == []
    # a third run from scratch (the mapping lost, as after a restored database) adopts everything and still writes nothing
    guids = {k: m.guid for k, m in sim.mapping.items()}
    sim.mapping = {}
    out = sim.run()
    assert out.total_writes == 0 and not out.errors and dc.writes == []
    assert {k: m.guid for k, m in sim.mapping.items()} == guids


def test_the_user_without_roles_goes_to_disabled_and_a_role_change_moves_the_user(dc):
    sim = Sim(dc, Snapshot([norole("nora"), su("tom", "student")], [], [], []))
    sim.clean()
    dn, attrs = dc.find("nora")
    assert dn == f"CN=Nora,{DISABLED}" and attrs["userAccountControl"] == ["514"]
    guid = sim.entry("user", sim.user("nora").id).guid
    # nora becomes a teacher, tom a user with no role
    nora, tom = sim.user("nora"), sim.user("tom")
    sim.snap.users = [SUser(**{**nora.__dict__, "assignments": (("teacher", None, None),)}),
                      SUser(**{**tom.__dict__, "assignments": ()})]
    out = sim.clean()
    assert out.writes["move"] == 2 and out.writes["add"] == 0
    assert dc.has(f"CN=Nora,{STAFF}") and not dc.has(dn) and dc.has(f"CN=Tom,{DISABLED}")
    assert dc.find("nora")[1]["userAccountControl"] == ["512"] and dc.find("tom")[1]["userAccountControl"] == ["514"]
    assert sim.entry("user", nora.id).guid == guid  # a move, not delete + create
    assert dc.members("SMP-Staff") == {f"CN=Nora,{STAFF}"}
    assert dc.members("SMP-Teachers") == {f"CN=Nora,{STAFF}"} and dc.members("SMP-Students") == set()


def test_user_changes_are_modifies(dc):
    sim = Sim(dc, Snapshot([su("anna", display="Anna Kiss")], [], [], []))
    sim.clean()
    guid = sim.entry("user", sim.user("anna").id).guid
    a = sim.user("anna")
    sim.snap.users = [SUser(**{**a.__dict__, "display_name": "Anna Szabo", "email": "anna@example.org", "disabled": True})]
    out = sim.clean()
    assert out.writes["move"] == 1  # the CN follows the display name
    dn, attrs = dc.find("anna")
    assert dn == f"CN=Anna Szabo,{STUDENTS}" and attrs["mail"] == ["anna@example.org"] and attrs["userAccountControl"] == ["514"]
    assert sim.entry("user", a.id).guid == guid
    sim.snap.users = [a]  # enabled again, mail removed
    sim.clean()
    attrs = dc.find("anna")[1]
    assert attrs["userAccountControl"] == ["512"] and "mail" not in attrs
    assert sim.run().total_writes == 0


def test_room_move_is_one_modify_dn_and_children_follow(dc):
    sim = Sim(dc, school())
    sim.clean()
    lab = next(r for r in sim.snap.rooms if r.name == "Lab 1")
    annex = next(b for b in sim.snap.buildings if b.name == "Annex")
    lab_dn = f"OU=Lab 1,OU=Main,{COMPUTERS}"
    pc = f"CN=PC-01,{lab_dn}"  # a computer account Phase 9 will have put there
    dc.add_entry(pc, {"objectClass": ["top", "computer"], "sAMAccountName": "PC-01$",
                                    "objectGUID": [uuid.uuid4().bytes_le], "objectSid": [sid_bytes(3000)]})
    guid = sim.entry("ou", f"r:{lab.id}").guid
    sim.snap.rooms = [SRoom(lab.id, lab.name, annex.id, lab.created_at) if r.id == lab.id else r for r in sim.snap.rooms]
    out = sim.clean()
    assert dict(out.writes) == {"move": 1}
    assert dc.has(f"OU=Lab 1,OU=Annex,{COMPUTERS}") and not dc.has(lab_dn)
    assert dc.has(f"CN=PC-01,OU=Lab 1,OU=Annex,{COMPUTERS}") and not dc.has(pc)  # the child came along
    assert sim.entry("ou", f"r:{lab.id}").guid == guid
    assert not any(u["kind"] == "computer" for u in out.unmanaged)  # computer accounts are not "unmanaged"
    assert sim.run().total_writes == 0


def test_building_rename_renames_ou_and_groups_without_losing_members(dc):
    sim = Sim(dc, school())
    sim.clean()
    main = next(b for b in sim.snap.buildings if b.name == "Main")
    guids = {k: m.guid for k, m in sim.mapping.items()}
    sim.snap.buildings = [SBuilding(b.id, "Main Campus", b.created_at) if b.id == main.id else b for b in sim.snap.buildings]
    out = sim.clean()
    assert dc.has(f"OU=Main Campus,{COMPUTERS}") and not dc.has(f"OU=Main,{COMPUTERS}")
    assert dc.has(f"OU=Lab 1,OU=Main Campus,{COMPUTERS}")
    assert "CN=Main Campus - Managers" in dc.names_under(ROLES) and "CN=Main - Managers" not in dc.names_under(ROLES)
    assert out.writes["move"] == 4  # the OU and its three role groups; the sAMAccountNames stay
    assert dc.members(naming.building_group_sam(main.id, "manager")) == {f"CN=Vezeto Viktor,{STAFF}"}
    assert {k: m.guid for k, m in sim.mapping.items()} == guids
    assert sim.run().total_writes == 0


def test_user_delete_disables_renames_and_moves_to_disabled(dc):
    sim = Sim(dc, school())
    sim.clean()
    anna = sim.user("anna")
    guid = sim.entry("user", anna.id).guid
    sim.snap.users = [u for u in sim.snap.users if u.id != anna.id]
    sim.snap.groups = [SGroup(g.id, g.name, g.description, g.created_at, g.member_ids - {anna.id}) for g in sim.snap.groups]
    out = sim.clean()
    sam = naming.deleted_sam(str(anna.id))
    dn, attrs = dc.find(sam)
    assert dn == f"CN={sam},{DISABLED}"
    assert attrs["userAccountControl"] == ["514"] and attrs["description"] == ["deleted in SMP on 2026-11-29"]
    assert attrs["userPrincipalName"] == [f"{sam}@ad.test"]
    with pytest.raises(KeyError):
        dc.find("anna")  # the logon name is free again
    m = sim.entry("user", anna.id)
    assert m.state == "deleted" and m.deleted_at == NOW and m.guid == guid
    assert [a.action for a in out.audits] == ["directory.user.disable"] and out.audits[0].target_id == str(anna.id)
    assert dc.members("SMP-Students") == {f"CN=Bela Nagy,{STUDENTS}"}
    assert out.counts["pending_purge"] == 1 and out.counts["users"] == 3
    assert sim.run().total_writes == 0  # and nothing more happens before the retention ends
    # the logon name can be used by a new user at once
    sim.snap.users.append(su("anna", "student", display="Anna Second"))
    sim.clean()
    assert dc.find("anna")[0] == f"CN=Anna Second,{STUDENTS}"


def test_a_group_deleted_and_recreated_with_the_same_name_in_one_sync_has_no_clash(dc):
    sim = Sim(dc, school())
    sim.clean()
    old = sim.snap.groups[0]
    sim.snap.groups = [SGroup(uuid.uuid4(), old.name, old.description, old.created_at, old.member_ids)]
    sim.clean()  # no "already exists": the old group is deleted before the new one is made
    assert sim.snap.groups[0].id != old.id
    cn = f"CN=10.B,OU=Groups,{SMP_OU}"
    assert [dn for dn in dc.entries(GROUPS) if dn.startswith("CN=10.B,")] == [cn]
    assert dc.members(naming.class_group_sam(sim.snap.groups[0].id)) == {f"CN=Anna Kiss,{STUDENTS}", f"CN=Bela Nagy,{STUDENTS}"}
    assert sim.run().total_writes == 0


def test_a_user_deleted_and_recreated_with_the_same_name_in_one_sync_has_no_clash(dc):
    sim = Sim(dc, school())
    sim.clean()
    old = sim.user("anna")
    new = su("anna", "student", display="Anna Kiss")
    sim.snap.users = [new if u.id == old.id else u for u in sim.snap.users]
    sim.snap.groups = [SGroup(g.id, g.name, g.description, g.created_at, (g.member_ids - {old.id}) | {new.id}) for g in sim.snap.groups]
    sim.clean()
    assert dc.find("anna")[0] == f"CN=Anna Kiss,{STUDENTS}"
    assert dc.has(f"CN={naming.deleted_sam(str(old.id))},{DISABLED}")
    assert dc.members(naming.class_group_sam(sim.snap.groups[0].id)) == {f"CN=Anna Kiss,{STUDENTS}", f"CN=Bela Nagy,{STUDENTS}"}
    assert sim.run().total_writes == 0


def test_a_building_deleted_and_recreated_with_the_same_name_in_one_sync_has_no_clash(dc):
    sim = Sim(dc, school())
    sim.clean()
    old = next(b for b in sim.snap.buildings if b.name == "Main")
    new = SBuilding(uuid.uuid4(), "Main", old.created_at)
    sim.snap.buildings = [new if b.id == old.id else b for b in sim.snap.buildings]
    sim.snap.rooms = [SRoom(r.id, r.name, new.id, r.created_at) if r.building_id == old.id else r for r in sim.snap.rooms]
    sim.snap.users = [su("vezeto", ("manager", None, new.id)) if u.username == "vezeto" else u for u in sim.snap.users]
    sim.clean()
    assert dc.has(f"OU=Lab 1,OU=Main,{COMPUTERS}") and len([d for d in dc.entries(COMPUTERS) if d.startswith("OU=Main")]) == 1
    assert sim.run().total_writes == 0


@pytest.mark.parametrize("new_first", [True, False])
def test_a_new_building_takes_the_name_another_one_gives_up_in_the_same_sync(dc, new_first):
    sim = Sim(dc, school())
    sim.clean()
    old = next(b for b in sim.snap.buildings if b.name == "Main")
    renamed, new = SBuilding(old.id, "Old", old.created_at), SBuilding(uuid.uuid4(), "Main", old.created_at)
    rest = [b for b in sim.snap.buildings if b.id != old.id]
    sim.snap.buildings = [new, renamed, *rest] if new_first else [renamed, *rest, new]
    out = sim.clean()
    assert out.warnings == []
    assert dc.has(f"OU=Lab 1,OU=Old,{COMPUTERS}") and dc.has(f"OU=Main,{COMPUTERS}")
    assert sim.run().total_writes == 0


def test_purge_after_the_retention_period(dc):
    sim = Sim(dc, school())
    sim.clean()
    anna = sim.user("anna")
    sim.snap.users = [u for u in sim.snap.users if u.id != anna.id]
    sim.clean()
    sam = naming.deleted_sam(str(anna.id))
    sim.now = NOW + timedelta(days=29, hours=23)
    out = sim.clean()
    assert dc.find(sam) and out.audits == []
    sim.now = NOW + timedelta(days=30, minutes=1)
    sid = sim.entry("user", anna.id).sid
    out = sim.clean()
    with pytest.raises(KeyError):
        dc.find(sam)
    assert [a.action for a in out.audits] == ["directory.user.purge"] and out.writes["delete"] == 1
    assert sid and out.audits[0].details["sid"] == sid  # what the PCs' leftover profile can still be found by
    assert ("user", str(anna.id)) not in sim.mapping
    assert sim.run().total_writes == 0


def test_purge_honours_the_retention_setting_and_an_account_already_gone(dc):
    sim = Sim(dc, school())
    sim.retention = 1
    sim.clean()
    tom, anna = sim.user("anna"), sim.user("bela")
    sim.snap.users = [u for u in sim.snap.users if u.id not in (tom.id, anna.id)]
    sim.clean()
    dn, _ = dc.find(naming.deleted_sam(str(anna.id)))
    dc.conn.delete(dn)  # someone deleted it by hand
    sim.now = NOW + timedelta(days=2)
    out = sim.clean()
    assert not [k for k in sim.mapping if k[0] == "user" and k[1] in (str(tom.id), str(anna.id))]
    assert out.writes["delete"] == 1  # only the one that still existed


def test_group_room_and_building_deletion(dc):
    sim = Sim(dc, school())
    sim.clean()
    annex = next(b for b in sim.snap.buildings if b.name == "Annex")
    cls_sam = "G-" + sim.snap.groups[0].id.hex[:8]
    sim.snap.groups = []
    sim.snap.rooms = [r for r in sim.snap.rooms if r.name != "Lab 1"]
    sim.snap.buildings = [b for b in sim.snap.buildings if b.id != annex.id]
    out = sim.clean()
    assert dc.names_under(GROUPS) == []
    assert not dc.has(f"OU=Annex,{COMPUTERS}") and not dc.has(f"OU=Lab 1,OU=Main,{COMPUTERS}") and dc.has(f"OU=Main,{COMPUTERS}")
    assert "CN=Annex - Students" not in dc.names_under(ROLES) and "CN=Main - Students" in dc.names_under(ROLES)
    with pytest.raises(KeyError):
        dc.find(cls_sam)
    assert out.writes["delete"] == 1 + 1 + 1 + 3  # the class group, the room, the building OU, its role groups
    assert not out.kept and sim.run().total_writes == 0


def test_a_deleted_ou_that_still_holds_something_is_kept_and_reported(dc):
    sim = Sim(dc, school())
    sim.clean()
    lab = next(r for r in sim.snap.rooms if r.name == "Lab 1")
    lab_dn = f"OU=Lab 1,OU=Main,{COMPUTERS}"
    dc.add_entry(f"CN=PC-01,{lab_dn}", {"objectClass": ["top", "computer"], "sAMAccountName": "PC-01$",
                                                       "objectGUID": [uuid.uuid4().bytes_le]})
    sim.snap.rooms = [r for r in sim.snap.rooms if r.id != lab.id]
    out = sim.clean()
    assert dc.has(lab_dn) and out.kept == [lab_dn]
    out2 = sim.clean()
    assert out2.total_writes == 0 and out2.kept == [lab_dn]


def test_unmanaged_objects_in_the_managed_ou_are_reported_and_left_alone(dc):
    sim = Sim(dc, school())
    sim.clean()
    stray_ou = f"OU=Stray,{SMP_OU}"
    dc.add_entry(stray_ou, {"objectClass": ["top", "organizationalUnit"], "ou": "Stray",
                                          "objectGUID": [uuid.uuid4().bytes_le]})
    stray_user = f"CN=Hand Made,{stray_ou}"
    dc.add_entry(stray_user, {"objectClass": ["top", "person", "organizationalPerson", "user"],
                                            "sAMAccountName": "handmade", "objectGUID": [uuid.uuid4().bytes_le],
                                            "objectSid": [sid_bytes(4000)]})
    stray_group_dn = f"CN=Club,{GROUPS}"
    dc.add_entry(stray_group_dn, {"objectClass": ["top", "group"], "sAMAccountName": "club",
                                                "objectGUID": [uuid.uuid4().bytes_le]})
    snapshot = copy.deepcopy(dict(dc.server.dit))
    out = sim.clean()
    assert out.total_writes == 0
    assert {(u["dn"], u["kind"]) for u in out.unmanaged} == {(stray_ou, "ou"), (stray_user, "user"), (stray_group_dn, "group")}
    assert dict(dc.server.dit) == snapshot  # not a byte changed


def test_accounts_outside_the_managed_ou_are_listed_read_only(dc):
    foreign = dc.add_foreign_user("student1")
    sim = Sim(dc, school())
    before = outside(dc)
    out = sim.clean()
    assert [u["sam"] for u in out.not_managed_users] == ["student1"]  # not Administrator, Guest, krbtgt, smp-sync
    assert out.not_managed_users[0]["dn"] == foreign
    assert outside(dc) == before
    assert all(is_below(dn, SMP_OU) for _, dn in dc.writes)  # every write of the run went into OU=SMP


def test_names_taken_outside_the_managed_ou_are_never_adopted_or_reused(dc):
    foreign = dc.add_foreign_user("anna", upn="anna@ad.test")
    dc.add_foreign_user("kovacs")
    sim = Sim(dc, Snapshot([su("anna"), su("kovacs", display="Kovacs Karoly"), su("tom")], [], [], []))
    before = outside(dc)
    out = sim.clean()
    # "anna": the UPN anna@ad.test is taken by another account: not synced, said so
    assert ("user", str(sim.user("anna").id)) not in sim.mapping
    assert any("anna@ad.test" in w for w in out.warnings)
    # "kovacs": the plain name is taken, so the account has a generated name but the UPN is the user name
    m = sim.entry("user", sim.user("kovacs").id)
    assert m.sam != "kovacs" and m.sam is not None and naming.is_generated_sam(m.sam)
    assert dc.entries()[m.dn]["userPrincipalName"] == ["kovacs@ad.test"]
    assert outside(dc) == before and foreign in before
    gen = m.sam
    # stable across runs
    assert sim.run().total_writes == 0 and sim.entry("user", sim.user("kovacs").id).sam == gen
    # and still the same one when the mapping is lost (it is found by that name again)
    sim.mapping = {}
    assert sim.run().total_writes == 0


def test_a_user_skipped_for_a_name_clash_is_not_deleted_nor_removed_from_groups(dc):
    sim = Sim(dc, school())
    sim.clean()
    anna = sim.user("anna")
    guid = sim.entry("user", anna.id).guid
    dc.add_foreign_user("someone.else", upn="anna@ad.test")  # an account outside OU=SMP now holds anna's logon name
    out = sim.clean()
    assert any("anna@ad.test" in w for w in out.warnings)  # said so
    assert out.total_writes == 0 and sim.entry("user", anna.id).state == "active" and sim.entry("user", anna.id).guid == guid
    assert f"CN=Anna Kiss,{STUDENTS}" in dc.members("SMP-Students")  # still a member, the account is still there


def test_manual_group_members_are_removed_it_is_an_exact_mirror(dc):
    sim = Sim(dc, school())
    sim.clean()
    foreign = dc.add_foreign_user("outsider")
    cls = "G-" + sim.snap.groups[0].id.hex[:8]
    cls_dn = dc.find(cls)[0]
    tanar = f"CN=Tanar Tamas,{STAFF}"
    for member in (foreign, tanar):
        assert dc.conn.modify(cls_dn, {"member": [(MODIFY_ADD, [member])]})
    out = sim.clean()
    assert dc.members(cls) == {f"CN=Anna Kiss,{STUDENTS}", f"CN=Bela Nagy,{STUDENTS}"}
    assert out.writes["members"] == 1
    assert sim.run().total_writes == 0
    # and a member of SMP's own that is missing is added back
    dc.conn.modify(cls_dn, {"member": [(MODIFY_DELETE, [f"CN=Anna Kiss,{STUDENTS}"])]})
    assert sim.clean().writes["members"] == 1 and f"CN=Anna Kiss,{STUDENTS}" in dc.members(cls)


def test_members_are_written_in_chunks(dc):
    users = [su(f"u{i:04}", "student") for i in range(1000)]
    sim = Sim(dc, Snapshot(users, [group("Everyone", *users)], [], []))
    out = sim.clean()
    # SMP-Students and the class group have 1000 members each: 3 chunks of at most 400 each
    assert out.writes["members"] == 6 and out.writes["add"] > 1000
    g = sim.snap.groups[0]
    sim.snap.groups = [SGroup(g.id, g.name, g.description, g.created_at, frozenset(u.id for u in users[:100]))]
    out = sim.clean()  # 900 removals of one group, in chunks
    assert out.writes["members"] == 3 and len(dc.members("G-" + g.id.hex[:8])) == 100
    assert sim.run().total_writes == 0


def test_ranged_member_reads_are_followed():
    class FakeConn:
        def __init__(self) -> None:
            self.result = {"result": 0}
            self.asked: list[str] = []

        def search(self, dn, flt, scope, attributes):
            self.asked.append(attributes[0])
            start = int(attributes[0].split("=")[1].split("-")[0])
            page = [f"CN=u{i},OU=X" for i in range(start, min(start + 2, 5))]
            key = f"member;range={start}-{start + len(page) - 1}" if start + 2 < 5 else f"member;range={start}-*"
            return [Entry(dn, {key: [p.encode() for p in page]})]

    conn = FakeConn()
    ld = LdapDir(conn, SimpleNamespace(smp_ou=SMP_OU))  # type: ignore[arg-type]
    first = {"member;range=0-1": ["CN=u0,OU=X", "CN=u1,OU=X"]}
    assert ld._all_members("CN=g,OU=X", first) == [f"CN=u{i},OU=X" for i in range(5)]
    assert conn.asked == ["member;range=2-*", "member;range=4-*"]


def test_parsing_guid_and_sid():
    g = uuid.uuid4()
    assert parse_guid(g.bytes_le) == str(g)
    assert parse_sid(sid_bytes(1105)) == "S-1-5-21-111-222-333-1105"


# --------------------------------------------------------------------------- errors do not stop a run


def _refusing(dc: FakeDC, *, add=None, modify=None, code=53):
    """A connection factory whose connections refuse the adds / modifies the predicates pick."""

    refuse_add, refuse_modify = add, modify

    class Refusing(DirMock):
        def add(self, dn, attributes):
            if refuse_add and refuse_add(dn, attributes):
                return self._done(code, "refused by test")
            return super().add(dn, attributes)

        def modify(self, dn, changes):
            if refuse_modify and refuse_modify(dn, changes):
                return self._done(code, "refused by test")
            return super().modify(dn, changes)

    def factory(info, user, password):
        return Refusing(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)

    return factory


def test_one_failing_object_does_not_abort_the_run(dc):
    ldapconn.set_connection_factory(_refusing(dc, add=lambda dn, a: a.get("sAMAccountName") == "bad", code=19))
    sim = Sim(dc, Snapshot([su("good1"), su("bad"), su("good2")], [], [], []))
    out = sim.run()
    assert out.fatal is None and len(out.errors) == 1 and "bad" in out.errors[0].message
    assert out.errors[0].user_key == str(sim.user("bad").id)
    assert dc.find("good1") and dc.find("good2")
    # the groups were still done, and the failed user is not touched by the member sync (it is not in the directory)
    assert dc.members("SMP-Students") == {f"CN=Good1,{STUDENTS}", f"CN=Good2,{STUDENTS}"}


def test_an_unexpected_bug_in_one_object_is_an_error_not_a_crash(dc, monkeypatch):
    from smp.modules.directory import sync

    real = sync.Reconciler._ensure_user

    def boom(self, d):
        if d.username == "bug":
            raise ValueError("kaboom")
        return real(self, d)

    monkeypatch.setattr(sync.Reconciler, "_ensure_user", boom)
    sim = Sim(dc, Snapshot([su("ok"), su("bug")], [], [], []))
    out = sim.run()
    assert out.fatal is None and [e.message for e in out.errors] == ["user 'bug': ValueError: kaboom"]
    assert dc.find("ok")


def test_a_bug_outside_the_object_loops_is_a_fatal_internal_error_and_the_mapping_survives(dc, monkeypatch):
    from smp.modules.directory import sync

    monkeypatch.setattr(sync.Reconciler, "_purge", lambda self: 1 / 0)
    sim = Sim(dc, school())
    out = sim.run()
    assert out.fatal and out.fatal.code == "directory.internal" and "ZeroDivisionError" in out.fatal.message
    assert ("user", str(sim.user("anna").id)) in sim.mapping  # what was done before is still known


def test_atomic_add_refused_falls_back_to_steps(dc):
    ldapconn.set_connection_factory(_refusing(dc, add=lambda dn, a: "unicodePwd" in a, code=53))
    sim = Sim(dc, Snapshot([su("anna")], [], [], []))
    sim.clean()
    dn, attrs = dc.find("anna")
    assert attrs["userAccountControl"] == ["512"]  # enabled in the end
    assert dc.raw(dn)["unicodePwd"] and dc.raw(dn)["pwdLastSet"] == [b"0"]


def test_a_failed_step_removes_the_half_made_account(dc):
    ldapconn.set_connection_factory(_refusing(
        dc, add=lambda dn, a: "unicodePwd" in a, modify=lambda dn, ch: "pwdLastSet" in ch, code=53))
    sim = Sim(dc, Snapshot([su("anna")], [], [], []))
    out = sim.run()
    assert len(out.errors) == 1
    with pytest.raises(KeyError):
        dc.find("anna")  # not left behind, enabled and without a password


def test_a_single_user_sync_touches_only_that_user(dc):
    sim = Sim(dc, school())
    sim.clean()
    sim.snap.users.append(su("newbie", "student"))
    sim.snap.groups = []  # a full run would delete the class group: a partial run must not
    out = sim.run(only={sim.user("newbie").id})
    assert out.writes["add"] == 1 and out.writes["delete"] == 0 and not out.errors
    assert dc.find("newbie")
    assert dc.names_under(GROUPS) == ["CN=10.B"]
    assert dc.members("SMP-Students") == {f"CN=Anna Kiss,{STUDENTS}", f"CN=Bela Nagy,{STUDENTS}"}  # memberships wait for the full run


def test_a_domain_that_goes_away_mid_run_is_a_fatal_error(dc):
    calls = {"n": 0}

    class Dropping(DirMock):
        def add(self, dn, attributes):
            calls["n"] += 1
            if calls["n"] > 3:
                raise LdapError("connection reset")
            return super().add(dn, attributes)

    def factory(info, user, password):
        return Dropping(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)

    ldapconn.set_connection_factory(factory)
    sim = Sim(dc, school())
    out = sim.run()
    assert out.fatal and out.fatal.code == "directory.unavailable"
    assert ("ou", "users") in sim.mapping  # what was made before is remembered


# --------------------------------------------------------------------------- the connection


def test_not_configured_and_not_ready(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "ad_domain", "")
    assert ldapconn.readiness().state == "not_configured"
    with pytest.raises(DirectoryError) as e:
        ldapconn.require_ready()
    assert e.value.code == "directory.not_configured" and e.value.status == 409
    monkeypatch.setattr(get_settings(), "ad_domain", "ad.test")
    monkeypatch.setenv(ldapconn.SHARE_DIR_ENV, str(tmp_path / "nothing"))
    assert ldapconn.readiness().state == "dc_not_ready"
    with pytest.raises(DirectoryError) as e:
        ldapconn.require_ready()
    assert e.value.code == "directory.dc_not_ready" and e.value.status == 503
    share = tmp_path / "half"
    share.mkdir()
    (share / "info.json").write_text("{not json")
    monkeypatch.setenv(ldapconn.SHARE_DIR_ENV, str(share))
    assert ldapconn.readiness().state == "dc_not_ready" and "info.json" in ldapconn.readiness().detail


def test_readiness_checks_domain_and_files(dc):
    assert ldapconn.readiness().state == "ok"
    (dc.share / "ca.pem").unlink()
    assert ldapconn.readiness().state == "dc_not_ready" and "ca.pem" in ldapconn.readiness().detail
    dc.write_files()
    get_settings().ad_domain = "other.test"
    assert ldapconn.readiness().state == "dc_not_ready" and "other.test" in ldapconn.readiness().detail


def test_tls_trusts_only_the_dcs_own_ca_and_checks_the_host(dc):
    info = ldapconn.readiness().info
    assert info is not None
    ep = ldapconn._endpoint(info)  # ldaps; libldap checks the certificate against the CA file and the host name
    assert (ep.host, ep.port, ep.starttls, ep.ca_file, ep.tls_name) == ("dc.ad.test", 636, False, info.ca_file, "")


def test_service_connection_retries_and_rereads_the_password(dc, monkeypatch):
    monkeypatch.setattr(ldapconn, "CONNECT_RETRY_DELAYS_S", (0.0, 0.0))
    seen: list[str] = []
    state = {"n": 0}

    def factory(info, user, password):
        seen.append(password)
        state["n"] += 1
        if state["n"] == 1:  # the DC has just rotated the password: the file is right a moment later
            (dc.share / "sync-password").write_text(SYNC_PASSWORD + "\n")
        return DirMock(dc.server, user=SYNC_DN, password=password)

    (dc.share / "sync-password").write_text("stale-password\n")
    ldapconn.set_connection_factory(factory)
    with ldapconn.service_connection() as conn:
        assert conn.bound
    assert seen == ["stale-password", SYNC_PASSWORD]


def test_service_connection_retries_when_the_dc_is_still_starting(dc, monkeypatch):
    monkeypatch.setattr(ldapconn, "CONNECT_RETRY_DELAYS_S", (0.0, 0.0))
    state = {"n": 0}

    class Refusing(DirMock):
        def bind(self) -> bool:
            raise LdapError("connection refused")

    def factory(info, user, password):
        state["n"] += 1
        return (Refusing if state["n"] < 3 else DirMock)(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)

    ldapconn.set_connection_factory(factory)
    with ldapconn.service_connection(patient=True) as conn:  # the background sync
        assert conn.bound
    assert state["n"] == 3
    state["n"] = 0
    with pytest.raises(DirectoryError) as e, ldapconn.service_connection():  # a person is waiting: one attempt
        pass
    assert e.value.code == "directory.unavailable" and state["n"] == 1


def test_service_connection_timeouts_interactive_is_short(dc):
    seen: list[float] = []

    def factory(info, user, password):
        seen.append(info.connect_timeout)
        return DirMock(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)

    ldapconn.set_connection_factory(factory)
    with ldapconn.service_connection():
        pass
    with ldapconn.service_connection(patient=True):
        pass
    assert seen == [ldapconn.INTERACTIVE_CONNECT_TIMEOUT_S, ldapconn.CONNECT_TIMEOUT_S]
    assert ldapconn._endpoint(dc.info).connect_timeout == ldapconn.CONNECT_TIMEOUT_S
    ldapconn.user_bind("a@ad.test", "x")
    assert seen[-1] == ldapconn.INTERACTIVE_CONNECT_TIMEOUT_S  # a logon check is interactive too


def test_service_connection_gives_up_with_a_stable_code(dc, monkeypatch):
    monkeypatch.setattr(ldapconn, "CONNECT_RETRY_DELAYS_S", (0.0,))
    ldapconn.set_connection_factory(lambda info, user, password: DirMock(dc.server, user=SYNC_DN, password="wrong"))
    with pytest.raises(DirectoryError) as e, ldapconn.service_connection(patient=True):
        pass
    assert e.value.code == "directory.bind_failed"

    def refuse(info, user, password):
        return UnreachableMock(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)

    ldapconn.set_connection_factory(refuse)
    with pytest.raises(DirectoryError) as e, ldapconn.service_connection(patient=True):
        pass
    assert e.value.code == "directory.unavailable"


def test_classify_bind_failures():
    c = ldapconn.classify_bind_failure
    msg = lambda code: {"result": 49, "message": f"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data {code}, v4563"}  # noqa: E731
    assert c(msg("52e")) == "bad" and c(msg("525")) == "bad"
    assert c(msg("773")) == "must_change" and c(msg("532")) == "must_change"
    assert c(msg("775")) == "locked"
    assert c(msg("533")) == "disabled" and c(msg("701")) == "disabled"
    assert c({"result": 49, "message": ""}) == "bad" and c({"result": 49, "message": "data 999"}) == "bad"
    assert c({"result": 51, "message": "busy"}) == "unavailable" and c({"result": 1}) == "unavailable"


def test_user_bind(dc):
    assert ldapconn.user_bind("", "x") == "bad" and ldapconn.user_bind("a@ad.test", "") == "bad"  # empty would bind anonymously
    assert ldapconn.user_bind("a@ad.test", "pw\x00") == "bad"

    def factory(info, user, password):
        return DirMock(dc.server, user=SYNC_DN, password=password)

    ldapconn.set_connection_factory(factory)
    assert ldapconn.user_bind("smp-sync@ad.test", SYNC_PASSWORD) == "ok"
    assert ldapconn.user_bind("smp-sync@ad.test", "nope") == "bad"
    ldapconn.set_connection_factory(lambda *a: (_ for _ in ()).throw(RuntimeError("no")))
    assert ldapconn.user_bind("a@ad.test", "x") == "unavailable"

    def down(info, user, password):
        return UnreachableMock(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)

    ldapconn.set_connection_factory(down)
    assert ldapconn.user_bind("a@ad.test", "x") == "unavailable"


def test_logon_checks_pause_while_the_dc_does_not_answer(dc, monkeypatch):
    """A DC that hangs or is down: after a few logon checks in a row that could not reach it, the next ones are refused at
    once for a while instead of each waiting for the timeout (and holding a logon thread)."""
    made: list[str] = []
    dc_down = True

    def factory(info, user, password):
        made.append(user)
        assert info.op_timeout == ldapconn.LOGON_RECEIVE_TIMEOUT_S  # a short timeout for a person who waits
        if dc_down:
            return UnreachableMock(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)
        return DirMock(dc.server, user=SYNC_DN, password=password)

    ldapconn.set_connection_factory(factory)
    for _ in range(ldapconn.LOGON_FAILURES_TO_PAUSE):
        assert ldapconn.user_bind("a@ad.test", "x") == "unavailable"
    assert len(made) == ldapconn.LOGON_FAILURES_TO_PAUSE
    dc_down = False
    made.clear()
    assert ldapconn.user_bind("smp-sync@ad.test", SYNC_PASSWORD) == "unavailable" and made == []  # not even tried
    monkeypatch.setattr(ldapconn, "LOGON_PAUSE_S", 0.0)
    ldapconn._pause.result(ldapconn._dc_key(None), reached=False)  # one more failure, and the pause is over at once
    assert ldapconn.user_bind("smp-sync@ad.test", SYNC_PASSWORD) == "ok" and len(made) == 1
    monkeypatch.setattr(ldapconn, "LOGON_PAUSE_S", 30.0)
    ldapconn._pause.result(ldapconn._dc_key(None), reached=False)
    assert not ldapconn._pause.paused(ldapconn._dc_key(None))  # the answer started the count again


async def test_too_many_waiting_logon_checks_are_refused_not_queued(dc, monkeypatch):
    made: list[str] = []

    def factory(info, user, password):
        made.append(user)
        return DirMock(dc.server, user=SYNC_DN, password=password)

    ldapconn.set_connection_factory(factory)
    monkeypatch.setattr(ldapconn, "_logon_waiting", ldapconn.LOGON_MAX_WAITING)
    assert await ldapconn.user_bind_async("smp-sync@ad.test", SYNC_PASSWORD) == "unavailable"
    with pytest.raises(DirectoryError):
        await ldapconn.account_dn_async(str(uuid.uuid4()))
    assert made == []
    monkeypatch.setattr(ldapconn, "_logon_waiting", 0)
    assert await ldapconn.user_bind_async("smp-sync@ad.test", SYNC_PASSWORD) == "ok" and made == ["smp-sync@ad.test"]


def test_user_bind_when_the_domain_is_not_configured(monkeypatch):
    monkeypatch.setattr(get_settings(), "ad_domain", "")
    assert ldapconn.user_bind("a@ad.test", "x") == "unavailable"


def test_encode_password():
    assert ldapconn.encode_password("Abc") == '"Abc"'.encode("utf-16-le")


async def test_user_bind_async_runs_in_a_thread(dc):
    seen: list[bool] = []

    def factory(info, user, password):
        try:
            import asyncio

            asyncio.get_running_loop()
            seen.append(True)  # called on the event loop: bad
        except RuntimeError:
            seen.append(False)
        return DirMock(dc.server, user=SYNC_DN, password=password)

    ldapconn.set_connection_factory(factory)
    assert await ldapconn.user_bind_async("smp-sync@ad.test", SYNC_PASSWORD) == "ok"
    assert seen == [False] and threading.current_thread() is threading.main_thread()


# --------------------------------------------------------------------------- computer accounts (Phase 9)

WS_TRUST = 0x1000  # userAccountControl of a workstation account


def pc(name: str, r: SRoom | None = None) -> SComputer:
    """A device of the snapshot that has a computer account named `name`, in room `r` (None: no room)."""
    return SComputer(uuid.uuid4(), name, r.id if r else None)


def add_account(dc: FakeDC, name: str, ou_dn: str, *, cn: str | None = None) -> str:
    """The computer account the domain join made (`net offlinejoin provision`): a trust password and SPNs the sync must never touch."""
    dn = f"CN={cn or name},{ou_dn}"
    dc.add_entry(dn, {
        "objectClass": ["top", "person", "organizationalPerson", "user", "computer"], "sAMAccountName": f"{name.upper()}$",
        "userAccountControl": WS_TRUST, "unicodePwd": b"machine-secret", "servicePrincipalName": [f"HOST/{name}", f"HOST/{name}.ad.test"],
        "objectGUID": [uuid.uuid4().bytes_le], "objectSid": [sid_bytes(5000 + len(dc.server.dit))]})
    return dn


def attrs_of(dc: FakeDC, dn: str) -> dict[str, list[str]]:
    """The decoded attributes of an entry (not the binary ones)."""
    return next(a for d, a in dc.entries(BASE).items() if norm_dn(d) == norm_dn(dn))


def secrets_of(dc: FakeDC, dn: str) -> tuple:
    """What the sync must never change about a computer account."""
    e = dc.raw(dn)
    return (e["unicodePwd"], e["servicePrincipalName"], e["sAMAccountName"], e["objectGUID"])


def test_computer_accounts_are_adopted_where_the_join_put_them_and_nothing_is_written(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    gym = next(r for r in snap.rooms if r.name == "Gym")
    sim = Sim(dc, snap)
    sim.clean()  # the layout, the room OUs included
    a, b, c = pc("pc-01", lab1), pc("PC-02", gym), pc("PC-03")
    sim.snap.computers = [a, b, c]
    dn_a = add_account(dc, "PC-01", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    dn_b = add_account(dc, "PC-02", f"OU=Gym,OU=No building,{COMPUTERS}")
    dn_c = add_account(dc, "PC-03", f"OU=Unassigned,{COMPUTERS}")
    before = {dn: secrets_of(dc, dn) for dn in (dn_a, dn_b, dn_c)}
    out = sim.clean()
    assert out.total_writes == 0 and dc.writes == []  # all three are where they belong: adopting is not a write
    assert out.counts["computers"] == 3 and out.counts["computers_pending_purge"] == 0
    for dev in (a, b, c):
        m = sim.entry("computer", dev.device_id)
        assert m.guid and m.sam == f"{dev.name.upper()}$" and m.state == "active"
    assert sim.entry("computer", a.device_id).dn == dn_a
    assert sim.entry("computer", a.device_id).data["buildings"] == [str(lab1.building_id)]
    assert sim.entry("computer", b.device_id).data["buildings"] == []  # a room without a building
    assert not any(u["kind"] == "computer" for u in out.unmanaged)
    assert {dn: secrets_of(dc, dn) for dn in before} == before


def test_a_computer_is_moved_with_its_room_the_same_object_and_nothing_else_is_written(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    gym = next(r for r in snap.rooms if r.name == "Gym")
    annex = next(b for b in snap.buildings if b.name == "Annex")
    sim = Sim(dc, snap)
    sim.clean()
    dev = pc("PC-01", lab1)
    sim.snap.computers = [dev]
    dn = add_account(dc, "PC-01", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    secret = secrets_of(dc, dn)
    sim.clean()
    guid = sim.entry("computer", dev.device_id).guid

    def put(room_id):
        sim.snap.computers = [SComputer(dev.device_id, dev.name, room_id)]

    put(gym.id)  # another room, no building
    out = sim.clean()
    new = f"CN=PC-01,OU=Gym,OU=No building,{COMPUTERS}"
    assert dict(out.writes) == {"move": 1} and dc.has(new) and not dc.has(dn)
    assert sim.entry("computer", dev.device_id).guid == guid and sim.entry("computer", dev.device_id).dn == new
    assert sim.entry("computer", dev.device_id).data["buildings"] == []
    assert secrets_of(dc, new) == secret and attrs_of(dc, new)["userAccountControl"] == [str(WS_TRUST)]  # same account, untouched
    assert sim.run().total_writes == 0

    lab2 = room("Lab 2", annex)  # a room of another building
    sim.snap.rooms.append(lab2)
    put(lab2.id)
    out = sim.clean()
    new2 = f"CN=PC-01,OU=Lab 2,OU=Annex,{COMPUTERS}"
    assert dict(out.writes) == {"add": 1, "move": 1} and dc.has(new2) and not dc.has(new)  # the new room OU, then the move
    assert sim.entry("computer", dev.device_id).data["buildings"] == [str(annex.id)]

    put(None)  # no room any more: Unassigned
    out = sim.clean()
    assert dict(out.writes) == {"move": 1} and dc.has(f"CN=PC-01,OU=Unassigned,{COMPUTERS}")
    assert sim.entry("computer", dev.device_id).guid == guid and secrets_of(dc, f"CN=PC-01,OU=Unassigned,{COMPUTERS}") == secret
    assert sim.run().total_writes == 0


def test_a_renamed_building_or_a_moved_or_deleted_room_takes_its_computers_along(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    main = next(b for b in snap.buildings if b.name == "Main")
    annex = next(b for b in snap.buildings if b.name == "Annex")
    sim = Sim(dc, snap)
    sim.clean()
    dev = pc("PC-01", lab1)
    sim.snap.computers = [dev]
    add_account(dc, "PC-01", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    sim.clean()
    guid = sim.entry("computer", dev.device_id).guid

    sim.snap.buildings = [SBuilding(b.id, "Main Campus", b.created_at) if b.id == main.id else b for b in sim.snap.buildings]
    out = sim.clean()
    assert dc.has(f"CN=PC-01,OU=Lab 1,OU=Main Campus,{COMPUTERS}") and not dc.has(f"OU=Main,{COMPUTERS}")
    assert out.writes["move"] == 4 and out.writes["add"] == 0  # the OU and the three role groups: the computer has no write of its own
    assert sim.entry("computer", dev.device_id).dn == f"CN=PC-01,OU=Lab 1,OU=Main Campus,{COMPUTERS}"  # the mapping follows
    assert sim.run().total_writes == 0

    sim.snap.rooms = [SRoom(r.id, r.name, annex.id, r.created_at) if r.id == lab1.id else r for r in sim.snap.rooms]  # the room moves
    out = sim.clean()
    assert dict(out.writes) == {"move": 1} and dc.has(f"CN=PC-01,OU=Lab 1,OU=Annex,{COMPUTERS}")
    assert sim.entry("computer", dev.device_id).guid == guid

    sim.snap.rooms = [r for r in sim.snap.rooms if r.id != lab1.id]  # the room is deleted: the device has no room now
    sim.snap.computers = [SComputer(dev.device_id, dev.name, None)]
    out = sim.clean()
    assert dc.has(f"CN=PC-01,OU=Unassigned,{COMPUTERS}") and not dc.has(f"OU=Lab 1,OU=Annex,{COMPUTERS}")  # and the empty OU goes
    assert dict(out.writes) == {"move": 1, "delete": 1} and out.kept == []
    assert sim.entry("computer", dev.device_id).guid == guid
    assert sim.run().total_writes == 0


def test_a_deleted_device_disables_and_moves_its_account_and_purges_it_after_the_retention(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    main = next(b for b in snap.buildings if b.name == "Main")
    sim = Sim(dc, snap)
    sim.clean()
    dev, keep = pc("PC-01", lab1), pc("PC-02", lab1)
    sim.snap.computers = [dev, keep]
    dn = add_account(dc, "PC-01", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    other = add_account(dc, "PC-02", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    secret = secrets_of(dc, dn)
    sim.clean()
    guid = sim.entry("computer", dev.device_id).guid

    sim.snap.computers = [keep]  # the device is deleted in SMP
    out = sim.clean()
    gone = f"CN=PC-01,OU=Unassigned,{COMPUTERS}"
    assert dc.has(gone) and not dc.has(dn) and dc.has(other)
    e = attrs_of(dc, gone)
    assert e["userAccountControl"] == [str(WS_TRUST | 0x2)] and e["description"] == ["device removed from SMP on 2026-11-29"]
    assert secrets_of(dc, gone) == secret  # disabled, not changed: password and SPNs as they were
    assert dict(out.writes) == {"modify": 1, "move": 1}
    m = sim.entry("computer", dev.device_id)
    assert m.state == "deleted" and m.deleted_at == NOW and m.guid == guid and m.dn == gone
    assert out.counts["computers"] == 1 and out.counts["computers_pending_purge"] == 1
    (audit,) = out.audits
    assert (audit.action, audit.target_type, audit.target_id) == ("directory.computer.disable", "device", str(dev.device_id))
    assert audit.building_ids == [str(main.id)]  # the building of its room, so that building's managers can read it
    assert sim.run().total_writes == 0

    sim.now = NOW + timedelta(days=29, hours=23)
    out = sim.clean()
    assert dc.has(gone) and out.audits == [] and out.total_writes == 0
    # Windows keeps a BitLocker recovery key below the account: the purge removes the account with what is below it
    key = f"CN=2026-01-05T10:00:00-00:00{{0D5A2E1A-0000-0000-0000-000000000000}},{gone}"
    dc.add_entry(key, {"objectClass": ["top", "msFVE-RecoveryInformation"], "objectGUID": [uuid.uuid4().bytes_le]})
    sim.now = NOW + timedelta(days=30, minutes=1)
    out = sim.clean()
    assert not dc.has(gone) and not dc.has(key) and dc.has(other) and dict(out.writes) == {"delete": 1}
    assert [(a.action, a.building_ids) for a in out.audits] == [("directory.computer.purge", [str(main.id)])]
    assert ("computer", str(dev.device_id)) not in sim.mapping and out.counts["computers_pending_purge"] == 0
    assert sim.run().total_writes == 0


def test_a_device_retired_without_leaving_the_domain_has_its_account_disabled_until_it_is_back(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    main = next(b for b in snap.buildings if b.name == "Main")
    sim = Sim(dc, snap)
    sim.clean()
    dev = pc("PC-01", lab1)
    sim.snap.computers = [dev]
    dn = add_account(dc, "PC-01", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    secret = secrets_of(dc, dn)
    sim.clean()

    sim.snap.computers = [SComputer(dev.device_id, dev.name, lab1.id, disable=True)]  # retired at once (forced)
    out = sim.clean()
    e = attrs_of(dc, dn)  # disabled where it is: the room OU, the mapping stays active (never purged)
    assert e["userAccountControl"] == [str(WS_TRUST | 0x2)] and e["description"] == ["device retired in SMP on 2026-11-29"]
    assert secrets_of(dc, dn) == secret and dict(out.writes) == {"modify": 1}
    assert sim.entry("computer", dev.device_id).state == "active" and out.counts["computers_pending_purge"] == 0
    (audit,) = out.audits
    assert (audit.action, audit.target_id, audit.building_ids) == ("directory.computer.disable", str(dev.device_id), [str(main.id)])
    assert sim.run().total_writes == 0
    sim.now = NOW + timedelta(days=400)
    assert sim.clean().total_writes == 0 and dc.has(dn)

    sim.snap.computers = [dev]  # reactivated: enabled again, the description cleared
    sim.clean()
    e = attrs_of(dc, dn)
    assert e["userAccountControl"] == [str(WS_TRUST)] and "description" not in e

    # An account a person disabled by hand is not touched, and so is not enabled again on a reactivate either.
    assert dc.conn.modify(dn, {"userAccountControl": [(MODIFY_REPLACE, [str(WS_TRUST | 0x2)])]})
    sim.snap.computers = [SComputer(dev.device_id, dev.name, lab1.id, disable=True)]
    assert sim.clean().total_writes == 0
    sim.snap.computers = [dev]
    assert sim.clean().total_writes == 0 and attrs_of(dc, dn)["userAccountControl"] == [str(WS_TRUST | 0x2)]


def test_the_account_of_a_device_that_is_back_is_enabled_again_and_one_that_is_gone_is_forgotten(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    sim = Sim(dc, snap)
    sim.clean()
    dev, lost = pc("PC-01", lab1), pc("PC-02", lab1)
    sim.snap.computers = [dev, lost]
    dn = add_account(dc, "PC-01", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    lost_dn = add_account(dc, "PC-02", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    sim.clean()
    sim.snap.computers = [lost]
    sim.clean()
    assert dc.has(f"CN=PC-01,OU=Unassigned,{COMPUTERS}")
    sim.snap.computers = [dev, lost]  # the device exists again (a bug elsewhere, a restored backup)
    sim.clean()
    e = attrs_of(dc, dn)
    assert dc.has(dn) and e["userAccountControl"] == [str(WS_TRUST)] and "description" not in e
    assert sim.entry("computer", dev.device_id).state == "active"
    dc.conn.delete(lost_dn)  # someone deleted the other account by hand: no error, no re-creation; the mapping is forgotten
    out = sim.clean()
    assert out.total_writes == 0 and ("computer", str(lost.device_id)) not in sim.mapping and out.counts["computers"] == 1
    assert not dc.has(lost_dn)


def test_a_device_without_an_account_yet_is_not_an_error_and_the_account_is_never_made_here(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    sim = Sim(dc, snap)
    sim.clean()
    sim.snap.computers = [pc("PC-01", lab1), pc("")]  # not joined yet; and one whose name is not known
    out = sim.clean()
    assert out.total_writes == 0 and out.counts["computers"] == 0
    assert not [k for k in sim.mapping if k[0] == "computer"]


def test_second_run_with_computers_writes_nothing_and_a_lost_mapping_is_adopted_again(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    gym = next(r for r in snap.rooms if r.name == "Gym")
    sim = Sim(dc, snap)
    sim.clean()
    sim.snap.computers = [pc("PC-01", lab1), pc("PC-02", gym), pc("PC-03")]
    add_account(dc, "PC-01", f"OU=Gym,OU=No building,{COMPUTERS}")  # in the wrong room: the first run moves it
    add_account(dc, "PC-02", f"OU=Gym,OU=No building,{COMPUTERS}")
    add_account(dc, "pc-03", f"OU=Lab 1,OU=Main,{COMPUTERS}", cn="pc-03")  # lower case, wrong place
    out = sim.clean()
    assert dict(out.writes) == {"move": 2}
    assert sim.run().total_writes == 0 and dc.writes == []
    guids = {k: m.guid for k, m in sim.mapping.items()}
    sim.mapping = {}
    out = sim.run()
    assert out.total_writes == 0 and not out.errors and dc.writes == []
    assert {k: m.guid for k, m in sim.mapping.items()} == guids and out.counts["computers"] == 3


def test_computers_outside_the_managed_ou_are_never_touched_or_adopted(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    sim = Sim(dc, snap)
    sim.clean()
    stray = add_account(dc, "PC-01", f"CN=Computers,{BASE}") if dc.has(f"CN=Computers,{BASE}") else None
    if stray is None:
        dc.add_entry(f"CN=Computers,{BASE}", {"objectClass": ["top", "container"]})
        stray = add_account(dc, "PC-01", f"CN=Computers,{BASE}")  # a PC joined by hand, in the default container
    before = outside(dc)
    dev = pc("PC-01", lab1)
    sim.snap.computers = [dev]
    out = sim.clean()
    assert out.total_writes == 0 and dc.has(stray) and ("computer", str(dev.device_id)) not in sim.mapping  # not adopted
    sim.snap.computers = []  # a device that was mapped and is deleted: only the account below OU=SMP is touched
    add_account(dc, "PC-09", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    sim.snap.computers = [pc("PC-09", lab1)]
    sim.clean()
    sim.snap.computers = []
    out = sim.clean()
    assert dict(out.writes) == {"modify": 1, "move": 1}
    assert outside(dc) == before and dc.has(stray)
    from smp.modules.directory.ldapdir import is_below

    assert all(is_below(dn, SMP_OU) for _, dn in dc.writes)


def test_only_a_computer_account_is_adopted_not_a_user_with_the_same_name(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    sim = Sim(dc, snap)
    sim.clean()
    # a user whose sAMAccountName equals what a computer's would be is not a computer account
    dc.add_entry(f"CN=Fake,{STUDENTS}", {"objectClass": ["top", "person", "organizationalPerson", "user"],
                                                          "sAMAccountName": "PC-01$", "objectGUID": [uuid.uuid4().bytes_le],
                                                          "objectSid": [sid_bytes(7000)]})
    sim.snap.computers = [pc("PC-01", lab1)]
    out = sim.clean()
    assert out.total_writes == 0 and not [k for k in sim.mapping if k[0] == "computer"]
    assert dc.has(f"CN=Fake,{STUDENTS}")


def test_a_partial_run_makes_only_the_requested_room_ou_path(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    sim = Sim(dc, snap)
    sim.snap.computers = [pc("PC-01", lab1)]  # computers are not looked at by a partial run
    out = _work(dc.info, sim.snap, sim.mapping, STAFF_ROLES, 30, set(), NOW, {f"r:{lab1.id}"})
    assert out.fatal is None and not out.errors
    assert dc.has(f"OU=Lab 1,OU=Main,{COMPUTERS}") and dc.has(f"OU=Unassigned,{COMPUTERS}")
    assert not dc.has(f"OU=Annex,{COMPUTERS}") and not dc.has(f"OU=Gym,OU=No building,{COMPUTERS}")  # the others wait for the full run
    assert not any(k[0] == "computer" for k in sim.mapping) and dc.names_under(STUDENTS) == []


# --------------------------------------------------------------------------- names Samba treats as equal


def test_names_that_differ_only_in_spacing_or_case_get_different_names(dc):
    a, b = su("anna1", display="Kiss Anna"), su("anna2", display="Kiss  Anna")
    c1, c2 = group("Informatika szakkör", a), group("Informatika  szakkör", b)
    d = build(Snapshot([a, b], [c1, c2]))
    names = {u.username: u.name for u in d.users}
    assert names["anna1"] == "Kiss Anna" and names["anna2"].startswith("Kiss Anna (")
    classes = sorted(g.name for g in d.groups if g.kind == "group")
    assert classes[0] == "Informatika szakkör" and classes[1].startswith("Informatika szakkör (")
    sim = Sim(dc, Snapshot([a, b], [c1, c2]))
    sim.clean()
    assert sim.run().total_writes == 0


def rename(dc: FakeDC, dn: str, rdn_text: str) -> str:
    """Rename an object behind the sync's back (as an older version of SMP left it)."""
    assert dc.conn.modify_dn(dn, rdn_text)
    return f"{rdn_text},{','.join(dn.split(',')[1:])}"


def test_an_account_named_with_two_spaces_by_an_older_version_is_left_as_it_is(dc):
    old = su("anna1", display="Kiss  Anna")
    sim = Sim(dc, Snapshot([old]))
    sim.clean()
    dn = rename(dc, f"CN=Kiss Anna,{STUDENTS}", "CN=Kiss  Anna")  # what SMP made before it collapsed the spaces
    sim.clean()
    out = sim.clean()
    assert out.total_writes == 0 and dc.has(dn)  # no rename: to Samba it is the name SMP wants
    newcomer = su("anna2", display="Kiss Anna")
    sim.snap.users.append(newcomer)
    out = sim.clean()
    assert dict(out.writes) == {"add": 1, "members": 1} and dc.has(dn)  # the old one keeps its name, the newcomer gets a suffix
    created = sim.entry("user", newcomer.id).dn
    assert created.startswith("CN=Kiss Anna (") and created.endswith(STUDENTS)
    assert sim.run().total_writes == 0


def test_a_working_account_keeps_its_name_when_an_older_user_is_renamed_to_it(dc):
    older, newer = su("anna1", display="Nagy Anna"), su("anna2", display="Kiss Anna")
    sim = Sim(dc, Snapshot([older, newer]))
    sim.clean()
    newer_dn = sim.entry("user", newer.id).dn
    assert newer_dn == f"CN=Kiss Anna,{STUDENTS}"
    sim.snap.users = [SUser(older.id, older.username, "kiss  anna", None, False, False, older.created_at, older.assignments),
                      newer]
    out = sim.clean()
    assert dict(out.writes) == {"move": 1, "modify": 1}  # the older one's rename and display name; nothing of the newer one's
    assert dc.has(newer_dn) and sim.entry("user", newer.id).dn == newer_dn
    assert sim.entry("user", older.id).dn.startswith("CN=kiss anna (")
    assert sim.run().total_writes == 0


# --------------------------------------------------------------------------- two units in one domain


def test_an_account_another_unit_has_mapped_is_never_adopted(dc):
    sim = Sim(dc, school())
    sim.clean()
    theirs = dc.find("anna")[0]  # as if unit B's sync had made it: the same domain, the same OU=SMP
    their_guid = parse_guid(dc.raw(theirs)["objectGUID"][0])
    ours = Sim(dc, Snapshot([su("anna", display="Anna Masik")]))
    ours.elsewhere = {their_guid: "b"}
    before = dc.entries()[theirs]
    out = ours.run()
    assert [e.message for e in out.errors] == [
        "user 'anna': the logon name anna is an account of unit 'b' (the two units share the domain); not taken over"]
    assert ("user", str(ours.snap.users[0].id)) not in ours.mapping and dc.entries()[theirs] == before
    assert not [w for w in dc.writes if norm_dn(w[1]) == norm_dn(theirs)]
    # an object both units have mapped already (from before) is left as it was, and named in the warnings
    ours.mapping[("user", str(ours.snap.users[0].id))] = MapEntry("user", str(ours.snap.users[0].id), their_guid, None, "anna", theirs)
    out = ours.run()
    assert any("managed by unit 'b' too" in w and "anna" in w for w in out.warnings)


# --------------------------------------------------------------------------- a computer account taken over by a replacement


def test_a_retired_pc_does_not_get_back_the_account_its_replacement_took_over(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    sim = Sim(dc, snap)
    sim.clean()
    old, new = pc("PC-01", lab1), pc("PC-01", lab1)  # the retired PC still has the name; its replacement too
    dn = add_account(dc, "PC-01", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    sid = parse_sid(dc.raw(dn)["objectSid"][0])
    sim.snap.computers = [old, new]
    sim.snap.computer_sids = {sid: new.device_id}  # Retry join handed the account (its SID) to the replacement
    sim.clean()
    assert sim.entry("computer", new.device_id).dn == dn and ("computer", str(old.device_id)) not in sim.mapping
    # a mapping made before this was respected is let go, and the old device's deletion leaves the account alone
    sim.mapping.pop(("computer", str(new.device_id)))
    sim.mapping[("computer", str(old.device_id))] = MapEntry("computer", str(old.device_id), parse_guid(dc.raw(dn)["objectGUID"][0]),
                                                             sid, "PC-01$", dn)
    sim.clean()
    assert ("computer", str(old.device_id)) not in sim.mapping and sim.entry("computer", new.device_id).dn == dn
    sim.snap.computers = [new]
    out = sim.clean()
    assert out.total_writes == 0 and not int(attrs_of(dc, dn)["userAccountControl"][0]) & 2


# --------------------------------------------------------------------------- a name that is taken blocks nothing else


def _with(u: SUser, **changes) -> SUser:
    return SUser(**{**u.__dict__, **changes})


def test_two_users_that_swap_names_and_are_disabled_get_both(dc):
    one, two = su("anna1", display="Nagy Anna"), su("anna2", display="Kiss Anna")
    sim = Sim(dc, Snapshot([one, two]))
    sim.clean()
    guids = {u.id: sim.entry("user", u.id).guid for u in (one, two)}
    sim.snap.users = [_with(one, display_name="Kiss Anna", disabled=True), _with(two, display_name="Nagy Anna", disabled=True)]
    out = sim.run()
    assert out.fatal is None and not out.errors and not out.warnings, [e.message for e in out.errors]
    assert dc.find("anna1") == (f"CN=Kiss Anna,{STUDENTS}", dc.find("anna1")[1])
    assert dc.find("anna2")[0] == f"CN=Nagy Anna,{STUDENTS}"
    assert dc.find("anna1")[1]["userAccountControl"] == ["514"] and dc.find("anna2")[1]["userAccountControl"] == ["514"]
    assert {u.id: sim.entry("user", u.id).guid for u in (one, two)} == guids
    assert sim.run().total_writes == 0


def test_a_name_held_by_an_unmanaged_object_does_not_keep_the_account_enabled(dc):
    anna = su("anna", display="Nagy Anna")
    sim = Sim(dc, Snapshot([anna]))
    sim.clean()
    stray = f"CN=Kiss Anna,{STUDENTS}"
    dc.add_entry(stray, {"objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountName": "handmade",
                         "objectGUID": [uuid.uuid4().bytes_le], "objectSid": [sid_bytes(4100)]})
    sim.snap.users = [_with(anna, display_name="Kiss Anna", disabled=True, email="anna@example.org")]
    out = sim.run()
    assert out.fatal is None and not out.errors, [e.message for e in out.errors]
    dn, attrs = dc.find("anna")
    assert attrs["userAccountControl"] == ["514"] and attrs["mail"] == ["anna@example.org"]
    assert dn.startswith("CN=Kiss Anna (") and dn.endswith(f",{STUDENTS}") and dc.has(stray)
    assert any("Kiss Anna" in w and "does not manage" in w for w in out.warnings)
    assert sim.entry("user", anna.id).dn == dn
    # the plain name is taken again in every run, until the other object is gone
    assert sim.run().total_writes == 0
    dc.conn.delete(stray)
    sim.run()
    assert dc.find("anna")[0] == stray
    assert sim.run().total_writes == 0
