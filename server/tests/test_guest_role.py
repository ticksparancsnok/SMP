# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The guest role: a shared account with a fixed password for the domain PCs (no web login, no data kept)."""

import uuid

from sqlalchemy import select

from smp.core import db, roles
from smp.core.config import get_settings
from smp.core.models import AuditLog, Device, RoleAssignment, User
from smp.modules.directory import lookup
from smp.modules.directory import service as dirservice
from smp.modules.directory.desired import OU_GUESTS, OU_STAFF, placement
from smp.modules.directory.ldapclient import MODIFY_REPLACE
from smp.modules.directory.models import KIND_ROLEGROUP, DirectoryObject
from smp.modules.directory.snapshot import SUser
from tests.conftest import login_as, login_scoped
from tests.test_classroom import setup_room
from tests.test_directory_passwords import STRONG, create, dc, login, settle, user_row  # noqa: F401  (dc: a fixture)
from tests.test_staff_session import config_of

U = "/api/v1/users"
GUEST_PW = "Vendeg-Jelszo-77"


async def mk_guest(admin, username="gast", password=GUEST_PW) -> dict:
    r = await admin.post(U, json={"username": username, "password": password, "roles": [{"role": "guest"}]})
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------------- the table


def test_only_admins_and_unit_managers_may_grant_guest():
    assert [r for r in roles.ROLE_DEFS if roles.can_grant(r, roles.GUEST)] == [roles.ADMIN, roles.UNIT_MANAGER]
    assert roles.allowed_scope(roles.GUEST, "org") and not roles.allowed_scope(roles.GUEST, "building")
    assert roles.rank(roles.GUEST) < roles.rank(roles.STUDENT) and not roles.ROLE_DEFS[roles.GUEST].grants


def test_placement_puts_guests_in_ou_guests_and_staff_wins():
    def user(*names):
        return SUser(uuid.uuid4(), "u", "U", None, False, False, None, tuple((n, None, None) for n in names))  # type: ignore[arg-type]

    staff = frozenset({"teacher"})
    assert placement(user("guest"), staff) == OU_GUESTS
    assert placement(user("guest", "teacher"), staff) == OU_STAFF


# --------------------------------------------------------------------------- creating and resetting


async def test_creating_a_guest_needs_a_typed_password_and_makes_no_otp(app, admin, dc):  # noqa: F811
    r = await admin.post(U, json={"username": "gast", "roles": [{"role": "guest"}]})
    assert r.status_code == 422 and r.json()["code"] == "users.guest_password_required"
    created = await mk_guest(admin)
    assert created["one_time_password"] is None
    row = await user_row("gast")
    assert row.must_change_password is False and row.otp_secret is None and row.guest_password
    assert row.guest_password != GUEST_PW  # encrypted at rest
    # one role only, and only at the school level
    r = await admin.post(U, json={"username": "v2", "password": GUEST_PW, "roles": [{"role": "guest"}, {"role": "student"}]})
    assert r.status_code == 422 and r.json()["code"] == "users.guest_only_role"
    r = await admin.post(U, json={"username": "v3", "password": GUEST_PW, "roles": [{"role": "guest", "building_id": str(uuid.uuid4())}]})
    assert r.status_code == 422


async def test_a_manager_cannot_create_or_reset_a_guest_but_a_unit_manager_can(app, admin, dc):  # noqa: F811
    guest = await mk_guest(admin)
    async with login_as(app, admin, "igazgato", [{"role": "unit_manager"}]) as um:
        r = await um.post(f"{U}/{guest['id']}/password", json={"password": "Masik-Jelszo-55"})
        assert r.status_code == 200 and r.json()["one_time_password"] is None, r.text
        r = await um.post(f"{U}/{guest['id']}/password", json={})  # no OTP for a guest
        assert r.status_code == 422 and r.json()["code"] == "users.guest_password_required"
        r = await um.post(U, json={"username": "gast2", "password": GUEST_PW, "roles": [{"role": "guest"}]})
        assert r.status_code == 201
    row = await user_row("gast")
    assert row.must_change_password is False and row.otp_secret is None
    async with login_scoped(app, "mgr", [{"role": "manager", "building_id": (await _building())}]) as m:
        r = await m.post(f"{U}/{guest['id']}/password", json={"password": "Harmadik-Jelszo-9"})
        assert r.status_code == 403
        r = await m.post(U, json={"username": "gast3", "password": GUEST_PW, "roles": [{"role": "guest"}]})
        assert r.status_code == 403 and r.json()["code"] == "users.role_not_grantable"
    async with login_as(app, admin, "tanar", [{"role": "teacher"}]) as t:
        assert (await t.post(f"{U}/{guest['id']}/password", json={})).status_code == 403
        assert (await t.post(f"{U}/{guest['id']}/password", json={"password": "Negyedik-Jelszo-3"})).status_code == 403


async def _building() -> str:
    from tests.conftest import make_building

    return (await make_building("Guest B"))[0]


async def test_a_guest_cannot_sign_in_to_the_web_and_keeps_the_password(app, admin, dc):  # noqa: F811
    await mk_guest(admin)
    c, r = await login(app, "gast", GUEST_PW)
    assert r.status_code == 403 and r.json()["code"] == "auth.guest_no_web"
    assert (await login(app, "gast", "rossz-jelszo-1"))[1].status_code == 401  # a wrong password is still just wrong


async def test_a_guest_cannot_change_the_password_even_with_a_session(app, admin):
    async with login_as(app, admin, "majdvendeg", [{"role": "student"}]) as c:
        async with db.sessionmaker()() as s:
            user = (await s.execute(select(User).where(User.username == "majdvendeg"))).scalar_one()
            s.add(RoleAssignment(org_id=user.org_id, user_id=user.id, role="guest"))
            await s.commit()
        r = await c.post("/api/v1/auth/password", json={"current_password": "x", "new_password": STRONG})
        assert r.status_code == 403 and r.json()["code"] == "auth.guest_password_fixed"


async def test_an_account_does_not_become_a_guest_or_stop_being_one_by_a_role_change(app, admin, dc):  # noqa: F811
    guest = await mk_guest(admin)
    student = await create(admin, "diak.egy")
    for who, role in ((guest, "student"), (student, "guest")):
        r = await admin.put(f"{U}/{who['id']}/roles", json=[{"role": role}])
        assert r.status_code == 422 and r.json()["code"] == "users.guest_role_fixed", r.text


async def test_external_mode_refuses_the_guest_role(app, admin, dc, monkeypatch):  # noqa: F811
    monkeypatch.setattr(get_settings(), "dc_mode", "external")
    assert get_settings().external_dc
    assert (await admin.get("/api/v1/auth/me")).json()["guests_available"] is False
    r = await admin.post(U, json={"username": "gast", "password": GUEST_PW, "roles": [{"role": "guest"}]})
    assert r.status_code == 409 and r.json()["code"] == "users.guest_needs_smp_dc"


async def test_guests_need_a_domain_of_the_school(app, admin):
    assert get_settings().ad_domain == ""  # no domain: no guests, and the portal is told so
    assert (await admin.get("/api/v1/auth/me")).json()["guests_available"] is False
    r = await admin.post(U, json={"username": "gast", "password": GUEST_PW, "roles": [{"role": "guest"}]})
    assert r.status_code == 409 and r.json()["code"] == "users.guest_needs_smp_dc"


async def test_guests_are_available_with_smp_s_own_domain(app, admin, dc):  # noqa: F811
    assert (await admin.get("/api/v1/auth/me")).json()["guests_available"] is True


# --------------------------------------------------------------------------- the domain


async def test_a_guest_lives_in_ou_guests_cannot_change_the_password_and_gets_it_back(app, admin, dc):  # noqa: F811
    await mk_guest(admin)
    await settle()
    dn, attrs = dc.find("gast")
    assert ",OU=Guests,OU=Users,OU=SMP," in dn, dn
    assert int(attrs["userAccountControl"][0]) & 0x40  # "user cannot change password"
    assert dc.password_of("gast") == GUEST_PW and attrs["pwdLastSet"] == ["-1"]  # not "must change"
    row = await user_row("gast")
    assert row.auth_source == "ldap" and row.must_change_password is False
    async with db.sessionmaker()() as s:
        mapped = (await s.execute(select(DirectoryObject).where(DirectoryObject.smp_key == str(row.id)))).scalar_one()
    assert mapped.data["guest_pwd_set"] == -1

    # a run that changes nothing writes nothing and restores nothing
    await dirservice.service.run(row.org_id)
    assert dc.password_of("gast") == GUEST_PW and dc.members("SMP-Guests") == {dn}

    # somebody changes it in the domain (Samba ignoring the flag): the next run puts it back
    dc.set_password_directly("gast", "Valtoztatott-1x", pwd_last_set="134100000000000000")
    await dirservice.service.run(row.org_id)
    assert dc.password_of("gast") == GUEST_PW
    async with db.sessionmaker()() as s:
        done = (await s.execute(select(AuditLog).where(AuditLog.action == "directory.guest_password_restored"))).scalars().all()
    assert len(done) == 1 and done[0].target_id == str(row.id)

    # a new password from an admin is the new fixed one, and is not "restored" away
    r = await admin.post(f"{U}/{row.id}/password", json={"password": "Uj-Vendeg-Jelszo-5"})
    assert r.status_code == 200, r.text
    await dirservice.service.run(row.org_id)
    assert dc.password_of("gast") == "Uj-Vendeg-Jelszo-5" and dc.attr("gast", "pwdLastSet") == ["-1"]
    async with db.sessionmaker()() as s:
        assert len((await s.execute(select(AuditLog).where(AuditLog.action == "directory.guest_password_restored"))).scalars().all()) == 1
    await settle()


async def test_the_cant_change_bit_follows_the_role(app, admin, dc):  # noqa: F811
    student = await create(admin, "diak.egy")
    await settle()
    assert not int(dc.attr("diak.egy", "userAccountControl")[0]) & 0x40
    # drift of the flag itself (an admin cleared it by hand) is corrected too
    guest = await mk_guest(admin)
    await settle()
    dn, _ = dc.find("gast")
    assert dc.conn.modify(dn, {"userAccountControl": [(MODIFY_REPLACE, ["512"])]})
    await dirservice.service.run((await user_row("gast")).org_id)
    assert int(dc.attr("gast", "userAccountControl")[0]) & 0x40
    assert student["id"] != guest["id"]


# --------------------------------------------------------------------------- the agents' config


async def test_guest_group_sid_is_in_the_classroom_config_whatever_the_exemption(app, admin):
    room, (pc,) = await setup_room(app, admin, n=1)
    lookup._guest_group_sids.clear()
    assert "guest_group_sid" not in await config_of(app, pc)  # no group yet: no key
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Device.org_id))).scalars().first()
        s.add(DirectoryObject(org_id=org_id, kind=KIND_ROLEGROUP, smp_key="role:guest", object_guid=str(uuid.uuid4()),
                              object_sid="s-1-5-21-11-22-33-1200", sam_account_name="SMP-Guests"))
        await s.commit()
    assert (await config_of(app, pc))["guest_group_sid"] == "S-1-5-21-11-22-33-1200"
    lookup._guest_group_sids.clear()


# --------------------------------------------------------------------------- the race, and the guests' SIDs


async def test_a_password_set_during_a_reconcile_is_not_restored_away(app, admin, dc, monkeypatch):  # noqa: F811
    """Lab 2026-12-06: a sync read the guest's old password from the database, an admin set a new one, then the sync read
    the account, saw a pwdLastSet it did not know and "restored" the old password (and recorded it as SMP's)."""
    import asyncio
    import concurrent.futures

    from smp.modules.directory import passwords

    await mk_guest(admin)
    await settle()
    row = await user_row("gast")
    real_work, real_reset = dirservice._work, passwords._reset_one
    loop = asyncio.get_running_loop()
    pending: list[concurrent.futures.Future] = []

    def reset_with_a_real_stamp(school, dn, guid, password, **kw):  # the fake always answers -1: give the reset a stamp that differs
        real_reset(school, dn, guid, password, **kw)
        dc.raw(dn)["pwdLastSet"] = [b"134200000000000000"]
        return 134200000000000000

    def work_after_a_reset(*args, **kw):  # the sync's thread: the database is read, the directory not yet
        if not pending:
            pending.append(asyncio.run_coroutine_threadsafe(
                admin.post(f"{U}/{row.id}/password", json={"password": "Uj-Vendeg-Jelszo-5"}), loop))
            try:
                pending[0].result(timeout=0.5)  # finishes here only without the lock: the bug
            except concurrent.futures.TimeoutError:
                pass
        return real_work(*args, **kw)

    monkeypatch.setattr(passwords, "_reset_one", reset_with_a_real_stamp)
    monkeypatch.setattr(dirservice, "_work", work_after_a_reset)
    await dirservice.service.run(row.org_id)
    r = await asyncio.wrap_future(pending[0])
    assert r.status_code == 200, r.text
    assert dc.password_of("gast") == "Uj-Vendeg-Jelszo-5"
    await dirservice.service.run(row.org_id)  # its pwdLastSet is the recorded one: nothing to restore
    assert dc.password_of("gast") == "Uj-Vendeg-Jelszo-5"
    async with db.sessionmaker()() as s:
        assert not (await s.execute(select(AuditLog).where(AuditLog.action == "directory.guest_password_restored"))).scalars().all()
    await settle()


async def test_guest_sids_are_in_the_classroom_config_only_for_guests(app, admin, dc):  # noqa: F811
    room, (pc,) = await setup_room(app, admin, n=1)
    guest, student = await mk_guest(admin), await create(admin, "diak.egy")
    await settle()
    async with db.sessionmaker()() as s:
        sids = {who["username"]: (await s.execute(select(DirectoryObject.object_sid).where(
            DirectoryObject.smp_key == who["id"]))).scalar_one() for who in (guest, student)}
    assert sids["gast"] and sids["diak.egy"] and sids["gast"] != sids["diak.egy"]
    assert (await config_of(app, pc))["guest_sids"] == [sids["gast"].upper()]  # the student's is not there
    assert (await admin.delete(f"{U}/{guest['id']}")).status_code == 204
    after = await config_of(app, pc)
    assert "guest_sids" not in after
    await settle()


async def test_guest_keys_still_come_while_monitoring_is_off(app, admin, dc):  # noqa: F811
    from tests.test_agentdns_staff import switch

    room, (pc,) = await setup_room(app, admin, n=1)
    await mk_guest(admin)
    await settle()
    on = await config_of(app, pc)
    assert on["guest_sids"]
    await switch(admin, "monitoring", False)
    off = await config_of(app, pc)  # nothing watched, locked or controlled, but the PC still wipes guests' profiles
    assert off == {"active": False, "guest_group_sid": on["guest_group_sid"], "guest_sids": on["guest_sids"]}
    await switch(admin, "monitoring", True)
    await settle()


async def test_no_guests_no_classroom_section_while_monitoring_is_off(app, admin):
    from smp.modules.agent.api import agent_config
    from tests.test_agentdns_staff import switch

    room, (pc,) = await setup_room(app, admin, n=1)
    lookup._guest_group_sids.clear()
    await switch(admin, "monitoring", False)
    async with db.sessionmaker()() as s:
        device = (await s.execute(select(Device).where(Device.agent_id == pc.fingerprint))).scalar_one()
        assert "classroom" not in (await agent_config(app.state.registry, s, device))[0]
    await switch(admin, "monitoring", True)


async def test_creating_a_guest_wakes_the_agents(app, admin, dc):  # noqa: F811
    seen = []

    async def note(event):
        seen.append(event.payload)

    app.state.bus.subscribe("agent.config.changed", note)
    await create(admin, "diak.egy")
    assert not seen  # a student changes nothing the agents see
    await mk_guest(admin)
    assert {"reason": "guest changed"} in seen
    await settle()
