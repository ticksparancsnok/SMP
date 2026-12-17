# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""What the core API does with odd input (NUL characters, over-long or null values, paging and dates out of
range, unknown time zones, LIKE wildcards), the rules that keep a school administrable (its last admin), what a
reader of a device or user list sees, the user exports, and the periodic cleanup of old rows."""

import argparse
import asyncio
import io
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from openpyxl import Workbook
from openpyxl.worksheet.worksheet import Worksheet
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from smp.core import db, group_names, housekeeping
from smp.core.api import users as users_api
from smp.core.inputs import contains_pattern, name_key
from smp.core.models import (
    AuditLog,
    AuthSession,
    Device,
    Group,
    ModuleSetting,
    Organization,
    Policy,
    PolicyAssignment,
    Role,
    RoleAssignment,
    TargetType,
    User,
)
from smp.core.passwords import password_problem
from smp.core.xlsx_users import HEADERS, XLSX_MIME, read_users
from tests.conftest import login_scoped, make_building

U = "/api/v1/users"
G = "/api/v1/groups"


def code(r):
    body = r.json()
    return body.get("code") or (body["detail"].get("code") if isinstance(body.get("detail"), dict) else None)


def xlsx(rows, header=True) -> bytes:
    wb = Workbook()
    ws = wb.active
    assert isinstance(ws, Worksheet)
    if header:
        ws.append(list(HEADERS["en"]))
    for row in rows:
        ws.append(list(row))
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


async def audit_rows(action):
    async with db.sessionmaker()() as s:
        return list((await s.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))).scalars())


# --------------------------------------------------------------------------- odd input


async def test_nul_characters_are_refused_with_422(admin):
    r = await admin.get(U, params={"q": "a\x00b"})
    assert r.status_code == 422 and code(r) == "input.invalid", r.text
    r = await admin.post("/api/v1/rooms", json={"name": "r1", "description": "x\u0000y"})
    assert r.status_code == 422 and code(r) == "input.invalid", r.text
    # the text "\u0000" (an escaped backslash) is fine
    r = await admin.post("/api/v1/rooms", json={"name": "r1", "description": "C:\\u0000"})
    assert r.status_code == 201, r.text
    assert r.json()["description"] == "C:\\u0000"


async def test_group_names_are_short_but_old_long_names_stay(admin):
    max_ = group_names.NAME_MAX
    r = await admin.post(G, json={"name": "x" * (max_ + 1)})
    assert r.status_code == 422 and code(r) == "groups.name_too_long" and r.json()["params"] == {"max": max_}, r.text
    r = await admin.post(G, json={"name": "x" * max_})
    assert r.status_code == 201, r.text
    gid = r.json()["id"]
    # a group named before the rule keeps its long name through other edits, and can't be renamed to another long one
    long_name = "y" * (max_ + 10)
    async with db.sessionmaker()() as s:
        await s.execute(update(Group).where(Group.id == uuid.UUID(gid)).values(name=long_name))
        await s.commit()
    r = await admin.patch(f"{G}/{gid}", json={"name": long_name, "description": "d"})
    assert r.status_code == 200 and r.json()["name"] == long_name, r.text
    r = await admin.patch(f"{G}/{gid}", json={"name": long_name + "z"})
    assert r.status_code == 422 and code(r) == "groups.name_too_long", r.text
    # the user import: a new class with a long name is refused, an existing one is still found
    def book(cls: str) -> bytes:
        wb = Workbook()
        ws = wb.active
        assert isinstance(ws, Worksheet)
        ws.append(HEADERS["en"])
        ws.append(("A B", "a.b", cls))
        buf = io.BytesIO()
        wb.save(buf)
        return buf.getvalue()

    async def imp(cls: str):
        return await admin.post(
            f"{U}/import", params={"dry_run": "true"}, content=book(cls), headers={"content-type": XLSX_MIME}
        )

    r = await imp("z" * (max_ + 1))
    assert r.status_code == 422, r.text
    issue = r.json()["detail"]["errors"][0]
    assert issue["code"] == "users.import_group_name_long" and issue["params"]["max"] == max_
    r = await imp(long_name)
    assert r.status_code == 200 and r.json()["groups_created"] == [], r.text


async def test_names_are_bounded_normalised_and_not_null(admin):
    r = await admin.post(G, json={"name": "x" * 201})
    assert r.status_code == 422
    # a typed name is at most 50 characters (inputs.NAME_MAX), a room's as much as a user's display name
    r = await admin.post("/api/v1/rooms", json={"name": "r" * 51})
    assert r.status_code == 422, r.text
    r = await admin.post("/api/v1/rooms", json={"name": "r" * 50})
    assert r.status_code == 201, r.text
    r = await admin.post(U, json={"username": "long.dn", "display_name": "d" * 51, "roles": [{"role": "student"}]})
    assert r.status_code == 422, r.text
    r = await admin.post(G, json={"name": "   "})
    assert r.status_code == 422
    r = await admin.post(G, json={"name": "tab\there"})
    assert r.status_code == 422
    r = await admin.post(G, json={"name": "a, b"})
    assert r.status_code == 422 and code(r) == "groups.name_comma", r.text
    # NFD input is stored as NFC
    r = await admin.post(G, json={"name": "  Kéz  ".replace("é", "e\u0301")})
    assert r.status_code == 201, r.text
    g = r.json()
    assert g["name"] == "Kéz"
    # PATCH: a field may be left out, not sent as null
    r = await admin.patch(f"{G}/{g['id']}", json={"name": None})
    assert r.status_code == 422, r.text
    r = await admin.patch(f"{G}/{g['id']}", json={"description": "d"})
    assert r.status_code == 200 and r.json()["name"] == "Kéz"
    r = await admin.post(U, json={"username": "long.name", "display_name": "x" * 201, "roles": [{"role": "student"}]})
    assert r.status_code == 422
    r = await admin.post("/api/v1/rooms", json={"name": "big", "subnets": [f"10.0.{i}.0/24" for i in range(257)]})
    assert r.status_code == 422


async def test_paging_out_of_range_is_422(admin):
    for params in ({"offset": -1}, {"offset": 10**12}, {"limit": 0}, {"limit": 10**6}):
        r = await admin.get(U, params=params)
        assert r.status_code == 422, (params, r.text)
        r = await admin.get("/api/v1/devices", params=params)
        assert r.status_code == 422, (params, r.text)
    assert (await admin.get("/api/v1/audit", params={"before_id": 2**63})).status_code == 422


async def test_extreme_datetimes_are_422_not_500(admin):
    r = await admin.get("/api/v1/audit", params={"since": "9999-12-31T23:59:59-14:00"})
    assert r.status_code == 422, r.text
    r = await admin.get("/api/v1/policies-resolve", params={"at": "0001-01-01T00:00:00+14:00"})
    assert r.status_code == 422, r.text
    r = await admin.get("/api/v1/audit", params={"since": "2026-01-01T00:00:00"})  # naive: taken as UTC
    assert r.status_code == 200, r.text


async def test_like_wildcards_match_themselves(admin):
    for i, name in enumerate(("a_b", "axb", "c%d", "cxd")):
        r = await admin.post(U, json={"username": f"u{i}", "display_name": name, "roles": [{"role": "student"}]})
        assert r.status_code == 201, r.text
    got = {u["display_name"] for u in (await admin.get(U, params={"q": "_"})).json()["items"]}
    assert got == {"a_b"}
    got = {u["display_name"] for u in (await admin.get(U, params={"q": "%"})).json()["items"]}
    assert got == {"c%d"}
    assert contains_pattern("a\\b%_") == "%a\\\\b\\%\\_%"


def test_name_key_ignores_case_and_unicode_form():
    assert name_key("9.a") == name_key("9.A")
    assert name_key("Ke\u0301z") == name_key("KÉZ")


# --------------------------------------------------------------------------- time zones


async def test_schedule_time_zone_defaults_to_the_school(admin):
    async with db.sessionmaker()() as s:
        await s.execute(update(Organization).values(timezone="Europe/Budapest"))
        await s.commit()
    r = await admin.post("/api/v1/schedules", json={"name": "s1", "windows": []})
    assert r.status_code == 201, r.text
    s1 = r.json()
    assert s1["timezone"] == "Europe/Budapest"
    r = await admin.post("/api/v1/schedules", json={"name": "s2", "timezone": "Mars/Olympus", "windows": []})
    assert r.status_code == 422
    r = await admin.post("/api/v1/schedules", json={"name": "s3", "timezone": "America/New_York", "windows": []})
    assert r.status_code == 201 and r.json()["timezone"] == "America/New_York"
    # a replace without a zone keeps the schedule's own
    r = await admin.put(f"/api/v1/schedules/{r.json()['id']}", json={"name": "s3", "windows": []})
    assert r.status_code == 200 and r.json()["timezone"] == "America/New_York"


def test_cli_refuses_an_unknown_time_zone():
    from smp.cli import _timezone

    assert _timezone("Europe/Budapest") == "Europe/Budapest"
    with pytest.raises(argparse.ArgumentTypeError):
        _timezone("Europe/Atlantis")


# --------------------------------------------------------------------------- last admin


async def test_two_admins_cannot_remove_each_other_at_once(app, admin):
    """Each may demote the other, but not both at the same moment: the school keeps an admin."""
    async with db.sessionmaker()() as s:
        admin_id = (await s.execute(select(User.id).where(User.username == "admin"))).scalar_one()
    async with login_scoped(app, "admin2", [{"role": "admin"}]) as other:
        async with db.sessionmaker()() as s:
            other_id = (await s.execute(select(User.id).where(User.username == "admin2"))).scalar_one()
        results = await asyncio.gather(
            admin.put(f"{U}/{other_id}/roles", json=[{"role": "teacher"}]),
            other.put(f"{U}/{admin_id}/roles", json=[{"role": "teacher"}]),
        )
    assert sorted(r.status_code for r in results)[0] == 200, [r.text for r in results]
    refused = [r for r in results if r.status_code != 200]
    assert len(refused) == 1 and refused[0].status_code in (403, 409), refused[0].text
    if refused[0].status_code == 409:
        assert code(refused[0]) == "users.caller_changed"
    async with db.sessionmaker()() as s:
        admins = (await s.execute(select(User).where(User.roles.any(RoleAssignment.role == Role.ADMIN)))).scalars().all()
    assert len(admins) == 1


async def test_patch_user_refuses_null(admin):
    u = (await admin.post(U, json={"username": "n1", "roles": [{"role": "student"}]})).json()
    r = await admin.patch(f"{U}/{u['id']}", json={"disabled": None})
    assert r.status_code == 422, r.text


async def test_user_delete_audit_keeps_roles_and_groups(admin):
    g = (await admin.post(G, json={"name": "7b", "kind": "class"})).json()
    u = (await admin.post(U, json={"username": "gone", "roles": [{"role": "student"}]})).json()
    assert (await admin.put(f"{U}/{u['id']}/groups", json=[g["id"]])).status_code == 200
    assert (await admin.delete(f"{U}/{u['id']}")).status_code == 204
    (row,) = await audit_rows("core.user.delete")
    assert row.details["group_ids"] == [g["id"]]
    assert [r["role"] for r in row.details["roles"]] == ["student"]


# --------------------------------------------------------------------------- what a reader sees


async def test_device_readers_do_not_see_addresses(app, admin):
    A, (a1,) = await make_building("A", ["a1"])
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        d = Device(org_id=org_id, hostname="pc1", room_id=uuid.UUID(a1), status="active", last_ip="10.1.2.3",
                   observed_ip="192.0.2.7", logged_in_user="kid", last_seen_at=datetime.now(UTC) - timedelta(days=2))
        s.add(d)
        await s.commit()
        dev_id = str(d.id)
    full = (await admin.get(f"/api/v1/devices/{dev_id}")).json()
    assert full["last_ip"] == "10.1.2.3" and full["logged_in_user"] == "kid"
    async with login_scoped(app, "t1", [{"role": "teacher", "room_id": a1}]) as t:
        r = await t.get(f"/api/v1/devices/{dev_id}")
        assert r.status_code == 200, r.text
        seen = r.json()
        assert seen["last_ip"] is None and seen["observed_ip"] is None and seen["logged_in_user"] is None
        # nor can the address be used to find it
        items = (await t.get("/api/v1/devices", params={"ip": "10.1.2.3"})).json()["items"]
        assert items == []
        assert [x["last_ip"] for x in (await t.get("/api/v1/devices")).json()["items"]] == [None]


async def test_device_move_is_audited_for_both_buildings(admin):
    A, (a1,) = await make_building("A", ["a1"])
    B, (b1,) = await make_building("B", ["b1"])
    d = (await admin.post("/api/v1/devices", json={"hostname": "pc2", "room_id": a1})).json()
    assert (await admin.patch(f"/api/v1/devices/{d['id']}", json={"room_id": b1})).status_code == 200
    rows = await audit_rows("core.device.update")
    assert rows[-1].details["old_room_id"] == a1
    assert sorted(map(str, rows[-1].building_ids)) == sorted([A, B])
    r = await admin.patch(f"/api/v1/devices/{d['id']}", json={"notes": None})
    assert r.status_code == 422


# --------------------------------------------------------------------------- exports and imports


async def test_api_json_and_credentials_are_not_cached(admin):
    r = await admin.get(U)
    assert r.headers["cache-control"] == "no-store"
    r = await admin.get(f"{U}/credentials.xlsx")
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"


async def test_export_says_when_it_was_capped(admin, monkeypatch):
    for i in range(3):
        assert (await admin.post(U, json={"username": f"s{i}", "roles": [{"role": "student"}]})).status_code == 201
    r = await admin.get(f"{U}/export.xlsx")
    assert r.status_code == 200 and users_api.CAPPED_HEADER not in r.headers
    monkeypatch.setattr(users_api, "EXPORT_MAX", 2)
    r = await admin.get(f"{U}/export.xlsx")
    assert r.status_code == 200 and r.headers[users_api.CAPPED_HEADER] == "2"
    assert len(read_users(r.content).rows) == 2
    assert (await audit_rows("core.user.export"))[-1].details["capped"] is True


async def test_one_export_at_a_time(admin, monkeypatch):
    async with db.sessionmaker()() as s:
        admin_id = (await s.execute(select(User.id).where(User.username == "admin"))).scalar_one()
    monkeypatch.setattr(users_api, "_exporting", {admin_id})
    r = await admin.get(f"{U}/export.xlsx")
    assert r.status_code == 429 and code(r) == "users.export_busy", r.text


async def test_export_lists_only_the_classes_the_caller_sees(app, admin):
    A, _ = await make_building("A")
    B, _ = await make_building("B")
    ga = (await admin.post(G, json={"name": "A1", "kind": "class", "building_ids": [A]})).json()
    gb = (await admin.post(G, json={"name": "B1", "kind": "class", "building_ids": [B]})).json()
    u = (await admin.post(U, json={"username": "both", "roles": [{"role": "student", "building_id": A}]})).json()
    assert (await admin.put(f"{U}/{u['id']}/groups", json=[ga["id"], gb["id"]])).status_code == 200
    async with login_scoped(app, "mgrA", [{"role": "manager", "building_id": A}]) as m:
        r = await m.get(f"{U}/export.xlsx")
        assert r.status_code == 200, r.text
        rows = {row.username: row.classes for row in read_users(r.content).rows}
        assert rows["both"] == ["A1"]


async def test_import_reports_a_username_of_another_building_as_taken(app, admin):
    A, _ = await make_building("A")
    B, _ = await make_building("B")
    assert (await admin.post(U, json={"username": "elsewhere", "roles": [{"role": "student", "building_id": B}]})).status_code == 201
    async with login_scoped(app, "mgrA", [{"role": "manager", "building_id": A}]) as m:
        r = await m.post(f"{U}/import", content=xlsx([("Name", "Elsewhere", "")]), headers={"content-type": XLSX_MIME})
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["errors"][0]["code"] == "import.username_taken"


async def test_import_matches_classes_whatever_their_case(admin):
    g = (await admin.post(G, json={"name": "9.A", "kind": "class"})).json()
    data = xlsx([("Egy", "egy", "9.a"), ("Ketto", "ketto", "9.A, 10.b"), ("Harom", "harom", "10.B")])
    r = await admin.post(f"{U}/import", content=data, headers={"content-type": XLSX_MIME})
    assert r.status_code == 200, r.text
    assert r.json()["groups_created"] == ["10.b"]
    groups = {x["name"]: x for x in (await admin.get(G)).json()}
    assert set(groups) == {"9.A", "10.b"}
    members = {m["username"] for m in (await admin.get(f"{G}/{g['id']}/members")).json()}
    assert members == {"egy", "ketto"}


def test_import_file_without_rows_is_an_error():
    parsed = read_users(xlsx([]))
    assert [p.code for _, p in parsed.errors] == ["import.no_rows"]


def test_passwords_refuse_control_characters():
    problem = password_problem("Tavaszi\tSzel-42")
    assert problem is not None and problem.code == "password.control_character"


# --------------------------------------------------------------------------- housekeeping


async def test_housekeeping_purges_expired_sessions_and_old_audit_rows(org, admin):
    now = datetime.now(UTC)
    async with db.sessionmaker()() as s:
        user_id = (await s.execute(select(User.id).where(User.username == "admin"))).scalar_one()
        s.add(AuthSession(org_id=org.id, user_id=user_id, token_hash="x" * 64, expires_at=now - timedelta(minutes=1)))
        s.add(ModuleSetting(org_id=org.id, module="core", data={"audit_retention_days": 30}))
        s.add(AuditLog(org_id=org.id, actor_type="system", action="core.test.old", at=now - timedelta(days=31)))
        s.add(AuditLog(org_id=org.id, actor_type="system", action="core.test.new", at=now - timedelta(days=29)))
        await s.commit()
    sessions, _, audit = await housekeeping.purge(now)
    assert sessions >= 1 and audit == 1
    assert await audit_rows("core.test.old") == []
    assert len(await audit_rows("core.test.new")) == 1
    assert (await admin.get(U)).status_code == 200  # the live session stays
    async with db.sessionmaker()() as s:
        with pytest.raises(DBAPIError):  # outside the job the log stays append-only
            await s.execute(text("DELETE FROM audit_log"))


async def test_housekeeping_deletes_policy_assignments_a_day_after_they_end(org):
    now = datetime.now(UTC)
    building_id, (room_id,) = await make_building("Main", ["A1"])
    async with db.sessionmaker()() as s:
        policy = Policy(org_id=org.id, kind="dns", name="Exam", data={})
        s.add(policy)
        await s.flush()
        for label, ends_at in (("old", now - timedelta(hours=25)), ("recent", now - timedelta(hours=1)), ("open", None)):
            s.add(
                PolicyAssignment(
                    org_id=org.id, policy_id=policy.id, target_type=TargetType.ROOM, target_id=uuid.UUID(room_id),
                    label=label, ends_at=ends_at,
                )
            )
        await s.commit()
    assert (await housekeeping.purge(now))[1] == 1
    async with db.sessionmaker()() as s:
        left = set((await s.execute(select(PolicyAssignment.label))).scalars())
    assert left == {"recent", "open"}
    (row,) = await audit_rows("core.policy.unassign")
    assert row.actor_name == "housekeeping" and row.details["expired"] is True and row.details["label"] == "old"
    assert row.building_ids == [uuid.UUID(building_id)]
    assert (await housekeeping.purge(now))[1] == 0  # nothing left to delete, nothing audited twice
    assert len(await audit_rows("core.policy.unassign")) == 1


def test_retention_days_falls_back_to_the_default():
    assert housekeeping.retention_days(None) == 365
    assert housekeeping.retention_days({"audit_retention_days": 5}) == 365
    assert housekeeping.retention_days({"audit_retention_days": True}) == 365
    assert housekeeping.retention_days({"audit_retention_days": 90}) == 90
