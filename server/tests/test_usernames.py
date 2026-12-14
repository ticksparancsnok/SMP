# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The username rule of roadmap O5: ASCII letters, digits and . _ - ; 1-64 characters; no '@';
no leading or trailing dot, no '..'. The unit rule, the API and the XLSX import."""

import pytest

from smp.core.usernames import USERNAME_MAX_LENGTH, check_username
from tests.test_xlsx import post_import, xlsx

GOOD = ["a", "kiss.peter", "Kiss_Peter-9", "9a", "a-b_c.d", "a" * USERNAME_MAX_LENGTH, "-lead", "trail-", "_x_"]
BAD = [
    "",
    "a@b.hu",
    "peter@ad.iskola.hu",
    "@",
    ".peter",
    "peter.",
    "pe..ter",
    "..",
    ".",
    "a" * (USERNAME_MAX_LENGTH + 1),
    "kiss péter",
    "kiss.péter",
    "kiss peter",
    "a/b",
    "a\\b",
    "a\n",
    "\na",
    "a\tb",
    "ａｂ",  # full-width letters
    "٣٣",  # Arabic-Indic digits (str.isdigit() would take them)
]


def test_max_length_is_64():
    assert USERNAME_MAX_LENGTH == 64


@pytest.mark.parametrize("name", GOOD)
def test_valid_names(name):
    check_username(name)


@pytest.mark.parametrize("name", BAD)
def test_invalid_names(name):
    with pytest.raises(ValueError):
        check_username(name)


def test_reasons_are_english_sentences_without_the_name():
    with pytest.raises(ValueError, match="at most 64"):
        check_username("a" * 65)
    with pytest.raises(ValueError, match="only letters"):
        check_username("a@b")
    with pytest.raises(ValueError, match="start or end with a dot"):
        check_username("a.")
    with pytest.raises(ValueError, match="two dots"):
        check_username("a..b")


@pytest.mark.parametrize("name", ["guest", "Guest", "ADMINISTRATOR", "krbtgt", "DefaultAccount"])
def test_builtin_domain_accounts_are_refused(name):
    with pytest.raises(ValueError, match="built-in Windows domain account"):
        check_username(name)


@pytest.mark.parametrize("name", GOOD)
async def test_api_accepts_valid_names(admin, name):
    r = await admin.post("/api/v1/users", json={"username": name, "roles": [{"role": "student"}]})
    assert r.status_code == 201, r.text
    assert r.json()["username"] == name


@pytest.mark.parametrize("name", [n for n in BAD if n])
async def test_api_refuses_invalid_names(admin, name):
    r = await admin.post("/api/v1/users", json={"username": name, "roles": [{"role": "student"}]})
    assert r.status_code == 422, r.text
    body = r.json()
    assert body["code"] == "users.invalid_username" and body["params"] == {"username": name}
    assert body["detail"].startswith("invalid username: ")


async def test_api_refuses_an_empty_name_and_a_missing_one(admin):
    r = await admin.post("/api/v1/users", json={"username": "", "roles": [{"role": "student"}]})
    assert r.status_code == 422 and r.json()["code"] == "users.invalid_username"
    r = await admin.post("/api/v1/users", json={"roles": [{"role": "student"}]})
    assert r.status_code == 422


async def test_existing_users_with_an_at_sign_can_still_be_read_and_log_in(app, admin):
    """No 1.1.0 install has them, but nothing may break on a name the rule would now refuse."""
    from sqlalchemy import select

    from smp.core import db
    from smp.core.models import AuthSource, Organization, User
    from smp.core.security import hash_password
    from tests.conftest import make_client

    async with db.sessionmaker()() as s:
        org = (await s.execute(select(Organization))).scalar_one()
        s.add(User(org_id=org.id, username="legacy@old.hu", display_name="Legacy", auth_source=AuthSource.LOCAL,
                   password_hash=hash_password("Legacy-Pass-123")))
        await s.commit()
    assert (await admin.get("/api/v1/users", params={"q": "legacy@old.hu"})).json()["total"] == 1
    async with make_client(app) as c:
        r = await c.post("/api/v1/auth/login", json={"username": "legacy@old.hu", "password": "Legacy-Pass-123"})
        assert r.status_code == 200, r.text


async def test_import_rows_with_bad_names_are_errors(admin):
    data = xlsx([
        ("Jó Sor", "import.jo", "9.A"),
        ("Kukac", "kiss@iskola.hu", ""),
        ("Pont Elöl", ".kiss", ""),
        ("Pont Hátul", "kiss.", ""),
        ("Két Pont", "ki..ss", ""),
        ("Hosszú", "a" * 65, ""),
        ("Határ", "b" * 64, ""),
    ])
    r = await post_import(admin, data)
    assert r.status_code == 422, r.text
    errors = r.json()["detail"]["errors"]
    assert [e["row"] for e in errors] == [3, 4, 5, 6, 7]
    assert {e["code"] for e in errors} == {"import.invalid_username"}
    assert errors[0]["params"] == {"username": "kiss@iskola.hu"} and "only letters" in errors[0]["error"]
    assert "dot" in errors[1]["error"] and "dot" in errors[2]["error"] and "two dots" in errors[3]["error"]
    assert "at most 64" in errors[4]["error"]
    assert (await admin.get("/api/v1/users", params={"q": "import.jo"})).json()["total"] == 0  # atomic


async def test_import_accepts_a_64_character_name(admin):
    name = "c" * 64
    r = await post_import(admin, xlsx([("Hatar Eset", name, "")]))
    assert r.status_code == 200, r.text
    assert r.json()["created"] == [name]


@pytest.mark.parametrize("name", [*GOOD, *(n for n in BAD if "\n" not in n), "Administrator", "guest", "KRBTGT", "defaultAccount"])
def test_the_installer_asks_for_the_same_names(name):
    """install.sh checks the admin's name before `smp bootstrap` does: with the same rule, or the first setup would
    stop at its last step."""
    import shutil
    import subprocess

    from tests.test_install_access import INSTALL_SH

    try:
        check_username(name)
        valid = True
    except ValueError:
        valid = False
    r = subprocess.run([shutil.which("bash") or "bash", "-c", f'source {INSTALL_SH}\nis_username "$1"', "-", name],
                       capture_output=True, text=True, timeout=30)
    assert (r.returncode == 0) == valid, name


async def test_a_deleted_users_name_is_replaced_with_a_pseudonym_where_modules_kept_it(app, org, admin):
    """Who added a DNS entry (also by import) and who locked a PC are kept as names: deleting the user replaces their
    name there with "deleted user <start of the id>"; other people's names stay."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    from smp.core import db
    from smp.core.models import Device, Room
    from smp.core.usernames import deleted_user_name
    from smp.modules.classroom.models import ClassroomLock
    from smp.modules.dns.models import DnsAllowlistEntry, DnsBlocklistEntry

    r = await admin.post("/api/v1/users", json={"username": "Kiss.Anna", "roles": [{"role": "teacher"}]})
    assert r.status_code == 201, r.text
    anna = r.json()["id"]
    now = datetime.now(UTC)
    async with db.sessionmaker()() as s:
        room = Room(org_id=org.id, name="Lab")
        s.add(room)
        await s.flush()
        dev1, dev2 = Device(org_id=org.id, hostname="PC-1"), Device(org_id=org.id, hostname="PC-2")
        s.add_all([dev1, dev2])
        await s.flush()
        s.add_all([
            DnsBlocklistEntry(org_id=org.id, domain="a.example", added_by="Kiss.Anna", added_at=now),
            DnsBlocklistEntry(org_id=org.id, domain="b.example", added_by="imported by: Kiss.Anna", added_at=now),
            DnsBlocklistEntry(org_id=org.id, domain="c.example", added_by="admin", added_at=now),
            DnsAllowlistEntry(org_id=org.id, domain="d.example", added_by="Kiss.Anna", added_at=now),
            ClassroomLock(org_id=org.id, room_id=room.id, device_id=dev1.id, locked_by="Kiss.Anna"),
            ClassroomLock(org_id=org.id, room_id=room.id, device_id=dev2.id, locked_by="admin"),
        ])
        await s.commit()
    assert (await admin.delete(f"/api/v1/users/{anna}")).status_code == 204
    await app.state.bus.drain()
    label = deleted_user_name(anna)
    assert label == f"deleted user {anna[:8]}"
    async with db.sessionmaker()() as s:
        block = dict((await s.execute(select(DnsBlocklistEntry.domain, DnsBlocklistEntry.added_by))).all())
        allow = dict((await s.execute(select(DnsAllowlistEntry.domain, DnsAllowlistEntry.added_by))).all())
        locks = sorted((await s.execute(select(ClassroomLock.locked_by))).scalars())
    assert block == {"a.example": label, "b.example": f"imported by: {label}", "c.example": "admin"}
    assert allow == {"d.example": label}
    assert locks == sorted(["admin", label])
