# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Settings -> Core -> school name renames the unit (Organization.name); reading it shows the unit's real name."""

from sqlalchemy import select, update

from smp.core import db
from smp.core.models import AuditLog, ModuleSetting, Organization


async def _org_name(slug: str = "default") -> str:
    async with db.sessionmaker()() as s:
        return (await s.execute(select(Organization.name).where(Organization.slug == slug))).scalar_one()


async def test_saving_the_school_name_renames_the_unit(admin, org):
    settings = (await admin.get("/api/v1/modules/core/settings")).json()
    r = await admin.put("/api/v1/modules/core/settings", json={**settings, "school_name": "  Uj Iskola  "})
    assert r.status_code == 200, r.text
    assert r.json()["school_name"] == "Uj Iskola"
    assert await _org_name() == "Uj Iskola"
    assert (await admin.get("/api/v1/auth/me")).json()["org_name"] == "Uj Iskola"  # what the portal shows
    async with db.sessionmaker()() as s:
        row = await s.get(ModuleSetting, (org.id, "core"))
        assert row is not None and row.data["school_name"] == "Uj Iskola"
        (rename,) = (await s.execute(select(AuditLog).where(AuditLog.action == "core.unit.rename"))).scalars()
    assert rename.details == {"old": "Test School", "new": "Uj Iskola"} and rename.target_type == "organization"


async def test_reading_shows_the_units_name_even_when_the_stored_copy_drifted(admin, org):
    async with db.sessionmaker()() as s:
        s.add(ModuleSetting(org_id=org.id, module="core", data={"school_name": "Old Copy"}))
        await s.commit()
    assert (await admin.get("/api/v1/modules/core/settings")).json()["school_name"] == "Test School"
    # no stored settings at all: the same
    async with db.sessionmaker()() as s:
        row = await s.get(ModuleSetting, (org.id, "core"))
        assert row is not None
        await s.delete(row)
        await s.commit()
    assert (await admin.get("/api/v1/modules/core/settings")).json()["school_name"] == "Test School"


async def test_other_core_settings_leave_the_name_alone(admin):
    r = await admin.put("/api/v1/modules/core/settings", json={"audit_retention_days": 90})  # no school_name: unchanged
    assert r.status_code == 200, r.text
    assert r.json()["school_name"] == "Test School" and r.json()["audit_retention_days"] == 90
    assert await _org_name() == "Test School"
    r = await admin.put("/api/v1/modules/core/settings", json={"school_name": "Test School", "audit_retention_days": 91})
    assert r.status_code == 200
    async with db.sessionmaker()() as s:  # the same name: no rename entry
        assert (await s.execute(select(AuditLog).where(AuditLog.action == "core.unit.rename"))).first() is None


async def test_school_name_is_validated(admin):
    for bad in ("", "   ", None, 5):
        r = await admin.put("/api/v1/modules/core/settings", json={"school_name": bad})
        assert r.status_code == 422, (bad, r.text)
    r = await admin.put("/api/v1/modules/core/settings", json={"school_name": " "})
    assert r.json()["code"] == "core.school_name_empty"
    r = await admin.put("/api/v1/modules/core/settings", json={"school_name": "x" * 201})
    assert r.status_code == 422 and r.json()["code"] == "core.school_name_too_long"
    assert (await admin.put("/api/v1/modules/core/settings", json={"school_name": "y" * 200})).status_code == 200
    assert await _org_name() == "y" * 200


async def test_each_unit_renames_only_itself(admin, org):
    async with db.sessionmaker()() as s:  # several units: a request is for the one whose host name it carries
        await s.execute(update(Organization).where(Organization.id == org.id).values(hostname="test"))
        s.add(Organization(slug="other", name="Other School", hostname="other.example"))
        await s.commit()
    r = await admin.put("/api/v1/modules/core/settings", json={"school_name": "Renamed"})
    assert r.status_code == 200
    assert await _org_name() == "Renamed" and await _org_name("other") == "Other School"
