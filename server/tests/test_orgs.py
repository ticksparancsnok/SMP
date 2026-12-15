# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The school and its facts (smp/core/orgs.py): `the_org`, `require_org`, `the_school`, `require_school`."""

from pathlib import Path

import pytest
from fastapi import HTTPException

from smp.core import db
from smp.core.config import get_settings
from smp.core.orgs import require_org, require_school, the_org, the_school
from tests.conftest import _empty_tables


async def test_the_org_is_the_school_and_none_before_bootstrap(org):
    async with db.sessionmaker()() as s:
        school = await the_org(s)
        assert school is not None and school.id == org.id
        assert (await require_org(s)).id == org.id


async def school_now():
    async with db.sessionmaker()() as s:
        school = await the_school(s)
    assert school is not None
    return school


async def test_the_school_reads_the_settings(org, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "public_hostname", "Smp.School.hu:443")
    monkeypatch.setattr(settings, "ad_domain", "ad.school.hu")
    monkeypatch.setattr(settings, "dc_ip", "10.77.0.2")
    monkeypatch.setattr(settings, "dc2_ip", "")
    monkeypatch.delenv("SMP_AD_SHARE_DIR", raising=False)
    monkeypatch.delenv("SMP_AD_JOBS_DIR", raising=False)

    u = await school_now()
    assert (u.hostname, u.ad_domain, u.dc_ips) == ("smp.school.hu", "ad.school.hu", ["10.77.0.2"])
    assert (u.share_dir, u.jobs_dir) == (Path("/dc-share"), Path("/dc-jobs"))
    assert u.org_id == org.id and u.slug == "default"

    monkeypatch.setattr(settings, "dc2_ip", "192.168.1.9")  # the replica list is appended
    assert (await school_now()).dc_ips == ["10.77.0.2", "192.168.1.9"]
    monkeypatch.setattr(settings, "dc2_ip", " 192.168.1.9 , ,192.168.1.10")  # stripped, empties dropped
    assert (await school_now()).dc_ips == ["10.77.0.2", "192.168.1.9", "192.168.1.10"]
    monkeypatch.setattr(settings, "dc_ip", "")
    assert (await school_now()).dc_ips == ["192.168.1.9", "192.168.1.10"]

    monkeypatch.setenv("SMP_AD_SHARE_DIR", "/srv/share")
    monkeypatch.setenv("SMP_AD_JOBS_DIR", "/srv/jobs")
    u = await school_now()
    assert (u.share_dir, u.jobs_dir) == (Path("/srv/share"), Path("/srv/jobs"))


async def test_require_org_raises_503_when_there_is_no_school(org):
    await _empty_tables()
    async with db.sessionmaker()() as s:
        assert await the_org(s) is None
        with pytest.raises(HTTPException) as e:
            await require_org(s)
        assert e.value.status_code == 503
        assert await the_school(s) is None
        with pytest.raises(HTTPException) as e:
            await require_school(s)
        assert e.value.status_code == 503
