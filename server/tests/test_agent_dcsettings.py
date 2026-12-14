# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The "Repair the agent at boot" setting reaches the DC as <jobs>/settings/gpo.json, and the SIDs of the users purged
lately as <jobs>/settings/purged-sids.json (smp/modules/agent/dcsettings.py)."""

import json
from datetime import timedelta

import pytest

from smp.core import db
from smp.core.models import AuditLog, Organization
from smp.modules.agent import dcsettings
from tests.conftest import login_as

pytestmark = pytest.mark.asyncio(loop_scope="session")


@pytest.fixture
def jobs(tmp_path, monkeypatch):
    monkeypatch.setenv("SMP_AD_JOBS_DIR", str(tmp_path))
    return tmp_path


def read(jobs):
    return json.loads((jobs / "settings" / "gpo.json").read_text())


async def test_a_unit_without_a_dc_folder_is_skipped(org, jobs):
    await dcsettings.sync_all()
    assert not (jobs / "settings").exists()  # the DC makes the folder; the server never does


def purged(jobs):
    return json.loads((jobs / "settings" / "purged-sids.json").read_text())


async def test_the_sids_of_users_purged_lately_reach_the_dc(org, jobs):
    (jobs / "settings").mkdir()
    await dcsettings.sync_all()
    assert purged(jobs) == {"sids": []}

    now = db.utcnow()
    sid = "S-1-5-21-1-2-3-{}".format

    def purge(org_id, details, days=1, action="directory.user.purge"):
        return AuditLog(org_id=org_id, actor_type="system", actor_name="directory", action=action,
                        target_type="user", target_id="u", details=details, at=now - timedelta(days=days))

    async with db.sessionmaker()() as s:
        other = Organization(slug="other", name="Other School")
        s.add(other)
        await s.flush()
        s.add_all([
            purge(org.id, {"sid": sid(1105)}),
            purge(org.id, {"sid": sid(1105)}, days=3),                          # the same SID twice: once
            purge(org.id, {"sid": sid(1001)}, days=dcsettings.PURGED_DAYS - 1),
            purge(org.id, {"sid": sid(1002)}, days=dcsettings.PURGED_DAYS + 1),  # too old
            purge(org.id, {"reason": "an entry from before the SID was kept"}),
            purge(org.id, {"sid": "S-1-5-21-1-2-3-1003\" -x"}),                 # not a SID: left out
            purge(org.id, {"sid": sid(1004)}, action="directory.computer.purge"),  # a PC, not a user
            purge(org.id, {"sid": sid(1005)}, action="directory.user.disable"),
            purge(other.id, {"sid": sid(1006)}),                               # another unit's
        ])
        await s.commit()
    await dcsettings.sync_org(org)
    assert purged(jobs) == {"sids": [sid(1001), sid(1105)]}
    assert read(jobs) == {"repair_agent": True}  # gpo.json stays as it was: an older DC reads at most 4 KiB of it
    assert not list((jobs / "settings").glob(".*"))


async def test_the_purged_list_is_bounded(org, jobs, monkeypatch):
    (jobs / "settings").mkdir()
    monkeypatch.setattr(dcsettings, "PURGED_MAX", 2)
    now = db.utcnow()
    async with db.sessionmaker()() as s:
        s.add_all([
            AuditLog(org_id=org.id, actor_type="system", actor_name="directory", action="directory.user.purge",
                     target_type="user", target_id=str(rid), details={"sid": f"S-1-5-21-1-2-3-{rid}"},
                     at=now - timedelta(days=rid - 1000))
            for rid in (1001, 1002, 1003)
        ])
        await s.commit()
    await dcsettings.sync_org(org)
    assert purged(jobs) == {"sids": ["S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"]}  # the newest


async def test_the_default_is_on_and_a_change_is_written_at_once(org, admin, app, jobs):
    (jobs / "settings").mkdir()
    await dcsettings.sync_all()
    assert read(jobs) == {"repair_agent": True}
    r = await admin.put("/api/v1/modules/agent/settings", json={"repair_agent_at_boot": False})
    assert r.status_code == 200, r.text
    await app.state.bus.drain()
    assert read(jobs) == {"repair_agent": False}
    assert not list((jobs / "settings").glob(".*"))  # no temp file left behind


async def test_a_deleted_file_comes_back_with_the_next_pass(org, jobs):
    (jobs / "settings").mkdir()
    await dcsettings.sync_all()
    (jobs / "settings" / "gpo.json").unlink()
    await dcsettings.sync_all()
    assert read(jobs) == {"repair_agent": True}


async def test_the_dcs_answer_is_read_and_shown(org, jobs, admin):
    async def state():
        r = await admin.get("/api/v1/agent/dc-settings")
        assert r.status_code == 200, r.text
        return r.json()

    assert await state() == {"dc": False, "applied": None}  # no settings/ folder: no DC
    (jobs / "settings").mkdir()
    assert await state() == {"dc": True, "applied": None}   # an older DC image never answers
    answer = jobs / "settings" / "gpo-applied.json"
    for body, applied in ((b'{"repair_agent": false}', False), (b'{"repair_agent": true}', True),
                          (b'{"repair_agent": 1}', None), (b'{}', None), (b'[1]', None), (b'not json', None)):
        answer.write_bytes(body)
        assert await state() == {"dc": True, "applied": applied}, body
    await dcsettings.sync_all()  # the server's own pass leaves the DC's file alone
    assert answer.read_bytes() == b"not json"


async def test_only_those_who_read_the_settings_see_the_dcs_answer(app, org, jobs, admin):
    async with login_as(app, admin, "agent.teacher2", [{"role": "teacher"}]) as c:
        assert (await c.get("/api/v1/agent/dc-settings")).status_code == 403
