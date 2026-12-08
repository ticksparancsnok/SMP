# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The "Repair the agent at boot" setting reaches the DC as <jobs>/settings/gpo.json (smp/modules/agent/dcsettings.py)."""

import json

import pytest

from smp.modules.agent import dcsettings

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
