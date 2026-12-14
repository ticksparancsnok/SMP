# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""An agent update that failed to come up on a PC, as its heartbeat reports it: kept on the device (and shown on the
Devices page) only while it is about the build SMP offers, cleared by a heartbeat without it."""

import itertools
from typing import Any

import pytest

from smp.core.config import get_settings
from tests.conftest import login_as
from tests.test_agent import FakeAgent, approve

_n = itertools.count(1)


@pytest.fixture
def build(monkeypatch, tmp_path) -> str:
    """A build on the server; its version."""
    monkeypatch.setattr(get_settings(), "agent_download_dir", str(tmp_path))
    (tmp_path / "smp-agent.exe").write_bytes(b"MZ" + b"\x90" * 100)
    v = f"9.{next(_n)}.0 F"
    (tmp_path / "smp-agent.version").write_text(v + "\n")
    return v


async def pc(app, admin) -> tuple[FakeAgent, str]:
    n = next(_n)
    agent = FakeAgent(app, hostname=f"UPDF-PC{n:03d}", mac=f"aa:bb:cc:47:{n >> 8:02x}:{n & 255:02x}")
    await agent.join()
    return agent, await approve(admin, agent, room_mode="fixed")


async def offer(agent: FakeAgent) -> dict:
    agent.config_version = None
    r = await agent.heartbeat()
    assert r.status_code == 200, r.text
    return r.json()["config"]["agent"]["update"]


async def beat(agent: FakeAgent, report: dict | None) -> None:
    agent.config_version = None
    r = await agent.heartbeat(update_failed=report)
    assert r.status_code == 200, r.text


async def shown(admin, device_id: str) -> Any:
    r = await admin.get(f"/api/v1/devices/{device_id}")
    assert r.status_code == 200, r.text
    return r.json()["update_failed"]


def report(version: str, sha256: str | None, **kw) -> dict:
    return {"version": version, "attempts": 5, "gave_up": True, "reason": "didn't reach the server",
            **({"sha256": sha256} if sha256 is not None else {}), **kw}


async def test_a_pc_that_gave_up_on_the_offered_build_shows_it_until_it_reports_none(app, admin, build):
    agent, device_id = await pc(app, admin)
    sha = (await offer(agent))["sha256"]
    assert await shown(admin, device_id) is None

    await beat(agent, report(build, sha.upper()))  # the build's hash in any case
    assert await shown(admin, device_id) == {
        "version": build, "attempts": 5, "gave_up": True, "reason": "didn't reach the server"}

    # still trying (a pause between tries): kept too, the page tells the two apart
    await beat(agent, report(build, sha, attempts=2, gave_up=False))
    assert (await shown(admin, device_id))["gave_up"] is False

    await beat(agent, None)  # nothing to report (or an agent that doesn't report it)
    assert await shown(admin, device_id) is None


async def test_a_report_about_another_build_than_the_offered_one_is_not_kept(app, admin, build):
    agent, device_id = await pc(app, admin)
    sha = (await offer(agent))["sha256"]

    await beat(agent, report("0.0.1 old", sha))  # another version: the PC tries the offered one at once
    assert await shown(admin, device_id) is None
    await beat(agent, report(build, "ab" * 32))  # another build of the version (a fixed one published again)
    assert await shown(admin, device_id) is None
    await beat(agent, report(build, None))  # an older agent's record doesn't know its build: the version decides
    assert (await shown(admin, device_id))["version"] == build


async def test_withdrawing_the_offer_clears_it(app, admin, build):
    agent, device_id = await pc(app, admin)
    sha = (await offer(agent))["sha256"]
    await beat(agent, report(build, sha))
    assert await shown(admin, device_id) is not None
    try:
        assert (await admin.put("/api/v1/modules/agent/settings", json={"auto_update": False})).status_code == 200
        # the agent forgets the build it gave up on once the offer is gone; until it has, its report is stale
        await beat(agent, report(build, sha))
        assert await shown(admin, device_id) is None
    finally:
        await admin.put("/api/v1/modules/agent/settings", json={"auto_update": True})


async def test_an_over_long_report_is_cut_not_refused(app, admin, build):
    agent, device_id = await pc(app, admin)
    sha = (await offer(agent))["sha256"]
    await beat(agent, report(build, sha, reason="x" * 5000))
    assert (await shown(admin, device_id))["reason"] == "x" * 500
    # a version too long to be offered is cut too, and then matches nothing
    await beat(agent, report("9" * 100, sha))
    assert await shown(admin, device_id) is None
    # a malformed one is refused like any malformed heartbeat
    agent.config_version = None
    assert (await agent.heartbeat(update_failed={"version": build, "attempts": -1})).status_code == 422


async def test_only_who_manages_the_pc_sees_it(app, admin, build):
    agent, device_id = await pc(app, admin)
    sha = (await offer(agent))["sha256"]
    await beat(agent, report(build, sha))
    async with login_as(app, admin, f"updf.teacher{next(_n)}", [{"role": "teacher"}]) as teacher:
        r = await teacher.get(f"/api/v1/devices/{device_id}")
        assert r.status_code == 200 and r.json()["update_failed"] is None
