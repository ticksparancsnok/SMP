# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# ruff: noqa: F811  (the imported `dc` fixture is asked for by name, as in test_domainjoin)
"""Domain leave and rejoin (server side): the Domain switch off, a device being retired (`retiring_at`), the leave
states, the agent's config section with `leave: true`, the report endpoint while the feature is off, rejoin, and
the toggle hooks. Reuses the fake DC and the helpers of test_domainjoin."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import select

from smp.core import db
from smp.core.config import get_settings
from smp.core.events import Event
from smp.core.models import Device, DeviceStatus
from smp.modules.directory import ldapconn
from smp.modules.directory.ldapconn import Readiness
from smp.modules.domainjoin import needs_leave, start_leave
from smp.modules.domainjoin.models import DomainJoin
from tests.conftest import login_as
from tests.test_agent import FakeAgent, approve
from tests.test_domainjoin import (  # noqa: F401  (dc: an autouse fixture of that module)
    BLOB,
    INFO,
    REPORT,
    audits,
    dc,
    pc,
    row_of,
    section,
    section_of,
    settle,
    status_of,
    stored_row,
    switch,
)

FEATURE = "/api/v1/modules/features/domain"
LEAVE_SECTION = {"enabled": True, "domain": "ad.test", "netbios": "AD", "blob": False, "leave": True, "reboot": {"nightly": "02:00"}}


async def domain(admin, enabled: bool, **extra):
    return await admin.put(FEATURE, json={"enabled": enabled, **extra})


async def device_of(device_id: str) -> Device:
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        return device


async def set_retiring(app, device_id: str, on: bool = True) -> None:
    async with db.sessionmaker()() as s:
        d = await s.get(Device, uuid.UUID(device_id))
        assert d is not None
        d.retiring_at = datetime.now(UTC) if on else None
        await s.commit()
    await app.state.bus.publish(Event(subject="core.device.updated", org_id=d.org_id, payload={"id": device_id}))
    await settle(app)


# --------------------------------------------------------------------------- Domain off


async def test_domain_off_makes_a_joined_pc_leave_and_the_policy_is_not_needed(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "LEAVE1")
    assert (await section_of(app, agent))["state"] == "joined" and "leave" not in await section_of(app, agent)

    r = await domain(admin, False)
    assert r.status_code == 200, r.text
    await settle(app)
    assert (await stored_row(device_id)).state == "leaving"
    assert await section(app, agent) == {**LEAVE_SECTION, "state": "leaving"}
    assert (await device_of(device_id)).status == DeviceStatus.ACTIVE  # a Domain switch retires nobody

    # The other routes look absent, but the agent's report and the status list are answered (always_open): the leave
    # goes on, and the Devices page shows it even though the policy no longer applies.
    r = await admin.get("/api/v1/domainjoin/status")
    assert r.status_code == 200 and [e["state"] for e in r.json() if e["device_id"] == str(device_id)] == ["leaving"]
    assert (await agent.post(REPORT, {"state": "left_pending_reboot", "domain": "ad.test"})).status_code == 200
    assert (await stored_row(device_id)).state == "left_pending_reboot"
    assert await section(app, agent) == {**LEAVE_SECTION, "state": "left_pending_reboot"}  # until it is restarted

    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    assert (await stored_row(device_id)).state == "left" and await section(app, agent) is None
    assert (await device_of(device_id)).status == DeviceStatus.ACTIVE
    assert len(await audits("domainjoin.left")) == 1
    assert (await agent.post(BLOB, {})).status_code == 404  # the blob route is shut with the rest of the module
    assert (await agent.post(BLOB, {})).json()["code"] == "module.disabled"


async def test_a_leave_section_needs_neither_the_policy_nor_a_ready_dc(app, admin, dc, monkeypatch):
    assignment = await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "LEAVE2")
    assert (await admin.delete(f"/api/v1/policy-assignments/{assignment}")).status_code == 204
    assert await section(app, agent) is None  # policy gone: no join section at all

    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    monkeypatch.setattr(ldapconn, "readiness", lambda school=None: Readiness("dc_not_ready", detail="down"))
    # The domain name comes from the school now (SMP_AD_DOMAIN), or else from what the PC reported.
    monkeypatch.setenv("SMP_AD_DOMAIN", "School.Test")
    get_settings.cache_clear()
    try:
        s = await section_of(app, agent)
        assert s["leave"] is True and s["domain"] == "School.Test" and s["netbios"] == "SCHOOL" and s["state"] == "leaving"
    finally:
        monkeypatch.delenv("SMP_AD_DOMAIN")
        get_settings.cache_clear()


async def joined_pc(app, admin, hostname, capabilities=("domain", "domain_leave")):
    """A PC under the org-wide policy (switch(admin, "org") first) that fetched its blob and reported `joined`."""
    agent, device_id = await pc(app, admin, hostname=hostname)
    await settle(app)
    assert (await stored_row(device_id)).state == "ready"
    assert (await agent.heartbeat(capabilities=list(capabilities))).status_code == 200
    assert (await agent.post(REPORT, {"state": "joined", "domain": "ad.test"})).status_code == 200
    return agent, device_id


async def test_domain_off_leaves_a_pc_that_never_joined_as_it_is(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await pc(app, admin, hostname="NEVER1")
    await settle(app)
    assert (await stored_row(device_id)).state == "ready" and len(dc.seen) == 1
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "ready" and row.blob_enc is not None  # nothing to unjoin: untouched
    assert await section(app, agent) is None  # but the PC is told nothing while Domain is off
    assert len(dc.seen) == 1  # nothing is provisioned while Domain is off

    assert (await domain(admin, True)).status_code == 200  # Domain on carries on: no new account, no new blob
    await settle(app)
    assert (await stored_row(device_id)).state == "ready" and len(dc.seen) == 1
    assert (await section_of(app, agent))["state"] == "ready"


async def test_retiring_still_settles_a_pc_that_never_joined_as_left(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await pc(app, admin, hostname="NEVER2")
    await settle(app)
    await set_retiring(app, device_id)
    row = await stored_row(device_id)
    assert row.state == "left" and row.blob_enc is None


async def test_domain_back_on_rejoins_the_pc_that_left_with_its_account(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "REJOIN1")
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    assert len(dc.seen) == 1

    assert (await domain(admin, True)).status_code == 200
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "ready" and row.blob_enc is not None
    assert len(dc.seen) == 2 and dc.seen[1]["reuse"] is True and dc.seen[1]["machine_name"] == "REJOIN1"
    assert (await section_of(app, agent))["state"] == "ready" and "leave" not in await section_of(app, agent)


async def test_switching_back_before_the_pc_unjoined_does_not_provision_it_again(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "KEEP1")
    other, other_id = await joined_pc(app, admin, "KEEP2")
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    assert (await stored_row(device_id)).state == "leaving"
    assert (await other.post(REPORT, {"state": "leave_failed", "error": "ERROR_ACCESS_DENIED"})).status_code == 200
    r = await stored_row(other_id)
    assert r.state == "leave_failed" and r.last_error == "ERROR_ACCESS_DENIED"

    assert (await domain(admin, True)).status_code == 200
    await settle(app)
    assert (await stored_row(device_id)).state == "joined" and (await stored_row(other_id)).state == "joined"
    assert len(dc.seen) == 2  # one blob each, from the first join; no new request (reuse would reset the machine password)
    assert (await section_of(app, agent))["state"] == "joined" and "leave" not in await section_of(app, agent)


async def test_a_cancelled_leave_is_requeued_only_once_the_pc_reports_left(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "CANCEL1")
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    assert (await agent.post(REPORT, {"state": "left_pending_reboot", "domain": "ad.test"})).status_code == 200

    assert (await domain(admin, True)).status_code == 200  # cancelled while the PC waits for its restart
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "left_pending_reboot" and row.blob_enc is None and len(dc.seen) == 1  # no new join blob yet
    # it is still told to leave, so its agent finishes the unjoin and reports `left`
    assert await section(app, agent) == {**LEAVE_SECTION, "state": "left_pending_reboot"}

    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "ready" and len(dc.seen) == 2 and dc.seen[1]["reuse"] is True
    assert (await section_of(app, agent))["state"] == "ready" and "leave" not in await section_of(app, agent)


async def test_retry_leave_asks_a_pc_whose_leave_failed_to_try_again(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "RETRYL1")
    url = f"/api/v1/domainjoin/devices/{device_id}/retry-leave"
    assert (await admin.post(url)).status_code == 409  # joined: nothing to retry
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    assert (await agent.post(REPORT, {"state": "leave_failed", "error": "ERROR_ACCESS_DENIED"})).status_code == 200
    assert (await stored_row(device_id)).state == "leave_failed"
    assert "retry" not in await section_of(app, agent)  # an untouched PC's section is as it always was

    async with login_as(app, admin, "retryl.teacher", [{"role": "teacher"}]) as teacher:
        assert (await teacher.post(url)).status_code == 403
    r = await admin.post(url)  # Domain is off: the module's other routes are shut, this one is open
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "leaving" and r.json()["error"] is None
    row = await stored_row(device_id)
    assert row.state == "leaving" and row.last_error is None and row.attempts == 0
    assert len(await audits("domainjoin.retry_leave")) == 1
    assert row.leave_retry == 1
    s = await section_of(app, agent)
    assert s["state"] == "leaving" and s["retry"] == 1  # the counter lets an agent that never saw `leave_failed` act at once
    r = await admin.post(url)
    assert r.status_code == 409 and r.json()["code"] == "domainjoin.not_retryable"
    assert (await agent.post(REPORT, {"state": "leave_failed", "error": "ERROR_ACCESS_DENIED"})).status_code == 200
    assert (await admin.post(url)).status_code == 200
    assert (await section_of(app, agent))["retry"] == 2


async def test_a_stale_joined_report_does_not_undo_the_order_to_leave(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "STALE1")
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    assert (await agent.post(REPORT, {"state": "joined", "domain": "ad.test"})).status_code == 200
    assert (await stored_row(device_id)).state == "leaving"


# --------------------------------------------------------------------------- retiring


async def test_a_retiring_pc_leaves_and_is_retired_when_it_reports_left(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "RETIRE1")
    await set_retiring(app, device_id)
    assert (await stored_row(device_id)).state == "leaving"
    s = await section(app, agent)
    assert s == {**LEAVE_SECTION, "state": "leaving"}  # Domain is on, the policy is on: still the leave section
    d = await device_of(device_id)
    assert d.status == DeviceStatus.ACTIVE and d.retiring_at is not None

    assert (await agent.post(REPORT, {"state": "left_pending_reboot"})).status_code == 200
    assert (await device_of(device_id)).status == DeviceStatus.ACTIVE  # not before the restart

    events: list[dict] = []

    async def collect(e: Event) -> None:
        events.append(e.payload)

    app.state.bus.subscribe("core.device.updated", collect)
    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    d = await device_of(device_id)
    assert d.status == DeviceStatus.RETIRED and d.retiring_at is None
    assert (await stored_row(device_id)).state == "left"  # the account is kept
    [entry] = await audits("core.device.retire")
    assert entry.target_id == device_id and entry.details["hostname"] == "RETIRE1"
    await app.state.bus.drain()
    assert any(p.get("id") == device_id for p in events)
    assert (await agent.post(REPORT, {"state": "joined"})).status_code == 401  # retired: nothing is heard any more


async def test_a_retiring_pc_is_never_provisioned_and_a_cancelled_retire_rejoins(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await pc(app, admin, hostname="RETIRE2")
    await settle(app)
    assert (await stored_row(device_id)).state == "ready" and len(dc.seen) == 1
    await set_retiring(app, device_id)
    row = await stored_row(device_id)
    assert row.state == "left" and row.blob_enc is None  # never joined: left at once
    assert await section(app, agent) is None

    # A PC that is retiring before its agent ever said it can join: no row, no request.
    late = FakeAgent(app, hostname="RETIRE3", mac="aa:bb:cc:0e:ee:03", ip="10.21.8.3")
    await late.join()
    late_id = await approve(admin, late, room_mode="fixed")
    await set_retiring(app, late_id)
    assert (await late.heartbeat(capabilities=["domain"])).status_code == 200
    await settle(app)
    assert await row_of(late_id) is None and len(dc.seen) == 1

    await set_retiring(app, device_id, False)  # cancelled
    row = await stored_row(device_id)
    assert row.state == "ready" and len(dc.seen) == 2 and dc.seen[1]["reuse"] is True


async def test_reports_are_heard_from_active_devices_only(app, admin, dc):
    await switch(admin, "org")
    pending = FakeAgent(app, hostname="PENDING1", mac="aa:bb:cc:0e:ee:01", ip="10.21.8.1")
    await pending.join()
    assert (await pending.post(REPORT, {"state": "left"})).status_code in (401, 403)

    agent, device_id = await joined_pc(app, admin, "ACTIVE1")
    assert (await domain(admin, False)).status_code == 200
    assert (await agent.post(REPORT, {"state": "leave_failed", "error": "x"})).status_code == 200  # Domain off, still heard
    async with db.sessionmaker()() as s:
        d = await s.get(Device, uuid.UUID(device_id))
        assert d is not None
        d.status = DeviceStatus.RETIRED
        await s.commit()
    assert (await agent.post(REPORT, {"state": "left"})).status_code == 401
    assert (await stored_row(device_id)).state == "leave_failed"


# --------------------------------------------------------------------------- helpers and the status list


async def test_start_leave_and_needs_leave_by_state(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await pc(app, admin, hostname="HELPER1")
    await settle(app)
    device = await device_of(device_id)
    expected = {  # state -> (start_leave answer, state afterwards)
        "requested": (False, "left"), "provisioning": (False, "left"), "ready": (False, "left"), "failed": (False, "left"),
        "invalid_name": (False, "left"), "unsupported_edition": (False, "left"), "joined_other_domain": (False, "left"),
        "joined": (True, "leaving"), "joined_pending_reboot": (True, "leaving"), "trust_broken": (True, "leaving"),
        "leaving": (True, "leaving"), "left_pending_reboot": (True, "left_pending_reboot"), "leave_failed": (True, "leave_failed"),
        "left": (False, "left"),
    }
    needs = {"joined", "joined_pending_reboot", "trust_broken", "leaving", "left_pending_reboot", "leave_failed"}
    for state, (answer, after) in expected.items():
        async with db.sessionmaker()() as s:
            row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == device.id))).scalar_one()
            row.state, row.blob_enc = state, "x"
            await s.flush()
            assert await needs_leave(s, device) is (state in needs), state
            assert await start_leave(s, device) is answer, state
            assert row.state == after, state
            assert (row.blob_enc is None) is (not answer and state != "left"), state
            await s.rollback()
    async with db.sessionmaker()() as s:
        s.add(Device(org_id=device.org_id, hostname="NOROW"))
        await s.flush()
        nodev = (await s.execute(select(Device).where(Device.hostname == "NOROW"))).scalar_one()
        assert await start_leave(s, nodev) is False and await needs_leave(s, nodev) is False


async def test_status_shows_leave_states_and_agents_too_old_to_leave(app, admin, dc):
    await switch(admin, "org")
    new, new_id = await joined_pc(app, admin, "NEWAGENT", ("domain", "domain_leave"))
    old, old_id = await joined_pc(app, admin, "OLDAGENT", ("domain",))
    st = await status_of(admin)
    assert st[old_id]["leave_unsupported"] is False and st[new_id]["state"] == "joined"  # nobody must leave yet
    assert st[old_id]["leave_capable"] is False and st[new_id]["leave_capable"] is True
    await set_retiring(app, old_id)
    await set_retiring(app, new_id)
    st = await status_of(admin)
    assert st[old_id]["state"] == st[new_id]["state"] == "leaving"
    assert st[old_id]["leave_unsupported"] is True and st[new_id]["leave_unsupported"] is False
    assert (await old.post(REPORT, {"state": "left_pending_reboot"})).status_code == 200
    assert (await status_of(admin))[old_id]["state"] == "left_pending_reboot"


# --------------------------------------------------------------------------- the Domain switch itself


async def test_dry_run_counts_who_will_leave_and_who_will_join(app, admin, dc):
    await switch(admin, "org")
    _, a = await joined_pc(app, admin, "COUNT1", ("domain", "domain_leave"))
    _, b = await joined_pc(app, admin, "COUNT2", ("domain",))
    await pc(app, admin, hostname="COUNT3")  # not joined: no row to count
    await settle(app)

    r = await domain(admin, False, dry_run=True)
    # COUNT2's agent is too old to leave: it stays joined, so it is counted apart and not as one that will leave
    assert r.status_code == 200 and r.json()["details"] == {"domain": {"will_join": 0, "will_leave": 1, "too_old": 1}}
    assert r.json()["enabled"] is True  # a dry run changes nothing
    assert (await stored_row(a)).state == "joined" and (await stored_row(b)).state == "joined"

    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == uuid.UUID(a)))).scalar_one()
        row.state = "left"
        await s.commit()
    r = await domain(admin, True, dry_run=True)
    # COUNT1 left, so it will join; COUNT3 never joined (its row stays as it is); COUNT2 is still leaving.
    assert r.json()["details"] == {"domain": {"will_join": 1, "will_leave": 0, "too_old": 0}}


async def test_will_join_counts_only_the_pcs_the_policy_targets(app, admin, dc):
    assignment = await switch(admin, "org")
    _, a = await joined_pc(app, admin, "POL1")
    _, b = await joined_pc(app, admin, "POL2")
    # no new join for POL2 (a device-level assignment that switches joining off; policies can't be made while Domain is off)
    await switch(admin, "device", b, enabled=False, priority=10)
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    for device_id in (a, b):
        async with db.sessionmaker()() as s:
            row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == uuid.UUID(device_id)))).scalar_one()
            row.state = "left"
            await s.commit()
    r = await domain(admin, True, dry_run=True)
    assert r.json()["details"]["domain"]["will_join"] == 1 and r.json()["enabled"] is False  # still off, nothing flushed
    assert (await admin.delete(f"/api/v1/policy-assignments/{assignment}")).status_code == 204
    assert (await domain(admin, True, dry_run=True)).json()["details"]["domain"]["will_join"] == 0


async def test_the_switch_is_refused_both_ways_without_a_domain_or_with_an_external_dc(app, admin, dc, monkeypatch):
    listed = (await admin.get("/api/v1/modules/features")).json()
    assert [f["available"] for f in listed if f["feature"] == "domain"] == [True]

    monkeypatch.setattr(ldapconn, "readiness", lambda school=None: Readiness("not_configured", detail="no domain"))
    for enabled in (False, True):
        r = await domain(admin, enabled)
        assert r.status_code == 409 and r.json()["code"] == "module.unavailable" and r.json()["detail"] == "no domain controller"
    r = await admin.get("/api/v1/modules/features")
    assert [f["reason"] for f in r.json() if f["feature"] == "domain"] == ["no domain controller"]

    monkeypatch.setattr(ldapconn, "readiness", lambda school=None: Readiness("ok", INFO))
    monkeypatch.setenv("SMP_DC_MODE", "external")
    get_settings.cache_clear()
    try:
        for enabled in (False, True):
            r = await domain(admin, enabled)
            assert r.status_code == 409 and r.json()["code"] == "module.unavailable"
            assert "external domain controller" in r.json()["detail"]
    finally:
        monkeypatch.delenv("SMP_DC_MODE")
        get_settings.cache_clear()
    assert (await domain(admin, False)).status_code == 200  # available again


async def test_off_is_allowed_without_a_domain_controller_while_pcs_are_joined_by_smp(app, admin, dc, monkeypatch):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, "GONE1")
    monkeypatch.setattr(ldapconn, "readiness", lambda school=None: Readiness("not_configured", detail="no domain"))
    r = await domain(admin, True)  # "on" stays refused
    assert r.status_code == 409 and r.json()["code"] == "module.unavailable"
    r = await domain(admin, False, dry_run=True)
    assert r.status_code == 200 and r.json()["details"]["domain"]["will_leave"] == 1 and r.json()["enabled"] is True
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    assert (await stored_row(device_id)).state == "leaving"
    assert (await section_of(app, agent))["leave"] is True  # the unjoin is local: no DC needed



async def test_off_is_refused_without_a_domain_controller_when_nothing_is_joined(app, admin, dc, monkeypatch):
    await switch(admin, "org")
    await pc(app, admin, hostname="GONE2")  # never joined: nothing to make leave
    monkeypatch.setattr(ldapconn, "readiness", lambda school=None: Readiness("not_configured", detail="no domain"))
    r = await domain(admin, False)
    assert r.status_code == 409 and r.json()["code"] == "module.unavailable"


async def test_off_stays_refused_with_an_external_dc_even_when_pcs_are_joined(app, admin, dc, monkeypatch):
    await switch(admin, "org")
    await joined_pc(app, admin, "EXT1")
    monkeypatch.setenv("SMP_DC_MODE", "external")
    get_settings.cache_clear()
    try:
        r = await domain(admin, False)
        assert r.status_code == 409 and "external domain controller" in r.json()["detail"]
    finally:
        monkeypatch.delenv("SMP_DC_MODE")
        get_settings.cache_clear()


async def test_the_blob_route_stays_shut_while_domain_is_off(app, admin, dc):
    await switch(admin, "org")
    agent, _ = await joined_pc(app, admin, "SHUT1")
    assert (await domain(admin, False)).status_code == 200
    r = await agent.post(BLOB, {})
    assert r.status_code == 404 and r.json()["code"] == "module.disabled"
