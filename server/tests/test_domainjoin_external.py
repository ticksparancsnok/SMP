# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# ruff: noqa: F811  (the imported `dc` fixture is asked for by name, as in test_domainjoin)

"""Domain join with an external domain controller (SMP_EXT_DC_JOIN=on): the helper container answers the same file
queue as the Samba DC (the fake DC of test_domainjoin.py stands in for it), the account goes in the one configured
OU, and SMP writes nothing to the external AD. Without SMP_EXT_DC_JOIN nothing changes (PCs are joined by hand)."""

import json
import uuid
from typing import Any

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.config import Settings, get_settings
from smp.core.errors import AppError
from smp.core.models import DeviceStatus, Organization
from smp.modules.directory import ldapclient
from smp.modules.directory.models import KIND_COMPUTER, DirectoryObject
from smp.modules.domainjoin import dcqueue, needs_leave, service
from smp.modules.domainjoin import models as m
from tests.test_domainjoin import (  # noqa: F401  (dc: an autouse fixture of that module)
    BLOB,
    INFO,
    REPORT,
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
from tests.test_domainjoin_leave import device_of, domain

REAL_COMPUTER_OU = service.computer_ou  # the autouse fixture of test_domainjoin.py replaces it by a stub
EXT_OU = "OU=SMP-PCs,OU=Computers,DC=ad,DC=test"


ENV_KEYS = ("SMP_DC_MODE", "SMP_AD_DOMAIN", "SMP_EXT_DC_JOIN", "SMP_EXT_DC_COMPUTERS_OU")


def ext_env(monkeypatch, join: bool = True) -> None:
    for k, v in zip(ENV_KEYS, ("external", "ad.test", "on" if join else "off", EXT_OU), strict=True):
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _settings_reset(monkeypatch):
    yield
    for k in ENV_KEYS:  # (monkeypatch.undo() would also undo the dc fixture's patches)
        monkeypatch.delenv(k, raising=False)
    get_settings.cache_clear()


@pytest.fixture
def ext(monkeypatch, dc) -> list[str]:
    """An install with an external DC and joins on; the real OU lookup; every write to the directory is recorded."""
    ext_env(monkeypatch)
    monkeypatch.setattr(service, "computer_ou", REAL_COMPUTER_OU)
    writes: list[str] = []
    def recorder(name: str):
        def write(self, *a, **k) -> bool:
            writes.append(name)
            return True
        return write

    for name in ("add", "modify", "delete", "modify_dn"):
        monkeypatch.setattr(ldapclient.LdapConnection, name, recorder(name))
    return writes


def write_info(dc, **doc) -> None:
    (dc.jobs / "ext-info.json").write_text(json.dumps({"domain": "ad.test", "netbios": "SCHOOL", "computers_ou": EXT_OU, **doc}))


async def org_and_module(app):
    async with db.sessionmaker()() as s:
        return (await s.execute(select(Organization))).scalars().first(), app.state.registry.get("domainjoin")


# --------------------------------------------------------------------------- settings


def test_settings_join_flag_and_ou_problems(monkeypatch):
    base: dict[str, Any] = {"dc_mode": "external", "ad_domain": "ad.test", "ext_dc_url": "ldaps://dc", "ext_dc_bind_user": "r@ad.test",
            "ext_dc_bind_password_file": "/dev/null"}
    assert Settings(**base).external_join is False  # off by default
    assert Settings(**base, ext_dc_join=True).external_join is False  # on, without an OU
    assert "SMP_EXT_DC_COMPUTERS_OU" in (Settings(**base, ext_dc_join=True).ext_join_problem() or "")
    assert Settings(**base, ext_dc_join=True).ext_dc_problem() is None  # a bad join OU never stops the read-only sync
    for bad in ("SMP-PCs", "CN=PCs,DC=ad,DC=test", "OU=PCs,DC=other,DC=test", "DC=ad,DC=test", "OU=PCs,,DC=ad,DC=test", "OU=,DC=ad,DC=test"):
        s = Settings(**base, ext_dc_join=True, ext_dc_computers_ou=bad)
        assert s.external_join is False and "SMP_EXT_DC_COMPUTERS_OU" in (s.ext_join_problem() or ""), bad
    good = Settings(**base, ext_dc_join=True, ext_dc_computers_ou=" ou=Lab\\, 1 , OU=Computers,dc=AD,DC=test ")
    assert good.external_join is True and good.ext_join_problem() is None
    assert Settings(**base, ext_dc_computers_ou="nonsense").ext_join_problem() is None  # an OU nobody asked for is not checked
    assert Settings(dc_mode="samba", ext_dc_join=True).external_join is False and Settings(dc_mode="samba", ext_dc_join=True).ext_join_problem() is None
    # the env value: on / off, and "" (compose passes an unset variable so)
    for raw, want in (("on", True), ("off", False), ("", False)):
        monkeypatch.setenv("SMP_EXT_DC_JOIN", raw)
        assert Settings().ext_dc_join is want, raw
    base_dn = Settings(**base, ext_dc_join=True, ext_dc_computers_ou="OU=X,DC=sub,DC=ad,DC=test", ext_dc_base_dn="DC=sub,DC=ad,DC=test")
    assert base_dn.external_join is True


def test_ext_info_is_tolerant(tmp_path, monkeypatch):
    monkeypatch.setenv("SMP_AD_JOBS_DIR", str(tmp_path))
    assert dcqueue.ext_info() is None  # missing
    f = tmp_path / "ext-info.json"
    for raw in ("{not json", "[]", '{"netbios": 5}', '{"netbios": "  "}', '{"domain": "x"}', "\xff"):
        f.write_text(raw, encoding="utf-8", errors="ignore")
        assert dcqueue.ext_info() is None, raw
    f.write_text('{"domain": "ad.test", "netbios": "SCHOOL", "computers_ou": "OU=X", "other": 1}')
    assert dcqueue.ext_info() == {"domain": "ad.test", "netbios": "SCHOOL", "computers_ou": "OU=X"}


# --------------------------------------------------------------------------- availability and the toggle


async def test_available_and_switchable_only_with_join(app, admin, monkeypatch, dc):
    org, mod = await org_and_module(app)
    async with db.sessionmaker()() as s:
        ext_env(monkeypatch, join=False)
        reason = await mod.feature_available(s, org)
        assert reason is not None and "external" in reason  # the UI keys off this word
        for enabled in (True, False):
            with pytest.raises(AppError) as e:
                await mod.toggle_check(s, org, enabled)
            assert e.value.status_code == 409
        ext_env(monkeypatch, join=True)
        assert await mod.feature_available(s, org) is None
        assert (await mod.toggle_check(s, org, True))["domain"]["will_leave"] == 0
        assert (await mod.toggle_check(s, org, False))["domain"]["will_leave"] == 0


async def test_status_shows_external_dc_only_without_join(app, admin, monkeypatch, dc):
    await switch(admin, "org")
    _, device_id = await pc(app, admin)
    ext_env(monkeypatch, join=False)
    assert (await status_of(admin))[device_id]["state"] == "external_dc"
    ext_env(monkeypatch, join=True)
    # the service may already be at work on it: either way it is no longer the external-DC state
    assert (await status_of(admin))[device_id]["state"] in ("requested", "provisioning")


# --------------------------------------------------------------------------- provisioning


async def test_provisions_through_the_queue_in_the_configured_ou_once_the_helper_is_ready(app, admin, dc, ext):
    await switch(admin, "org")
    agent, device_id = await pc(app, admin, hostname="EXT-PC01")
    await settle(app)
    assert dc.seen == [] and await row_of(device_id) is None  # no ext-info.json: the helper has not read the AD yet
    assert (await section_of(app, agent))["netbios"] == "AD"  # the fallback

    write_info(dc, netbios="SCHOOL")
    await settle(app)
    assert dc.seen == [{"machine_name": "EXT-PC01", "ou_dn": EXT_OU, "reuse": False}]
    row = await stored_row(device_id)
    assert row.state == "ready" and row.computer_dn == f"CN=EXT-PC01,{EXT_OU}" and row.blob_enc is not None
    s = await section_of(app, agent)
    assert s["netbios"] == "SCHOOL" and s["domain"] == "ad.test" and s["state"] == "ready" and s["blob"] is True
    assert set(s) == {"enabled", "domain", "netbios", "state", "blob", "reboot"}  # the section keeps its keys
    assert ext == []  # nothing was written to the directory


async def test_a_garbled_ext_info_keeps_the_fallback_netbios(app, admin, dc, ext):
    await switch(admin, "org")
    agent, _ = await pc(app, admin, hostname="EXT-PC02")
    (dc.jobs / "ext-info.json").write_text("{oops")
    assert (await section_of(app, agent))["netbios"] == "AD"
    write_info(dc, netbios="SCH")
    assert (await section_of(app, agent))["netbios"] == "SCH"


# --------------------------------------------------------------------------- retire, force retire, repair, delete


async def joined(app, admin, dc, hostname: str, hand: bool = False):
    """A PC that reported `joined`. `hand`: nobody fetched a join file for it (joined by hand, or its device row was replaced)."""
    await switch(admin, "org")
    write_info(dc)
    agent, device_id = await pc(app, admin, hostname=hostname)
    assert (await agent.heartbeat(capabilities=["domain", "domain_leave"])).status_code == 200
    await settle(app)
    assert (await stored_row(device_id)).state == "ready"
    if not hand:
        assert (await agent.post(BLOB, {})).status_code == 200
    assert (await agent.post(REPORT, {"state": "joined", "domain": "ad.test"})).status_code == 200
    return agent, device_id


async def test_retire_waits_for_the_leave_and_writes_nothing_to_the_directory(app, admin, dc, ext):
    agent, device_id = await joined(app, admin, dc, "EXT-RET1")
    r = await admin.post(f"/api/v1/devices/{device_id}/retire")
    assert r.status_code == 200, r.text
    await settle(app)
    assert (await stored_row(device_id)).state == "leaving"
    assert (await section_of(app, agent))["leave"] is True and (await section_of(app, agent))["netbios"] == "SCHOOL"
    assert (await agent.post(REPORT, {"state": "left_pending_reboot"})).status_code == 200
    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    await settle(app)
    assert (await device_of(device_id)).status == DeviceStatus.RETIRED
    assert (await stored_row(device_id)).state == "left"  # the account stays enabled on the domain (v1)
    assert len(dc.seen) == 1  # no second request
    await assert_no_directory_writes(ext, device_id)


async def test_force_retire_and_delete_write_nothing_to_the_directory(app, admin, dc, ext):
    _, device_id = await joined(app, admin, dc, "EXT-RET2")
    r = await admin.post(f"/api/v1/devices/{device_id}/retire?force=true")
    assert r.status_code == 200, r.text
    await settle(app)
    assert (await device_of(device_id)).status == DeviceStatus.RETIRED
    r = await admin.delete(f"/api/v1/devices/{device_id}")
    assert r.status_code in (200, 204), r.text
    await settle(app)
    await assert_no_directory_writes(ext, device_id)


async def test_repair_trust_joins_again_through_the_queue_with_reuse(app, admin, dc, ext):
    agent, device_id = await joined(app, admin, dc, "EXT-REP1")
    assert (await agent.post(REPORT, {"state": "trust_broken", "domain": "ad.test"})).status_code == 200
    r = await admin.post(f"/api/v1/domainjoin/devices/{device_id}/repair")
    assert r.status_code == 200, r.text
    assert (await agent.post(REPORT, {"state": "left_pending_reboot"})).status_code == 200
    assert (await agent.post(REPORT, {"state": "left"})).status_code == 200
    await settle(app)
    assert (await stored_row(device_id)).state == m.READY
    assert dc.seen[-1] == {"machine_name": "EXT-REP1", "ou_dn": EXT_OU, "reuse": True, "expect_sid": "S-1-5-21-1-2-3-1105"}
    await assert_no_directory_writes(ext, device_id)


# --------------------------------------------------------------------------- joined by hand: never unjoined


async def test_a_hand_joined_pc_is_not_left_on_domain_off(app, admin, dc, ext):
    agent, device_id = await joined(app, admin, dc, "EXT-HAND1", hand=True)
    assert (await stored_row(device_id)).delivered_at is None
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    assert (await stored_row(device_id)).state == "joined"
    assert await section(app, agent) is None  # no leave section
    assert (await status_of(admin))[device_id]["state"] == "external_dc"
    assert (await agent.post(REPORT, {"state": "joined", "domain": "ad.test"})).status_code == 200  # a report changes nothing
    assert (await stored_row(device_id)).state == "joined"


async def test_a_hand_joined_pc_is_skipped_by_the_count_and_retires_at_once(app, admin, dc, ext):
    _, hand_id = await joined(app, admin, dc, "EXT-HAND2", hand=True)
    _, ours_id = await joined(app, admin, dc, "EXT-OURS2")
    org, mod = await org_and_module(app)
    async with db.sessionmaker()() as s:
        assert (await mod.toggle_check(s, org, False))["domain"]["will_leave"] == 1  # only the SMP-joined PC
        assert await needs_leave(s, await device_of(hand_id)) is False
        assert await needs_leave(s, await device_of(ours_id)) is True
    r = await admin.post(f"/api/v1/devices/{hand_id}/retire")
    assert r.status_code == 200, r.text
    await settle(app)
    assert (await device_of(hand_id)).status == DeviceStatus.RETIRED  # no leave to wait for
    assert (await stored_row(hand_id)).state == "joined"


async def test_a_hand_joined_pc_does_not_block_the_uninstall_and_cannot_be_repaired(app, admin, dc, ext):
    agent, device_id = await joined(app, admin, dc, "EXT-HAND3", hand=True)
    ours_agent, ours_id = await joined(app, admin, dc, "EXT-OURS3")
    assert (await domain(admin, False)).status_code == 200
    await settle(app)
    _, mod = await org_and_module(app)
    async with db.sessionmaker()() as s:
        assert await mod.uninstall_blocked(s, await device_of(device_id)) is False
        assert await mod.uninstall_blocked(s, await device_of(ours_id)) is True  # an SMP-joined PC still leaves first
    assert (await ours_agent.post(REPORT, {"state": "joined", "domain": "ad.test"})).status_code == 200
    assert (await stored_row(ours_id)).state == "leaving"
    assert (await domain(admin, True)).status_code == 200
    assert (await agent.post(REPORT, {"state": "trust_broken", "domain": "ad.test"})).status_code == 200
    r = await admin.post(f"/api/v1/domainjoin/devices/{device_id}/repair")
    assert r.status_code == 409 and r.json()["code"] == "domainjoin.not_repairable", r.text


async def assert_no_directory_writes(writes: list[str], device_id: str) -> None:
    assert writes == []
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(DirectoryObject).where(DirectoryObject.kind == KIND_COMPUTER,
                                                              DirectoryObject.smp_key == device_id))).first() is None


# --------------------------------------------------------------------------- without join: as before


async def test_external_without_join_provisions_nothing_and_keeps_the_old_section(app, admin, dc, monkeypatch):
    ext_env(monkeypatch, join=False)
    monkeypatch.setattr(service, "computer_ou", REAL_COMPUTER_OU)
    write_info(dc)
    await switch(admin, "org")
    agent, device_id = await pc(app, admin, hostname="EXT-OFF1")
    await settle(app)
    assert dc.seen == [] and await section(app, agent) is not None
    assert (await section_of(app, agent))["netbios"] == "AD"  # ext-info.json is ignored
    with pytest.raises(Exception) as e:  # the directory module's OU lookup still refuses
        await REAL_COMPUTER_OU(None, await device_of(device_id))
    assert "external" in str(e.value).lower() or "read" in str(e.value).lower()
    assert INFO.netbios == "AD" and uuid.UUID(device_id)
