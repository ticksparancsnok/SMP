# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Offline domain join (Phase 9, server side): the policy, the NetBIOS name check, the file queue to the
domain controller (a fake DC task reads requests/ and writes results/ in a temporary directory), the blob
encrypted at rest, the agent's config section and signed endpoints, report transitions with their audit
entries, expiry, the status list's scoping and the manager's retry."""

import asyncio
import base64
import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select

from smp.core import db
from smp.core.events import Event
from smp.core.models import AuditLog, Device, DeviceStatus
from smp.core.security import decrypt_secret
from smp.modules import agentdns
from smp.modules.agent.api import agent_config
from smp.modules.directory import ldapconn
from smp.modules.directory.ldapconn import DirInfo, Readiness
from smp.modules.directory.models import KIND_COMPUTER, DirectoryObject
from smp.modules.domainjoin import NAME_HELP, NAME_TAKEN, NAME_TAKEN_DC, dcqueue, service, valid_netbios_name
from smp.modules.domainjoin.models import DomainJoin
from tests.conftest import login_scoped, make_building
from tests.test_agent import FakeAgent, approve

# The module's timer must not tick in the middle of a test (the app lives for the whole run).
service.TICK_S = 3600.0

BLOB = "/api/v1/domainjoin/agent/blob"
REPORT = "/api/v1/domainjoin/agent/report"
STATUS = "/api/v1/domainjoin/status"
OU = "OU=Lab,OU=Computers,OU=SMP,DC=ad,DC=test"
INFO = DirInfo(domain="ad.test", base_dn="DC=ad,DC=test", netbios="AD", sync_user="smp-sync", smp_ou="OU=SMP,DC=ad,DC=test",
               ldap_url="ldaps://dc:636", ca_file="/x/ca.pem", password_file="/x/pw")


class FakeDC:
    """The DC's provisioning helper: takes requests/<id>.json, writes results/<id>.json. mode: ok, fail, taken (the
    DC's name_taken: an account under the name that is not this PC's), silent. `extra`: merged into an ok answer.
    `seen` has the requests without their "owner" (the device id the DC tags a new account with), which is in `owners`."""

    def __init__(self, jobs: Path) -> None:
        self.jobs, self.mode = jobs, "ok"
        self.seen: list[dict] = []
        self.owners: list[str | None] = []
        self.extra: dict = {}
        self.task: asyncio.Task | None = None
        self.ou_calls: list[str] = []  # set again by the dc fixture
        self.real_agentdns = False
        (jobs / "requests").mkdir(parents=True)
        (jobs / "results").mkdir()

    def blob_of(self, name: str) -> str:
        return base64.b64encode(f"OFFLINE-JOIN-BLOB-{name}".encode()).decode()

    async def run(self) -> None:
        while True:
            await asyncio.sleep(0.02)
            if self.mode == "silent":
                continue
            for f in sorted((self.jobs / "requests").glob("*.json")):  # a dot-file is a half-written request
                req = json.loads(f.read_text())
                f.unlink()
                self.owners.append(req.pop("owner", None))
                self.seen.append(req)
                if self.mode == "ok":
                    name = req["machine_name"]
                    result = {"ok": True, "machine_name": name, "dn": f"CN={name},{req['ou_dn']}", "sid": "S-1-5-21-1-2-3-1105",
                              "savefile_b64": self.blob_of(name), **self.extra}
                elif self.mode == "taken":
                    result = {"ok": False, "code": "name_taken",
                              "error": f"the computer account {req['machine_name']} belongs to another computer; it is not reused"}
                else:
                    result = {"ok": False, "error": "machine account already exists"}
                tmp = self.jobs / "results" / f".{f.stem}.tmp"
                tmp.write_text(json.dumps(result))
                tmp.replace(self.jobs / "results" / f.name)


@pytest_asyncio.fixture(loop_scope="session", autouse=True)
async def dc(tmp_path, monkeypatch, app):
    """A fake DC, the jobs directory, a ready directory and a stub for the directory module's OU lookup."""
    jobs = tmp_path / "dc-jobs"
    fake = FakeDC(jobs)
    monkeypatch.setenv("SMP_AD_JOBS_DIR", str(jobs))
    monkeypatch.setattr(ldapconn, "readiness", lambda unit=None: Readiness("ok", INFO))
    monkeypatch.setattr(dcqueue, "POLL_S", 0.02)
    monkeypatch.setattr(dcqueue, "TIMEOUT_S", 5.0)
    fake.ou_calls = []

    async def computer_ou(s, device):
        fake.ou_calls.append(device.hostname)
        return OU

    monkeypatch.setattr(service, "computer_ou", computer_ou)
    real_agentdns = agentdns.agentdns_enabled
    fake.real_agentdns = False  # True: the real agentdns policy decides (the tests of the gate)

    async def agentdns_enabled(s, device):
        return await real_agentdns(s, device) if fake.real_agentdns else agentdns.AgentDnsPolicy()

    monkeypatch.setattr(agentdns, "agentdns_enabled", agentdns_enabled)
    svc(app)._queued = False
    fake.task = asyncio.create_task(fake.run())
    yield fake
    monkeypatch.setattr(dcqueue, "TIMEOUT_S", 0.05)  # whatever is still waiting for the (stopped) fake gives up fast
    fake.task.cancel()
    await asyncio.gather(fake.task, return_exceptions=True)
    await settle(app)


def svc(app) -> service.DomainJoinService:
    return app.state.registry.get("domainjoin").service


async def settle(app) -> None:
    """Wait for the handlers of events published so far, then do a pass of our own."""
    await app.state.bus.drain()
    await svc(app).idle()
    await svc(app).kick()


async def switch(admin, target_type: str, target_id: str | None = None, enabled: bool = True, priority: int = 0, **data) -> str:
    pol = await admin.post("/api/v1/policies", json={"kind": "domainjoin", "name": f"dj-{uuid.uuid4().hex[:8]}",
                                                     "data": {"enabled": enabled, **data}})
    assert pol.status_code == 201, pol.text
    body = {"policy_id": pol.json()["id"], "target_type": target_type, "priority": priority}
    if target_id:
        body["target_id"] = target_id
    r = await admin.post("/api/v1/policy-assignments", json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


_n = iter(range(1, 10_000))


async def pc(app, admin, room_id: str | None = None, hostname: str | None = None) -> tuple[FakeAgent, str]:
    n = next(_n)
    agent = FakeAgent(app, hostname=hostname or f"DJ-PC{n:03}", mac=f"aa:bb:cc:0e:{n >> 8:02x}:{n & 255:02x}", ip=f"10.21.0.{n % 250 + 1}")
    await agent.join()
    device_id = await approve(admin, agent, room_mode="fixed", **({"room_id": room_id} if room_id else {}))
    assert (await agent.heartbeat(capabilities=["domain"])).status_code == 200  # an agent that can join
    return agent, device_id


async def section(app, agent: FakeAgent) -> dict | None:
    async with db.sessionmaker()() as s:
        device = (await s.execute(select(Device).where(Device.agent_id == agent.fingerprint))).scalar_one()
        return (await agent_config(app.state.registry, s, device))[0].get("domainjoin")


async def row_of(device_id: str) -> DomainJoin | None:
    async with db.sessionmaker()() as s:
        return (await s.execute(select(DomainJoin).where(DomainJoin.device_id == uuid.UUID(device_id)))).scalar_one_or_none()


async def stored_row(device_id: str) -> DomainJoin:
    """row_of() for a PC that must have a row."""
    row = await row_of(device_id)
    assert row is not None
    return row


async def section_of(app, agent: FakeAgent) -> dict:
    """section() for a PC that must have one."""
    s = await section(app, agent)
    assert s is not None
    return s


async def status_of(client) -> dict[str, dict]:
    r = await client.get(STATUS)
    assert r.status_code == 200, r.text
    return {e["device_id"]: e for e in r.json()}


async def audits(action: str) -> list[AuditLog]:
    async with db.sessionmaker()() as s:
        return list((await s.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))).scalars())


async def joined_pc(app, admin, room_id: str | None = None, hostname: str | None = None) -> tuple[FakeAgent, str]:
    """An approved PC under an org-wide policy whose blob is ready."""
    agent, device_id = await pc(app, admin, room_id, hostname)
    await settle(app)
    row = await row_of(device_id)
    assert row is not None and row.state == "ready"
    return agent, device_id


# --------------------------------------------------------------------------- pure functions


def test_netbios_names():
    for good in ("A", "PC-01", "LAB1-PC01", "a1", "123abc", "abc123", "ABCDEFGHIJKLMNO", "a-b-c"):
        assert valid_netbios_name(good), good
    for bad in ("", "1", "12345", "ABCDEFGHIJKLMNOP", "-pc", "pc-", "-", "pc_1", "pc.lab", "pc 1", "árvíz", "pc\n", "a" * 64):
        assert not valid_netbios_name(bad), bad


def test_backoff_steps():
    assert [service.backoff_s(n) for n in (1, 2, 3, 4, 5, 50)] == [60, 300, 1800, 3600, 3600, 3600]


# --------------------------------------------------------------------------- the policy


async def test_policy_resolution_and_validation(app, admin):
    room = (await admin.post("/api/v1/rooms", json={"name": "Lab J"})).json()
    _, in_room = await pc(app, admin, room["id"])
    _, outside = await pc(app, admin)
    assert {e["enabled"] for e in (await status_of(admin)).values()} == {False}  # no assignment = off

    await switch(admin, "room", room["id"], enabled=False)  # off for one room (first: a pass starts at the next assignment)
    await switch(admin, "org")
    await settle(app)
    st = await status_of(admin)
    assert st[in_room]["enabled"] is False and st[in_room]["state"] is None and st[in_room]["blob_waiting"] is False
    assert st[outside]["enabled"] is True and st[outside]["state"] == "ready"
    assert await row_of(in_room) is None  # nothing was asked for the PC in the room

    await switch(admin, "device", in_room, enabled=True)  # ... but this one is on again
    await settle(app)
    assert (await status_of(admin))[in_room]["state"] == "ready"

    for bad in ({"enabled": "maybe"}, {"nightly_reboot": "25:00"}, {"nightly_reboot": "2:00"}, {"nightly_reboot": "02:60"},
                {"nightly_reboot": "noon"}):
        r = await admin.post("/api/v1/policies", json={"kind": "domainjoin", "name": "bad", "data": bad})
        assert r.status_code == 422, (bad, r.text)
    r = await admin.post("/api/v1/policies", json={"kind": "domainjoin", "name": "fine", "data": {"nightly_reboot": "23:45"}})
    assert r.status_code == 201 and r.json()["data"] == {"enabled": True, "nightly_reboot": "23:45"}


async def test_nothing_without_a_policy_a_dc_or_a_ready_directory(app, admin, dc, monkeypatch):
    agent, device_id = await pc(app, admin)
    await settle(app)
    assert await row_of(device_id) is None and dc.seen == [] and await section(app, agent) is None  # no policy

    await switch(admin, "org")
    monkeypatch.setattr(ldapconn, "readiness", lambda unit=None: Readiness("not_configured", detail="SMP_AD_DOMAIN is not set"))
    await settle(app)
    assert await row_of(device_id) is None and dc.seen == [] and await section(app, agent) is None  # no domain

    monkeypatch.setattr(ldapconn, "readiness", lambda unit=None: Readiness("ok", INFO))
    monkeypatch.setenv("SMP_AD_JOBS_DIR", str(dc.jobs / "missing"))
    await settle(app)
    assert await row_of(device_id) is None and dc.seen == []  # no DC queue on this install
    assert (await section_of(app, agent))["state"] == "requested"  # the PC is told what to expect anyway

    monkeypatch.setenv("SMP_AD_JOBS_DIR", str(dc.jobs))
    await settle(app)
    assert (await stored_row(device_id)).state == "ready"


async def test_unapproved_pcs_are_not_joined(app, admin, dc):
    await switch(admin, "org")
    agent = FakeAgent(app, hostname="DJ-PENDING", mac="aa:bb:cc:0e:ff:01", ip="10.21.9.9")
    await agent.join()
    await settle(app)
    assert dc.seen == []


async def test_pcs_are_joined_only_once_their_agent_reports_the_capability(app, admin, dc):
    await switch(admin, "org")
    n = next(_n)
    agent = FakeAgent(app, hostname=f"DJ-OLD{n:03}", mac=f"aa:bb:cc:0e:fe:{n & 255:02x}", ip="10.21.9.10")
    await agent.join()
    device_id = await approve(admin, agent, room_mode="fixed")
    await settle(app)  # approved, no heartbeat yet: capabilities unknown
    assert dc.seen == [] and await row_of(device_id) is None
    assert (await agent.heartbeat(capabilities=["screen", "tunnel", "domain"])).status_code == 200
    await settle(app)
    assert len(dc.seen) == 1


# --------------------------------------------------------------------------- the name check (P9-3)


async def test_invalid_names_are_not_joined(app, admin, dc):
    await switch(admin, "org")
    ids = {}
    for name in ("A-VERY-LONG-COMPUTER-NAME", "12345", "-lab", "lab-", "lab_pc"):
        agent, device_id = await pc(app, admin, hostname=name)
        ids[name] = (agent, device_id)
    await settle(app)
    assert dc.seen == [] and dc.ou_calls == []
    st = await status_of(admin)
    for name, (agent, device_id) in ids.items():
        assert st[device_id]["state"] == "invalid_name" and st[device_id]["error"] == NAME_HELP, name
        assert st[device_id]["machine_name"] == name and st[device_id]["blob_waiting"] is False
        assert (await section_of(app, agent))["state"] == "invalid_name"
    assert NAME_HELP == "rename the PC to 15 characters or less (letters, digits, hyphens)"
    assert len(await audits("domainjoin.invalid_name")) == 5
    await settle(app)
    assert len(await audits("domainjoin.invalid_name")) == 5  # a pass doesn't audit it again

    # Renamed (its agent reports the new name in the heartbeat): joined at the next pass.
    agent, device_id = ids["lab_pc"]
    agent.hostname = "LAB-PC"
    assert (await agent.heartbeat()).status_code == 200
    await settle(app)
    assert (await stored_row(device_id)).state == "ready" and [r["machine_name"] for r in dc.seen] == ["LAB-PC"]
    assert (await stored_row(device_id)).last_error is None


# --------------------------------------------------------------------------- the agentdns gate


async def agentdns_policy(admin) -> None:
    pol = await admin.post("/api/v1/policies", json={"kind": "agentdns", "name": f"dns-{uuid.uuid4().hex[:8]}", "data": {"enabled": True}})
    assert pol.status_code == 201, pol.text
    r = await admin.post("/api/v1/policy-assignments", json={"policy_id": pol.json()["id"], "target_type": "org", "priority": 0})
    assert r.status_code == 201, r.text


async def test_a_pc_waits_for_agentdns_and_joins_once_it_applies(app, admin, dc):
    dc.real_agentdns = True
    agent, device_id = await pc(app, admin, hostname="NODNS1")
    await switch(admin, "org")
    await settle(app)
    assert dc.seen == [] and await row_of(device_id) is None  # nothing provisioned, nothing stored
    assert await section(app, agent) == {"enabled": True, "domain": "ad.test", "netbios": "AD", "state": "needs_agent_dns",
                                         "blob": False, "reboot": {"nightly": "02:00"}}
    assert (await status_of(admin))[device_id]["state"] == "needs_agent_dns"

    await agentdns_policy(admin)  # no retry: the policy change starts a pass
    await settle(app)
    assert (await stored_row(device_id)).state == "ready" and [r["machine_name"] for r in dc.seen] == ["NODNS1"]
    assert (await section_of(app, agent))["state"] == "ready" and (await section_of(app, agent))["blob"] is True
    assert (await status_of(admin))[device_id]["state"] == "ready"


async def test_a_joined_pc_stays_joined_without_agentdns(app, admin, dc):
    await switch(admin, "org")
    agent, device_id = await joined_pc(app, admin, hostname="NODNS2")
    assert (await agent.post(REPORT, {"state": "joined", "domain": "ad.test"})).status_code == 200
    dc.real_agentdns = True  # agentdns does not apply
    assert (await section_of(app, agent))["state"] == "joined"
    assert (await status_of(admin))[device_id]["state"] == "joined"
    await settle(app)
    assert (await stored_row(device_id)).state == "joined"


# --------------------------------------------------------------------------- the queue


async def test_provisioning_stores_the_blob_encrypted_and_wakes_the_agent(app, admin, dc):
    wake: list[Event] = []

    async def on_wake(event: Event) -> None:
        wake.append(event)

    app.state.bus.subscribe("agent.config.changed", on_wake)
    app.state.bus.subscribe("domainjoin.>", on_wake)  # the directory module's
    try:
        b, (rooms) = await make_building("Main", ["M1"])
        agent, device_id = await pc(app, admin, rooms[0], hostname="LAB1-PC01")
        assert await section(app, agent) is None  # no policy yet
        await switch(admin, "org")
        await settle(app)
    finally:
        app.state.bus._subs[:] = [x for x in app.state.bus._subs if x[1] is not on_wake]

    assert dc.seen == [{"machine_name": "LAB1-PC01", "ou_dn": OU, "reuse": False}]
    assert list((dc.jobs / "results").iterdir()) == [] and list((dc.jobs / "requests").iterdir()) == []  # nothing is left on disk
    row = await stored_row(device_id)
    assert row.state == "ready" and row.machine_name == "LAB1-PC01" and row.attempts == 0 and row.last_error is None
    assert row.computer_dn == f"CN=LAB1-PC01,{OU}" and row.computer_sid == "S-1-5-21-1-2-3-1105"
    plain = dc.blob_of("LAB1-PC01")
    assert row.blob_enc is not None and row.blob_enc != plain and plain not in row.blob_enc  # encrypted at rest
    assert decrypt_secret(row.blob_enc) == plain
    assert row.blob_created_at is not None
    assert abs((datetime.now(UTC) - row.blob_created_at).total_seconds()) < 60

    assert any(e.payload.get("device_id") == device_id and e.payload.get("reason") == "domain join blob ready" for e in wake)
    (provisioned,) = [e for e in wake if e.subject == "domainjoin.provisioned"]
    assert provisioned.payload == {"device_id": device_id, "computer_dn": f"CN=LAB1-PC01,{OU}"}
    entry = (await audits("domainjoin.provisioned"))[0]
    assert entry.actor_type == "system" and entry.target_type == "device" and entry.target_id == device_id
    assert entry.building_ids == [uuid.UUID(b)]  # a manager of the building sees it
    assert entry.details["machine_name"] == "LAB1-PC01"
    assert "OFFLINE-JOIN" not in json.dumps(entry.details)  # the blob never reaches the audit log

    st = (await status_of(admin))[device_id]
    assert st["state"] == "ready" and st["blob_waiting"] is True and st["enabled"] is True
    assert "savefile" not in json.dumps(st) and plain not in json.dumps(st)

    await settle(app)
    assert len(dc.seen) == 1  # a ready PC is left alone


async def test_dc_refusal_backs_off_and_retries(app, admin, dc):
    dc.mode = "fail"
    await switch(admin, "org")
    agent, device_id = await pc(app, admin, hostname="DJ-FAIL")
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "failed" and row.attempts == 1 and row.blob_enc is None and row.reuse is False
    assert row.last_error == "machine account already exists"
    assert row.next_attempt_at is not None
    assert 50 <= (row.next_attempt_at - datetime.now(UTC)).total_seconds() <= 61  # a minute
    assert (await status_of(admin))[device_id]["state"] == "failed"
    assert (await section(app, agent)) == {"enabled": True, "domain": "ad.test", "netbios": "AD", "state": "failed", "blob": False,
                                           "reboot": {"nightly": "02:00"}}
    (entry,) = await audits("domainjoin.failed")
    assert entry.details["stage"] == "provisioning" and entry.details["error"] == "machine account already exists"

    await settle(app)
    assert len(dc.seen) == 1  # the delay is not over: no new request

    async with db.sessionmaker()() as s:  # ... now it is
        r = (await s.execute(select(DomainJoin))).scalar_one()
        r.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
        await s.commit()
    await settle(app)
    row = await stored_row(device_id)
    assert len(dc.seen) == 2 and row.state == "failed" and row.attempts == 2
    assert row.next_attempt_at is not None
    assert 290 <= (row.next_attempt_at - datetime.now(UTC)).total_seconds() <= 301  # then five minutes
    assert len(await audits("domainjoin.failed")) == 1  # only the first failure of a series is audited

    dc.mode = "ok"
    async with db.sessionmaker()() as s:
        r = (await s.execute(select(DomainJoin))).scalar_one()
        r.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
        await s.commit()
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "ready" and row.attempts == 0 and row.last_error is None and row.next_attempt_at is None


async def test_timeout_fails_cleans_up_and_asks_to_reuse_the_account(app, admin, dc, monkeypatch):
    monkeypatch.setattr(dcqueue, "TIMEOUT_S", 0.3)
    dc.mode = "silent"
    await switch(admin, "org")
    _, device_id = await pc(app, admin, hostname="DJ-SLOW")
    await settle(app)
    row = await stored_row(device_id)
    assert row.last_error is not None
    assert row.state == "failed" and "did not answer" in row.last_error and row.reuse is True and row.attempts == 1
    assert list((dc.jobs / "requests").iterdir()) == []  # the request nobody took is withdrawn

    dc.mode = "ok"
    async with db.sessionmaker()() as s:
        r = (await s.execute(select(DomainJoin))).scalar_one()
        r.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
        await s.commit()
    await settle(app)
    assert dc.seen == [{"machine_name": "DJ-SLOW", "ou_dn": OU, "reuse": True}]
    assert (await stored_row(device_id)).state == "ready"


async def test_a_dc_that_answers_none_does_not_hold_up_the_rest_for_long(app, admin, dc, monkeypatch):
    monkeypatch.setattr(dcqueue, "TIMEOUT_S", 0.3)
    monkeypatch.setattr(service, "BATCH", 2)
    dc.mode = "silent"
    ids = [(await pc(app, admin, hostname=f"DJ-DOWN{i}"))[1] for i in range(5)]
    await switch(admin, "org")
    await app.state.bus.drain()  # the one pass the assignment started
    states = sorted([(await stored_row(i)).state for i in ids])
    assert states == ["failed", "failed", "requested", "requested", "requested"]  # one batch asked, the rest waits


async def test_a_directory_that_is_not_ready_is_not_a_failure(app, admin, dc, monkeypatch):
    from smp.modules.directory.ldapconn import DirectoryError

    async def not_ready(s, device):
        raise DirectoryError("directory.dc_not_ready", "the domain controller is not ready", 503)

    monkeypatch.setattr(service, "computer_ou", not_ready)
    _, device_id = await pc(app, admin, hostname="DJ-NODIR")
    await switch(admin, "org")
    await settle(app)
    row = await stored_row(device_id)
    assert row.last_error is not None
    assert row.state == "requested" and row.attempts == 0 and "not ready" in row.last_error and dc.seen == []
    assert await audits("domainjoin.failed") == []


async def test_an_unwritable_queue_is_the_dc_not_being_up(app, admin, dc):
    """The DC makes requests/ and results/ (its user owns them); the server can't. A failure to write is
    "not ready": the PC stays requested, the try doesn't count, nothing is audited as a failure."""
    if os.geteuid() == 0:
        pytest.skip("root can write anywhere")
    _, device_id = await pc(app, admin, hostname="DJ-NOQ")
    (dc.jobs / "requests").chmod(0o500)
    try:
        await switch(admin, "org")
        await settle(app)
    finally:
        (dc.jobs / "requests").chmod(0o700)
    row = await stored_row(device_id)
    assert row.last_error is not None
    assert row.state == "requested" and row.attempts == 0 and "cannot write the request" in row.last_error
    assert row.next_attempt_at is not None
    assert 50 <= (row.next_attempt_at - datetime.now(UTC)).total_seconds() <= 61
    assert await audits("domainjoin.failed") == []

    async with db.sessionmaker()() as s:
        r = (await s.execute(select(DomainJoin))).scalar_one()
        r.next_attempt_at = None
        await s.commit()
    await settle(app)
    assert (await stored_row(device_id)).state == "ready" and (await stored_row(device_id)).last_error is None


async def test_garbled_and_blobless_answers_fail(app, admin, dc):
    await switch(admin, "org")

    async def answer(content: dict):
        dc.mode = "silent"
        task = asyncio.create_task(settle(app))
        for _ in range(100):
            await asyncio.sleep(0.02)
            files = list((dc.jobs / "requests").glob("*.json"))
            if files:
                (dc.jobs / "results" / files[0].name).write_text(json.dumps(content))
                files[0].unlink()
                break
        await task

    _, device_id = await pc(app, admin, hostname="DJ-ODD")
    await answer({"ok": True, "machine_name": "DJ-ODD", "dn": "x", "sid": "y", "savefile_b64": "not base64 !!"})
    row = await stored_row(device_id)
    assert row.last_error is not None
    assert row.state == "failed" and "no usable join file" in row.last_error and row.blob_enc is None


async def test_results_left_behind_are_swept(app, admin, dc):
    await switch(admin, "org")
    stale = dc.jobs / "results" / ("a" * 32 + ".json")
    stale.write_text(json.dumps({"ok": True, "savefile_b64": "QUJD"}))
    fresh = dc.jobs / "results" / ("b" * 32 + ".json")
    fresh.write_text("{}")
    os.utime(stale, (1, 1))
    await settle(app)
    assert not stale.exists() and fresh.exists()  # only the old one: it may be a request still being answered


# --------------------------------------------------------------------------- the agent's section


async def test_section_shape_and_determinism(app, admin):
    agent, device_id = await pc(app, admin, hostname="SECTION1")
    await switch(admin, "org", nightly_reboot="03:30")
    expected = {"enabled": True, "domain": "ad.test", "netbios": "AD", "state": "requested", "blob": False,
                "reboot": {"nightly": "03:30"}}
    assert await section(app, agent) == expected  # before the service has looked at it
    await settle(app)
    ready = await section(app, agent)
    assert ready == {**expected, "state": "ready", "blob": True}
    assert await section(app, agent) == ready  # same state, same section (configs are hashed)

    async with db.sessionmaker()() as s:  # the version hash the heartbeat sends
        device = (await s.execute(select(Device).where(Device.agent_id == agent.fingerprint))).scalar_one()
        v1 = (await agent_config(app.state.registry, s, device))[1]
        assert v1 == (await agent_config(app.state.registry, s, device))[1]
    assert (await agent.heartbeat()).json()["config"]["domainjoin"] == ready


async def test_section_absent_when_off_pending_or_retired(app, admin, monkeypatch):
    agent, device_id = await pc(app, admin, hostname="SECTION2")
    a = await switch(admin, "org")
    assert await section(app, agent) is not None
    monkeypatch.setattr(ldapconn, "readiness", lambda unit=None: Readiness("dc_not_ready", detail="no info.json"))
    assert await section(app, agent) is None  # the directory is not ready
    monkeypatch.setattr(ldapconn, "readiness", lambda unit=None: Readiness("ok", INFO))
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        device.status = DeviceStatus.RETIRED
        await s.commit()
    assert await section(app, agent) is None
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        device.status = DeviceStatus.ACTIVE
        await s.commit()
    assert await section(app, agent) is not None
    assert (await admin.delete(f"/api/v1/policy-assignments/{a}")).status_code == 204
    assert await section(app, agent) is None


async def test_netbios_falls_back_to_the_domain_label(app, admin, monkeypatch):
    agent, _ = await pc(app, admin, hostname="SECTION3")
    await switch(admin, "org")
    from dataclasses import replace
    monkeypatch.setattr(ldapconn, "readiness", lambda unit=None: Readiness("ok", replace(INFO, netbios="", domain="school.example.org")))
    s = await section(app, agent)
    assert s is not None
    assert s["netbios"] == "SCHOOL" and s["domain"] == "school.example.org"


# --------------------------------------------------------------------------- the agent's endpoints


async def test_blob_endpoint(app, admin, dc):
    agent, device_id = await pc(app, admin, hostname="BLOBPC")
    r = await agent.post(BLOB, {})
    assert r.status_code == 403 and r.json()["code"] == "domainjoin.not_enabled"  # no policy

    await switch(admin, "org")
    r = await agent.post(BLOB, {})
    assert r.status_code == 404 and r.json()["code"] == "domainjoin.no_blob"  # not provisioned yet
    await settle(app)

    for _ in range(2):  # fetched again until the PC has joined (it may have crashed halfway)
        r = await agent.post(BLOB, {})
        assert r.status_code == 200, r.text
        assert r.json() == {"machine_name": "BLOBPC", "savefile_b64": dc.blob_of("BLOBPC")}
        assert r.headers["cache-control"] == "no-store"
    delivered = await audits("domainjoin.delivered")  # every fetch: the blob holds the account's password
    assert len(delivered) == 2 and all(e.actor_type == "agent" and e.target_id == device_id for e in delivered)
    assert sorted(bool(e.details.get("again")) for e in delivered) == [False, True]
    assert (await stored_row(device_id)).delivered_at is not None
    assert (await stored_row(device_id)).blob_enc is not None  # kept: a crash needs it again

    assert (await agent.post(BLOB, {}, headers={**agent.headers(BLOB, b"{}"), "x-smp-signature": "AAAA"})).status_code == 401
    stranger = FakeAgent(app, hostname="STRANGER", mac="aa:bb:cc:0e:ee:01", ip="10.21.8.8")
    assert (await stranger.post(BLOB, {})).status_code == 401  # not approved


async def test_blob_needs_a_valid_signature_and_a_fresh_timestamp(app, admin):
    agent, _ = await joined_pc_after_policy(app, admin)
    old = int(datetime.now(UTC).timestamp()) - 3600
    assert (await agent.post(BLOB, {}, ts=old)).status_code == 401


async def joined_pc_after_policy(app, admin, **kw):
    await switch(admin, "org")
    return await joined_pc(app, admin, **kw)


async def test_unreadable_blob_is_made_again(app, admin, dc):
    agent, device_id = await joined_pc_after_policy(app, admin, hostname="KEYLOST")
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DomainJoin))).scalar_one()
        row.blob_enc = "not a fernet token"
        await s.commit()
    assert (await agent.post(BLOB, {})).status_code == 404
    await settle(app)
    row = await stored_row(device_id)
    assert row.blob_enc is not None
    assert row.state == "ready" and decrypt_secret(row.blob_enc) == dc.blob_of("KEYLOST")
    assert dc.seen[-1]["reuse"] is True


async def test_state_changed_event(app, admin, dc):
    agent, device_id = await joined_pc_after_policy(app, admin, hostname="EVENTPC")
    seen: list[Event] = []

    async def on_state(event: Event) -> None:
        seen.append(event)

    app.state.bus.subscribe("domainjoin.state_changed", on_state)
    try:
        assert (await agent.post(REPORT, {"state": "joined_pending_reboot"})).status_code == 200
        assert (await agent.post(REPORT, {"state": "joined_pending_reboot"})).status_code == 200  # no change, no event
        await app.state.bus.drain()
    finally:
        app.state.bus._subs[:] = [x for x in app.state.bus._subs if x[1] is not on_state]
    assert [e.payload for e in seen] == [{"device_id": device_id, "state": "joined_pending_reboot", "old_state": "ready"}]


async def test_reports_delete_the_blob_and_are_audited_on_change(app, admin, dc):
    agent, device_id = await joined_pc_after_policy(app, admin, hostname="REPORTPC")
    assert (await agent.post(BLOB, {})).status_code == 200

    r = await agent.post(REPORT, {"state": "failed", "error": "ERROR_ACCESS_DENIED", "domain": None, "edition": "Professional"})
    assert r.status_code == 200 and r.json() == {"state": "failed"}
    row = await stored_row(device_id)
    assert row.state == "failed" and row.last_error == "ERROR_ACCESS_DENIED" and row.edition == "Professional"
    assert row.blob_enc is not None and row.reported_at is not None  # it may try again with the blob
    assert (await section_of(app, agent))["blob"] is True and (await section_of(app, agent))["state"] == "failed"
    await settle(app)
    assert len(dc.seen) == 1  # the PC failed with its blob: the server does not ask the DC again
    (entry,) = await audits("domainjoin.failed")
    assert entry.details["stage"] == "agent" and entry.actor_type == "agent"
    assert (await agent.post(REPORT, {"state": "failed", "error": "ERROR_ACCESS_DENIED"})).status_code == 200
    assert len(await audits("domainjoin.failed")) == 1  # the same report is not audited twice

    r = await agent.post(REPORT, {"state": "joined_pending_reboot", "domain": "ad.test"})
    assert r.status_code == 200
    row = await stored_row(device_id)
    assert row.state == "joined_pending_reboot" and row.blob_enc is None and row.blob_created_at is None and row.last_error is None
    assert row.reported_domain == "ad.test"
    assert (await agent.post(BLOB, {})).status_code == 404  # gone now
    assert (await section(app, agent)) == {"enabled": True, "domain": "ad.test", "netbios": "AD", "state": "joined_pending_reboot",
                                           "blob": False, "reboot": {"nightly": "02:00"}}

    assert (await agent.post(REPORT, {"state": "joined", "domain": "ad.test"})).status_code == 200
    assert (await stored_row(device_id)).state == "joined"
    pending, joined = await audits("domainjoin.joined_pending_reboot"), await audits("domainjoin.joined")
    assert len(pending) == 1 and len(joined) == 1 and joined[0].details["domain"] == "ad.test"
    assert (await status_of(admin))[device_id]["state"] == "joined" and (await status_of(admin))[device_id]["domain"] == "ad.test"

    # Nothing more to do for a joined PC, also after a rename (Windows keeps the account) and a new pass.
    agent.hostname = "RENAMED"
    assert (await agent.heartbeat()).status_code == 200
    await settle(app)
    assert len(dc.seen) == 1 and (await stored_row(device_id)).state == "joined" and (await stored_row(device_id)).machine_name == "REPORTPC"

    assert (await agent.post(REPORT, {"state": "trust_broken", "error": "The trust relationship failed"})).status_code == 200
    row = await stored_row(device_id)
    assert row.state == "trust_broken" and (await audits("domainjoin.trust_broken"))
    assert (await status_of(admin))[device_id]["error"] == "The trust relationship failed"


async def test_reports_without_a_row_and_bad_reports(app, admin, dc):
    agent, device_id = await pc(app, admin, hostname="HOMEPC")
    await switch(admin, "org")
    dc.mode = "silent"
    r = await agent.post(REPORT, {"state": "unsupported_edition", "edition": "Home"})
    assert r.status_code == 200
    row = await stored_row(device_id)
    assert row.state == "unsupported_edition" and row.edition == "Home" and row.machine_name == "HOMEPC"
    assert (await audits("domainjoin.unsupported_edition"))[0].details["edition"] == "Home"
    dc.mode = "ok"
    await settle(app)
    assert dc.seen == []  # an unsupported edition is not provisioned until a person retries

    for body in ({"state": "ready"}, {"state": "joined", "error": "x" * 501}, {"domain": "ad.test"}, {"state": "nonsense"}):
        r = await agent.post(REPORT, body)
        assert r.status_code == 422 and r.json()["code"] == "domainjoin.bad_request", body
    assert (await stored_row(device_id)).state == "unsupported_edition"


async def test_a_report_from_a_pc_outside_the_policy_is_refused(app, admin):
    room = (await admin.post("/api/v1/rooms", json={"name": "Lab Off"})).json()
    agent, _ = await pc(app, admin, room["id"], hostname="OUTSIDE")
    await switch(admin, "room", room["id"], enabled=False)
    r = await agent.post(REPORT, {"state": "joined"})
    assert r.status_code == 403 and r.json()["code"] == "domainjoin.not_enabled"


# --------------------------------------------------------------------------- expiry


async def test_an_unfetched_blob_expires_after_a_day_and_is_made_again(app, admin, dc):
    agent, device_id = await joined_pc_after_policy(app, admin, hostname="EXPIRES")
    first = (await stored_row(device_id)).blob_enc
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DomainJoin))).scalar_one()
        row.blob_created_at = datetime.now(UTC) - timedelta(hours=23)
        await s.commit()
    await settle(app)
    assert (await stored_row(device_id)).blob_enc == first and len(dc.seen) == 1  # not yet

    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DomainJoin))).scalar_one()
        row.blob_created_at = datetime.now(UTC) - timedelta(hours=25)
        await s.commit()
    await settle(app)
    row = await stored_row(device_id)
    assert (await audits("domainjoin.expired"))[0].target_id == device_id
    assert len(dc.seen) == 2 and dc.seen[1]["reuse"] is True  # made again, for the account that exists
    assert row.state == "ready" and row.blob_enc is not None and row.blob_enc != first
    assert row.blob_created_at is not None
    assert (datetime.now(UTC) - row.blob_created_at).total_seconds() < 60


async def test_an_old_blob_is_deleted_even_when_the_policy_is_off(app, admin, dc):
    agent, device_id = await joined_pc_after_policy(app, admin, hostname="OLDBLOB")
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DomainJoin))).scalar_one()
        row.blob_created_at = datetime.now(UTC) - timedelta(hours=30)
        await s.commit()
    (assignment,) = [a["id"] for a in (await admin.get("/api/v1/policy-assignments")).json()]
    assert (await admin.delete(f"/api/v1/policy-assignments/{assignment}")).status_code == 204
    await settle(app)
    row = await stored_row(device_id)
    assert row.blob_enc is None and row.state == "requested" and len(dc.seen) == 1  # no policy: not made again


# --------------------------------------------------------------------------- who sees and who retries


async def test_status_is_scoped_like_the_devices_list(app, admin):
    await switch(admin, "org")
    ba, (a1,) = await make_building("A", ["A1"])
    bb, (b1,) = await make_building("B", ["B1"])
    _, in_a = await pc(app, admin, a1)
    _, in_b = await pc(app, admin, b1)
    _, nowhere = await pc(app, admin)
    await settle(app)

    assert set(await status_of(admin)) == {in_a, in_b, nowhere}
    async with login_scoped(app, "mgr-a", [{"role": "manager", "building_id": ba}]) as mgr:
        assert set(await status_of(mgr)) == {in_a}  # only the building's computers
    async with login_scoped(app, "teach-b", [{"role": "teacher", "room_id": b1}]) as teacher:
        assert set(await status_of(teacher)) == {in_b}  # a teacher reads their room's (as the tunnel status)
    async with login_scoped(app, "stud", [{"role": "student"}]) as student:
        assert (await student.get(STATUS)).status_code == 403


async def test_status_for_the_computers_asked_for(app, admin):
    """The Devices page asks for the rows it shows: only those come back (never one the caller can't read); a
    retired computer is not looked up, but still shows the state it was left in."""
    await switch(admin, "org")
    ba, (a1,) = await make_building("A", ["A1"])
    bb, (b1,) = await make_building("B", ["B1"])
    _, in_a = await pc(app, admin, a1)
    _, in_b = await pc(app, admin, b1)
    _, gone = await pc(app, admin, a1)
    await settle(app)

    async def asked(client, *ids):
        r = await client.get(STATUS, params={"device_id": list(ids)})
        assert r.status_code == 200, r.text
        return {e["device_id"]: e for e in r.json()}

    assert set(await asked(admin, in_a, in_b)) == {in_a, in_b}
    assert set(await asked(admin)) == {in_a, in_b, gone}  # none named: every one, as before
    async with login_scoped(app, "mgr-asked", [{"role": "manager", "building_id": ba}]) as mgr:
        assert set(await asked(mgr, in_a, in_b)) == {in_a}
    assert (await admin.get(STATUS, params={"device_id": [str(uuid.uuid4()) for _ in range(201)]})).status_code == 422
    before = (await asked(admin, gone))[gone]
    assert before["enabled"] is True and before["state"] == "ready"
    assert (await admin.post(f"/api/v1/devices/{gone}/retire", params={"force": "true"})).status_code == 200
    await settle(app)
    after = (await asked(admin, gone))[gone]
    assert after["enabled"] is False and after["state"] == (await stored_row(gone)).state


async def test_retry_permission_and_scope(app, admin, dc):
    dc.mode = "fail"
    await switch(admin, "org")
    ba, (a1,) = await make_building("A", ["A1"])
    bb, (b1,) = await make_building("B", ["B1"])
    _, in_a = await pc(app, admin, a1, hostname="RETRY-A")
    _, in_b = await pc(app, admin, b1, hostname="RETRY-B")
    _, nowhere = await pc(app, admin, hostname="RETRY-N")
    await settle(app)
    assert {(await stored_row(d)).state for d in (in_a, in_b, nowhere)} == {"failed"}
    dc.mode = "ok"
    url = lambda d: f"/api/v1/domainjoin/devices/{d}/retry"  # noqa: E731

    async with login_scoped(app, "mgr-a", [{"role": "manager", "building_id": ba}]) as mgr:
        assert (await mgr.post(url(in_b))).status_code == 404  # another building's: it is not there for them
        assert (await mgr.post(url(nowhere))).status_code == 404  # unit level: needs an org-wide grant
        assert (await mgr.post(url(uuid.uuid4()))).status_code == 404
        r = await mgr.post(url(in_a))
        assert r.status_code == 200, r.text
        assert r.json()["state"] == "requested" and r.json()["error"] is None and r.json()["attempts"] == 0
        await app.state.bus.drain()
        await svc(app).idle()
        assert (await stored_row(in_a)).state == "ready"  # tried at once, no waiting for the backoff
        assert (await stored_row(in_b)).state == "failed"
        retry = (await audits("domainjoin.retry"))[0]
        assert retry.actor_type == "user" and retry.target_id == in_a and retry.details["from"] == "failed"
        assert retry.building_ids is not None
        assert len(retry.building_ids) == 1  # of the computer's room, so the building's managers read it
        assert dc.seen[-1] == {"machine_name": "RETRY-A", "ou_dn": OU, "reuse": True}  # the account may exist

    async with login_scoped(app, "teach-a", [{"role": "teacher", "room_id": a1}]) as teacher:
        assert (await teacher.post(url(in_a))).status_code == 403  # teachers don't have domainjoin.manage
    assert (await admin.post(url(nowhere))).status_code == 200


async def test_retry_states(app, admin, dc):
    agent, device_id = await joined_pc_after_policy(app, admin, hostname="STATES")
    url = f"/api/v1/domainjoin/devices/{device_id}/retry"

    for state in ("joined", "joined_pending_reboot", "trust_broken"):
        assert (await agent.post(REPORT, {"state": state})).status_code == 200
        r = await admin.post(url)
        assert r.status_code == 409 and r.json()["code"] == "domainjoin.not_retryable", state

    assert (await agent.post(REPORT, {"state": "unsupported_edition", "edition": "Home"})).status_code == 200
    r = await admin.post(url)  # e.g. after the edition was upgraded
    assert r.status_code == 200 and r.json()["state"] == "requested"
    await app.state.bus.drain()
    await svc(app).idle()
    assert (await stored_row(device_id)).state == "ready" and len(dc.seen) == 2

    async with db.sessionmaker()() as s:  # a name that was bad is checked again at the retry
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        device.hostname = "bad_name"
        await s.commit()
    r = await admin.post(url)
    assert r.status_code == 200 and r.json()["state"] == "invalid_name" and r.json()["error"] == NAME_HELP
    assert len(dc.seen) == 2

    (assignment,) = [a["id"] for a in (await admin.get("/api/v1/policy-assignments")).json()]
    assert (await admin.delete(f"/api/v1/policy-assignments/{assignment}")).status_code == 204
    r = await admin.post(url)
    assert r.status_code == 409 and r.json()["code"] == "domainjoin.not_enabled"


async def test_a_reimaged_pc_approved_as_the_same_device_joins_again_with_its_account(app, admin, dc):
    old, device_id = await joined_pc_after_policy(app, admin, hostname="DJ-REIMAGE")
    assert (await old.post(REPORT, {"state": "joined", "domain": "ad.test"})).status_code == 200
    # Reinstalled from the lab's image: a new agent (key), approved as the existing device to keep its history.
    new = FakeAgent(app, hostname="DJ-REIMAGE", mac="aa:bb:cc:0e:ff:01", ip="10.21.0.251")
    await new.join()
    assert await approve(admin, new, room_mode="fixed", device_id=device_id, replace_online=True) == device_id
    assert (await new.heartbeat(capabilities=["domain"])).status_code == 200
    assert (await section_of(app, new))["state"] == "joined"  # what the server still believes

    # The agent sees a workgroup PC that the server has as joined, and says so.
    error = "this computer is not in the domain, although SMP has it there (reinstalled, or taken out of the domain by hand?)"
    r = await new.post(REPORT, {"state": "failed", "error": error, "edition": "Professional"})
    assert r.status_code == 200 and r.json() == {"state": "failed"}
    await settle(app)
    # New join data, made by reusing the PC's own account (its SID), not a refusal or a wait for a person.
    assert dc.seen[-1] == {"machine_name": "DJ-REIMAGE", "ou_dn": OU, "reuse": True, "expect_sid": "S-1-5-21-1-2-3-1105"}
    row = await stored_row(device_id)
    assert row.state == "ready" and row.blob_enc is not None
    assert (await section_of(app, new))["blob"] is True

    # A failure with the blob in hand is not that: the server does not ask the DC again for it.
    assert (await new.post(REPORT, {"state": "failed", "error": "ERROR_ACCESS_DENIED"})).status_code == 200
    seen = len(dc.seen)
    await settle(app)
    assert len(dc.seen) == seen


async def test_external_dc_shows_external_dc_instead_of_pending(app, admin, dc, monkeypatch):
    agent, device_id = await pc(app, admin, hostname="EXTDC1")
    await switch(admin, "org")
    await settle(app)
    from types import SimpleNamespace
    monkeypatch.setattr("smp.modules.domainjoin.api.get_settings", lambda: SimpleNamespace(external_dc=True, external_join=False))
    assert (await status_of(admin))[device_id]["state"] == "external_dc"


# --------------------------------------------------------------------------- one PC per account


async def _rename(device_id: str, hostname: str) -> None:
    async with db.sessionmaker()() as s:
        device = await s.get(Device, uuid.UUID(device_id))
        assert device is not None
        device.hostname = hostname
        await s.commit()


async def _ask_again(device_id: str, reuse: bool = True) -> None:
    """As after a blob nobody fetched in time (or a restart, or a manager's retry): provision again, reusing the account."""
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == uuid.UUID(device_id)))).scalar_one()
        row.state, row.reuse, row.blob_enc, row.blob_created_at, row.next_attempt_at = "requested", reuse, None, None, None
        await s.commit()


async def test_a_pc_renamed_to_anothers_name_does_not_get_its_account(app, admin, dc):
    await switch(admin, "org")
    _, victim = await joined_pc(app, admin, hostname="LAB-VICTIM")
    _, attacker = await joined_pc(app, admin, hostname="LAB-ATTACK")
    victim_before = await stored_row(victim)

    await _rename(attacker, "lab-victim")  # NetBIOS names are case-insensitive
    await _ask_again(attacker)
    asked = len(dc.seen)
    await settle(app)

    assert len(dc.seen) == asked, "the DC is never asked to reset another PC's account"
    row = await stored_row(attacker)
    assert row.state == "invalid_name" and row.last_error == NAME_TAKEN and row.blob_enc is None
    (entry,) = await audits("domainjoin.name_taken")
    assert entry.target_id == attacker and entry.details == {"hostname": "lab-victim", "holder_device_id": victim}
    after = await stored_row(victim)
    assert (after.state, after.computer_sid, after.blob_enc) == (victim_before.state, victim_before.computer_sid, victim_before.blob_enc)

    await settle(app)
    assert len(dc.seen) == asked, "...nor on the next pass (until the PC is renamed or retried)"

    await _ask_again(victim)  # the refused PC doesn't lock the real one out of its own account
    await settle(app)
    assert dc.seen[-1] == {"machine_name": "LAB-VICTIM", "ou_dn": OU, "reuse": True, "expect_sid": "S-1-5-21-1-2-3-1105"}
    assert (await stored_row(victim)).state == "ready"

    await _rename(attacker, "LAB-ATTACK2")  # renamed to a free name: joins under it
    await settle(app)
    assert dc.seen[-1] == {"machine_name": "LAB-ATTACK2", "ou_dn": OU, "reuse": True}  # not its old account's SID: another name
    assert (await stored_row(attacker)).state == "ready"


async def test_reuse_of_its_own_account_names_the_accounts_sid(app, admin, dc):
    await switch(admin, "org")
    _, device_id = await joined_pc(app, admin, hostname="DJ-OWN")
    await _ask_again(device_id)
    await settle(app)
    assert dc.seen[-1] == {"machine_name": "DJ-OWN", "ou_dn": OU, "reuse": True, "expect_sid": "S-1-5-21-1-2-3-1105"}
    assert (await stored_row(device_id)).state == "ready"


async def test_a_pc_that_left_the_domain_frees_its_name(app, admin, dc):
    await switch(admin, "org")
    _, old = await joined_pc(app, admin, hostname="DJ-SPARE")
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == uuid.UUID(old)))).scalar_one()
        row.state, row.blob_enc = "left", None  # retired: the PC is in a workgroup, its account unused
        device = await s.get(Device, uuid.UUID(old))
        assert device is not None
        device.retiring_at = datetime.now(UTC)
        await s.commit()
    _, new = await pc(app, admin, hostname="DJ-SPARE")  # its replacement, with the same name
    await settle(app)
    assert dc.seen[-1] == {"machine_name": "DJ-SPARE", "ou_dn": OU, "reuse": False}  # the name is not held: the DC decides
    assert (await stored_row(new)).state == "ready"


async def test_a_dead_pc_retired_by_force_frees_its_name(app, admin, dc):
    """A PC that died joined never leaves the domain itself: retiring it at once (force) is how its replacement, given
    the same name (the usual way after reimaging lab PCs), gets the account. Until then the name is taken; after the
    retire, the manager's retry joins the replacement (review of the finding-1 fix, 2026-12-07)."""
    await switch(admin, "org")
    _, dead = await joined_pc(app, admin, hostname="DJ-DEAD")
    _, new = await pc(app, admin, hostname="DJ-DEAD")
    await settle(app)
    row = await stored_row(new)
    assert row.state == "invalid_name" and row.last_error == NAME_TAKEN
    # the Devices page shows its own badge for it, with retiring the old PC as the way out
    status = await status_of(admin)
    assert status[new]["name_taken"] is True and status[dead]["name_taken"] is False

    r = await admin.post(f"/api/v1/devices/{dead}/retire", params={"force": "true"})
    assert r.status_code == 200, r.text
    assert (await admin.post(f"/api/v1/domainjoin/devices/{new}/retry")).status_code == 200
    await settle(app)
    # the retry hands the dead PC's account over by its SID: the DC resets an account only for the PC it made it for
    assert dc.seen[-1] == {"machine_name": "DJ-DEAD", "ou_dn": OU, "reuse": True, "expect_sid": "S-1-5-21-1-2-3-1105"}
    assert (await stored_row(new)).state == "ready"
    assert (await status_of(admin))[new]["name_taken"] is False


async def test_two_pcs_with_one_name_get_one_account(app, admin, dc):
    _, a = await pc(app, admin, hostname="DJ-TWIN")
    _, b = await pc(app, admin, hostname="DJ-TWIN")
    await switch(admin, "org")
    await settle(app)
    await settle(app)
    assert [r["machine_name"] for r in dc.seen].count("DJ-TWIN") == 1
    states = sorted([(await stored_row(a)).state, (await stored_row(b)).state])
    assert states == ["invalid_name", "ready"]


# --------------------------------------------------------------------------- the DC's own check (review, 2026-12-07)


async def test_every_request_names_the_pc_as_the_owner(app, admin, dc):
    """The DC tags an account it makes with the requesting device's id, and resets an existing account only for the
    device whose id it has (or that names its SID): a timeout retry of the same PC gets its account, no other PC does."""
    await switch(admin, "org")
    _, device_id = await joined_pc(app, admin, hostname="DJ-OWNER")
    await _ask_again(device_id)
    await settle(app)
    assert dc.owners == [device_id, device_id]


async def test_an_account_the_dc_did_not_make_for_this_pc_waits_for_a_person(app, admin, dc):
    """No device in SMP holds the name, but the DC has an account under it that is not this PC's (a deleted PC's
    leftover, one made by hand): the DC refuses with name_taken; the PC waits, like for NAME_TAKEN, and is not asked
    about again on every pass (no backoff loop against the DC)."""
    await switch(admin, "org")
    dc.mode = "taken"
    agent, device_id = await pc(app, admin, hostname="DJ-LEFTOVER")
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "invalid_name" and row.last_error == NAME_TAKEN_DC and row.blob_enc is None and row.next_attempt_at is None
    assert (await status_of(admin))[device_id]["name_taken"] is True  # the Devices page's badge, with the way out
    (entry,) = await audits("domainjoin.name_taken")
    assert entry.target_id == device_id and entry.details["by"] == "domain_controller" and entry.details["hostname"] == "DJ-LEFTOVER"
    assert "belongs to another computer" in entry.details["error"]
    assert (await section_of(app, agent))["state"] == "invalid_name"

    asked = len(dc.seen)
    await settle(app)
    assert len(dc.seen) == asked, "a refused PC is not asked about again by itself"

    dc.mode = "ok"  # the account was deleted on the DC, and the manager retries
    assert (await admin.post(f"/api/v1/domainjoin/devices/{device_id}/retry")).status_code == 200
    await settle(app)
    assert dc.seen[-1] == {"machine_name": "DJ-LEFTOVER", "ou_dn": OU, "reuse": True}
    assert (await stored_row(device_id)).state == "ready"


async def test_a_retry_hands_a_retired_pcs_account_to_its_replacement(app, admin, dc):
    """The DC only resets an account for the PC it made it for, so the replacement of a retired PC (given its name)
    is refused until a manager retries it: the retry names the retired PC's account (its SID), and the DC reuses it."""
    await switch(admin, "org")
    _, old = await joined_pc(app, admin, hostname="DJ-SWAP")
    old_row = await stored_row(old)
    assert (await admin.post(f"/api/v1/devices/{old}/retire", params={"force": "true"})).status_code == 200
    dc.mode = "taken"  # the account is tagged with the old device's id
    _, new = await pc(app, admin, hostname="DJ-SWAP")
    await settle(app)
    assert "expect_sid" not in dc.seen[-1], "a PC given a retired PC's name gets nothing by itself"
    assert (await stored_row(new)).last_error == NAME_TAKEN_DC

    dc.mode = "ok"
    r = await admin.post(f"/api/v1/domainjoin/devices/{new}/retry")
    assert r.status_code == 200, r.text
    await settle(app)
    assert dc.seen[-1] == {"machine_name": "DJ-SWAP", "ou_dn": OU, "reuse": True, "expect_sid": old_row.computer_sid}
    assert dc.owners[-1] == new  # the DC tags the account with the new device from now on
    assert (await stored_row(new)).state == "ready"
    (entry,) = [a for a in await audits("domainjoin.retry") if a.target_id == new]
    assert entry.details["takes_over"] == old


async def test_a_retired_pc_lets_go_of_the_account_its_replacement_took_over(app, admin, dc):
    """After the takeover the retired PC no longer claims the account: not in its join row, and not in the directory's
    mapping. Else deleting the retired PC later would make the directory sync disable the account the new PC uses."""
    await switch(admin, "org")
    _, old = await joined_pc(app, admin, hostname="DJ-HANDOVER")
    old_row = await stored_row(old)
    async with db.sessionmaker()() as s:
        old_device = await s.get(Device, uuid.UUID(old))
        assert old_device is not None
        org_id = old_device.org_id
        s.add(DirectoryObject(org_id=org_id, kind=KIND_COMPUTER, smp_key=old, object_guid=str(uuid.uuid4()),
                              sam_account_name="DJ-HANDOVER$", dn=old_row.computer_dn))
        await s.commit()
    assert (await admin.post(f"/api/v1/devices/{old}/retire", params={"force": "true"})).status_code == 200
    dc.mode = "taken"
    _, new = await pc(app, admin, hostname="DJ-HANDOVER")
    await settle(app)
    dc.mode = "ok"
    assert (await admin.post(f"/api/v1/domainjoin/devices/{new}/retry")).status_code == 200
    await settle(app)
    assert (await stored_row(new)).computer_sid == old_row.computer_sid
    released = await stored_row(old)
    assert released.computer_sid is None and released.computer_dn is None
    async with db.sessionmaker()() as s:
        left = (await s.execute(select(DirectoryObject).where(
            DirectoryObject.kind == KIND_COMPUTER, DirectoryObject.smp_key == old))).scalars().all()
    assert left == [], "the retired PC's mapping would disable the account when that PC is deleted"


async def test_a_retry_takes_over_only_a_retired_pc_the_person_may_manage(app, admin, dc):
    await switch(admin, "org")
    ba, (a1,) = await make_building("TA", ["TA1"])
    bb, (b1,) = await make_building("TB", ["TB1"])
    _, active = await joined_pc(app, admin, b1, hostname="DJ-KEEP")  # an active PC's account: never
    _, old = await joined_pc(app, admin, b1, hostname="DJ-OTHER")  # a retired PC of another building
    assert (await admin.post(f"/api/v1/devices/{old}/retire", params={"force": "true"})).status_code == 200
    dc.mode = "taken"
    _, new = await pc(app, admin, a1, hostname="DJ-OTHER")
    await settle(app)
    assert (await stored_row(new)).last_error == NAME_TAKEN_DC

    async with login_scoped(app, "mgr-ta", [{"role": "manager", "building_id": ba}]) as mgr:
        assert (await mgr.post(f"/api/v1/domainjoin/devices/{new}/retry")).status_code == 200
        await settle(app)
        assert "expect_sid" not in dc.seen[-1]  # not theirs to hand over: refused again
        row = await stored_row(new)
        assert row.last_error == NAME_TAKEN_DC and row.computer_sid is None
        assert "takes_over" not in [a for a in await audits("domainjoin.retry") if a.target_id == new][-1].details

        await _rename(new, "DJ-KEEP")  # an active PC's name stays NAME_TAKEN, retry or not
        assert (await mgr.post(f"/api/v1/domainjoin/devices/{new}/retry")).status_code == 200
        await settle(app)
        row = await stored_row(new)
        assert row.last_error == NAME_TAKEN and row.computer_sid is None
        assert (await stored_row(active)).state == "ready"


async def test_a_warning_from_the_dc_is_audited_and_the_join_file_kept(app, admin, dc):
    """The DC hands out the join file once it has reset the password, even when the account could not be moved, or not
    read back (no dn and sid: the ones recorded before are kept)."""
    await switch(admin, "org")
    _, device_id = await joined_pc(app, admin, hostname="DJ-WARN")
    before = await stored_row(device_id)
    dc.extra = {"warning": "the account stays in CN=DJ-WARN,OU=Computers,OU=SMP,DC=ad,DC=test: it could not be moved",
                "dn": None, "sid": None}
    await _ask_again(device_id)
    await settle(app)
    row = await stored_row(device_id)
    assert row.state == "ready" and row.blob_enc is not None
    assert (row.computer_dn, row.computer_sid) == (before.computer_dn, before.computer_sid)
    entry = (await audits("domainjoin.provisioned"))[-1]
    assert entry.target_id == device_id and "could not be moved" in entry.details["warning"]
