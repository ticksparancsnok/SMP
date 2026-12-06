# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Several units (schools) on one server: the directory sync and the domain join work per unit (multi-unit wave 2a).

Each unit has its own AD domain and its own DC: <SMP_AD_SHARE_DIR>/<slug> (info.json, ca.pem, sync-password) and
<SMP_AD_JOBS_DIR>/<slug> (the join queue). The DC is the fake of tests/test_directory_support.py (one per unit; the
domain in its info.json is the unit's), the join queue's DC the fake of tests/test_domainjoin.py. A single-unit
install (no unit has its own ad_domain) is what every other directory/domainjoin test covers."""

from __future__ import annotations

import asyncio
import base64
import json
import uuid
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select, update

from smp.core import db
from smp.core.config import get_settings
from smp.core.events import Event
from smp.core.models import Device, DeviceStatus, Organization, Policy, PolicyAssignment, RoleAssignment, User
from smp.core.orgs import unit_of
from smp.core.security import decrypt_secret
from smp.modules import agentdns
from smp.modules.directory import ldapconn, lookup, passwords
from smp.modules.directory import service as dirservice
from smp.modules.directory.identity import LdapIdentityProvider
from smp.modules.directory.ldapconn import DirectoryError
from smp.modules.directory.service import RunInfo, service
from smp.modules.domainjoin import dcqueue
from smp.modules.domainjoin import service as djservice
from smp.modules.domainjoin.models import DomainJoin
from tests.test_directory_support import SMP_OU, SYNC_DN, SYNC_PASSWORD, FakeDC, UnreachableMock
from tests.test_domainjoin import FakeDC as JobsDC

A_DOMAIN, B_DOMAIN = "a.test", "b.test"


def sib(base: Path, name: str) -> Path:
    """A unit's own DC folder next to the install-wide one (smp/core/orgs.py unit_of)."""
    return base.with_name(f"{base.name}-{name}")


class Spy:
    """The connection factory: records every connection that is opened (which domain, which CA file, which account),
    and hands out the unit's own fake DC, or a DC that is down."""

    def __init__(self) -> None:
        self.dcs: dict[str, FakeDC] = {}
        self.calls: list[tuple[str, str, str]] = []
        self.down: set[str] = set()

    def __call__(self, info, user: str, password: str):
        self.calls.append((info.domain, info.ca_file, user))
        if info.domain in self.down:
            return UnreachableMock(self.dcs[info.domain].server, user=SYNC_DN, password=SYNC_PASSWORD)
        return self.dcs[info.domain].factory(info, user, password)

    def domains(self) -> set[str]:
        return {d for d, _, _ in self.calls}


def last_run(org_id: uuid.UUID) -> RunInfo:
    """The unit's last directory run: there must have been one."""
    run = service.state(org_id).last_run
    assert run is not None
    return run


def publish(share: Path, domain: str) -> None:
    """Make a unit's DC folder say it serves `domain` (the fake's tree is the same for every unit)."""
    f = share / "info.json"
    doc = json.loads(f.read_text())
    doc["domain"], doc["ldap_url"] = domain, f"ldaps://dc.{domain}:636"
    f.write_text(json.dumps(doc))


async def mk_user(org_id: uuid.UUID, username: str) -> User:
    async with db.sessionmaker()() as s:
        u = User(org_id=org_id, username=username, display_name=username.title(), password_hash="x",
                 roles=[RoleAssignment(org_id=org_id, role="student")])
        s.add(u)
        await s.commit()
        return u


@pytest_asyncio.fixture(loop_scope="session")
async def units(app, org, tmp_path, monkeypatch):
    """Unit A (the `org` fixture's school, slug "default", domain a.test), unit B (slug "b-school", domain b.test) and
    unit C (no domain at all), each with its own folders under the install-wide ones, and a spy on every connection."""
    if service._loop_task is not None:  # the app's own timer must not run a real sync in the middle of a test
        service._loop_task.cancel()
        service._loop_task = None
    monkeypatch.setattr(dirservice, "DEBOUNCE_S", 0)
    monkeypatch.setattr(ldapconn, "CONNECT_RETRY_DELAYS_S", ())
    service.reset()
    service.registry = app.state.registry
    share, jobs = tmp_path / "dc-share", tmp_path / "dc-jobs"
    monkeypatch.setenv(ldapconn.SHARE_DIR_ENV, str(share))
    monkeypatch.setenv(dcqueue.JOBS_DIR_ENV, str(jobs))
    monkeypatch.setattr(get_settings(), "ad_domain", "")  # no install-wide domain: only the units' own
    async with db.sessionmaker()() as s:
        await s.execute(update(Organization).where(Organization.id == org.id).values(ad_domain=A_DOMAIN))
        b = Organization(slug="b-school", name="School B", ad_domain=B_DOMAIN)
        c = Organization(slug="c-school", name="School C")
        s.add_all([b, c])
        await s.commit()
        ids = (org.id, b.id, c.id)
    spy = Spy()
    for slug, domain in (("default", A_DOMAIN), ("b-school", B_DOMAIN)):
        dc = FakeDC(sib(share, slug))
        publish(sib(share, slug), domain)
        spy.dcs[domain] = dc
    previous = ldapconn.set_connection_factory(spy)
    yield ids, spy, share, jobs
    ldapconn.set_connection_factory(previous)
    await app.state.bus.drain()
    await service.wait_idle()
    service.reset()


def attr(dc: FakeDC, sam: str, name: str) -> list[str]:
    return dc.find(sam)[1].get(name, [])


# --------------------------------------------------------------------------- the sync


async def test_a_sync_of_one_unit_touches_only_its_own_dc(units):
    (a, b, _c), spy, share, _ = units
    await mk_user(a, "ann")
    await mk_user(b, "bob")

    assert (await service.run(a, reason="manual")).ok
    assert spy.domains() == {A_DOMAIN} and all(ca.startswith(str(sib(share, "default"))) for _, ca, _ in spy.calls)
    assert attr(spy.dcs[A_DOMAIN], "ann", "userPrincipalName") == [f"ann@{A_DOMAIN}"]
    assert not any("bob" in str(dn) for dn in spy.dcs[B_DOMAIN].entries(SMP_OU)) and spy.dcs[B_DOMAIN].writes == []

    spy.calls.clear()
    assert (await service.run(b, reason="manual")).ok
    assert spy.domains() == {B_DOMAIN} and all(ca.startswith(str(sib(share, "b-school"))) for _, ca, _ in spy.calls)
    assert attr(spy.dcs[B_DOMAIN], "bob", "userPrincipalName") == [f"bob@{B_DOMAIN}"]
    assert last_run(a).ok and last_run(b).ok  # a status of its own each


async def test_readiness_reads_only_the_units_own_folder(units):
    (a, b, c), _spy, share, _ = units
    async with db.sessionmaker()() as s:
        orgs = {o.id: o for o in (await s.execute(select(Organization))).scalars()}
    ua, ub, uc = (unit_of(orgs[i]) for i in (a, b, c))
    assert (ua.share_dir, ub.share_dir) == (sib(share, "default"), sib(share, "b-school"))
    info_a, info_b = ldapconn.readiness(ua).info, ldapconn.readiness(ub).info
    assert info_a is not None and info_a.domain == A_DOMAIN and info_b is not None and info_b.domain == B_DOMAIN
    assert ldapconn.readiness(uc).state == "not_configured"

    publish(sib(share, "b-school"), A_DOMAIN)  # B's DC publishes A's domain: not B's, not ready (A's folder is never looked at)
    r = ldapconn.readiness(ub)
    assert r.state == "dc_not_ready" and r.info is None and "a.test" in r.detail
    (sib(share, "b-school") / "ca.pem").unlink()
    publish(sib(share, "b-school"), B_DOMAIN)
    assert ldapconn.readiness(ub).state == "dc_not_ready" and str(sib(share, "b-school")) in ldapconn.readiness(ub).detail
    assert ldapconn.readiness(ua).state == "ok"
    with pytest.raises(DirectoryError) as e:
        ldapconn.require_ready(uc)
    assert e.value.code == "directory.not_configured"


# --------------------------------------------------------------------------- names and passwords


async def test_upns_and_logon_checks_use_the_users_own_unit(units):
    (a, b, _c), spy, _share, _ = units
    ann, bob = await mk_user(a, "ann"), await mk_user(b, "bob")
    ua, ub = await lookup.unit_of_org_id(a), await lookup.unit_of_org_id(b)
    assert (lookup.upn_of(ann, ua), lookup.upn_of(bob, ub)) == (f"ann@{A_DOMAIN}", f"bob@{B_DOMAIN}")

    provider = LdapIdentityProvider()
    assert await provider.verify_password(ann, "pw") and await provider.verify_password(bob, "pw")
    assert [(d, user) for d, _, user in spy.calls] == [(A_DOMAIN, f"ann@{A_DOMAIN}"), (B_DOMAIN, f"bob@{B_DOMAIN}")]
    assert "default" in spy.calls[0][1] and "b-school" in spy.calls[1][1]  # each from its own folder

    async with db.sessionmaker()() as s:
        orgs = {o.id: o for o in (await s.execute(select(Organization))).scalars()}
    assert provider.directory_state(orgs[a]) == "ok" and provider.directory_state(orgs[b]) == "ok"
    assert provider.directory_state(orgs[_c]) == "not_configured"


async def test_a_password_is_set_in_the_users_own_domain_only(units):
    (_a, b, _c), spy, _share, _ = units
    bob = await mk_user(b, "bob")
    async with db.sessionmaker()() as s:
        user = await s.get(User, bob.id)
        assert user is not None
        await passwords.set_password(s, user, "Correct-Horse-1", must_change=True)
        await s.commit()
        assert user.auth_source == "ldap"
    assert spy.calls and spy.domains() == {B_DOMAIN}
    assert spy.dcs[A_DOMAIN].writes == []
    dn = spy.dcs[B_DOMAIN].find("bob")[0]
    assert spy.dcs[B_DOMAIN].raw(dn).get("unicodePwd")


async def test_a_users_own_change_and_an_import_go_to_the_users_own_domain(units):
    (a, b, _c), spy, _share, _ = units
    ann, bob = await mk_user(a, "ann"), await mk_user(b, "bob")
    async with db.sessionmaker()() as s:
        bob_row = await s.get(User, bob.id)
        assert bob_row is not None
        await passwords.change_password(s, bob_row, "old-pw", "New-Pass-1")  # checks "old-pw" by a bind first
        await s.commit()
    assert spy.domains() == {B_DOMAIN} and f"bob@{B_DOMAIN}" in [user for _, _, user in spy.calls]
    spy.calls.clear()
    async with db.sessionmaker()() as s:
        ann_row = await s.get(User, ann.id)
        assert ann_row is not None
        assert await passwords.adopt_users(s, [(ann_row, "Pw-One-1")]) == []  # an import: one unit's users
        await s.commit()
    assert spy.domains() == {A_DOMAIN}


# --------------------------------------------------------------------------- the loops


async def test_the_timer_covers_every_unit_and_a_dc_that_is_down_stops_no_other(units):
    (a, b, c), spy, _share, _ = units
    await mk_user(a, "ann")
    await mk_user(b, "bob")
    spy.down.add(B_DOMAIN)

    await service.tick()  # does not raise
    assert last_run(a).ok
    assert not last_run(b).ok
    assert last_run(b).error_code == "directory.unavailable"
    assert service.state(c).last_run is None  # no domain: skipped
    assert attr(spy.dcs[A_DOMAIN], "ann", "userPrincipalName") == [f"ann@{A_DOMAIN}"]
    assert B_DOMAIN in spy.domains() and A_DOMAIN in spy.domains() and len(spy.domains()) == 2

    spy.down.clear()  # B's DC is back; its retry is due
    service.state(b).next_due_at = None
    spy.calls.clear()
    await service.tick()
    assert last_run(b).ok and spy.domains() == {B_DOMAIN}  # A is not due yet
    assert attr(spy.dcs[B_DOMAIN], "bob", "userPrincipalName") == [f"bob@{B_DOMAIN}"]


async def test_units_are_synced_side_by_side(units, monkeypatch):
    """One unit's slow (or silent) DC does not make the other wait for it."""
    (a, b, _c), spy, _share, _ = units
    gate = asyncio.Event()
    started: list[uuid.UUID] = []
    real = service.run

    async def run(org_id, *args, **kw):
        started.append(org_id)
        if org_id == a:
            await gate.wait()
        return await real(org_id, *args, **kw)

    monkeypatch.setattr(service, "run", run)
    task = asyncio.create_task(service.tick())
    for _ in range(100):
        if b in service._state and service.state(b).last_run is not None:
            break
        await asyncio.sleep(0.05)
    assert set(started) == {a, b} and last_run(b).ok and not task.done()  # B done while A still waits
    gate.set()
    await task
    assert last_run(a).ok


async def test_events_wake_only_the_unit_they_are_about(units, monkeypatch):
    (a, b, c), _spy, share, _ = units
    woken: list[uuid.UUID] = []
    monkeypatch.setattr(service, "schedule", lambda org_id, bus=None: woken.append(org_id))
    for org_id in (a, b, c):
        await service.on_event(Event(subject="core.user.created", org_id=org_id, payload={}))
    assert woken == [a, b]  # C has no domain
    woken.clear()
    (sib(share, "b-school") / "info.json").unlink()  # B's DC is not up (yet): its events wait for the timer
    for org_id in (a, b):
        await service.on_event(Event(subject="core.user.created", org_id=org_id, payload={}))
        await service.on_settings_changed(Event(subject="core.settings.changed", org_id=org_id, payload={"module": "directory"}))
    assert woken == [a, a]


async def test_a_run_without_a_ready_dc_of_its_own_unit_is_refused_not_served_by_another(units):
    (a, b, _c), spy, share, _ = units
    (sib(share, "b-school") / "info.json").unlink()
    with pytest.raises(DirectoryError) as e:
        await service.run(b)
    assert e.value.code == "directory.dc_not_ready" and spy.calls == []
    assert (await service.run(a)).ok and spy.domains() == {A_DOMAIN}


# --------------------------------------------------------------------------- the domain join


async def mk_pc(org_id: uuid.UUID, hostname: str) -> uuid.UUID:
    async with db.sessionmaker()() as s:
        d = Device(org_id=org_id, hostname=hostname, status=DeviceStatus.ACTIVE, agent_public_key="k", agent_id=uuid.uuid4().hex * 2,
                   agent_capabilities=["domain"])
        s.add(d)
        await s.commit()
        return d.id


async def join_policy(org_id: uuid.UUID) -> None:
    async with db.sessionmaker()() as s:
        p = Policy(org_id=org_id, kind="domainjoin", name="join", data={})
        s.add(p)
        await s.flush()
        s.add(PolicyAssignment(org_id=org_id, policy_id=p.id, target_type="org"))
        await s.commit()


@pytest_asyncio.fixture(loop_scope="session")
async def queues(units, monkeypatch):
    """The join queue's fake DC of each of A and B (a task each), and the directory module's OU lookup stubbed."""
    _ids, _spy, _share, jobs = units
    dcs = {"a": JobsDC(sib(jobs, "default")), "b": JobsDC(sib(jobs, "b-school"))}
    tasks: list[asyncio.Task] = []
    for fake in dcs.values():
        fake.task = asyncio.create_task(fake.run())
        tasks.append(fake.task)
    monkeypatch.setattr(dcqueue, "POLL_S", 0.02)
    monkeypatch.setattr(dcqueue, "TIMEOUT_S", 5.0)

    async def computer_ou(s, device):
        return f"OU=Lab,OU=Computers,{SMP_OU}"

    monkeypatch.setattr(djservice, "computer_ou", computer_ou)

    async def agentdns_on(s, device):  # joining waits for agentdns (domainjoin.agentdns_applies)
        return agentdns.AgentDnsPolicy()

    monkeypatch.setattr(agentdns, "agentdns_enabled", agentdns_on)
    yield dcs
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def test_join_requests_land_in_the_queue_of_their_own_unit(units, queues):
    (a, b, _c), _spy, _share, _jobs = units
    pc_a, pc_b = await mk_pc(a, "PC-A1"), await mk_pc(b, "PC-B1")
    await join_policy(a)
    await join_policy(b)

    svc = djservice.DomainJoinService()
    await svc.run_once()
    assert [r["machine_name"] for r in queues["a"].seen] == ["PC-A1"]
    assert [r["machine_name"] for r in queues["b"].seen] == ["PC-B1"]
    async with db.sessionmaker()() as s:
        rows = {r.device_id: r for r in (await s.execute(select(DomainJoin))).scalars()}
    assert rows[pc_a].org_id == a and rows[pc_a].state == "ready" and rows[pc_b].org_id == b and rows[pc_b].state == "ready"
    blob_enc = rows[pc_a].blob_enc
    assert blob_enc is not None
    blob_b64 = decrypt_secret(blob_enc)
    assert blob_b64 is not None
    assert b"PC-A1" in base64.b64decode(blob_b64)  # the blob of A's PC, made by A's DC


async def test_the_pc_is_told_its_own_units_domain(units, app):
    (a, b, _c), _spy, _share, _jobs = units
    pc_a, pc_b = await mk_pc(a, "PC-A2"), await mk_pc(b, "PC-B2")
    await join_policy(a)
    await join_policy(b)
    module = app.state.registry.get("domainjoin")
    async with db.sessionmaker()() as s:
        sec_a = await module.agent_config(s, await s.get(Device, pc_a))
        sec_b = await module.agent_config(s, await s.get(Device, pc_b))
    assert (sec_a["domain"], sec_b["domain"]) == (A_DOMAIN, B_DOMAIN)
    assert (sec_a["netbios"], sec_b["netbios"]) == ("AD", "AD")  # from each info.json (the fake's); never the other's


async def test_a_silent_dc_or_a_failing_unit_does_not_stop_the_other_units_joins(units, queues, monkeypatch):
    (a, b, _c), _spy, _share, _jobs = units
    pc_a, pc_b = await mk_pc(a, "PC-A3"), await mk_pc(b, "PC-B3")
    await join_policy(a)
    await join_policy(b)
    queues["a"].mode = "silent"  # A's DC answers nothing
    monkeypatch.setattr(dcqueue, "TIMEOUT_S", 0.3)

    svc = djservice.DomainJoinService()
    await svc.run_once()
    async with db.sessionmaker()() as s:
        rows = {r.device_id: r for r in (await s.execute(select(DomainJoin))).scalars()}
    assert rows[pc_b].state == "ready" and rows[pc_a].state == "failed"
    assert [r["machine_name"] for r in queues["b"].seen] == ["PC-B3"]

    # An unexpected error in one unit's pass is logged, and the other units are still served.
    pc_b2 = await mk_pc(b, "PC-B4")
    real = djservice.DomainJoinService._housekeeping

    async def housekeeping(self, org_id, unit):
        if org_id == b:
            raise RuntimeError("boom")
        return await real(self, org_id, unit)

    monkeypatch.setattr(djservice.DomainJoinService, "_housekeeping", housekeeping)
    queues["a"].mode = "ok"
    async with db.sessionmaker()() as s:
        row = (await s.execute(select(DomainJoin).where(DomainJoin.device_id == pc_a))).scalar_one()
        row.next_attempt_at = None
        await s.commit()
    await svc.run_once()
    async with db.sessionmaker()() as s:
        rows = {r.device_id: r for r in (await s.execute(select(DomainJoin))).scalars()}
    assert rows[pc_a].state == "ready" and pc_b2 not in rows  # B's pass failed before it did anything; A's went on


async def test_the_queue_folder_is_the_units_and_a_sweep_stays_in_it(units):
    (a, b, c), _spy, _share, jobs = units
    async with db.sessionmaker()() as s:
        orgs = {o.id: o for o in (await s.execute(select(Organization))).scalars()}
    ua, ub = unit_of(orgs[a]), unit_of(orgs[b])
    assert dcqueue.jobs_dir(ua) == sib(jobs, "default") and dcqueue.jobs_dir(ub) == sib(jobs, "b-school")
    assert not dcqueue.dir_present(ua) and not dcqueue.dir_present(ub)  # no DC has made them
    (sib(jobs, "default") / "results").mkdir(parents=True)
    (sib(jobs, "b-school") / "results").mkdir(parents=True)
    (sib(jobs, "default") / "requests").mkdir()
    assert dcqueue.dir_present(ua) and not dcqueue.dir_present(ub)  # B's queue needs both folders of its own
    (sib(jobs, "default") / "results" / "x.json").write_text("{}")
    (sib(jobs, "b-school") / "results" / "y.json").write_text("{}")
    assert await dcqueue.sweep_results(set(), older_than_s=0, unit=ua) == 1
    assert not (sib(jobs, "default") / "results" / "x.json").exists() and (sib(jobs, "b-school") / "results" / "y.json").exists()

    with pytest.raises(dcqueue.JobUnavailable):  # B has no requests/ folder: nothing is written into A's, or anywhere else
        await dcqueue.run_job("PC", "OU=X", False, set(), ub)
    assert list((sib(jobs, "default") / "requests").iterdir()) == []


async def test_a_single_unit_install_keeps_the_install_wide_folders(app, org, tmp_path, monkeypatch):
    """No unit has its own domain: the install-wide domain, /dc-share and /dc-jobs (here the env's), as before."""
    monkeypatch.setenv(ldapconn.SHARE_DIR_ENV, str(tmp_path / "share"))
    monkeypatch.setenv(dcqueue.JOBS_DIR_ENV, str(tmp_path / "jobs"))
    monkeypatch.setattr(get_settings(), "ad_domain", "ad.school.hu")
    u = unit_of(org)
    assert (u.share_dir, u.jobs_dir, u.ad_domain) == (tmp_path / "share", tmp_path / "jobs", "ad.school.hu")
    assert dcqueue.jobs_dir(u) == dcqueue.jobs_dir() == tmp_path / "jobs"
    assert (await lookup.unit_of_org_id(org.id)).share_dir == ldapconn.share_dir()
    assert ldapconn.readiness(u).state == ldapconn.readiness().state == "dc_not_ready"  # same answer, same folder
    assert lookup.upn_of(await mk_user(org.id, "ann"), u) == lookup.upn_of(await mk_user(org.id, "ann2")).replace("ann2", "ann") == "ann@ad.school.hu"
