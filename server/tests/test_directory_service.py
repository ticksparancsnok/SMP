# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Directory sync with the database: the service (runs, locks, bursts, events, audit), the lookups other modules
use, ensure_user, the API and its permissions, the CLI, and the migration. The domain controller is the fake of
tests/test_directory_support.py."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
import pytest_asyncio
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect, select, update

from smp.core import db
from smp.core.config import get_settings
from smp.core.db import Base, utcnow
from smp.core.events import Event
from smp.core.models import (
    AuditLog,
    Building,
    Device,
    DeviceStatus,
    Group,
    GroupMember,
    ModuleSetting,
    RoleAssignment,
    Room,
    User,
)
from smp.modules.directory import lookup, naming, snapshot
from smp.modules.directory import service as service_mod
from smp.modules.directory.ldapconn import DirectoryError
from smp.modules.directory.models import DirectoryObject
from smp.modules.directory.service import service
from tests.conftest import login_scoped, make_building, make_client
from tests.test_directory import COMPUTERS, STAFF, STUDENTS, _refusing, add_account, attrs_of, dc  # noqa: F401  (dc is a fixture)
from tests.test_directory_support import BASE, SMP_OU

STATUS, SYNC, SETTINGS = "/api/v1/directory/status", "/api/v1/directory/sync", "/api/v1/modules/directory/settings"


@pytest_asyncio.fixture(autouse=True, loop_scope="session")
async def quiet(app, monkeypatch):
    """The service of the module starts its own timer with the app: stop it, so nothing runs in the middle of a test.
    At the end, wait for the syncs the test's own changes set off, so none runs into the next test."""
    if service._loop_task is not None:
        service._loop_task.cancel()
        service._loop_task = None
    monkeypatch.setattr(service_mod, "DEBOUNCE_S", 0)
    service.reset()
    service.registry = app.state.registry
    yield
    await app.state.bus.drain()
    await service.wait_idle()
    await app.state.bus.drain()
    service.reset()


async def settle(app) -> None:
    await app.state.bus.drain()
    await service.wait_idle()
    await app.state.bus.drain()


def last_run(org_id: uuid.UUID) -> service_mod.RunInfo:
    """The unit's last directory run: there must have been one."""
    run = service.state(org_id).last_run
    assert run is not None
    return run


async def mk_user(org, username, *roles, display=None, local_only=False, disabled=False) -> User:
    """A user in the database. A role is a name, or (name, building_id, room_id)."""
    async with db.sessionmaker()() as s:
        u = User(org_id=org.id, username=username, display_name=display or username.title(), local_only=local_only,
                 disabled=disabled, password_hash="x")
        for r in roles or ("student",):
            name, bid, rid = (r, None, None) if isinstance(r, str) else r
            u.roles.append(RoleAssignment(org_id=org.id, role=name, building_id=bid, room_id=rid))
        s.add(u)
        await s.commit()
        return u


async def mk_group(org, name, *members: User) -> Group:
    async with db.sessionmaker()() as s:
        g = Group(org_id=org.id, name=name)
        s.add(g)
        await s.flush()
        s.add_all(GroupMember(org_id=org.id, group_id=g.id, user_id=m.id) for m in members)
        await s.commit()
        return g


async def rows(org, kind=None) -> dict[str, DirectoryObject]:
    async with db.sessionmaker()() as s:
        q = select(DirectoryObject).where(DirectoryObject.org_id == org.id)
        if kind:
            q = q.where(DirectoryObject.kind == kind)
        return {f"{r.kind}:{r.smp_key}": r for r in (await s.execute(q)).scalars()}


async def audit(org, action=None) -> list[AuditLog]:
    async with db.sessionmaker()() as s:
        q = select(AuditLog).where(AuditLog.org_id == org.id).order_by(AuditLog.id)
        if action:
            q = q.where(AuditLog.action == action)
        return list((await s.execute(q)).scalars())


async def school(org) -> dict:
    bid, (room_id,) = await make_building("Main", ["Lab 1"])
    teacher = await mk_user(org, "tanar", "teacher", display="Tanar Tamas")
    mgr = await mk_user(org, "vezeto", ("manager", uuid.UUID(bid), None), display="Vezeto Viktor")
    anna = await mk_user(org, "anna", "student", display="Anna Kiss")
    local = await mk_user(org, "mentő", "admin", local_only=True)
    cls = await mk_group(org, "10.B", anna)
    return dict(bid=bid, room=room_id, teacher=teacher, mgr=mgr, anna=anna, local=local, cls=cls)


# --------------------------------------------------------------------------- a run


async def test_run_syncs_maps_audits_and_publishes(app, org, dc):  # noqa: F811
    d = await school(org)
    async with db.sessionmaker()() as s:
        admin_id = str((await s.execute(select(User.id).where(User.username == "admin"))).scalar_one())
    seen: list[Event] = []

    async def collect(ev):
        seen.append(ev)

    app.state.bus.subscribe("directory.synced", collect)
    info = await service.run(org.id, reason="manual", bus=app.state.bus)
    await settle(app)
    assert info.ok and info.reason == "manual" and info.writes["add"] > 10 and not info.errors
    assert info.counts["users"] == 4  # the fixture admin, tanar, vezeto, anna; the local_only one has no account
    with pytest.raises(KeyError):
        dc.find("mentő")
    assert dc.has(f"CN=Anna Kiss,{STUDENTS}") and dc.has(f"CN=Tanar Tamas,{STAFF}")
    assert [e.payload["ok"] for e in seen] == [True] and seen[0].org_id == org.id
    assert seen[0].payload["reason"] == "manual" and seen[0].payload["writes"]["add"] == info.writes["add"]

    users = await rows(org, "user")
    assert set(users) == {f"user:{d[k].id}" for k in ("teacher", "mgr", "anna")} | {u for u in users if u.endswith(admin_id)}
    r = users[f"user:{d['anna'].id}"]
    assert r.state == "active" and r.sam_account_name == "anna" and r.dn == f"CN=Anna Kiss,{STUDENTS}"
    assert r.object_sid is not None and r.object_sid.startswith("S-1-5-21-111-222-333-") and len(r.object_guid) == 36
    assert len(await rows(org, "group")) == 1 and len(await rows(org, "rolegroup")) == 7 + 3 and len(await rows(org, "ou")) == 10 + 2  # the fixed ones, the building, the room

    log = await audit(org, "directory.sync")
    assert len(log) == 1 and log[0].actor_type == "system" and log[0].actor_name == "directory"
    assert log[0].details["reason"] == "manual" and log[0].details["writes"]["add"] == info.writes["add"]
    assert log[0].building_ids is None  # an org-level entry

    # the status block
    st = service.state(org.id)
    assert st.last_run is info and st.last_success_at and st.next_due_at is not None and st.next_due_at > utcnow() + timedelta(minutes=14)


async def test_second_run_is_silent(app, org, dc):  # noqa: F811
    await school(org)
    await service.run(org.id)
    dc.clear_writes()
    before = len(await audit(org))
    info = await service.run(org.id, reason="timer")
    assert info.ok and info.writes == {} and dc.writes == []
    assert len(await audit(org)) == before  # nothing was done, nothing is logged
    assert not any(r for r in await audit(org, "directory.sync.error"))


async def test_lookups(app, org, dc):  # noqa: F811
    d = await school(org)
    await service.run(org.id)
    r = (await rows(org, "user"))[f"user:{d['mgr'].id}"]
    assert r.object_sid is not None
    async with db.sessionmaker()() as s:
        u = await lookup.user_by_sid(s, org.id, r.object_sid.lower())  # case-insensitive
        assert u is not None and u.id == d["mgr"].id
        assert "roles" not in inspect(u).unloaded and [a.role for a in u.roles] == ["manager"]
        assert u.roles[0].building_id == uuid.UUID(d["bid"])
        assert await lookup.user_by_sid(s, org.id, "S-1-5-21-1-2-3-9999") is None
        assert await lookup.user_by_sid(s, uuid.uuid4(), r.object_sid) is None  # another school
        assert await lookup.dn_of_user(s, u) == f"CN=Vezeto Viktor,{STAFF}"
        assert await lookup.dn_of_user(s, d["local"]) is None  # no account
        assert lookup.upn_of(u) == "vezeto@ad.test"
    # a deleted user's SID no longer finds anyone, and neither does the DN
    async with db.sessionmaker()() as s:
        await s.delete(await s.get(User, d["mgr"].id))
        await s.commit()
    await service.run(org.id)
    async with db.sessionmaker()() as s:
        assert await lookup.user_by_sid(s, org.id, r.object_sid) is None


async def test_deleted_user_audit_carries_the_buildings_then_purge(app, org, dc):  # noqa: F811
    d = await school(org)
    await service.run(org.id)
    async with db.sessionmaker()() as s:
        await s.delete(await s.get(User, d["mgr"].id))
        await s.commit()
    info = await service.run(org.id)
    assert info.ok
    log = await audit(org, "directory.user.disable")
    assert len(log) == 1 and log[0].actor_type == "system" and log[0].target_id == str(d["mgr"].id)
    assert log[0].building_ids == [uuid.UUID(d["bid"])]  # the buildings of the user's assignments, as last synced
    assert log[0].details["username"] == "vezeto"
    sam = naming.deleted_sam(str(d["mgr"].id))
    assert dc.find(sam)[0] == f"CN={sam},OU=Disabled,OU=Users,{SMP_OU}"
    row = (await rows(org, "user"))[f"user:{d['mgr'].id}"]
    assert row.state == "deleted" and row.deleted_at is not None
    # not yet
    assert (await service.run(org.id)).writes == {} and not await audit(org, "directory.user.purge")
    # the retention (30 days) is over
    async with db.sessionmaker()() as s:
        await s.execute(update(DirectoryObject).where(DirectoryObject.id == row.id).values(deleted_at=utcnow() - timedelta(days=31)))
        await s.commit()
    info = await service.run(org.id)
    assert info.writes == {"delete": 1}
    purge = await audit(org, "directory.user.purge")
    assert len(purge) == 1 and purge[0].building_ids == [uuid.UUID(d["bid"])] and purge[0].actor_name == "directory"
    assert f"user:{d['mgr'].id}" not in await rows(org, "user")
    with pytest.raises(KeyError):
        dc.find(sam)


async def test_retention_follows_the_setting(app, org, dc):  # noqa: F811
    d = await school(org)
    async with db.sessionmaker()() as s:
        s.add(ModuleSetting(org_id=org.id, module="directory", data={"deleted_retention_days": 1}))
        await s.commit()
    await service.run(org.id)
    async with db.sessionmaker()() as s:
        await s.delete(await s.get(User, d["anna"].id))
        await s.commit()
    await service.run(org.id)
    row = (await rows(org, "user"))[f"user:{d['anna'].id}"]
    async with db.sessionmaker()() as s:
        await s.execute(update(DirectoryObject).where(DirectoryObject.id == row.id).values(deleted_at=utcnow() - timedelta(days=2)))
        await s.commit()
    assert (await service.run(org.id)).writes == {"delete": 1}


async def test_errors_are_per_object_audited_once_with_buildings(app, org, dc):  # noqa: F811
    from smp.modules.directory import ldapconn

    bid, _ = await make_building("Main")
    await mk_user(org, "good", "teacher")
    bad = await mk_user(org, "bad", ("manager", uuid.UUID(bid), None))
    ldapconn.set_connection_factory(_refusing(dc, add=lambda dn, a: a.get("sAMAccountName") == "bad", code=19))
    info = await service.run(org.id)
    assert not info.ok and len(info.errors) == 1 and info.error is None  # the run ran; one object did not
    assert dc.find("good")
    again = await service.run(org.id)
    assert not again.ok
    errs = await audit(org, "directory.user.error")
    assert len(errs) == 1  # the same trouble on the next run is not logged again
    assert errs[0].actor_type == "system" and errs[0].target_id == str(bad.id) and errs[0].building_ids == [uuid.UUID(bid)]
    assert "bad" in errs[0].details["message"]
    # a run with failed objects is retried sooner than the full interval, but later each time the error stays (the second
    # run in a row: after twice RETRY_S): a lasting error of one object must not re-read the directory every minute
    due = service.state(org.id).next_due_at
    assert due is not None and utcnow() + timedelta(seconds=service_mod.RETRY_S + 5) < due
    assert due < utcnow() + timedelta(seconds=2 * service_mod.RETRY_S + 5)
    # fixed: a clean run clears what was reported, so a later failure is reported again
    ldapconn.set_connection_factory(dc.factory)
    assert (await service.run(org.id)).ok
    ldapconn.set_connection_factory(_refusing(dc, modify=lambda dn, ch: "displayName" in ch, code=19))
    await service.run(org.id)  # nothing changed: nothing to refuse
    assert len(await audit(org, "directory.user.error")) == 1
    assert service.state(org.id).reported == set()


def test_next_delay_backs_off_only_for_errors_of_single_objects():
    interval = 15
    assert service_mod.next_delay(True, False, 0, interval) == timedelta(minutes=interval)
    assert service_mod.next_delay(False, True, 5, interval) == timedelta(seconds=service_mod.RETRY_S)  # could not run: soon
    delays = [service_mod.next_delay(False, False, n, interval) for n in range(1, 8)]
    assert delays[:3] == [timedelta(seconds=service_mod.RETRY_S * f) for f in (1, 2, 4)]
    assert delays[-1] == timedelta(minutes=interval) and delays == sorted(delays)  # at most the interval


async def test_a_dc_that_cannot_be_reached_is_one_audit_row_not_one_per_retry(app, org, dc):  # noqa: F811

    from smp.modules.directory import ldapconn
    from tests.test_directory_support import SYNC_DN, SYNC_PASSWORD, UnreachableMock

    def down(info, user, password):
        return UnreachableMock(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)

    ldapconn.set_connection_factory(down)
    for _ in range(3):
        with pytest.raises(DirectoryError) as e:
            await service.run(org.id)
        assert e.value.code == "directory.unavailable"
    log = await audit(org, "directory.sync.error")
    assert len(log) == 1 and log[0].actor_type == "system" and "cannot reach" in log[0].details["message"]
    st = service.state(org.id)
    assert st.last_run and not st.last_run.ok and st.last_run.error_code == "directory.unavailable"
    ldapconn.set_connection_factory(dc.factory)
    assert (await service.run(org.id)).ok


async def test_run_refuses_when_there_is_nothing_to_sync_with(app, org, tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "ad_domain", "")
    with pytest.raises(DirectoryError) as e:
        await service.run(org.id)
    assert e.value.code == "directory.not_configured"
    monkeypatch.setattr(get_settings(), "ad_domain", "ad.test")
    monkeypatch.setenv("SMP_AD_SHARE_DIR", str(tmp_path / "empty"))
    with pytest.raises(DirectoryError) as e:
        await service.run(org.id)
    assert e.value.code == "directory.dc_not_ready"


async def test_sync_disabled_writes_nothing(app, org, dc):  # noqa: F811
    await school(org)
    async with db.sessionmaker()() as s:
        s.add(ModuleSetting(org_id=org.id, module="directory", data={"sync_enabled": False}))
        await s.commit()
    with pytest.raises(DirectoryError) as e:
        await service.run(org.id)
    assert e.value.code == "directory.sync_disabled" and e.value.status == 409
    assert dc.writes == [] and await rows(org) == {}
    service.schedule(org.id)  # events and the timer go through the same door
    await service.wait_idle()
    await service.tick()
    assert dc.writes == []


# --------------------------------------------------------------------------- when it runs


def slow_work(monkeypatch, seconds: float = 0.0, gate: threading.Event | None = None):
    """Wrap the blocking part: counts runs and the most that ever ran at once, notes the thread."""
    real = service_mod._work
    stats = {"runs": 0, "now": 0, "max": 0, "on_loop": False}
    lock = threading.Lock()

    def wrapper(*a, **kw):
        try:
            asyncio.get_running_loop()
            stats["on_loop"] = True  # the event loop would be blocked
        except RuntimeError:
            pass
        with lock:
            stats["runs"] += 1
            stats["now"] += 1
            stats["max"] = max(stats["max"], stats["now"])
        try:
            if gate is not None:
                gate.wait(5)
            time.sleep(seconds)
            return real(*a, **kw)
        finally:
            with lock:
                stats["now"] -= 1

    monkeypatch.setattr(service_mod, "_work", wrapper)
    return stats


async def test_the_blocking_part_runs_in_a_thread_and_the_loop_stays_free(app, org, dc, monkeypatch):  # noqa: F811
    await school(org)
    stats = slow_work(monkeypatch, seconds=0.4)
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.02)
            ticks += 1

    t = asyncio.create_task(ticker())
    try:
        await service.run(org.id)
    finally:
        t.cancel()
    assert stats["runs"] == 1 and not stats["on_loop"] and ticks >= 10


async def test_a_burst_of_events_is_one_run_and_runs_never_overlap(app, org, dc, monkeypatch):  # noqa: F811
    await school(org)
    monkeypatch.setattr(service_mod, "DEBOUNCE_S", 0.1)
    stats = slow_work(monkeypatch, seconds=0.0)
    for _ in range(10):
        service.schedule(org.id)
    assert len(service._tasks) == 1
    await service.wait_idle()
    assert stats["runs"] == 1  # ten changes, one run
    assert last_run(org.id).reason == "event"
    # a change while a run is going on gets a run of its own afterwards
    gate = threading.Event()
    stats = slow_work(monkeypatch, gate=gate)
    service.schedule(org.id)
    for _ in range(100):
        if stats["now"]:
            break
        await asyncio.sleep(0.02)
    assert stats["now"] == 1
    service.schedule(org.id)  # arrives during the run
    manual = asyncio.create_task(service.run(org.id, reason="manual"))  # and a person pressing the button
    await asyncio.sleep(0.3)
    assert stats["now"] == 1  # still only one at a time
    gate.set()
    await manual
    await service.wait_idle()
    assert stats["runs"] == 3 and stats["max"] == 1


async def test_events_trigger_a_sync_and_unrelated_ones_do_not(app, org, dc, admin):  # noqa: F811
    from smp.core.events import InProcessEventBus
    from smp.core.module import ModuleRegistry
    from smp.main import create_app
    from smp.modules import all_modules

    # another app in the same process (as test_api and test_auth make): its bus must not take over the events of ours
    other = create_app(registry=ModuleRegistry(all_modules()), bus=InProcessEventBus())
    theirs: list[Event] = []
    mine: list[Event] = []

    async def collect_theirs(ev):
        theirs.append(ev)

    async def collect_mine(ev):
        mine.append(ev)

    other.state.bus.subscribe("directory.synced", collect_theirs)
    app.state.bus.subscribe("directory.synced", collect_mine)
    await school(org)
    await service.run(org.id)
    dc.clear_writes()
    r = await admin.post("/api/v1/users", json={"username": "newbie", "password": "Kezdo-Jelszo-77", "roles": [{"role": "student"}]})
    assert r.status_code == 201, r.text
    await settle(app)
    assert dc.find("newbie")[0].startswith("CN=newbie,")
    assert last_run(org.id).reason == "event"
    assert [e.payload["reason"] for e in mine] == ["event"] and theirs == []
    # a rename of a group shows up too (core.group.updated)
    g = (await admin.post("/api/v1/groups", json={"name": "11.A"})).json()
    await settle(app)
    assert dc.find("G-" + g["id"].replace("-", "")[:8])
    # an unrelated module's settings do not
    dc.clear_writes()
    stamp = service.state(org.id).last_run
    await app.state.bus.publish(Event(subject="core.settings.changed", org_id=org.id, payload={"module": "dns"}))
    await settle(app)
    assert service.state(org.id).last_run is stamp
    # the directory's own do
    r = await admin.put(SETTINGS, json={"reconcile_interval_minutes": 30})
    assert r.status_code == 200, r.text
    await settle(app)
    assert service.state(org.id).last_run is not stamp
    due = service.state(org.id).next_due_at
    assert due is not None and due > utcnow() + timedelta(minutes=29)


async def test_events_do_nothing_without_a_domain(app, org, admin, monkeypatch):
    monkeypatch.setattr(get_settings(), "ad_domain", "")
    r = await admin.post("/api/v1/users", json={"username": "someone", "password": "Kezdo-Jelszo-77", "roles": [{"role": "student"}]})
    assert r.status_code == 201
    await settle(app)
    assert service._tasks == set() and service.state(org.id).last_run is None


async def test_the_timer_runs_when_due_and_retries_after_a_failure(app, org, dc, monkeypatch):  # noqa: F811
    await school(org)
    await service.tick()
    st = service.state(org.id)
    assert st.last_run and st.last_run.reason == "timer" and st.last_run.ok
    first = st.last_run
    await service.tick()
    assert st.last_run is first  # not due yet
    st.next_due_at = utcnow() - timedelta(seconds=1)
    await service.tick()
    assert st.last_run is not first
    # nothing happens while the domain is not configured
    monkeypatch.setattr(get_settings(), "ad_domain", "")
    last = st.last_run
    st.next_due_at = None
    await service.tick()
    assert st.last_run is last


# --------------------------------------------------------------------------- ensure_user (Phase 8)


async def test_ensure_user_creates_that_account_now(app, org, dc):  # noqa: F811
    await school(org)
    await service.run(org.id)
    due, done = service.state(org.id).next_due_at, service.state(org.id).last_success_at
    dc.clear_writes()
    await mk_user(org, "pending", "student")  # in the database, not in the directory yet
    async with db.sessionmaker()() as s:
        user = User(org_id=org.id, username="fresh", display_name="Fresh Fiona", password_hash="x",
                    roles=[RoleAssignment(org_id=org.id, role="teacher")])
        s.add(user)
        await s.flush()  # not committed: the caller's transaction is still open
        dn = await service.ensure_user(s, user)
        assert dn == f"CN=Fresh Fiona,{STAFF}" and dc.has(dn)
        assert dn == (await service_mod.ensure_user(s, user))  # asking again changes nothing
        await s.rollback()
    st = service.state(org.id)
    assert st.next_due_at == due and st.last_success_at == done  # a one-user run does not postpone the full reconcile
    with pytest.raises(KeyError):
        dc.find("pending")  # one account, not a full sync
    assert dc.writes[0][0] == "add" and len([w for w in dc.writes if w[0] == "add"]) == 1
    assert not any(w[0] in ("delete", "members") for w in dc.writes)
    assert (await service.run(org.id)).ok and dc.find("pending")
    # many at once: one directory read
    async with db.sessionmaker()() as s:
        many = [User(org_id=org.id, username=f"bulk{i}", display_name=f"Bulk {i}", password_hash="x",
                     roles=[RoleAssignment(org_id=org.id, role="student")]) for i in range(5)]
        s.add_all(many)
        await s.flush()
        dns = await service_mod.ensure_users(s, many)
        assert set(dns) == {u.id for u in many} and all(dc.has(v) for v in dns.values())
        await s.rollback()


async def test_ensure_user_refuses_a_local_only_user_and_reports_why_it_failed(app, org, dc):  # noqa: F811
    async with db.sessionmaker()() as s:
        local = User(org_id=org.id, username="breakglass", password_hash="x", local_only=True,
                     roles=[RoleAssignment(org_id=org.id, role="admin")])
        s.add(local)
        await s.flush()
        with pytest.raises(DirectoryError) as e:
            await service.ensure_user(s, local)
        assert e.value.code == "directory.local_only"
        await s.rollback()
    from smp.modules.directory import ldapconn

    ldapconn.set_connection_factory(_refusing(dc, add=lambda dn, a: a.get("sAMAccountName") == "nope", code=19))
    async with db.sessionmaker()() as s:
        nope = User(org_id=org.id, username="nope", password_hash="x", roles=[RoleAssignment(org_id=org.id, role="student")])
        s.add(nope)
        await s.flush()
        with pytest.raises(DirectoryError) as e:
            await service.ensure_user(s, nope)
        assert e.value.code == "directory.sync_failed" and "nope" in e.value.message
        await s.rollback()


# --------------------------------------------------------------------------- the API


async def test_status_before_and_after(app, org, admin, dc):  # noqa: F811
    await school(org)
    r = await admin.get(STATUS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["state"] == "idle" and body["domain"] == "ad.test" and body["sync_enabled"] is True
    assert body["reconcile_interval_minutes"] == 15 and body["deleted_retention_days"] == 30 and body["last_run"] is None
    r = await admin.post(SYNC)
    assert r.status_code == 200, r.text
    run = r.json()
    assert run["ok"] and run["writes"]["add"] > 10 and run["errors"] == [] and run["counts"]["users"] == 4
    dc.add_foreign_user("student1")
    stray = f"OU=Stray,{SMP_OU}"
    dc.add_entry(stray, {"objectClass": ["top", "organizationalUnit"], "ou": "Stray", "objectGUID": [uuid.uuid4().bytes_le]})
    assert (await admin.post(SYNC)).json()["writes"] == {}
    body = (await admin.get(STATUS)).json()
    assert body["state"] == "ok" and body["last_run"]["reason"] == "manual" and body["last_success_at"] and body["next_run_at"]
    assert body["mapped"]["users"] == 4 and body["mapped"]["pending_purge"] == 0 and body["mapped"]["groups"] == 11
    assert [u["sam"] for u in body["not_managed_users"]] == ["student1"]
    assert body["unmanaged"] == [{"dn": stray, "kind": "ou"}] and body["kept_ous"] == []


async def test_status_delivers_the_env_groups_only_in_external_mode(app, org, admin, dc, monkeypatch):  # noqa: F811
    monkeypatch.setattr(get_settings(), "ext_dc_student_group", "Students")
    monkeypatch.setattr(get_settings(), "ext_dc_staff_group", "Staff")
    assert (await admin.get(STATUS)).json()["env_groups"] == {"student": "", "staff": ""}  # samba: not in play
    monkeypatch.setattr(get_settings(), "dc_mode", "external")
    assert (await admin.get(STATUS)).json()["env_groups"] == {"student": "Students", "staff": "Staff"}


async def test_status_when_not_configured_not_ready_disabled_and_failing(app, org, admin, dc, tmp_path, monkeypatch):  # noqa: F811
    s = (await admin.get(STATUS)).json()
    assert s["state"] == "idle"
    settings = {"sync_enabled": False}
    assert (await admin.put(SETTINGS, json=settings)).status_code == 200
    await settle(app)
    s = (await admin.get(STATUS)).json()
    assert s["state"] == "disabled" and s["sync_enabled"] is False and s["next_run_at"] is None
    r = await admin.post(SYNC)
    assert r.status_code == 409 and _code(r) == "directory.sync_disabled"
    assert (await admin.put(SETTINGS, json={"sync_enabled": True})).status_code == 200
    await settle(app)
    # the DC has not published its files
    monkeypatch.setenv("SMP_AD_SHARE_DIR", str(tmp_path / "empty"))
    s = (await admin.get(STATUS)).json()
    assert s["state"] == "dc_not_ready" and s["detail"] and s["domain"] is None
    r = await admin.post(SYNC)
    assert r.status_code == 503 and _code(r) == "directory.dc_not_ready"
    # no domain at all
    monkeypatch.setattr(get_settings(), "ad_domain", "")
    s = (await admin.get(STATUS)).json()
    assert s["state"] == "not_configured" and "SMP_AD_DOMAIN" in s["detail"]
    r = await admin.post(SYNC)
    assert r.status_code == 409 and _code(r) == "directory.not_configured"


def _code(r) -> str:
    body = r.json()
    return body.get("code") or body.get("error", {}).get("code") or body.get("detail", {}).get("code", "")


async def test_status_error_state_and_unreachable_dc(app, org, admin, dc):  # noqa: F811
    from smp.modules.directory import ldapconn

    await mk_user(org, "bad", "student")
    ldapconn.set_connection_factory(_refusing(dc, add=lambda dn, a: a.get("sAMAccountName") == "bad", code=19))
    r = await admin.post(SYNC)
    assert r.status_code == 200 and r.json()["ok"] is False and len(r.json()["errors"]) == 1
    assert (await admin.get(STATUS)).json()["state"] == "error"

    from tests.test_directory_support import SYNC_DN, SYNC_PASSWORD, UnreachableMock

    def down(info, user, password):
        return UnreachableMock(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)

    ldapconn.set_connection_factory(down)
    r = await admin.post(SYNC)
    assert r.status_code == 503 and _code(r) == "directory.unavailable"
    last = (await admin.get(STATUS)).json()["last_run"]
    assert last["ok"] is False and last["error_code"] == "directory.unavailable" and last["error"]


async def test_who_may_use_the_api(app, org, admin, dc):  # noqa: F811
    bid, _ = await make_building("Main")
    # admin and unit manager: in
    assert (await admin.get(STATUS)).status_code == 200
    async with login_scoped(app, "unit1", [{"role": "unit_manager"}]) as um:
        assert (await um.get(STATUS)).status_code == 200
        r = await um.post(SYNC)
        assert r.status_code == 200 and r.json()["ok"]
        assert (await um.get(SETTINGS)).status_code == 403  # module settings are the admin's
        assert (await um.put(SETTINGS, json={"sync_enabled": False})).status_code == 403
    # a building manager and a teacher: out
    async with login_scoped(app, "mgr1", [{"role": "manager", "building_id": bid}]) as mgr:
        assert (await mgr.get(STATUS)).status_code == 403
        assert (await mgr.post(SYNC)).status_code == 403
    async with login_scoped(app, "teach1", [{"role": "teacher"}]) as teacher:
        assert (await teacher.get(STATUS)).status_code == 403
        assert (await teacher.post(SYNC)).status_code == 403
    async with login_scoped(app, "stud1", [{"role": "student"}]) as student:
        assert (await student.get(STATUS)).status_code == 403
        assert (await student.post(SYNC)).status_code == 403
    async with make_client(app) as anon:
        assert (await anon.get(STATUS)).status_code == 401
        assert (await anon.post(SYNC)).status_code == 401


async def test_settings_are_validated(app, org, admin):
    assert (await admin.put(SETTINGS, json={"reconcile_interval_minutes": 1})).status_code == 422
    assert (await admin.put(SETTINGS, json={"deleted_retention_days": 0})).status_code == 422
    r = await admin.put(SETTINGS, json={"reconcile_interval_minutes": 60, "deleted_retention_days": 7, "sync_enabled": True})
    assert r.status_code == 200 and r.json()["deleted_retention_days"] == 7
    assert (await admin.get(STATUS)).json()["deleted_retention_days"] == 7


# --------------------------------------------------------------------------- the CLI (a subprocess: it manages its own engine)

CLI_DRIVER = """
import os, sys, tempfile
from pathlib import Path
from smp.modules.directory import ldapconn
from tests.test_directory_support import FakeDC
from tests.test_directory import _refusing
mode = os.environ["DRIVER_MODE"]
dc = FakeDC(Path(tempfile.mkdtemp()) / "share")
os.environ["SMP_AD_SHARE_DIR"] = str(dc.share)
ldapconn.set_connection_factory(_refusing(dc, add=lambda dn, a: a.get("sAMAccountName") == "bad", code=19) if mode == "errors" else dc.factory)
from smp.cli import main
main(["directory-sync", *sys.argv[1:]])
"""


def cli(*args: str, driver: str | None = None, **env: str) -> subprocess.CompletedProcess:
    cmd = [sys.executable, "-c", CLI_DRIVER, *args] if driver else [sys.executable, "-m", "smp", "directory-sync", *args]
    return subprocess.run(cmd, env={**os.environ, "SMP_AD_DOMAIN": "ad.test", **({"DRIVER_MODE": driver} if driver else {}), **env},
                          capture_output=True, text=True, timeout=120, cwd=Path(__file__).parent.parent)


async def test_cli_exit_codes(app, org, tmp_path):
    # no domain on this install: a failure (install.sh and cron should see it)
    r = cli(SMP_AD_DOMAIN="")
    assert r.returncode == 1 and "no domain is configured" in r.stderr
    # the DC has not published its files yet
    r = cli(SMP_AD_SHARE_DIR=str(tmp_path / "empty"))
    assert r.returncode == 1 and "not ready" in r.stderr
    # school not set up: nothing to do, not an error
    r = cli("--org-slug", "no-such-school", SMP_AD_SHARE_DIR=str(tmp_path / "empty"))
    assert r.returncode == 0 and "not set up" in r.stdout
    # a run that works (against the fake DC, in the subprocess)
    await mk_user(org, "anna", "student")
    r = cli("--org", "default", driver="ok")
    assert r.returncode == 0, r.stderr
    assert "2 user(s)" in r.stdout and "add" in r.stdout
    assert any(k.startswith("user:") for k in await rows(org))
    # one object that cannot be synced: exit 1, but the others are done
    await mk_user(org, "bad", "student")
    await mk_user(org, "other", "student")
    r = cli(driver="errors")
    assert r.returncode == 1 and "1 object(s) could not be synced" in r.stderr and "error:" in r.stderr and "bad" in r.stderr


# --------------------------------------------------------------------------- the migration


async def test_the_migration_matches_the_models(app, org):
    """The schema the tests run on was made by `alembic upgrade head`: nothing about the directory may differ from the models."""
    async with db.sessionmaker()() as s:
        conn = await s.connection()
        diffs = await conn.run_sync(lambda c: compare_metadata(
            MigrationContext.configure(c, opts={"compare_type": True, "compare_server_default": True}), Base.metadata))
    mine = [d for d in _flatten(diffs) if "directory_objects" in str(d) or "local_only" in str(d)]
    assert mine == [], mine
    async with db.sessionmaker()() as s:
        conn = await s.connection()
        cols = await conn.run_sync(lambda c: {x["name"]: x for x in inspect(c).get_columns("directory_objects")})
        users = await conn.run_sync(lambda c: {x["name"]: x for x in inspect(c).get_columns("users")})
        uniques = await conn.run_sync(lambda c: {tuple(u["column_names"]) for u in inspect(c).get_unique_constraints("directory_objects")})
    assert {"org_id", "kind", "smp_key", "object_guid", "object_sid", "sam_account_name", "dn", "state", "deleted_at", "data"} <= set(cols)
    assert users["local_only"]["nullable"] is False and "false" in str(users["local_only"]["default"])
    assert {("org_id", "kind", "smp_key"), ("org_id", "object_guid")} <= uniques


def _flatten(diffs):
    for d in diffs:
        if isinstance(d, list):
            yield from _flatten(d)
        else:
            yield d


async def test_the_bootstrap_admin_is_local_only_and_a_default_user_is_not(app, org):
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(User.local_only).where(User.username == "admin"))).scalar_one() is False  # made by the fixture
        u = await mk_user(org, "plain", "student")
        assert (await s.execute(select(User.local_only).where(User.id == u.id))).scalar_one() is False


# --------------------------------------------------------------------------- nothing outside OU=SMP, end to end


async def test_nothing_outside_the_managed_ou_is_touched_by_a_full_life_cycle(app, org, dc):  # noqa: F811
    from tests.test_directory import outside

    foreign = dc.add_foreign_user("student1")
    before = outside(dc)
    d = await school(org)
    await service.run(org.id)
    async with db.sessionmaker()() as s:  # edits of every kind
        await s.delete(await s.get(User, d["anna"].id))
        await s.delete(await s.get(Group, d["cls"].id))
        u = await s.get(User, d["teacher"].id)
        assert u is not None
        u.display_name = "Renamed Teacher"
        await s.commit()
    await service.run(org.id)
    assert outside(dc) == before and dc.has(foreign)
    from smp.modules.directory.ldapdir import is_below

    assert all(is_below(dn, SMP_OU) for _, dn in dc.writes) and BASE in SMP_OU


# --------------------------------------------------------------------------- computer accounts (Phase 9)
#
# What the directory module relies on from the domainjoin module (not built when these tests were written, so a stand-in is
# used): the table `domain_joins` with the columns device_id, state, computer_dn, machine_name (a device has a managed
# computer account once computer_dn is set or state is joined / joined_pending_reboot / ready). The tests replace
# snapshot.joined_devices, the one function that reads it, and say that the module is enabled.


@pytest.fixture
def joins(monkeypatch):
    """The domainjoin module is enabled, and these devices (id -> machine name) have a computer account."""
    found: dict[uuid.UUID, str | None] = {}

    async def fake(db_session, org_id):
        return dict(found)

    monkeypatch.setattr(snapshot, "joined_devices", fake)
    monkeypatch.setattr(service_mod, "_domainjoin_enabled", lambda registry: True)
    return found


async def mk_device(org, hostname, room_id=None) -> Device:
    async with db.sessionmaker()() as s:
        d = Device(org_id=org.id, hostname=hostname, room_id=uuid.UUID(str(room_id)) if room_id else None)
        s.add(d)
        await s.commit()
        return d


async def test_computer_ou_dn_makes_the_ou_path_for_a_room_a_building_less_room_and_no_room(app, org, dc):  # noqa: F811
    bid, (lab,) = await make_building("Main", ["Lab 1"])
    async with db.sessionmaker()() as s:
        gym = Room(org_id=org.id, name="Gym")
        s.add(gym)
        await s.commit()
    await mk_user(org, "anna", "student")  # a user a full run would make: a quick pass must not
    in_lab, in_gym, loose = await mk_device(org, "PC-01", lab), await mk_device(org, "PC-02", gym.id), await mk_device(org, "PC-03")
    async with db.sessionmaker()() as s:
        dn = await lookup.computer_ou_dn(s, in_lab)
        assert dn == f"OU=Lab 1,OU=Main,{COMPUTERS}" and dc.has(dn)
        assert dc.has(f"OU=Main,{COMPUTERS}") and dc.has(f"OU=Unassigned,{COMPUTERS}")  # the fixed OUs are there too
        assert not dc.has(f"OU=Gym,OU=No building,{COMPUTERS}")  # only the path asked for
        assert await lookup.computer_ou_dn(s, in_gym) == f"OU=Gym,OU=No building,{COMPUTERS}" and dc.has(f"OU=Gym,OU=No building,{COMPUTERS}")
        assert await lookup.computer_ou_dn(s, loose) == f"OU=Unassigned,{COMPUTERS}"
    with pytest.raises(KeyError):
        dc.find("anna")  # one quick pass: no users, no groups
    assert not any(w[0] == "members" for w in dc.writes)
    rows_ = await rows(org, "ou")
    assert f"ou:r:{lab}" in rows_ and rows_[f"ou:r:{lab}"].dn == dn and f"ou:b:{bid}" in rows_  # mapped: the full sync sees them as its own
    dc.clear_writes()
    async with db.sessionmaker()() as s:
        assert await lookup.computer_ou_dn(s, in_lab) == dn  # asking again changes nothing
    assert dc.writes == []
    assert (await service.run(org.id)).ok  # the full sync adopts the same OUs: no second set
    assert dc.names_under(COMPUTERS) == ["OU=Main", "OU=No building", "OU=Unassigned"]
    assert dc.names_under(f"OU=Main,{COMPUTERS}") == ["OU=Lab 1"]
    # a rename is followed: ask again for the DN
    async with db.sessionmaker()() as s:
        b = await s.get(Building, uuid.UUID(bid))
        assert b is not None
        b.name = "Main Campus"
        await s.commit()
    async with db.sessionmaker()() as s:
        assert await lookup.computer_ou_dn(s, in_lab) == f"OU=Lab 1,OU=Main Campus,{COMPUTERS}"


async def test_computer_ou_dn_escapes_and_shortens_names_the_dc_would_refuse(app, org, dc):  # noqa: F811
    import re

    from smp.modules.directory.ldapdir import split_dn

    nasty, long_name = "Lab+1; #2, \"x\" <y>", "L" * 90
    _, (r1, r2) = await make_building("Main #1", [nasty, long_name])
    d1, d2 = await mk_device(org, "PC-01", r1), await mk_device(org, "PC-02", r2)
    async with db.sessionmaker()() as s:
        dn1, dn2 = await lookup.computer_ou_dn(s, d1), await lookup.computer_ou_dn(s, d2)
    names = [re.sub(r"\\(.)", r"\1", rdn.partition("=")[2]) for rdn in split_dn(dn1)[:2]]
    assert names == [nasty, "Main #1"] and dc.has(dn1)  # round-trips
    assert "\\+" in dn1 and "\\;" in dn1  # what the DC refuses unescaped
    rdn = split_dn(dn2)[0]
    assert dc.has(dn2) and len(rdn.removeprefix("OU=")) <= 64  # AD's limit for an OU name


async def test_computer_ou_dn_sees_the_callers_uncommitted_room_and_works_before_any_full_run(app, org, dc):  # noqa: F811
    async with db.sessionmaker()() as s:
        b = Building(org_id=org.id, name="New")
        s.add(b)
        await s.flush()
        r = Room(org_id=org.id, name="R1", building_id=b.id)
        s.add(r)
        await s.flush()
        d = Device(org_id=org.id, hostname="PC-01", room_id=r.id)
        s.add(d)
        await s.flush()  # nothing committed
        assert await lookup.computer_ou_dn(s, d) == f"OU=R1,OU=New,{COMPUTERS}"
        await s.rollback()
    assert dc.has(f"OU=R1,OU=New,{COMPUTERS}")  # the directory is not rolled back: the next full run removes the OU if it is not wanted


async def test_computer_ou_dn_raises_the_modules_errors(app, org, dc, tmp_path, monkeypatch):  # noqa: F811

    from smp.modules.directory import ldapconn
    from tests.test_directory_support import SYNC_DN, SYNC_PASSWORD, UnreachableMock

    dev = await mk_device(org, "PC-01")
    async with db.sessionmaker()() as s:
        s.add(ModuleSetting(org_id=org.id, module="directory", data={"sync_enabled": False}))
        await s.commit()
    async with db.sessionmaker()() as s:
        with pytest.raises(DirectoryError) as e:
            await lookup.computer_ou_dn(s, dev)
        assert e.value.code == "directory.sync_disabled"
    async with db.sessionmaker()() as s:
        await s.execute(update(ModuleSetting).where(ModuleSetting.org_id == org.id).values(data={}))
        await s.commit()

    def down(info, user, password):
        return UnreachableMock(dc.server, user=SYNC_DN, password=SYNC_PASSWORD)

    ldapconn.set_connection_factory(down)
    async with db.sessionmaker()() as s:
        with pytest.raises(DirectoryError) as e:
            await lookup.computer_ou_dn(s, dev)
        assert e.value.code == "directory.unavailable"
    ldapconn.set_connection_factory(dc.factory)
    monkeypatch.setenv("SMP_AD_SHARE_DIR", str(tmp_path / "empty"))
    async with db.sessionmaker()() as s:
        with pytest.raises(DirectoryError) as e:
            await lookup.computer_ou_dn(s, dev)
        assert e.value.code == "directory.dc_not_ready"
    monkeypatch.setattr(get_settings(), "ad_domain", "")
    async with db.sessionmaker()() as s:
        with pytest.raises(DirectoryError) as e:
            await lookup.computer_ou_dn(s, dev)
        assert e.value.code == "directory.not_configured"


async def test_computer_accounts_follow_their_device_from_the_join_to_the_purge(app, org, dc, admin, joins):  # noqa: F811
    from tests.test_directory import outside

    foreign = dc.add_foreign_user("student1")
    before = outside(dc)
    bid, (lab, lab2) = await make_building("Main", ["Lab 1", "Lab 2"])
    dev = await mk_device(org, "PC-01", lab)
    other = await mk_device(org, "PC-02", lab)
    # the join (domainjoin module): asks for the OU, `net offlinejoin provision` makes the account there
    async with db.sessionmaker()() as s:
        ou = await lookup.computer_ou_dn(s, dev)
    assert ou == f"OU=Lab 1,OU=Main,{COMPUTERS}"
    account = add_account(dc, "PC-01", ou)
    add_account(dc, "PC-02", ou)
    joins[dev.id], joins[other.id] = "PC-01", "PC-02"
    info = await service.run(org.id)
    assert info.ok and info.counts["computers"] == 2 and "move" not in info.writes
    row = (await rows(org, "computer"))[f"computer:{dev.id}"]
    assert row.dn == account and row.sam_account_name == "PC-01$" and row.object_sid and row.state == "active"
    assert (await service.run(org.id)).writes == {}
    body = (await admin.get(STATUS)).json()
    assert body["mapped"]["computers"] == 2 and body["mapped"]["computers_pending_purge"] == 0
    assert body["unmanaged"] == []
    guid = row.object_guid

    # a room change (core.device.updated) moves the account: one modifyDN, the same object
    dc.clear_writes()
    r = await admin.patch(f"/api/v1/devices/{dev.id}", json={"room_id": lab2})
    assert r.status_code == 200, r.text
    await settle(app)
    moved = f"CN=PC-01,OU=Lab 2,OU=Main,{COMPUTERS}"
    assert dc.has(moved) and not dc.has(account) and dc.has(f"CN=PC-02,{ou}")
    assert [w[0] for w in dc.writes if w[0] != "members"] == ["move"]  # one modifyDN: the account
    row = (await rows(org, "computer"))[f"computer:{dev.id}"]
    assert row.object_guid == guid and row.dn == moved and last_run(org.id).reason == "event"
    # a PC that leaves its room
    r = await admin.patch(f"/api/v1/devices/{dev.id}", json={"room_id": None})
    assert r.status_code == 200, r.text
    await settle(app)
    assert dc.has(f"CN=PC-01,OU=Unassigned,{COMPUTERS}")

    # the device is deleted: disabled, kept, then purged after the retention
    r = await admin.delete(f"/api/v1/devices/{dev.id}")
    assert r.status_code == 204, r.text
    joins.pop(dev.id)  # the join row went with the device
    await settle(app)
    gone = f"CN=PC-01,OU=Unassigned,{COMPUTERS}"
    assert dc.has(gone) and attrs_of(dc, gone)["userAccountControl"] == ["4098"]
    assert attrs_of(dc, gone)["description"][0].startswith("device removed from SMP on ")
    row = (await rows(org, "computer"))[f"computer:{dev.id}"]
    assert row.state == "deleted" and row.deleted_at is not None and row.object_guid == guid
    log = await audit(org, "directory.computer.disable")
    assert len(log) == 1 and log[0].target_id == str(dev.id) and log[0].actor_type == "system"
    assert log[0].building_ids is None  # it had no room when it was removed
    body = (await admin.get(STATUS)).json()
    assert body["mapped"]["computers"] == 1 and body["mapped"]["computers_pending_purge"] == 1
    assert (await service.run(org.id)).writes == {} and dc.has(gone)
    async with db.sessionmaker()() as s:
        await s.execute(update(DirectoryObject).where(DirectoryObject.id == row.id).values(deleted_at=utcnow() - timedelta(days=31)))
        await s.commit()
    assert (await service.run(org.id)).writes == {"delete": 1}
    assert not dc.has(gone) and f"computer:{dev.id}" not in await rows(org, "computer")
    assert len(await audit(org, "directory.computer.purge")) == 1
    assert dc.has(f"CN=PC-02,{ou}")  # the other PC is where it was
    assert outside(dc) == before and dc.has(foreign)
    from smp.modules.directory.ldapdir import is_below

    assert all(is_below(dn, SMP_OU) for op, dn in dc.writes)


async def test_the_status_counts_computers_and_a_policy_switched_off_removes_nothing(app, org, dc, admin, joins):  # noqa: F811
    _, (lab,) = await make_building("Main", ["Lab 1"])
    dev = await mk_device(org, "PC-01", lab)
    await service.run(org.id)  # the layout
    account = add_account(dc, "PC-01", f"OU=Unassigned,{COMPUTERS}")
    joins[dev.id] = "PC-01"
    info = await service.run(org.id)
    assert info.counts["computers"] == 1 and info.writes == {"move": 1}  # into the room it belongs in
    moved = f"CN=PC-01,OU=Lab 1,OU=Main,{COMPUTERS}"
    assert dc.has(moved) and not dc.has(account)
    joins.clear()  # the domainjoin row is gone (policy off, join reset): the device still exists, so the account stays as it is
    assert (await service.run(org.id)).writes == {} and attrs_of(dc, moved)["userAccountControl"] == ["4096"]
    assert (await admin.get(STATUS)).json()["mapped"]["computers"] == 1


async def test_without_the_domainjoin_module_there_are_no_computers_but_mapped_ones_stay(app, org, dc, monkeypatch):  # noqa: F811
    from smp.core.module import ModuleRegistry
    from smp.modules import all_modules

    asked: list[bool] = []

    async def spy(db_session, org_id):
        asked.append(True)
        return {dev.id: "PC-01"}

    bare = ModuleRegistry([m for m in all_modules() if m.name != "domainjoin"])
    assert service_mod._domainjoin_enabled(bare) is False and service_mod._domainjoin_enabled(None) is True
    _, (lab,) = await make_building("Main", ["Lab 1"])
    dev = await mk_device(org, "PC-01", lab)
    await service.run(org.id, registry=bare)  # the layout
    account = add_account(dc, "PC-01", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    monkeypatch.setattr(snapshot, "joined_devices", spy)
    try:
        info = await service.run(org.id, registry=bare)
        assert info.ok and info.writes == {} and not info.counts["computers"] and asked == []  # not even asked
        assert "computer" not in {k.split(":")[0] for k in await rows(org)}
        # enabled: the account is adopted
        monkeypatch.setattr(service_mod, "_domainjoin_enabled", lambda registry: True)
        assert (await service.run(org.id, registry=bare)).counts["computers"] == 1 and asked == [True]
        monkeypatch.setattr(service_mod, "_domainjoin_enabled", lambda registry: False)  # switched off again: nothing is removed
        info = await service.run(org.id, registry=bare)
        assert info.writes == {} and info.counts["computers"] == 1 and dc.has(account)
    finally:
        service.registry = app.state.registry


async def test_joined_devices_reads_the_domainjoin_table(app, org, monkeypatch):
    """The one place that reads the domainjoin module's table (domain_joins: device_id, state, computer_dn, machine_name)."""
    try:
        from smp.modules.domainjoin.models import DomainJoin
    except ImportError:
        pytest.skip("the domainjoin module is not installed")
    devs = [await mk_device(org, f"PC-{i}") for i in range(6)]
    plan = (("joined", None, "A"), ("joined_pending_reboot", None, ""), ("ready", None, "C"), ("requested", None, "D"),
            ("failed", "CN=E,OU=Y", "E"), ("provisioning", None, "F"))
    async with db.sessionmaker()() as s:
        s.add_all(DomainJoin(org_id=org.id, device_id=d.id, state=state, computer_dn=dn, machine_name=name)
                  for d, (state, dn, name) in zip(devs, plan, strict=True))
        await s.commit()
    async with db.sessionmaker()() as s:
        found = await snapshot.joined_devices(s, org.id)
    # joined / pending reboot / ready, or an account already made (computer_dn): yes; requested and provisioning: no account yet
    assert found == {devs[0].id: "A", devs[1].id: None, devs[2].id: "C", devs[4].id: "E"}
    async with db.sessionmaker()() as s:
        assert await snapshot.joined_devices(s, uuid.uuid4()) == {}  # another school's
    # without the module's table in the metadata (not installed): nothing, and no error
    monkeypatch.setattr(snapshot, "Base", type("B", (), {"metadata": type("M", (), {"tables": {}})}))
    async with db.sessionmaker()() as s:
        assert await snapshot.joined_devices(s, org.id) == {}


async def test_a_retired_device_whose_pc_did_not_leave_the_domain_has_its_account_disabled(app, org):
    """A forced retire (the PC never reported that it left) disables the account; a retire that waited for the leave does
    not (that PC has no password for it any more), and an active device never."""
    try:
        from smp.modules.domainjoin.models import DomainJoin
    except ImportError:
        pytest.skip("the domainjoin module is not installed")
    forced, left, active = [await mk_device(org, f"PC-{i}") for i in range(3)]
    async with db.sessionmaker()() as s:
        for d, state in ((forced, "joined"), (left, "left"), (active, "joined")):
            s.add(DomainJoin(org_id=org.id, device_id=d.id, state=state, computer_dn=f"CN={d.hostname},OU=X", machine_name=d.hostname))
            if d is not active and (row := await s.get(Device, d.id)) is not None:
                row.status = DeviceStatus.RETIRED
        await s.commit()
    async with db.sessionmaker()() as s:
        snap = await snapshot.load_snapshot(s, org.id, computers=True)
    assert {c.device_id: c.disable for c in snap.computers} == {forced.id: True, left.id: False, active.id: False}


async def test_computer_sids_reads_the_domainjoin_table(app, org):
    """Which device's join holds which computer account (domain_joins.computer_sid): the account of a PC that took over a
    retired PC's is that PC's, whatever the names say."""
    try:
        from smp.modules.domainjoin.models import DomainJoin
    except ImportError:
        pytest.skip("the domainjoin module is not installed")
    old, new, none = [await mk_device(org, f"PC-{i}") for i in range(3)]
    async with db.sessionmaker()() as s:
        s.add_all([DomainJoin(org_id=org.id, device_id=old.id, state="joined", computer_sid=None),
                   DomainJoin(org_id=org.id, device_id=new.id, state="requested", computer_sid=" s-1-5-21-1-2-3-1105 "),
                   DomainJoin(org_id=org.id, device_id=none.id, state="joined")])
        await s.commit()
    async with db.sessionmaker()() as s:
        assert await snapshot.computer_sids(s, org.id) == {"S-1-5-21-1-2-3-1105": new.id}
        assert await snapshot.computer_sids(s, uuid.uuid4()) == {}
        snap = await snapshot.load_snapshot(s, org.id, computers=True)
        assert snap.computer_sids == {"S-1-5-21-1-2-3-1105": new.id}
        assert (await snapshot.load_snapshot(s, org.id, computers=True, joins=False)).computer_sids == {}


async def test_a_unit_sharing_the_domain_never_takes_over_the_other_units_accounts(app, org, dc):  # noqa: F811
    """Two units made before `smp unit add` refused it share the install's domain: the second one's sync leaves the first
    one's accounts alone (an error for its own user of that name), and nothing that is mapped already changes."""
    from smp.core.models import Organization

    anna = await mk_user(org, "kiss.anna", "teacher", display="Kiss Anna")
    await service.run(org.id)
    dn, before = dc.find("kiss.anna")
    async with db.sessionmaker()() as s:
        b = Organization(slug="b", name="B", hostname="b.smp.tools")  # no domain of its own: the install's, like unit A
        s.add(b)
        await s.commit()
    b_anna = await mk_user(b, "kiss.anna", "admin", display="Kiss Anna (B)")
    info = await service.run(b.id)
    assert not info.ok and any("kiss.anna" in e and "unit 'default'" in e for e in info.errors)
    assert dc.find("kiss.anna") == (dn, before)
    assert f"user:{b_anna.id}" not in await rows(b) and (await rows(org))[f"user:{anna.id}"].dn == dn
    errors = await audit(b, "directory.user.error")
    assert len(errors) == 1 and "not taken over" in errors[0].details["message"]
    assert any("SMP-Teachers is a group of unit 'default'" in e for e in info.errors)  # its role groups neither
    assert (await service.run(org.id)).ok  # unit A is unaffected


async def test_device_events_matter_only_with_the_domainjoin_module(app, org, dc, monkeypatch):  # noqa: F811
    from smp.core.module import ModuleRegistry
    from smp.modules import all_modules

    await school(org)
    await service.run(org.id, registry=ModuleRegistry([m for m in all_modules() if m.name != "domainjoin"]))
    try:
        stamp = service.state(org.id).last_run
        for subject, payload in (("core.device.updated", {"id": "x"}), ("domainjoin.state.changed", {}),
                                 ("core.policy.changed", {"device_id": "x", "old_room_id": None, "room_id": "y"})):
            await app.state.bus.publish(Event(subject=subject, org_id=org.id, payload=payload))
            await settle(app)
            assert service.state(org.id).last_run is stamp, subject  # no domain join on this install: nothing to do
        monkeypatch.setattr(service_mod, "_domainjoin_enabled", lambda registry: True)
        for subject, payload in (("core.device.updated", {"id": "x"}), ("domainjoin.state.changed", {}),
                                 ("core.policy.changed", {"device_id": "x", "old_room_id": None, "room_id": "y"})):
            stamp = service.state(org.id).last_run
            await app.state.bus.publish(Event(subject=subject, org_id=org.id, payload=payload))
            await settle(app)
            run = service.state(org.id).last_run
            assert run is not stamp and run is not None and run.reason == "event", subject
        stamp = service.state(org.id).last_run  # a policy change that is not a device moving does not
        for payload in ({}, {"device_id": "x"}, {"device_id": "x", "old_room_id": "y", "room_id": "y"}):
            await app.state.bus.publish(Event(subject="core.policy.changed", org_id=org.id, payload=payload))
            await settle(app)
        assert service.state(org.id).last_run is stamp
    finally:
        service.registry = app.state.registry


# --------------------------------------------------------------------------- the module's declarations


def test_permission_and_staff_definition_come_from_the_role_table(app):
    reg = app.state.registry
    assert "directory.manage" in reg.role_permissions("unit_manager")
    assert "directory.manage" not in reg.role_permissions("manager") and "directory.manage" not in reg.role_permissions("teacher")
    mod = reg.get("directory")
    assert [p.code for p in mod.permissions] == ["directory.manage", "directory.staff_session"] and not mod.permissions[0].org_wide
    assert [e.subject for e in mod.events] == ["directory.synced"]
    from smp.modules.directory.snapshot import Snapshot

    staff = service_mod._staff_roles(reg, Snapshot())
    assert staff == {"admin", "unit_manager", "manager", "teacher"}  # "staff" is the directory.staff_session permission


# --------------------------------------------------------------------------- events from the unit's switches, SIDs for the agents


async def test_switching_the_domain_feature_on_syncs_at_once(app, org, dc):  # noqa: F811
    await school(org)
    await service.run(org.id)
    stamp = service.state(org.id).last_run
    for feature in ("dns", "monitoring"):  # features the directory has no interest in
        await app.state.bus.publish(Event(subject="core.modules.changed", org_id=org.id, payload={"org_id": str(org.id), "feature": feature}))
        await settle(app)
        assert service.state(org.id).last_run is stamp, feature
    switched_off = Event(subject="core.modules.changed", org_id=org.id, payload={"org_id": str(org.id), "feature": "domain"})
    async with db.sessionmaker()() as s:
        o = await s.get(service_mod.Organization, org.id)
        assert o is not None
        o.disabled_modules = ["domainjoin"]
        await s.commit()
    await app.state.bus.publish(switched_off)
    await settle(app)
    assert service.state(org.id).last_run is stamp  # off: nothing to do
    async with db.sessionmaker()() as s:
        o = await s.get(service_mod.Organization, org.id)
        assert o is not None
        o.disabled_modules = []
        await s.commit()
    await app.state.bus.publish(switched_off)
    await settle(app)
    run = service.state(org.id).last_run
    assert run is not stamp and run is not None and run.reason == "event"


async def test_agents_are_woken_only_when_the_sids_of_their_config_changed(app, org, dc):  # noqa: F811
    await school(org)
    woken: list[Event] = []

    async def collect(ev):
        woken.append(ev)

    app.state.bus.subscribe("agent.config.changed", collect)
    await service.run(org.id, bus=app.state.bus)  # makes the SMP-Staff group
    await settle(app)
    assert len(woken) == 1
    await service.run(org.id, bus=app.state.bus)  # nothing new
    await settle(app)
    assert len(woken) == 1
    await mk_user(org, "gast", "guest")
    await service.run(org.id, bus=app.state.bus)  # the guest's account and the SMP-Guests group
    await settle(app)
    assert len(woken) == 2 and woken[-1].org_id == org.id
    async with db.sessionmaker()() as s:
        assert len(await lookup.guest_sids(s, org.id)) == 1


async def test_the_group_sid_caches_are_dropped_by_a_sync(app, org, dc):  # noqa: F811
    await school(org)
    lookup._staff_group_sids[org.id] = "S-1-5-21-1-2-3-9999"  # a group that no longer exists
    await service.run(org.id)
    async with db.sessionmaker()() as s:
        sid = await lookup.staff_group_sid(s, org.id)
    assert sid is not None and sid != "S-1-5-21-1-2-3-9999"
