# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Running the directory sync: when, one at a time, and what is remembered about it.

A run (`run`) loads a snapshot of SMP, reads the directory over LDAPS in a thread, makes it match
(sync.py), stores the mapping and the audit entries, and publishes `directory.synced`. What triggers one:

  events    the core.user/group/room/building events and this module's settings; a burst collapses
            into one run after a short debounce
  timer     every `reconcile_interval_minutes` (events are in-process and are lost on a crash or a
            restart, and someone may have changed the directory by hand), a retry after a minute
            when a run could not run at all, and a retry that backs off (next_delay) when a run went through
            with errors of single objects
  start     a first run in the background shortly after the server starts
  people    POST /api/v1/directory/sync and `smp directory-sync`

Runs are serialised per school (an asyncio lock in a process, a Postgres advisory lock between the
server and the CLI). The school's domain and DC come from core/orgs.py `the_school`: the timer runs while a domain is set.
Nothing here raises into an event handler or the timer: a failure is logged, shown in the status, audited once (not once per retry), and tried again.

Passwords (through the directory) use `ensure_user` / `ensure_users`: make sure the account
exists now, and learn its DN. The domain join uses `computer_ou_dn`: make sure the OU a device's computer
account belongs in exists now, and learn its DN.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from weakref import WeakKeyDictionary

from sqlalchemy import delete, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db
from smp.core.config import get_settings
from smp.core.db import utcnow
from smp.core.events import Event
from smp.core.identity import LDAP_SOURCE
from smp.core.models import AuditLog, Device, ModuleSetting, Organization, Room, User
from smp.core.module import ModuleRegistry
from smp.core.orgs import School, the_school
from smp.core.otp import clear_otp
from smp.core.roles import ROLE_DEFS
from smp.modules.directory import STAFF_PERMISSION, DirectorySettings
from smp.modules.directory.desired import OU_UNASSIGNED, BuildContext, build
from smp.modules.directory.external import sync_external
from smp.modules.directory.ldapconn import DirectoryError, DirInfo, readiness, require_ready, service_connection
from smp.modules.directory.ldapdir import LdapDir, LdapOpError
from smp.modules.directory.lookup import directory_school, forget_group_sids, guest_group_sid, guest_sids, staff_group_sid
from smp.modules.directory.models import KIND_OU, KIND_USER, STATE_ACTIVE, DirectoryObject
from smp.modules.directory.snapshot import Snapshot, load_snapshot
from smp.modules.directory.sync import MapEntry, Outcome, Reconciler, current_names

log = logging.getLogger(__name__)

DEBOUNCE_S = 2.0  # events within this time of the first one share a run (tests: 0)
TICK_S = 30.0  # how often the timer looks whether a run is due
STARTUP_DELAY_S = 5.0  # the first run after the server started
RETRY_S = 60.0  # after a failed run
DOMAINJOIN_MODULE = "domainjoin"
MAX_AUDITED_ERRORS = 20  # new kinds of error audited per run
MAX_LISTED = 200  # entries of the "unmanaged" / "not managed by SMP" lists kept for the status


@dataclass
class RunInfo:
    """What the status shows about the last run."""

    at: datetime
    reason: str
    ok: bool
    duration_s: float
    writes: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None  # why the run could not run at all
    error_code: str | None = None
    counts: dict[str, int] = field(default_factory=dict)
    only_users: bool = False


@dataclass(frozen=True)
class ExternalApp:
    """What sync_external() gets of the app: the module registry and the event bus (None: no event)."""

    registry: ModuleRegistry
    bus: Any = None


def external_refused() -> DirectoryError:
    """What every write to the directory answers while an external domain controller is used (SMP only reads it)."""
    return DirectoryError("directory.external", "the domain controller is external: SMP only reads it and never writes to it", 409)


@dataclass
class OrgState:
    last_run: RunInfo | None = None
    external: dict[str, Any] | None = None  # what the last read-only sync (external.py) returned
    last_success_at: datetime | None = None
    next_due_at: datetime | None = None
    running: bool = False
    unmanaged: list[dict[str, str]] = field(default_factory=list)
    not_managed_users: list[dict[str, str]] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    reported: set[str] = field(default_factory=set)  # errors already audited; cleared by a clean run
    error_runs: int = 0  # full runs in a row that went through with errors of single objects (next_delay)


def _staff_roles(registry: ModuleRegistry, snap: Snapshot) -> frozenset[str]:
    """The roles that carry the staff permission: the one definition of "staff" (directory.staff_session)."""
    roles = set(ROLE_DEFS) | {a[0] for u in snap.users for a in u.assignments}
    out = set()
    for r in roles:
        perms = registry.role_permissions(r)
        if "*" in perms or STAFF_PERMISSION in perms:
            out.add(r)
    return frozenset(out)


def _domainjoin_enabled(registry: ModuleRegistry | None) -> bool:
    """Is the domainjoin module (the one that makes computer accounts) installed and enabled? `None`: not known yet (assume so)."""
    return registry is None or registry.get(DOMAINJOIN_MODULE) is not None


async def _domainjoin_on(registry: ModuleRegistry | None, s: AsyncSession, org_id: uuid.UUID) -> bool:
    """`_domainjoin_enabled`, and not switched off by this school (a school with Domain off looks like an install without the module)."""
    if registry is None:
        return True
    if not _domainjoin_enabled(registry):
        return False
    org = await s.get(Organization, org_id)
    return org is None or DOMAINJOIN_MODULE not in (org.disabled_modules or ())  # the registry part is `_domainjoin_enabled`


async def _agent_sids(org_id: uuid.UUID) -> tuple[Any, ...] | None:
    """The domain SIDs that go into the agents' config (the SMP-Staff and SMP-Guests groups, the guests' accounts), read
    fresh from the mapping table (the lookups' caches are dropped first). None when they can't be read."""
    forget_group_sids(org_id)
    try:
        async with db.sessionmaker()() as s:
            return (await staff_group_sid(s, org_id), await guest_group_sid(s, org_id), await guest_sids(s, org_id))
    except Exception:  # noqa: BLE001 - only decides whether to wake the agents
        log.warning("directory: couldn't read the SIDs of the agents' config", exc_info=True)
        return None


async def load_settings(s: AsyncSession, org_id: uuid.UUID) -> DirectorySettings:
    row = await s.get(ModuleSetting, (org_id, "directory"))
    return DirectorySettings.model_validate(row.data if row else {})


async def _school_or_none() -> School | None:
    try:
        return await directory_school()
    except DirectoryError:
        return None


# Who waits for directory_lock in this process waits here first, without a database connection: a class that changes its
# passwords during a sync would otherwise take every connection of the pool. (By event loop: the tests have several.)
_waiting: WeakKeyDictionary[asyncio.AbstractEventLoop, dict[uuid.UUID, asyncio.Lock]] = WeakKeyDictionary()


@asynccontextmanager
async def directory_lock(org_id: uuid.UUID) -> AsyncIterator[AsyncSession]:
    """One run per school across processes (the server and `smp directory-sync`); a password set waits for it too
    (passwords.py, _reset_account). Yields a session on the lock's own connection: what must be written after a change in
    the domain never waits for another one. Its commits keep the lock."""
    key = int.from_bytes(org_id.bytes[:8], "big", signed=True) ^ 0x4449524543  # "DIREC"
    gate = _waiting.setdefault(asyncio.get_running_loop(), {}).setdefault(org_id, asyncio.Lock())
    async with gate, db.engine().connect() as conn:
        await conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": key})
        await conn.commit()  # the lock is the connection's, not the transaction's: none stays open during the work
        try:
            async with AsyncSession(conn, expire_on_commit=False) as s:
                yield s
        finally:
            try:
                await conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": key})
                await conn.commit()
            except Exception:  # noqa: BLE001
                await conn.invalidate()  # a broken connection drops its locks


def _unsaved_key(org_id: uuid.UUID) -> int:
    return int.from_bytes(org_id.bytes[:8], "big", signed=True) ^ 0x554E5356  # "UNSV"


async def _hold_unsaved(session: AsyncSession, org_id: uuid.UUID) -> None:
    """The caller's transaction may have users nobody else sees yet, whose accounts are about to be made: until it ends,
    a full run must not take those accounts for deleted users' (_none_unsaved)."""
    await session.execute(text("SELECT pg_advisory_xact_lock_shared(:k)"), {"k": _unsaved_key(org_id)})


async def _none_unsaved(s: AsyncSession, org_id: uuid.UUID) -> bool:
    """No transaction of _hold_unsaved is open. Asked under directory_lock and before the users are read: a transaction
    that ended before this is seen by that read, and a later one can't have made an account yet."""
    key = {"k": _unsaved_key(org_id)}
    if not (await s.execute(text("SELECT pg_try_advisory_lock(:k)"), key)).scalar_one():
        return False
    await s.execute(text("SELECT pg_advisory_unlock(:k)"), key)
    return True


def _work(info: DirInfo, snap: Snapshot, mapping: dict[tuple[str, str], MapEntry], staff_roles: frozenset[str],
          retention_days: int, only_users: set[str] | None, now: datetime, only_ous: set[str] | None = None,
          school: School | None = None, keep_missing: bool = False) -> Outcome:
    """The blocking part, in a thread: read the directory of `school`'s DC (None: the install-wide one), compute the desired
    state, reconcile."""
    try:
        with service_connection(school, patient=only_users is None) as conn:  # a one-user run has a person waiting
            ld = LdapDir(conn, info)
            tree = ld.read_tree(with_members=only_users is None)
            foreign = ld.read_foreign()
            ctx = BuildContext(
                domain=info.domain, staff_roles=staff_roles, taken_sam=foreign.sam, taken_upn=foreign.upn,
                mapped_sam={m.key: m.sam for m in mapping.values() if m.kind == KIND_USER and m.state == STATE_ACTIVE and m.sam},
                current=current_names(tree, mapping),
            )
            desired = build(snap, ctx)
            return Reconciler(ld, desired, tree, foreign, mapping, now=now, retention_days=retention_days,
                              domain=info.domain, only_users=only_users, only_ous=only_ous, keep_missing=keep_missing).run()
    except LdapOpError as e:  # a refused search: the account cannot read OU=SMP, or the OU is missing
        raise DirectoryError("directory.unavailable", f"the directory refused to be read: {e}") from e


def next_delay(ok: bool, fatal: bool, error_runs: int, interval_minutes: int) -> timedelta:
    """When the timer runs the sync again: after the interval when it went well; after RETRY_S when it could not run at all
    (the DC unreachable, the sync account refused: soon back, probably); and when it went through but some objects failed
    (an account whose name is taken, one moved out of OU=SMP: such a thing tends to stay until someone fixes it) after
    RETRY_S, doubled for each such run in a row, at most the interval. Every run reads the whole directory: a lasting error
    of one object must not make that every minute. Changes in SMP still start a run of their own at once."""
    interval = timedelta(minutes=interval_minutes)
    if ok:
        return interval
    if fatal:
        return timedelta(seconds=RETRY_S)
    return min(interval, timedelta(seconds=RETRY_S * 2 ** min(max(error_runs, 1) - 1, 16)))


class DirectoryService:
    def __init__(self) -> None:
        self.registry: ModuleRegistry | None = None  # the app's; else one is built when needed
        self._fallback: ModuleRegistry | None = None
        self._locks: dict[uuid.UUID, asyncio.Lock] = {}
        self._queued: set[uuid.UUID] = set()
        self._tasks: set[asyncio.Task[None]] = set()
        self._loop_task: asyncio.Task[None] | None = None
        self._state: dict[uuid.UUID, OrgState] = {}

    def reset(self) -> None:
        """Forget everything remembered (tests: the database was emptied)."""
        self._queued.clear()
        self._state.clear()
        self._locks.clear()

    def state(self, org_id: uuid.UUID) -> OrgState:
        return self._state.setdefault(org_id, OrgState())

    def _registry(self, given: ModuleRegistry | None) -> ModuleRegistry:
        if given is not None:
            self.registry = given
            return given
        if self.registry is not None:
            return self.registry
        if self._fallback is None:
            from smp.modules import build_registry

            self._fallback = build_registry(get_settings().enabled_module_names())
        return self._fallback

    # ------------------------------------------------------------------ lifecycle

    async def start(self, bus: Any = None) -> None:
        """Start the timer. `bus`: the app's, for the `directory.synced` events of the runs it starts."""
        if self._loop_task is not None:
            self._loop_task.cancel()
        self._loop_task = asyncio.create_task(self._loop(bus), name="directory-sync")

    async def stop(self) -> None:
        task, self._loop_task = self._loop_task, None
        for t in [task, *self._tasks]:
            if t is not None:
                t.cancel()
        await asyncio.gather(*(t for t in [task, *self._tasks] if t is not None), return_exceptions=True)
        self._tasks.clear()

    async def _loop(self, bus: Any = None) -> None:
        await asyncio.sleep(STARTUP_DELAY_S)
        while True:
            try:
                await self.tick(bus)
            except Exception:
                log.exception("directory: the periodic sync failed")
            await asyncio.sleep(TICK_S)

    async def tick(self, bus: Any = None) -> None:
        """Run the sync if it is due (never run, the interval is over, or the retry time has come) and the school has an AD domain."""
        async with db.sessionmaker()() as s:
            school = await the_school(s)
        if school is not None and school.ad_domain.strip():
            await self._tick_school(school.org_id, school, bus)

    async def _tick_school(self, org_id: uuid.UUID, school: School, bus: Any = None) -> None:
        if readiness(school).info is None:
            return
        st = self.state(org_id)
        if st.running or (st.next_due_at is not None and utcnow() < st.next_due_at):
            return
        await self.run_quiet(org_id, "timer", bus)

    # ------------------------------------------------------------------ events

    async def on_event(self, event: Event, bus: Any = None) -> None:
        if not await self._ready():  # no domain, or the school's DC is not up: nothing to do (the timer will run when it is)
            return
        if event.subject.startswith(("core.device.", "domainjoin.")):
            async with db.sessionmaker()() as s:
                if not await _domainjoin_on(self.registry, s, event.org_id):
                    return  # no domain join here (absent or switched off for the school): devices have no computer accounts
        self.schedule(event.org_id, bus)

    async def on_policy_changed(self, event: Event, bus: Any = None) -> None:
        """A device moved to another room (core.policy.changed carries device_id, old_room_id, room_id): its account follows.
        A network-mode laptop moves without a core.device.updated, so this is the only event it sets off."""
        p = event.payload
        if p.get("device_id") and p.get("old_room_id") != p.get("room_id"):
            await self.on_event(Event(subject="core.device.moved", org_id=event.org_id, payload=p), bus)

    async def on_settings_changed(self, event: Event, bus: Any = None) -> None:
        if event.payload.get("module") == "directory" and await self._ready():
            self.schedule(event.org_id, bus)

    async def on_modules_changed(self, event: Event, bus: Any = None) -> None:
        """Domain (module domainjoin) switched on for a school: its devices get computer accounts now, not at the next timer run.
        Switched off, or any other feature: nothing (the sync leaves the accounts alone)."""
        mod = self.registry.get(DOMAINJOIN_MODULE) if self.registry is not None else None
        if mod is None or event.payload.get("feature") != mod.feature or not await self._ready():
            return
        async with db.sessionmaker()() as s:
            if await _domainjoin_on(self.registry, s, event.org_id):
                self.schedule(event.org_id, bus)

    @staticmethod
    async def _ready() -> bool:
        """Is the school's domain configured and its DC's files there?"""
        if get_settings().external_dc:
            return False  # nothing SMP changes is written to an external AD; its sync runs on the timer
        school = await _school_or_none()
        return school is not None and readiness(school).info is not None

    def schedule(self, org_id: uuid.UUID, bus: Any = None) -> None:
        """Run soon; changes meanwhile share this run. `bus`: where `directory.synced` is published."""
        if org_id in self._queued:
            return
        self._queued.add(org_id)
        task = asyncio.create_task(self._scheduled(org_id, bus), name="directory-sync-event")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _scheduled(self, org_id: uuid.UUID, bus: Any = None) -> None:
        if DEBOUNCE_S:
            await asyncio.sleep(DEBOUNCE_S)
        self._queued.discard(org_id)  # changes from now on need a run of their own
        await self.run_quiet(org_id, "event", bus)

    async def wait_idle(self) -> None:
        """Wait for the scheduled runs (tests)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
            # a task that has finished stays in the set until its discard callback runs on the next loop pass;
            # gather() over finished tasks returns without yielding, so yield here or this loop never ends
            await asyncio.sleep(0)

    async def run_quiet(self, org_id: uuid.UUID, reason: str, bus: Any = None) -> None:
        """run() for the timer and events: never raises, the failure is in the status."""
        try:
            await self.run(org_id, reason=reason, bus=bus)
        except DirectoryError as e:
            log.info("directory: sync skipped (%s): %s", e.code, e.message)
        except Exception:
            log.exception("directory: sync failed")

    # ------------------------------------------------------------------ the run

    async def run(
        self, org_id: uuid.UUID, *, reason: str = "manual", registry: ModuleRegistry | None = None,
        only_users: set[uuid.UUID] | None = None, session: AsyncSession | None = None, bus: Any = None,
        only_ous: set[str] | None = None,
    ) -> RunInfo:
        """Make the directory match SMP now. Raises DirectoryError when there is nothing to sync with (no domain, DC not up,
        sync switched off) or the run could not be done at all; a run that went through but had trouble with some objects
        returns a RunInfo with ok False and the errors.

        `only_users`: only the fixed OUs and these users (passwords.py needs the account of a user just made). `session`: the
        caller's, for reading the snapshot, so that its uncommitted changes (the user just created) are seen. `bus`: the
        event bus to publish `directory.synced` on (none: no event; the service keeps no bus of its own, as there may be
        several apps in one process, in tests). `only_ous`: with `only_users`, also these building/room OUs (by key) and their
        parents (the domain join needs the OU of a room now).

        External domain controller: a full run is the read-only sync (run_external), a partial one (a write) is refused."""
        if get_settings().external_dc:
            if only_users is not None:
                raise external_refused()
            return await self.run_external(org_id, reason=reason, registry=registry, bus=bus)
        school = await directory_school()
        info = require_ready(school)
        async with db.sessionmaker()() as s:
            if not (await load_settings(s, org_id)).sync_enabled:
                raise DirectoryError("directory.sync_disabled", "the directory sync is switched off in the settings", 409)
        registry = self._registry(registry)
        lock = self._locks.setdefault(org_id, asyncio.Lock())
        async with lock:
            st = self.state(org_id)
            st.running = True
            try:
                async with directory_lock(org_id):
                    return await self._run_locked(org_id, school, info, reason, registry, only_users, session, bus, only_ous)
            finally:
                st.running = False

    async def run_external(self, org_id: uuid.UUID, *, reason: str = "manual", registry: ModuleRegistry | None = None,
                           bus: Any = None) -> RunInfo:
        """The external DC's run: external.sync_external() reads the AD and updates SMP; nothing is written to the AD.
        Serialised and remembered like run(); the same errors (not configured, sync switched off, unreachable)."""
        school = await directory_school()
        require_ready(school)
        async with db.sessionmaker()() as s:
            settings = await load_settings(s, org_id)
        if not settings.sync_enabled:
            raise DirectoryError("directory.sync_disabled", "the directory sync is switched off in the settings", 409)
        app = ExternalApp(self._registry(registry), bus)
        async with self._locks.setdefault(org_id, asyncio.Lock()):
            st = self.state(org_id)
            st.running = True
            try:
                async with directory_lock(org_id):
                    return await self._run_external_locked(org_id, school, app, reason, settings, st)
            finally:
                st.running = False

    async def _run_external_locked(self, org_id: uuid.UUID, school: School, app: ExternalApp, reason: str,
                                   settings: DirectorySettings, st: OrgState) -> RunInfo:
        started, now = time.monotonic(), utcnow()
        result: dict[str, Any] = {}
        failure: DirectoryError | None = None
        try:
            result = await sync_external(app, school)
        except DirectoryError as e:
            failure = e
        except Exception as e:  # noqa: BLE001 - shown in the status, like any failed run
            log.exception("directory: the read-only sync failed")
            failure = DirectoryError("directory.internal", f"the read-only sync failed: {e}", 500)
        ok = failure is None
        run = RunInfo(at=now, reason=reason, ok=ok, duration_s=round(time.monotonic() - started, 2),
                      error=failure.message if failure else None, error_code=failure.code if failure else None,
                      counts={k: v for k, v in result.items() if isinstance(v, int) and not isinstance(v, bool)})
        st.last_run = run
        st.next_due_at = utcnow() + (timedelta(minutes=settings.reconcile_interval_minutes) if ok else timedelta(seconds=RETRY_S))
        if ok:
            st.external, st.last_success_at = result, utcnow()
        if failure is not None and failure.code in ("directory.unavailable", "directory.bind_failed", "directory.internal"):
            await self._audit_failure(org_id, st, failure.message)
        if app.bus is not None:
            await app.bus.publish(Event(subject="directory.synced", org_id=org_id, payload={
                "ok": ok, "reason": reason, "writes": {}, "errors": 0 if ok else 1,
            }))
        if failure is not None:
            raise failure
        return run

    async def _run_locked(self, org_id: uuid.UUID, school: School, info: DirInfo, reason: str, registry: ModuleRegistry,
                          only_users: set[uuid.UUID] | None, session: AsyncSession | None, bus: Any = None,
                          only_ous: set[str] | None = None) -> RunInfo:
        started = time.monotonic()
        now = utcnow()
        st = self.state(org_id)
        outcome: Outcome | None = None
        failure: DirectoryError | None = None
        settings = DirectorySettings()
        sids_changed = False
        try:
            async with db.sessionmaker()() as s:
                settings = await load_settings(s, org_id)
                keep_missing = not await _none_unsaved(s, org_id)
                rows = (await s.execute(select(DirectoryObject).where(DirectoryObject.org_id == org_id))).scalars().all()
                mapping = {(r.kind, r.smp_key): MapEntry(r.kind, r.smp_key, r.object_guid, r.object_sid, r.sam_account_name,
                                                        r.dn, r.state, r.deleted_at, dict(r.data or {})) for r in rows}
                snap = await load_snapshot(session or s, org_id, computers=only_users is None,
                                           joins=await _domainjoin_on(registry, s, org_id))
                # Before the directory is read (see _clear_activated for why that order matters).
                pending = await _pending_passwords(s, org_id) if only_users is None else {}
            only = {str(u) for u in only_users} if only_users is not None else None
            sids_before = await _agent_sids(org_id)
            outcome = await asyncio.to_thread(_work, info, snap, mapping, _staff_roles(registry, snap),
                                              settings.deleted_retention_days, only, now, only_ous, school, keep_missing)
            failure = outcome.fatal
            await self._persist(org_id, outcome, mapping, reason, only_users is not None, st)
            sids_after = await _agent_sids(org_id)
            sids_changed = sids_before is not None and sids_after is not None and sids_before != sids_after
            if pending and outcome.fatal is None:
                await _clear_activated(org_id, pending, outcome)
                await _retire_expired(org_id, school, pending, outcome, mapping)
        except DirectoryError as e:
            failure = e
        duration = time.monotonic() - started
        ok = failure is None and outcome is not None and not outcome.errors
        info_out = RunInfo(
            at=now, reason=reason, ok=ok, duration_s=round(duration, 2), only_users=only_users is not None,
            writes=dict(outcome.writes) if outcome else {}, errors=[e.message for e in outcome.errors] if outcome else [],
            warnings=outcome.warnings[:MAX_LISTED] if outcome else [], error=failure.message if failure else None,
            error_code=failure.code if failure else None, counts=outcome.counts if outcome else {},
        )
        st.last_run = info_out
        if only_users is None:  # a one-user run must not postpone the full reconcile, nor count as one
            st.error_runs = 0 if ok or failure is not None else st.error_runs + 1
            st.next_due_at = utcnow() + next_delay(ok, failure is not None, st.error_runs, settings.reconcile_interval_minutes)
        if outcome is not None and only_users is None:
            st.unmanaged = outcome.unmanaged[:MAX_LISTED]
            st.not_managed_users = outcome.not_managed_users[:MAX_LISTED]
            st.kept = outcome.kept
        if ok and only_users is None:
            st.last_success_at = utcnow()
        if failure is not None and failure.code in ("directory.unavailable", "directory.bind_failed", "directory.internal"):
            await self._audit_failure(org_id, st, failure.message)
        if bus is not None:
            await bus.publish(Event(subject="directory.synced", org_id=org_id, payload={
                "ok": ok, "reason": reason, "writes": info_out.writes, "errors": len(info_out.errors),
            }))
            if sids_changed:  # a guest account made while the DC was down: the agents get its SID now, not at their next poll
                await bus.publish(Event(subject="agent.config.changed", org_id=org_id, payload={"reason": "directory SIDs changed"}))
        if failure is not None:
            raise failure
        return info_out

    async def _persist(self, org_id: uuid.UUID, outcome: Outcome, mapping: dict[tuple[str, str], MapEntry], reason: str,
                       partial: bool, st: OrgState) -> None:
        """The mapping rows, and the audit entries: system rows, so the log shows what the sync did and failed to do."""
        async with db.sessionmaker()() as s:
            existing = {(r.kind, r.smp_key): r for r in
                        (await s.execute(select(DirectoryObject).where(DirectoryObject.org_id == org_id))).scalars()}
            for key, m in mapping.items():
                if m.drop and key in existing:
                    await s.execute(delete(DirectoryObject).where(DirectoryObject.id == existing[key].id))
            await s.flush()
            for key, m in mapping.items():
                if m.drop or not m.dirty:
                    continue
                row = existing.get(key)
                if row is None:
                    s.add(DirectoryObject(org_id=org_id, kind=m.kind, smp_key=m.key, object_guid=m.guid, object_sid=m.sid,
                                          sam_account_name=m.sam, dn=m.dn, state=m.state, deleted_at=m.deleted_at, data=m.data))
                else:
                    row.object_guid, row.object_sid, row.sam_account_name, row.dn = m.guid, m.sid, m.sam, m.dn
                    row.state, row.deleted_at, row.data = m.state, m.deleted_at, m.data
            if outcome.total_writes:
                s.add(AuditLog(
                    org_id=org_id, actor_type="system", actor_name="directory", action="directory.sync",
                    details={"reason": reason, "writes": dict(outcome.writes), "counts": outcome.counts,
                             "errors": len(outcome.errors)},
                ))
            for item in outcome.audits:
                s.add(AuditLog(
                    org_id=org_id, actor_type="system", actor_name="directory", action=item.action, target_type=item.target_type,
                    target_id=item.target_id, details=item.details, building_ids=_uuids(item.building_ids)))
            fresh = 0
            for err in outcome.errors:
                if err.message in st.reported or fresh >= MAX_AUDITED_ERRORS:
                    continue
                st.reported.add(err.message)
                fresh += 1
                s.add(AuditLog(
                    org_id=org_id, actor_type="system", actor_name="directory",
                    action="directory.user.error" if err.user_key else "directory.sync.error",
                    target_type="user" if err.user_key else None, target_id=err.user_key,
                    details={"message": err.message}, building_ids=_uuids(err.building_ids)))
            if not outcome.errors and outcome.fatal is None and not partial:
                st.reported.clear()
            await s.commit()

    async def _audit_failure(self, org_id: uuid.UUID, st: OrgState, message: str) -> None:
        """A run that could not run at all (the DC unreachable, the sync account refused): audited once per kind, not per retry."""
        if message in st.reported:
            return
        st.reported.add(message)
        try:
            async with db.sessionmaker()() as s:
                s.add(AuditLog(org_id=org_id, actor_type="system", actor_name="directory", action="directory.sync.error",
                               details={"message": message}))
                await s.commit()
        except Exception:
            log.exception("directory: could not audit a failure")

    # ------------------------------------------------------------------ passwords

    async def ensure_users(self, session: AsyncSession, users: Sequence[User], registry: ModuleRegistry | None = None) -> dict[uuid.UUID, str]:
        """Make sure each of these users has its account in the directory right now; returns user id -> DN.

        One directory read for all of them, so import hundreds of users with one call. `session` is the caller's: its uncommitted
        changes (the user just created) are seen; nothing of it is written or committed. Raises DirectoryError when the directory
        can't be used, or when a user can't have an account (`directory.local_only`, `directory.user_not_synced`,
        `directory.sync_failed` with the reason)."""
        if not users:
            return {}
        if get_settings().external_dc:
            raise external_refused()
        org_id = users[0].org_id
        ids = {u.id for u in users}
        for u in users:
            if u.local_only:
                raise DirectoryError("directory.local_only", f"{u.username}: this user is not part of the domain (local only)", 409)
        await _hold_unsaved(session, org_id)
        info_out = await self.run(org_id, reason="ensure_user", registry=registry, only_users=ids, session=session)
        async with db.sessionmaker()() as s:
            rows = {r.smp_key: r for r in (await s.execute(
                select(DirectoryObject).where(DirectoryObject.org_id == org_id, DirectoryObject.kind == KIND_USER,
                                              DirectoryObject.smp_key.in_([str(i) for i in ids])))).scalars()}
        out: dict[uuid.UUID, str] = {}
        for u in users:
            row = rows.get(str(u.id))
            if row is None or row.state != STATE_ACTIVE:
                why = next((e for e in info_out.errors if u.username in e), None) or "the account could not be created"
                raise DirectoryError("directory.sync_failed", f"{u.username}: {why}")
            out[u.id] = row.dn
        return out

    async def ensure_user(self, session: AsyncSession, user: User, registry: ModuleRegistry | None = None) -> str:
        return (await self.ensure_users(session, [user], registry))[user.id]

    # ------------------------------------------------------------------ domain join

    async def computer_ou_dn(self, session: AsyncSession, device: Device, registry: ModuleRegistry | None = None) -> str:
        """The DN of the OU the device's computer account belongs in, created first if needed (the room's OU under its building
        or under OU=No building, or OU=Unassigned when the device has no room). One quick directory pass: the fixed OUs and
        that OU path only, seeing `session`'s uncommitted changes (a room just assigned). Raises DirectoryError when the
        directory can't be used (`directory.not_configured`, `dc_not_ready`, `sync_disabled`, `unavailable`, ...) or when the
        OU could not be made (`directory.sync_failed` with the reason)."""
        if get_settings().external_dc:
            raise external_refused()
        key = OU_UNASSIGNED
        if device.room_id is not None:
            room = await session.get(Room, device.room_id)
            if room is not None and room.org_id == device.org_id:
                key = f"r:{room.id}"
        info_out = await self.run(device.org_id, reason="computer_ou", registry=registry, only_users=set(), only_ous={key},
                                  session=session)
        async with db.sessionmaker()() as s:
            row = (await s.execute(select(DirectoryObject).where(
                DirectoryObject.org_id == device.org_id, DirectoryObject.kind == KIND_OU, DirectoryObject.smp_key == key,
            ))).scalar_one_or_none()
        if info_out.errors or row is None:
            why = info_out.errors[0] if info_out.errors else "the OU could not be created"
            raise DirectoryError("directory.sync_failed", f"the computer OU of the device could not be made: {why}")
        return row.dn


async def _pending_passwords(s: AsyncSession, org_id: uuid.UUID) -> dict[uuid.UUID, datetime]:
    """Domain users whose password SMP set and who must still change it (a one-time password or an admin-set one that was
    not used yet): user id -> the row's updated_at, as a token of this state of the row."""
    rows = await s.execute(select(User.id, User.updated_at).where(
        User.org_id == org_id, User.auth_source == LDAP_SOURCE, User.local_only.is_(False),
        or_(User.must_change_password.is_(True), User.otp_secret.is_not(None))))
    return {uid: at for uid, at in rows}


async def _clear_activated(org_id: uuid.UUID, pending: dict[uuid.UUID, datetime], outcome: Outcome) -> None:
    """A user who changed the one-time password in the domain (at the logon screen of a PC) is not "awaiting activation" any
    more: clear the OTP state exactly as the portal login does (identity.py, BIND_OK). Nothing else tells SMP, as it never
    sees the password.

    pwdLastSet 0 means "must change at next logon" (what SMP writes); a positive value means somebody set the password after
    that. Why that is also "after the OTP was issued", with no timestamp stored: SMP writes the account first and commits the
    OTP state after (users.py, passwords.py), and `pending` was read from the database before the directory was. So an OTP
    in `pending` has its pwdLastSet 0 in the directory already; a positive value read later is a change after it. The
    remaining race, a new OTP committed after `pending` was read (the old pwdLastSet is then stale), is closed by
    comparing the row's updated_at again under a row lock: any commit of that row since then skips the user this time (the
    next run looks again)."""
    todo = {u: (v, b) for k, (v, b) in outcome.pwd_last_set.items() if v > 0 and (u := _as_uuid(k)) in pending}
    if not todo:
        return
    from smp.modules.directory.passwords import filetime_to_datetime
    try:
        async with db.sessionmaker()() as s:
            # skip_locked: a row someone is changing now is looked at by the next run (a password reset holds the user's
            # row while it waits for this run to end: waiting for it here would deadlock).
            users = (await s.execute(select(User).where(User.org_id == org_id, User.id.in_(list(todo)))
                                     .with_for_update(skip_locked=True))).scalars()
            for user in users:
                if (user.updated_at != pending[user.id] or user.auth_source != LDAP_SOURCE or user.local_only
                        or not (user.must_change_password or user.otp_secret is not None)):
                    continue
                changed = filetime_to_datetime(todo[user.id][0])
                if user.otp_expires_at is not None and (changed is None or changed > user.otp_expires_at):
                    continue  # changed after the one-time password had expired: no activation (_retire_expired)
                user.must_change_password = False
                clear_otp(user)
                s.add(AuditLog(
                    org_id=org_id, actor_type="system", actor_name="directory", action="directory.user.activated",
                    target_type="user", target_id=str(user.id), building_ids=_uuids(todo[user.id][1]),
                    details={"username": user.username, "reason": "the password was changed in the domain"}))
            await s.commit()
    except Exception:  # noqa: BLE001 - a missed clearing is tried again by the next run; it must not fail this one
        log.exception("directory: could not clear the one-time passwords of users who changed them in the domain")


OTP_RETIRED = "otp_retired"  # mapping row data: the expiry (ISO time) of the one-time password _retire_expired took away


async def _retire_expired(org_id: uuid.UUID, school: School, pending: dict[uuid.UUID, datetime], outcome: Outcome,
                          mapping: dict[tuple[str, str], MapEntry]) -> None:
    """A one-time password that expired before it was used must stop working in the domain too, not only in the portal
    (whose login checks the expiry): domain passwords never expire on their own, so a found login slip would still open a
    PC's logon screen, which then asks for a new password. So the account of a user whose OTP expired gets a random
    password (still "must change at next logon"; passwords.retire_expired_otp), when the domain says either that it still
    has the OTP (pwdLastSet 0, as read at the start of this run), or that it was changed after the expiry (somebody who
    had the expired slip; _clear_activated does not count that as the activation). Once per OTP; audited. The admin
    gives the user a new one-time password.

    Not when the password was written after the expiry (`pwd_set_at` in the mapping row: an admin's reset whose new OTP
    is not committed yet), nor when the user's row changed since `pending` was read or is being changed now (the next
    run looks again)."""
    from smp.modules.directory.passwords import PWD_SET_AT, filetime_to_datetime, retire_expired_otp

    now = utcnow()
    todo = {u: (v, b) for k, (v, b) in outcome.pwd_last_set.items() if (u := _as_uuid(k)) in pending}
    if not todo:
        return
    try:
        async with db.sessionmaker()() as s:
            users = (await s.execute(select(User).where(
                User.org_id == org_id, User.id.in_(list(todo)), User.otp_expires_at.is_not(None), User.otp_expires_at <= now,
            ).with_for_update(skip_locked=True))).scalars().all()
            for user in users:
                m = mapping.get((KIND_USER, str(user.id)))
                expires = user.otp_expires_at
                if (expires is None or m is None or m.drop or m.state != STATE_ACTIVE or user.updated_at != pending[user.id]
                        or user.auth_source != LDAP_SOURCE or user.local_only
                        or (m.data or {}).get(OTP_RETIRED) == expires.isoformat()):
                    continue
                written = (m.data or {}).get(PWD_SET_AT)
                if written and datetime.fromisoformat(written) > expires:
                    continue
                value, buildings = todo[user.id]
                changed = filetime_to_datetime(value)
                if value != 0 and (changed is None or changed <= expires):
                    continue  # changed in time: an activation (_clear_activated)
                try:
                    await retire_expired_otp(school, m.dn, m.guid)
                except DirectoryError as e:
                    log.warning("directory: could not take away the expired one-time password of %s: %s", user.username,
                                e.message)
                    continue
                m.data = {**(m.data or {}), OTP_RETIRED: expires.isoformat()}
                row = (await s.execute(select(DirectoryObject).where(
                    DirectoryObject.org_id == org_id, DirectoryObject.kind == KIND_USER,
                    DirectoryObject.smp_key == str(user.id)))).scalar_one_or_none()
                if row is not None:
                    row.data = {**(row.data or {}), OTP_RETIRED: expires.isoformat()}
                user.must_change_password = True
                user.otp_secret = None  # no login slip of it any more (the expiry stays: the OTP shows as expired)
                s.add(AuditLog(
                    org_id=org_id, actor_type="system", actor_name="directory", action="directory.user.otp_expired",
                    target_type="user", target_id=str(user.id), building_ids=_uuids(buildings),
                    details={"username": user.username, "reason": "the one-time password expired before it was used"
                             if value == 0 else "the password was changed in the domain after the one-time password expired"}))
            # Once, at the end: a commit lets the rows' locks go, and a row changed meanwhile could not be written then
            # without waiting for whoever changes it (who may be waiting for this run's lock).
            await s.commit()
    except Exception:  # noqa: BLE001 - tried again by the next run; it must not fail this one
        log.exception("directory: could not take away expired one-time passwords")


def _as_uuid(value: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(value)
    except ValueError:
        return None


def _uuids(values: list[str] | None) -> list[uuid.UUID] | None:
    return [uuid.UUID(v) for v in values] if values else None


# One service per process: the module, the CLI and the password helpers all share its locks and status.
service = DirectoryService()


async def ensure_user(db_session: AsyncSession, user: User, registry: ModuleRegistry | None = None) -> str:
    """The DN of the user's account in the domain, created (or brought up to date) first if needed."""
    return await service.ensure_user(db_session, user, registry)


async def ensure_users(db_session: AsyncSession, users: Sequence[User], registry: ModuleRegistry | None = None) -> dict[uuid.UUID, str]:
    return await service.ensure_users(db_session, users, registry)

