# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Blocklist imports as background jobs, so a big list (StevenBlack's: 76k domains)
never stalls the rest of SMP, and the UI can show how far it got.

    POST   /dns/blocklist/imports               the file (raw body) -> a job, checking
    GET    /dns/blocklist/imports/{id}          state, progress (0-1), counts
    GET    /dns/blocklist/imports/{id}/domains  ?kind=new|existing|skipped, paged: the preview
    POST   /dns/blocklist/imports/{id}/confirm  add the new domains -> saving, syncing, done
    DELETE /dns/blocklist/imports/{id}          forget it (not while saving)

States: checking -> ready -> (confirm) saving -> syncing -> done; or failed.

  checking  parse + sort out in a worker thread: new / already on the blocklist /
            skipped (allowlisted, public suffix). The file is uploaded once and kept
            only until then.
  saving    one transaction: the domains are COPYed (Postgres' bulk load) into a
            temporary table in chunks of CHUNK, then one INSERT ... SELECT ... ON
            CONFLICT DO NOTHING (a domain someone added meanwhile is fine). Between
            chunks the server answers other requests; the audit row goes in the same
            transaction.
  syncing   the sinkhole gets the full lists (api.sync_org: off the event loop too).

An import that would take the school's blocklist over MAX_BLOCKLIST_ENTRIES fails (when checking, and again when
saving). What an import added can be removed as a whole (api.py, /blocklist/import-batches): its rows share
`added_by` and `added_at`.

Jobs live in this server process's memory (like monitoring state: SMP runs one
process), belong to the user who started them, and are forgotten 30 minutes after
they were last looked at.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select

from smp.core import db
from smp.core.events import Event
from smp.core.models import AuditLog
from smp.modules.dns.domains import by_domain, is_public_suffix, match, parse_hosts
from smp.modules.dns.models import DnsAllowlistEntry, DnsBlocklistEntry

MAX_IMPORT_BYTES = 50 * 1024 * 1024  # nginx allows 64 MB; the biggest common lists are ~10 MB
# Entries a school's blocklist may hold in all (hand-added and imported). The sinkhole gets the whole list in every sync,
# about 200 bytes an entry (500 000: ~100 MB, built in the server's memory), so a list that grows without a bound
# would at some point be refused by the sinkhole and stop every later change from reaching it. The big public lists
# are 100-300 000 domains.
MAX_BLOCKLIST_ENTRIES = 500_000
CHUNK = 10_000
KEEP_FOR_S = 30 * 60
# `added_by` of every row an import saves ("imported by: <name>"): what tells them from hand-added
# entries (api.py create_entry stores the person's name). browser.py relies on it.
IMPORTED_BY = "imported by: "
# Memory: a job holds its whole domain list (a 50 MB file is ~2 million domains, a few
# hundred MB as Python strings) from upload until it's done or forgotten. So each person
# has one import at a time (a new upload replaces their unconfirmed preview), and a
# school at most MAX_JOBS_PER_ORG that hold domains. Finished/failed jobs hold none.
MAX_JOBS_PER_ORG = 3

States = ("checking", "ready", "saving", "syncing", "done", "failed")


@dataclass
class Actor:
    """Who confirmed the import, for the audit row written by the background task."""

    kind: str
    id: str
    name: str
    ip: str | None
    user_agent: str | None


@dataclass
class ImportJob:
    org_id: uuid.UUID
    owner_id: uuid.UUID
    owner_name: str
    file_bytes: int
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    state: str = "checking"
    progress: float = 0.0  # of the current state, 0..1
    progress_current: int = 0
    progress_total: int = 0
    new: list[str] = field(default_factory=list)
    existing: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    added: int | None = None  # after saving: rows actually inserted
    sync_ok: bool | None = None
    error: dict[str, Any] | None = None  # {"code", "detail", "params"}
    touched: float = field(default_factory=time.monotonic)

    @property
    def busy(self) -> bool:
        return self.state in ("checking", "saving", "syncing")

    @property
    def holds_domains(self) -> bool:
        return self.state not in ("done", "failed")

    def fail(self, code: str, detail: str, **params: Any) -> None:
        self.state, self.error = "failed", {"code": code, "detail": detail, "params": params}
        self.new, self.existing, self.skipped = [], [], []  # nothing to preview or save any more


class ImportJobs:
    def __init__(self) -> None:
        self._jobs: dict[str, ImportJob] = {}
        self._tasks: set[asyncio.Task] = set()  # keep running tasks referenced

    def _forget_old(self) -> None:
        now = time.monotonic()
        for job_id, job in list(self._jobs.items()):
            if not job.busy and now - job.touched > KEEP_FOR_S:
                del self._jobs[job_id]

    def add(self, job: ImportJob) -> str | None:
        """Register a new upload; returns why it can't start (an error code), or None.
        The owner's earlier import is replaced unless it's still being checked or saved."""
        self._forget_old()
        mine = [j for j in self._jobs.values() if j.org_id == job.org_id and j.owner_id == job.owner_id]
        if any(j.busy for j in mine):
            return "dns.import_in_progress"
        for old in mine:
            del self._jobs[old.id]  # an unconfirmed preview (or a finished one): replaced
        if sum(1 for j in self._jobs.values() if j.org_id == job.org_id and j.holds_domains) >= MAX_JOBS_PER_ORG:
            return "dns.too_many_imports"
        self._jobs[job.id] = job
        return None

    def get(self, job_id: str, org_id: uuid.UUID, owner_id: uuid.UUID) -> ImportJob | None:
        job = self._jobs.get(job_id)
        if job is None or job.org_id != org_id or job.owner_id != owner_id:
            return None
        job.touched = time.monotonic()
        return job

    def remove(self, job_id: str) -> None:
        self._jobs.pop(job_id, None)

    def run(self, coro) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)


def fail_full(job: ImportJob, entries: int) -> None:
    """The import would take the blocklist (now `entries`) over MAX_BLOCKLIST_ENTRIES."""
    job.fail("dns.blocklist_full",
             f"the blocklist would have {entries + len(job.new)} entries; at most {MAX_BLOCKLIST_ENTRIES} are allowed",
             max=MAX_BLOCKLIST_ENTRIES, entries=entries, new=len(job.new))


# --------------------------------------------------------------------------- checking


async def check(job: ImportJob, content: bytes) -> None:
    """Parse and sort out the file (worker thread), against the lists as they are now."""
    try:
        async with db.sessionmaker()() as s:
            allow_rows = (await s.execute(
                select(DnsAllowlistEntry.domain, DnsAllowlistEntry.include_subdomains)
                .where(DnsAllowlistEntry.org_id == job.org_id)
            )).all()
            on_list = set((await s.execute(
                select(DnsBlocklistEntry.domain).where(DnsBlocklistEntry.org_id == job.org_id)
            )).scalars())

        def work() -> None:
            def parsing(done: int, total: int) -> None:
                job.progress = 0.8 * done / max(total, 1)
                job.progress_current, job.progress_total = done, total

            domains = parse_hosts(content, progress=parsing)
            job.progress_current, job.progress_total = 0, len(domains)
            allow = by_domain(allow_rows)  # rows have .domain and .include_subdomains
            for i, domain in enumerate(domains):
                if is_public_suffix(domain) or match(domain, allow) is not None:
                    job.skipped.append(domain)
                elif domain in on_list:
                    job.existing.append(domain)
                else:
                    job.new.append(domain)
                if i % 1000 == 0 or i == len(domains) - 1:
                    job.progress = 0.8 + 0.2 * (i + 1) / max(len(domains), 1)
                    job.progress_current = i + 1
            if not domains:
                job.progress = 1.0

        await run_in_threadpool(work)
        if len(on_list) + len(job.new) > MAX_BLOCKLIST_ENTRIES:
            fail_full(job, len(on_list))
            return
        job.state, job.progress = "ready", 1.0
    except Exception as e:  # noqa: BLE001 - reported to the user, logged
        import logging

        logging.getLogger("smp.dns").exception("checking a hosts import failed")
        job.fail("dns.import_failed", f"the file couldn't be read ({type(e).__name__})")


# --------------------------------------------------------------------------- saving


async def save(job: ImportJob, actor: Actor, bus, sync_org) -> None:
    """Insert the new domains in chunks (one transaction), audit, then sync the sinkhole."""
    added_by = f"{IMPORTED_BY}{job.owner_name}"
    now = datetime.now(UTC)
    job.progress_current, job.progress_total = 0, len(job.new)
    try:
        async with db.sessionmaker()() as s:
            await s.execute(select(1))  # opens the transaction the raw statements below run in
            pg = (await (await s.connection()).get_raw_connection()).driver_connection  # asyncpg
            assert pg is not None
            assert pg.is_in_transaction()
            # Checked again here: the list may have grown since the check (another import, hand-added entries).
            # The lock makes two imports of the school that are saved at once count each other's rows.
            await pg.execute("SELECT pg_advisory_xact_lock(hashtext('dns_import'), hashtext($1))", str(job.org_id))
            entries = await pg.fetchval(
                f"SELECT count(*) FROM {DnsBlocklistEntry.__tablename__} WHERE org_id = $1", job.org_id)
            if entries + len(job.new) > MAX_BLOCKLIST_ENTRIES:
                fail_full(job, entries)
                return
            await pg.execute("CREATE TEMP TABLE dns_import (domain varchar(253)) ON COMMIT DROP")
            for start in range(0, len(job.new), CHUNK):
                chunk = job.new[start:start + CHUNK]
                await pg.copy_records_to_table("dns_import", records=[(d,) for d in chunk], columns=["domain"])
                job.progress_current = start + len(chunk)
                job.progress = 0.9 * job.progress_current / len(job.new)
            result = await pg.execute(
                f"""INSERT INTO {DnsBlocklistEntry.__tablename__}
                      (id, org_id, domain, include_subdomains, reason, added_by, confidence, added_at, created_at, updated_at)
                    SELECT gen_random_uuid(), $1, domain, true, 'imported', $2, NULL, $3, now(), now() FROM dns_import
                    ON CONFLICT (org_id, domain) DO NOTHING""",
                job.org_id, added_by, now,
            )
            job.added = int(result.split()[-1])  # "INSERT 0 <rows>"
            job.progress = 1.0
            s.add(AuditLog(
                org_id=job.org_id, actor_type=actor.kind, actor_id=actor.id, actor_name=actor.name,
                action="dns.blocklist.import", target_type="dns_blocklist", target_id=None,
                details={"imported": job.added, "already_listed": len(job.existing), "skipped": len(job.skipped),
                         "addedBy": added_by},
                ip=actor.ip, user_agent=actor.user_agent,
            ))
            await s.commit()
    except Exception:  # noqa: BLE001
        import logging

        logging.getLogger("smp.dns").exception("saving a hosts import failed")
        job.fail("dns.import_failed", "saving the domains failed; nothing was imported")
        return
    await bus.publish(Event(subject="dns.blocklist.updated", org_id=job.org_id, payload={"imported": job.added}))

    job.state, job.progress = "syncing", 0.0
    try:
        await sync_org(job.org_id)
        job.sync_ok = True
    except Exception:  # noqa: BLE001 - saved; the sinkhole gets it with the next sync
        job.sync_ok = False
    job.state, job.progress = "done", 1.0
    job.new, job.existing = [], []  # not needed any more (the counts stay)
