# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""DNS blocklist and allowlist (decision order and domain rules: domains.py; hosts-file
imports: imports.py).

The blocklist can hold 100k+ imported domains, so nothing here loads it whole as ORM
objects on the event loop: pages are paged in SQL, a check looks up only the domain and
its parents, and for the sinkhole sync Postgres builds the JSON itself; one sync per
school at a time."""

import asyncio
import json
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, Query, Request, status
from httpx import HTTPStatusError  # by name: tests replace the module `httpx` here
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ARRAY, String, bindparam, delete, func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db
from smp.core.api import Page
from smp.core.config import get_settings
from smp.core.context import Ctx, client_ip, require
from smp.core.errors import AppError
from smp.core.inputs import LIKE_ESCAPE, contains_pattern
from smp.core.models import ModuleSetting, Organization
from smp.core.orgs import iter_orgs
from smp.core.uploads import read_limited
from smp.modules.dns import allowed, imports
from smp.modules.dns.domains import (
    BUILTIN_BLOCKLIST,
    BuiltinBlock,
    blocked_by,
    by_domain,
    is_public_suffix,
    match,
    normalize_domain,
    plain_public_suffixes,
    public_suffix_count,
    public_suffix_source,
)
from smp.modules.dns.models import DnsAllowlistEntry, DnsBlocklistEntry

log = logging.getLogger(__name__)

router = APIRouter()
router.include_router(allowed.router)  # the teachers' quick add for a room (allow-only mode)

# The same permissions cover both lists: whoever may block a site may also unblock one.
READ = "dns.blocklist.read"
WRITE = "dns.blocklist.write"


class EntryIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(min_length=1, max_length=253)
    include_subdomains: bool = True
    reason: str = Field("", max_length=500)
    confidence: float | None = Field(default=None, ge=0, le=1)


class AllowIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(min_length=1, max_length=253)
    include_subdomains: bool = True
    reason: str = Field("", max_length=500)


class EntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    domain: str
    includeSubdomains: bool
    reason: str
    addedBy: str
    confidence: float | None
    addedAt: datetime
    # False when the entry can't take effect: it names a public suffix (created before
    # those were refused) or the allowlist covers it ("allowlisted").
    active: bool = True
    inactiveReason: str | None = None  # "public_suffix" | "allowlisted"


class AllowEntryOut(BaseModel):
    id: str
    domain: str
    includeSubdomains: bool
    reason: str
    addedBy: str
    addedAt: datetime


class AllowlistOut(BaseModel):
    entries: list[AllowEntryOut]
    # The built-in part of the allowlist: public suffixes that can never be blocked.
    public_suffixes: int
    public_suffix_source: str


class ImportErrorOut(BaseModel):
    code: str
    detail: str
    params: dict = {}


class ImportJobOut(BaseModel):
    id: str
    state: Literal["checking", "ready", "saving", "syncing", "done", "failed"]
    progress: float  # of the current state, 0..1
    progress_current: int
    progress_total: int
    file_bytes: int
    new: int  # domains the import adds
    existing: int  # already on the blocklist
    skipped: int  # allowlisted or public suffixes: never blocked
    added: int | None = None  # after saving
    sync_ok: bool | None = None  # after syncing: False = saved, but the sinkhole didn't take it yet
    error: ImportErrorOut | None = None


class SyncStatusOut(BaseModel):
    entries: int
    allowlist_entries: int = 0
    # The built-in part of the blocklist (domains.BUILTIN_BLOCKLIST, with subdomains):
    # DNS-over-HTTPS servers and iCloud Private Relay, blocked unless allowlisted.
    builtin_blocklist: list[str] = []
    sinkhole_url: str
    sync_configured: bool
    # The block page's default language (DNS settings; admins change it on the Site
    # blocker page, visitors can switch it on the page itself).
    block_page_language: Literal["hu", "en"] = "hu"
    max_entries: int = imports.MAX_BLOCKLIST_ENTRIES  # the most `entries` may be (hand-added and imported)
    # The sinkhole refused the last sync as too big (it keeps its older lists): remove imports until it fits.
    sync_too_large: bool = False


class ImportBatchOut(BaseModel):
    """One import on the blocklist: its entries share addedBy and addedAt."""

    addedBy: str
    addedAt: datetime
    entries: int


class DeletedOut(BaseModel):
    deleted: int


def row_to_out(row: DnsBlocklistEntry, allow: dict | None = None) -> EntryOut:
    reason = None
    if is_public_suffix(row.domain):
        reason = "public_suffix"
    elif allow and match(row.domain, allow) is not None:
        reason = "allowlisted"
    return EntryOut(
        id=str(row.id),
        domain=row.domain,
        includeSubdomains=row.include_subdomains,
        reason=row.reason,
        addedBy=row.added_by,
        confidence=row.confidence,
        addedAt=row.added_at,
        active=reason is None,
        inactiveReason=reason,
    )


def allow_to_out(row: DnsAllowlistEntry) -> AllowEntryOut:
    return AllowEntryOut(
        id=str(row.id),
        domain=row.domain,
        includeSubdomains=row.include_subdomains,
        reason=row.reason,
        addedBy=row.added_by,
        addedAt=row.added_at,
    )


async def _allowlist(ctx: Ctx) -> list[DnsAllowlistEntry]:
    rows = await ctx.db.execute(ctx.select(DnsAllowlistEntry).order_by(DnsAllowlistEntry.domain))
    return list(rows.scalars())


class SyncPayload(BaseModel):
    """What goes to the sinkhole: the JSON, already encoded, and how many entries."""

    body: bytes
    entries: int
    allowlist: int
    language: str = ""
    upstreams: tuple[str, ...] = ()

    def state(self) -> tuple[int, int, str, tuple[str, ...]]:
        """What the sinkhole reports (GET /api/blocklist/status) once it holds this payload."""
        return self.entries, self.allowlist, self.language, self.upstreams


# Postgres builds the JSON: 100k rows never become Python objects (that took over a second
# of the event loop). Same fields as the sinkhole's Entry (Site-blocker/.../blocklist.go).
_SYNC_SQL = text("""
    SELECT
      (SELECT count(*) FROM dns_blocklist_entries b WHERE b.org_id = :org AND b.domain <> ALL(:suffixes)),
      (SELECT coalesce(json_agg(json_build_object(
                'domain', b.domain, 'includeSubdomains', b.include_subdomains, 'reason', b.reason,
                'addedBy', b.added_by, 'addedAt', b.added_at, 'confidence', b.confidence) ORDER BY b.domain), '[]')::text
         FROM dns_blocklist_entries b WHERE b.org_id = :org AND b.domain <> ALL(:suffixes)),
      (SELECT count(*) FROM dns_allowlist_entries a WHERE a.org_id = :org),
      (SELECT coalesce(json_agg(json_build_object(
                'domain', a.domain, 'includeSubdomains', a.include_subdomains, 'reason', a.reason,
                'addedBy', a.added_by, 'addedAt', a.added_at) ORDER BY a.domain), '[]')::text
         FROM dns_allowlist_entries a WHERE a.org_id = :org)
""").bindparams(bindparam("suffixes", type_=ARRAY(String)))


async def sync_payload(s: AsyncSession, org_id: uuid.UUID) -> SyncPayload:
    """The full state the sinkhole should have: both lists of the school.
    Public-suffix blocklist entries (legacy rows) are never sent."""
    org = await s.get(Organization, org_id)
    if org is not None and "dns" in (org.disabled_modules or ()):
        # DNS filtering is switched off for the unit: empty lists make its sinkhole a plain forwarder (DHCP may still point at it).
        n_block, block_json, n_allow, allow_json = 0, "[]", 0, "[]"
    else:
        row = (await s.execute(_SYNC_SQL, {"org": org_id, "suffixes": list(plain_public_suffixes())})).one()
        n_block, block_json, n_allow, allow_json = row
    language = (await _dns_settings(s, org_id)).block_page_language  # "hu" | "en": safe to inline
    # The internet DNS servers it forwards to (agentdns settings). Left out when unset, so the payload is
    # then byte-for-byte what it was and a sinkhole without the feature (or an old one) is unaffected.
    upstreams = (await _agentdns_settings(s, org_id)).internet_dns()
    extra = b',"upstreams":' + json.dumps(upstreams).encode() if upstreams else b""
    body = (b'{"entries":' + block_json.encode() + b',"allowlist":' + allow_json.encode()
            + b',"blockPageLanguage":"' + language.encode() + b'"' + extra + b'}')
    return SyncPayload(body=body, entries=n_block, allowlist=n_allow, language=language, upstreams=tuple(upstreams))


async def _dns_settings(s: AsyncSession, org_id: uuid.UUID):
    from smp.modules.dns import DnsSettings

    row = await s.get(ModuleSetting, (org_id, "dns"))
    return DnsSettings.model_validate(row.data if row else {})


async def _agentdns_settings(s: AsyncSession, org_id: uuid.UUID):
    from smp.modules.agentdns import AgentDnsSettings

    row = await s.get(ModuleSetting, (org_id, "agentdns"))
    return AgentDnsSettings.model_validate(row.data if row else {})


@dataclass(frozen=True)
class SinkholeTarget:
    """Where one school's lists go. The token is a secret: never put a target in a response."""

    url: str
    token: str = ""


class SinkholeNotConfigured(httpx.HTTPError):
    """The school has no sinkhole of its own, and an instance with several schools has no
    shared one: nothing is sent (sending one school's list to another's sinkhole, or
    replacing it, would be worse than not syncing)."""


UNIT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")  # a docker service / DNS label (and a folder name)


def units_dir() -> Path:
    """Where the per-unit sinkhole secrets are mounted (<dir>/<slug>/dns-sync-token, read
    only; written by the unit generator). Settings.dns_units_dir (SMP_DNS_UNITS_DIR)."""
    return Path(get_settings().dns_units_dir)


def _unit_token(slug: str) -> str | None:
    if not UNIT_SLUG_RE.match(slug):  # the slug becomes a path and a host name
        return None
    try:
        token = (units_dir() / slug / "dns-sync-token").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return token or None


def env_target() -> SinkholeTarget:
    """The deployment's single sinkhole (SMP_DNS_SINKHOLE_URL, SMP_DNS_SYNC_TOKEN)."""
    settings = get_settings()
    return SinkholeTarget(settings.dns_sinkhole_url, settings.dns_sync_token)


async def sinkhole_target(s: AsyncSession, org_id: uuid.UUID) -> SinkholeTarget:
    """The sinkhole of this school (unit).

    A unit has its own sinkhole container, `dns-sinkhole-<slug>` (same port as the
    environment's sinkhole URL), and its token in <units_dir>/<slug>/dns-sync-token. A
    school without that token file is a single-school install: the environment's
    sinkhole, as before, but only while it is the only school (else SinkholeNotConfigured).
    Neither URL nor token is a module setting: the settings API would show them, and
    an admin must not be able to point the token at another host."""
    slug = await s.scalar(select(Organization.slug).where(Organization.id == org_id))
    token = _unit_token(slug) if slug else None
    if token is not None:
        port = urlsplit(get_settings().dns_sinkhole_url).port or 8080
        return SinkholeTarget(f"http://dns-sinkhole-{slug}:{port}", token)
    if (await s.execute(select(func.count()).select_from(Organization))).scalar_one() > 1:
        raise SinkholeNotConfigured(f"school {slug!r} has no DNS sinkhole of its own ({units_dir()}/<slug>/dns-sync-token)")
    return env_target()


async def push_to_sinkhole(payload: SyncPayload, target: SinkholeTarget | None = None) -> None:
    """Replace the Go sinkhole's lists (it applies allowlist -> blocklist -> allow).
    `target`: the school's sinkhole (sinkhole_target); none = the environment's.
    Raises httpx.HTTPError if it can't be reached or refuses the token."""
    target = target or env_target()
    headers = {"Content-Type": "application/json"}
    if target.token:
        headers["Authorization"] = f"Bearer {target.token}"
    # A big list is ~15 MB the sinkhole parses and writes to disk: give it time.
    async with httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=5.0)) as client:
        response = await client.post(
            target.url.rstrip("/") + "/api/blocklist/sync",
            content=payload.body,
            headers=headers,
        )
        response.raise_for_status()


async def sinkhole_answers(target: SinkholeTarget) -> bool:
    """200 only when the sinkhole is reachable *and* accepts our sync token. Raises httpx.HTTPError when it can't be reached."""
    headers = {"Authorization": f"Bearer {target.token}"} if target.token else {}
    async with httpx.AsyncClient(timeout=3.0) as client:
        response = await client.get(target.url.rstrip("/") + "/api/blocklist/status", headers=headers)
    return response.status_code == 200


async def sinkhole_load_error(target: SinkholeTarget) -> str | None:
    """The sinkhole's `loadError`: it started with a blocklist.json it could not load, so it runs with empty
    lists (filtering off) until a sync replaces them. None when it loaded fine or doesn't say (an older one).
    Raises httpx.HTTPError when it can't be reached or refuses the token."""
    headers = {"Authorization": f"Bearer {target.token}"} if target.token else {}
    async with httpx.AsyncClient(timeout=3.0) as client:
        response = await client.get(target.url.rstrip("/") + "/api/blocklist/status", headers=headers)
    response.raise_for_status()
    body = response.json()
    error = body.get("loadError") if isinstance(body, dict) else None
    return error if isinstance(error, str) and error else None


async def heal_sinkholes(registry) -> list[uuid.UUID]:
    """Push the lists again to every unit (DNS on) whose sinkhole reports a load error. Returns those units.
    One unit's trouble (unreachable, a failed push) doesn't stop the others; it is retried next round."""
    from smp.core.orgs import feature_enabled, iter_orgs  # ruff: ignore[import-outside-top-level]

    async with db.sessionmaker()() as s:
        units = [o.id for o in await iter_orgs(s) if feature_enabled(registry, o, "dns")]
    healed = []
    for org_id in units:
        try:
            async with db.sessionmaker()() as s:
                target = await sinkhole_target(s, org_id)  # a unit without a sinkhole of its own is skipped (below)
            error = await sinkhole_load_error(target)
            if error is None:
                continue
            log.warning("the DNS sinkhole of unit %s could not load its saved lists (%s), so it is not filtering: sending them again", org_id, error)
            await sync_org(org_id)
            healed.append(org_id)
        except Exception as e:  # noqa: BLE001 - next round
            log.debug("DNS sinkhole check for unit %s: %s", org_id, e)
    return healed


async def sinkhole_state(target: SinkholeTarget) -> tuple[int, int, str, tuple[str, ...]]:
    """What the sinkhole holds now, as SyncPayload.state() (its status endpoint). Raises httpx.HTTPError
    when it can't be reached or refuses the token, ValueError/KeyError on an answer that is not its status."""
    headers = {"Authorization": f"Bearer {target.token}"} if target.token else {}
    async with httpx.AsyncClient(timeout=3.0) as client:
        response = await client.get(target.url.rstrip("/") + "/api/blocklist/status", headers=headers)
    response.raise_for_status()
    data = response.json()
    return int(data["entries"]), int(data["allowlist"]), str(data["blockPageLanguage"]), tuple(data.get("upstreams") or ())


class SyncTooLarge(httpx.HTTPError):
    """The sinkhole refused the lists as too big (413). Sending the same lists again would be refused the same way."""


_sync_locks: dict[uuid.UUID, asyncio.Lock] = {}
# What each school's sinkhole was last sent (SyncPayload.state()): tells an agentdns settings change that matters to it
# from one that does not, and lets resync_all notice a sinkhole that lost its lists. None: the last push failed, so one
# is owed. Missing: unknown (the server just started), so the first resync_all pushes.
_pushed: dict[uuid.UUID, tuple[int, int, str, tuple[str, ...]] | None] = {}
RESYNC_S = 60.0  # how often resync_all looks at the sinkholes: one small GET each while nothing is wrong
# Units whose sinkhole refused their lists as too big -> their counts then (list_counts). resync_all does not build and
# send them again until the counts change: a change of the lists (or of their size) is needed for a different answer.
_too_large: dict[uuid.UUID, tuple[int, int]] = {}

_COUNT_SQL = text("""
    SELECT (SELECT count(*) FROM dns_blocklist_entries b WHERE b.org_id = :org),
           (SELECT count(*) FROM dns_allowlist_entries a WHERE a.org_id = :org)
""")


async def list_counts(s: AsyncSession, org_id: uuid.UUID) -> tuple[int, int]:
    """How many rows the unit's blocklist and allowlist have (cheap, unlike sync_payload)."""
    n_block, n_allow = (await s.execute(_COUNT_SQL, {"org": org_id})).one()
    return int(n_block), int(n_allow)


async def sync_org(org_id: uuid.UUID) -> None:
    """Push the school's current lists. One sync per school at a time; each reads the
    lists when its turn comes, so the last one always sends the latest state."""
    lock = _sync_locks.setdefault(org_id, asyncio.Lock())
    async with lock:
        async with db.sessionmaker()() as s:
            counts = await list_counts(s, org_id)
            payload = await sync_payload(s, org_id)
            target = await sinkhole_target(s, org_id)
        try:
            await push_to_sinkhole(payload, target)
        except HTTPStatusError as e:
            _pushed[org_id] = None  # resync_all retries; the sinkhole keeps its old lists until then
            if e.response.status_code == status.HTTP_413_CONTENT_TOO_LARGE:
                _too_large[org_id] = counts
                log.error("DNS sinkhole of unit %s refused its lists as too big (%d blocklist entries): it keeps its "
                          "older lists until imports are removed", org_id, payload.entries)
                raise SyncTooLarge(str(e)) from e
            raise
        except Exception:
            _pushed[org_id] = None
            raise
        _too_large.pop(org_id, None)
        _pushed[org_id] = payload.state()


async def upstreams_changed(org_id: uuid.UUID) -> bool:
    """Do the school's internet DNS servers differ from what its sinkhole was last sent?"""
    last = _pushed.get(org_id)
    if last is None:
        return True
    async with db.sessionmaker()() as s:
        return (await _agentdns_settings(s, org_id)).internet_dns() != list(last[3])


async def resync_all() -> None:
    """Push to every school's sinkhole that is not known to hold what we last sent: after a failed push, after the
    server's start, and when a sinkhole came back without its lists (no data volume) or was changed by another
    process (`smp dns-sync`). A sinkhole that does not answer is skipped quietly until it does. The units are
    looked at side by side, so one slow sinkhole does not hold up the others. Never raises.
    shortcut: only the counts, the language and the servers are compared, so a failed push is always retried,
    but a same-size change made behind our back is not noticed; `smp dns-sync` fixes that."""
    async with db.sessionmaker()() as s:
        orgs = await iter_orgs(s)
    await asyncio.gather(*(_resync_one(org) for org in orgs))


async def _resync_one(org: Organization) -> None:
    """resync_all for one unit. Never raises."""
    try:
        async with db.sessionmaker()() as s:
            target = await sinkhole_target(s, org.id)
        held = await sinkhole_state(target)
    except (httpx.HTTPError, ValueError, KeyError) as e:  # no sinkhole of its own, unreachable, or not its answer
        log.debug("DNS sinkhole of %s not checked: %s", org.slug, e)
        return
    if _pushed.get(org.id) == held:  # (None and missing never equal a state)
        return
    try:
        if org.id in _too_large:  # refused as too big: only lists of another size can get a different answer
            async with db.sessionmaker()() as s:
                if await list_counts(s, org.id) == _too_large[org.id]:
                    return
        await sync_org(org.id)
        log.info("DNS sinkhole of %s resynchronised", org.slug)
    except Exception as e:  # noqa: BLE001 - one school's trouble must not stop the others
        log.warning("DNS sinkhole of %s: resynchronising failed: %s", org.slug, e)


# How long a list edit waits for its push before it answers. The change is saved either way; a push that takes longer
# (a slow or stalled sinkhole) goes on in the background, and a failed one is repeated by resync_all within a minute.
SYNC_WAIT_S = 10.0
_edit_locks: dict[uuid.UUID, asyncio.Lock] = {}
# Per unit, the push for edits that has not started yet: edits made while an earlier push still runs share it (it reads
# the lists when its turn comes, so it carries all of them), instead of queueing one push each behind a slow sinkhole.
_waiting: dict[uuid.UUID, asyncio.Task[None]] = {}
_running: set[asyncio.Task[None]] = set()  # pushes nobody waits for any more (kept until done)


async def _push_for_edits(org_id: uuid.UUID) -> None:
    async with _edit_locks.setdefault(org_id, asyncio.Lock()):
        _waiting.pop(org_id, None)  # from here on this push may have read the lists: a later edit needs another one
        await sync_org(org_id)  # looked up at call time (tests replace sync_org)


def _push_finished(task: asyncio.Task[None]) -> None:
    _running.discard(task)
    if not task.cancelled() and (exc := task.exception()) is not None:
        log.warning("DNS sinkhole push after a list change failed (retried within a minute): %s", exc)


def push_soon(org_id: uuid.UUID) -> asyncio.Task[None]:
    """The push that will carry every change committed so far: the one already waiting, or a new one."""
    task = _waiting.get(org_id)
    if task is None:
        task = asyncio.get_running_loop().create_task(_push_for_edits(org_id), name=f"dns-sync-{org_id}")
        _waiting[org_id] = task
        _running.add(task)
        task.add_done_callback(_push_finished)
    return task


async def sync_sinkhole(ctx: Ctx) -> None:
    """After a change (committed): push the school's full state (also: `smp dns-sync`). Waits for the push at most
    SYNC_WAIT_S; a slower one goes on in the background and the change is answered as saved."""
    task = push_soon(ctx.org_id)
    done, _ = await asyncio.wait({task}, timeout=SYNC_WAIT_S)
    if not done:
        log.info("DNS sinkhole of unit %s is slow: the list change was saved and is pushed in the background", ctx.org_id)
        return
    try:
        task.result()
    except SyncTooLarge as exc:
        raise AppError(
            status.HTTP_502_BAD_GATEWAY,
            "dns.sync_too_large",
            "the change was saved, but the lists are too big for the DNS sinkhole, which keeps its older lists: "
            "remove imported lists",
        ) from exc
    except httpx.HTTPError as exc:
        raise AppError(
            status.HTTP_502_BAD_GATEWAY,
            "dns.sync_failed",
            "blocklist was saved, but the DNS sinkhole could not be synchronized",
        ) from exc


def _valid_domain(raw: str) -> str:
    domain = normalize_domain(raw)
    if domain is None:
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "dns.invalid_domain", "invalid domain")
    if is_public_suffix(domain):
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "dns.public_suffix",
            f"{domain} is a public suffix (like com or co.uk); it can't be blocked or allowed as a whole",
            domain=domain,
        )
    return domain


def _parse_id(entry_id: str, entity: str) -> uuid.UUID:
    try:
        return uuid.UUID(entry_id)
    except ValueError as exc:
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", f"{entity} not found", entity=entity) from exc


# --------------------------------------------------------------------------- blocklist


@router.get("/blocklist", response_model=Page[EntryOut])
async def list_blocklist(
    ctx: Ctx = Depends(require(READ)),
    q: str | None = Query(None, max_length=253, description="substring of the domain, reason or added-by"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> Page[EntryOut]:
    """One page of the blocklist, by domain. The list can hold 100k+ imported domains,
    so it is never sent whole (the sinkhole gets it through sync_payload())."""
    stmt = ctx.select(DnsBlocklistEntry)
    if q and (q := q.strip()):
        like = contains_pattern(q)  # q's own % and _ match only themselves
        stmt = stmt.where(
            or_(
                DnsBlocklistEntry.domain.ilike(like, escape=LIKE_ESCAPE),
                DnsBlocklistEntry.reason.ilike(like, escape=LIKE_ESCAPE),
                DnsBlocklistEntry.added_by.ilike(like, escape=LIKE_ESCAPE),
            )
        )
    total = await ctx.db.scalar(stmt.with_only_columns(func.count()).order_by(None))
    rows = await ctx.db.execute(stmt.order_by(DnsBlocklistEntry.domain).limit(limit).offset(offset))
    allow = by_domain(await _allowlist(ctx))  # small: hand-picked exceptions
    return Page(items=[row_to_out(row, allow) for row in rows.scalars()], total=total or 0)


def _full(entries: int) -> AppError:
    return AppError(
        status.HTTP_422_UNPROCESSABLE_CONTENT, "dns.blocklist_full",
        f"the blocklist has {entries} entries, the most it may have: remove an import first",
        max=imports.MAX_BLOCKLIST_ENTRIES, entries=entries,
    )


@router.post("/blocklist", response_model=EntryOut, status_code=201)
async def create_entry(body: EntryIn, ctx: Ctx = Depends(require(WRITE))):
    domain = _valid_domain(body.domain)
    entries = await ctx.db.scalar(select(func.count()).where(DnsBlocklistEntry.org_id == ctx.org_id)) or 0
    if entries >= imports.MAX_BLOCKLIST_ENTRIES:
        raise _full(entries)
    allow = by_domain(await _allowlist(ctx))
    if (covering := match(domain, allow)) is not None:
        raise AppError(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "dns.allowlisted",
            f"{domain} is on the allowlist ({covering.domain}); remove it there first",
            domain=domain,
            allowlist_entry=covering.domain,
        )
    row = DnsBlocklistEntry(
        org_id=ctx.org_id,
        domain=domain,
        include_subdomains=body.include_subdomains,
        reason=body.reason,
        added_by=ctx.principal.name,
        confidence=body.confidence,
        added_at=datetime.now(UTC),
    )
    ctx.db.add(row)
    try:
        await ctx.db.flush()
    except IntegrityError as exc:
        await ctx.db.rollback()
        raise AppError(status.HTTP_409_CONFLICT, "dns.domain_exists", "domain already exists") from exc
    ctx.audit("dns.blocklist.create", row, {"domain": domain, "addedBy": ctx.principal.name})
    ctx.emit("dns.blocklist.updated", {"domain": domain})
    await ctx.commit()
    await sync_sinkhole(ctx)
    return row_to_out(row, allow)


# Before /blocklist/{entry_id}: the same method and prefix.
_IMPORTED = DnsBlocklistEntry.added_by.startswith(imports.IMPORTED_BY, autoescape=True)


@router.get("/blocklist/import-batches", response_model=list[ImportBatchOut])
async def list_import_batches(ctx: Ctx = Depends(require(READ))) -> list[ImportBatchOut]:
    """The imports on the blocklist, newest first: one row per import (its entries share addedBy and addedAt), with
    how many of its entries are still there."""
    rows = await ctx.db.execute(
        select(DnsBlocklistEntry.added_by, DnsBlocklistEntry.added_at, func.count())
        .where(DnsBlocklistEntry.org_id == ctx.org_id, _IMPORTED)
        .group_by(DnsBlocklistEntry.added_by, DnsBlocklistEntry.added_at)
        .order_by(DnsBlocklistEntry.added_at.desc(), DnsBlocklistEntry.added_by)
        .limit(1000)
    )
    return [ImportBatchOut(addedBy=by, addedAt=at, entries=n) for by, at, n in rows]


@router.delete("/blocklist/import-batches", response_model=DeletedOut)
async def delete_import_batch(
    ctx: Ctx = Depends(require(WRITE)),
    added_by: str = Query(..., min_length=1, max_length=200, description="addedBy of the import (list_import_batches)"),
    added_at: datetime = Query(..., description="addedAt of the import"),
) -> DeletedOut:
    """Remove every entry one import added that is still on the blocklist (hand-added entries are never touched)."""
    result = await ctx.db.execute(
        delete(DnsBlocklistEntry)
        .where(DnsBlocklistEntry.org_id == ctx.org_id, _IMPORTED, DnsBlocklistEntry.added_by == added_by,
               DnsBlocklistEntry.added_at == added_at)
        .execution_options(synchronize_session=False)
    )
    deleted = result.rowcount or 0  # type: ignore[attr-defined]
    if not deleted:
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "import not found", entity="import")
    ctx.audit("dns.blocklist.import_delete", None, {"addedBy": added_by, "addedAt": added_at.isoformat(), "deleted": deleted},
              target_type="dns_blocklist")
    ctx.emit("dns.blocklist.updated", {"deleted": deleted})
    await ctx.commit()
    await sync_sinkhole(ctx)
    return DeletedOut(deleted=deleted)


@router.delete("/blocklist/{entry_id}", status_code=204)
async def delete_entry(entry_id: str, ctx: Ctx = Depends(require(WRITE))):
    row = await ctx.get(DnsBlocklistEntry, _parse_id(entry_id, "DnsBlocklistEntry"))
    ctx.audit("dns.blocklist.delete", row, {"domain": row.domain})
    ctx.emit("dns.blocklist.updated", {"domain": row.domain})
    await ctx.db.delete(row)
    await ctx.commit()
    await sync_sinkhole(ctx)


def _jobs(request: Request) -> imports.ImportJobs:
    return request.app.state.registry.get("dns").imports


def _job_out(job: imports.ImportJob) -> ImportJobOut:
    return ImportJobOut(
        id=job.id, state=job.state, progress=round(job.progress, 3), file_bytes=job.file_bytes,
        progress_current=job.progress_current, progress_total=job.progress_total,
        new=len(job.new) if job.added is None else job.added, existing=len(job.existing), skipped=len(job.skipped),
        added=job.added, sync_ok=job.sync_ok, error=ImportErrorOut(**job.error) if job.error else None,
    )


def _own_job(request: Request, ctx: Ctx, job_id: str) -> imports.ImportJob:
    job = _jobs(request).get(job_id, ctx.org_id, ctx.principal.id)
    if job is None:
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "import not found", entity="import")
    return job


@router.post("/blocklist/imports", response_model=ImportJobOut, status_code=202)
async def start_import(request: Request, ctx: Ctx = Depends(require(WRITE))):
    """Upload a hosts, domain-only or Adblock list (raw body). Checking runs in the
    background; poll the job. One import per person (see imports.py)."""
    content = await read_limited(request, imports.MAX_IMPORT_BYTES)
    job = imports.ImportJob(org_id=ctx.org_id, owner_id=ctx.principal.id, owner_name=ctx.principal.name,
                            file_bytes=len(content))
    match _jobs(request).add(job):
        case "dns.import_in_progress":
            raise AppError(status.HTTP_429_TOO_MANY_REQUESTS, "dns.import_in_progress",
                           "your previous import is still being checked or saved; wait until it's finished")
        case "dns.too_many_imports":
            raise AppError(status.HTTP_429_TOO_MANY_REQUESTS, "dns.too_many_imports",
                           "too many imports at once in this school; try again in a few minutes",
                           max=imports.MAX_JOBS_PER_ORG)
    _jobs(request).run(imports.check(job, content))
    return _job_out(job)


@router.get("/blocklist/imports/{job_id}", response_model=ImportJobOut)
async def import_status(job_id: str, request: Request, ctx: Ctx = Depends(require(WRITE))):
    return _job_out(_own_job(request, ctx, job_id))


@router.get("/blocklist/imports/{job_id}/domains", response_model=Page[str])
async def import_domains(
    job_id: str,
    request: Request,
    ctx: Ctx = Depends(require(WRITE)),
    kind: Literal["new", "existing", "skipped"] = "new",
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> Page[str]:
    """One page of the preview: what the import adds, what's already listed, what's skipped."""
    job = _own_job(request, ctx, job_id)
    domains = {"new": job.new, "existing": job.existing, "skipped": job.skipped}[kind]
    return Page(items=domains[offset:offset + limit], total=len(domains))


@router.post("/blocklist/imports/{job_id}/confirm", response_model=ImportJobOut, status_code=202)
async def confirm_import(job_id: str, request: Request, ctx: Ctx = Depends(require(WRITE))):
    """Add the new domains (in the background; poll the job)."""
    job = _own_job(request, ctx, job_id)
    if job.state != "ready":
        raise AppError(status.HTTP_409_CONFLICT, "dns.import_not_ready", f"the import is {job.state}", state=job.state)
    if not job.new:
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "dns.no_valid_domains", "no new domains to import")
    p = ctx.principal
    actor = imports.Actor(kind=p.kind, id=str(p.id), name=p.name, ip=client_ip(request),
                          user_agent=(request.headers.get("user-agent") or "")[:400] or None)
    job.state, job.progress = "saving", 0.0
    _jobs(request).run(imports.save(job, actor, request.app.state.bus, _sync_for_jobs))
    return _job_out(job)


async def _sync_for_jobs(org_id: uuid.UUID) -> None:
    await sync_org(org_id)  # looked up at call time (tests replace sync_org)


@router.delete("/blocklist/imports/{job_id}", status_code=204)
async def cancel_import(job_id: str, request: Request, ctx: Ctx = Depends(require(WRITE))):
    job = _own_job(request, ctx, job_id)
    if job.state in ("saving", "syncing"):
        raise AppError(status.HTTP_409_CONFLICT, "dns.import_running", "the import is being saved; it can't be stopped now")
    _jobs(request).remove(job.id)


# --------------------------------------------------------------------------- allowlist


@router.get("/allowlist", response_model=AllowlistOut)
async def list_allowlist(ctx: Ctx = Depends(require(READ))):
    return AllowlistOut(
        entries=[allow_to_out(r) for r in await _allowlist(ctx)],
        public_suffixes=public_suffix_count(),
        public_suffix_source=public_suffix_source(),
    )


@router.post("/allowlist", response_model=AllowEntryOut, status_code=201)
async def create_allow_entry(body: AllowIn, ctx: Ctx = Depends(require(WRITE))):
    domain = _valid_domain(body.domain)
    row = DnsAllowlistEntry(
        org_id=ctx.org_id,
        domain=domain,
        include_subdomains=body.include_subdomains,
        reason=body.reason,
        added_by=ctx.principal.name,
        added_at=datetime.now(UTC),
    )
    ctx.db.add(row)
    try:
        await ctx.db.flush()
    except IntegrityError as exc:
        await ctx.db.rollback()
        raise AppError(status.HTTP_409_CONFLICT, "dns.allow_exists", "domain is already on the allowlist") from exc
    ctx.audit("dns.allowlist.create", row, {"domain": domain, "include_subdomains": row.include_subdomains})
    ctx.emit("dns.allowlist.updated", {"domain": domain})
    await ctx.commit()
    await sync_sinkhole(ctx)
    return allow_to_out(row)


@router.delete("/allowlist/{entry_id}", status_code=204)
async def delete_allow_entry(entry_id: str, ctx: Ctx = Depends(require(WRITE))):
    row = await ctx.get(DnsAllowlistEntry, _parse_id(entry_id, "DnsAllowlistEntry"))
    ctx.audit("dns.allowlist.delete", row, {"domain": row.domain})
    ctx.emit("dns.allowlist.updated", {"domain": row.domain})
    await ctx.db.delete(row)
    await ctx.commit()
    await sync_sinkhole(ctx)


@router.get("/check", response_model=dict)
async def check_domain(domain: str, ctx: Ctx = Depends(require(READ))) -> dict:
    """Would this domain be blocked right now? (Same decision as the sinkhole.)"""
    d = normalize_domain(domain)
    if d is None:
        raise AppError(status.HTTP_422_UNPROCESSABLE_CONTENT, "dns.invalid_domain", "invalid domain")
    labels = d.split(".")
    candidates = [".".join(labels[i:]) for i in range(len(labels))]  # the domain and its parents
    block_rows = await ctx.db.execute(ctx.select(DnsBlocklistEntry).where(DnsBlocklistEntry.domain.in_(candidates)))
    allow, block = by_domain(await _allowlist(ctx)), by_domain(block_rows.scalars())
    entry = blocked_by(d, allow, block)
    covering = match(d, allow)
    return {
        "domain": d,
        "blocked": entry is not None,
        "blocked_by": entry.domain if entry else None,
        "builtin": isinstance(entry, BuiltinBlock),
        "allowed_by": "public_suffix" if is_public_suffix(d) else (covering.domain if covering else None),
    }


@router.get("/status", response_model=SyncStatusOut)
async def sync_status(ctx: Ctx = Depends(require(READ))):
    count = await ctx.db.scalar(select(func.count()).where(DnsBlocklistEntry.org_id == ctx.org_id))
    allowed = await ctx.db.scalar(select(func.count()).where(DnsAllowlistEntry.org_id == ctx.org_id))
    language = (await _dns_settings(ctx.db, ctx.org_id)).block_page_language
    sinkhole_url = ""
    try:
        target = await sinkhole_target(ctx.db, ctx.org_id)
        sinkhole_url = target.url
        await ctx.db.rollback()  # read only: the connection goes back to the pool while the sinkhole is asked (up to 3 s)
        sync_configured = await sinkhole_answers(target)
    except httpx.HTTPError:  # SinkholeNotConfigured
        sync_configured = False
    return SyncStatusOut(
        entries=count or 0,
        allowlist_entries=allowed or 0,
        builtin_blocklist=list(BUILTIN_BLOCKLIST),
        sinkhole_url=sinkhole_url,
        sync_configured=sync_configured,
        block_page_language=language,
        max_entries=imports.MAX_BLOCKLIST_ENTRIES,
        sync_too_large=ctx.org_id in _too_large,
    )
