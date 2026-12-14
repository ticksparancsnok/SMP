# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Agent DNS endpoints (mounted at /api/v1/agentdns).

For agents (signed requests, see proxy.py for how they are checked):
    POST /agent/query   one DNS query in wire format (application/dns-message), the answer back
    POST /agent/state   what the agent is doing (JSON, answer 204): shown in GET /status

For people:
    GET  /status        per computer: is the resolver on for it, and its failure mode (Devices page)
"""

from __future__ import annotations

import time
import uuid
from collections import Counter
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from smp.core.context import Ctx, client_ip, require
from smp.core.errors import AppError
from smp.core.models import Device, DeviceStatus, Policy, PolicyAssignment
from smp.modules.agent import crypto
from smp.modules.agent.api import _json
from smp.modules.agentdns import KIND, AgentDnsModule, effective_policy, load_settings, unfiltered_target
from smp.modules.agentdns.proxy import MAX_QUERY, DohProxy, blocked_answer, check_query, unauthorized

router = APIRouter()

# Same scope as the Devices list (and the tunnel's status): whoever may see a computer there,
# and only those computers. It shows nothing beyond what the policies they can read imply.
READ_DEVICES = "core.devices.read"
CONTENT_TYPE = "application/dns-message"
MAX_STATE = 4096  # bytes: the report is a few short fields
MAX_REPORTS = 20_000  # devices kept in memory (AgentDnsModule.reports); when full, the biggest unit gives way
REPORT_GRACE = 11 * 60.0  # seconds after the server's start: the agents' 10-minute report interval and a minute more


def _module(request: Request) -> AgentDnsModule:
    return request.app.state.registry.get(KIND)


def _proxy(request: Request) -> DohProxy:
    return _module(request).proxy


async def _read_body(request: Request, limit: int = MAX_QUERY) -> bytes:
    """The body, refusing to read more than a query can be (the proxy in front has its own limit)."""
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            raise AppError(status.HTTP_400_BAD_REQUEST, "agentdns.bad_query", "the request is too long")
    return bytes(buf)


@router.post("/agent/query", include_in_schema=False)
async def query(request: Request) -> Response:
    """Answer is the sinkhole's, byte for byte (but for a name on the computer's own extra block list, or outside its
    allow-only set, answered here like the sinkhole answers a blocked name). Errors: 401 not a known, signed device; 403 the
    resolver is off for it; 400 not a single plain query; 415 wrong content type; 502/504 the
    sinkhole is unreachable / silent; 503 too many queries at once."""
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != CONTENT_TYPE:
        raise AppError(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "agentdns.bad_content_type", f"expected {CONTENT_TYPE}")
    proxy = _proxy(request)
    body = await _read_body(request)
    path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    entry = await proxy.authenticate(request.method, path, request.headers, body, client=client_ip(request))
    if not entry.enabled:
        raise AppError(status.HTTP_403_FORBIDDEN, "agentdns.not_enabled", "DNS filtering is not enabled for this computer")
    try:
        check_query(body)
    except ValueError as e:
        raise AppError(status.HTTP_400_BAD_REQUEST, "agentdns.bad_query", str(e)) from None
    answer = None
    if entry.unfiltered is not None:  # a staff PC: the unfiltered upstream, the filtered path when that fails
        answer = await proxy.resolve_unfiltered(entry.unfiltered, body, entry.org_id)
    if answer is None:  # not unfiltered (or the unfiltered path failed): allow-only (never for staff), the extra block list of its place, then the sinkhole
        if entry.allow_only is not None and entry.unfiltered is None:
            answer = blocked_answer(body, entry.allow_only, allow_only=True)
        if answer is None and entry.extra_block:
            answer = blocked_answer(body, entry.extra_block)
    if answer is None:
        answer = await proxy.resolve(entry.upstream, body, entry.org_id)
    return Response(answer, media_type=CONTENT_TYPE, headers={"Cache-Control": "no-store"})


class StateIn(BaseModel):
    state: str = Field(min_length=1, max_length=32)  # active | bind_failed | adapter_failed | off; others kept as sent
    error: str | None = Field(None, max_length=500)
    route: str | None = Field(None, max_length=16)  # lan | tunnel | doh
    unfiltered: bool = False
    config_version: str | None = Field(None, max_length=64)
    # Browser block list entries the agent dropped (it keeps the rest); newer agents only, empty when none.
    browser_list_problem: str | None = Field(None, max_length=500)


class Reported(StateIn):
    received_at: datetime
    org_id: uuid.UUID | None = Field(None, exclude=True)  # kept for AgentDnsModule._modules_changed, never sent out


@router.post("/agent/state", status_code=status.HTTP_204_NO_CONTENT, include_in_schema=False)
async def report_state(request: Request) -> Response:
    """The agent's own view of its resolver (it sends this on every change and every 10 minutes). Signed
    like a query (over the path with its query string), and, unlike a query, refused when the same signed request
    comes again (the agent module's replay guard, as for every other agent request); the latest report per
    device is kept in memory."""
    proxy = _proxy(request)
    body = await _read_body(request, MAX_STATE)
    path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    entry = await proxy.authenticate(request.method, path, request.headers, body)
    _first_time(request)
    reports = _module(request).reports
    reports.pop(entry.device_id, None)  # re-inserted last: the oldest go first when full
    reports[entry.device_id] = Reported(**_json(body, StateIn).model_dump(), received_at=datetime.now(UTC), org_id=entry.org_id)
    if len(reports) > MAX_REPORTS:
        _make_room(reports)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def _first_time(request: Request) -> None:
    """401 unless this request's signature is new (the agent module's replay guard, shared with every agent
    endpoint that changes something)."""
    key = crypto.replay_key(request.headers.get("x-smp-signature", ""))
    if key is None or not request.app.state.registry.get("agent").replay.first_time(key.hex()):
        raise unauthorized("replayed")


def _make_room(reports: dict[uuid.UUID, Reported]) -> None:
    """Drop the oldest reports of the unit that has the most, until MAX_REPORTS are left: a unit with many PCs
    never pushes out the reports of a smaller one."""
    counts = Counter(r.org_id for r in reports.values())
    while len(reports) > MAX_REPORTS:
        biggest = counts.most_common(1)[0][0]
        oldest = next(d for d, r in reports.items() if r.org_id == biggest)
        del reports[oldest]
        counts[biggest] -= 1


# --------------------------------------------------------------------------- status


class DeviceDns(BaseModel):
    device_id: uuid.UUID
    enabled: bool  # the resolver is on for it by policy
    failure_mode: str | None = None  # fail_open / fail_closed while it is on
    unfiltered: bool = False  # a staff member is logged in and their queries skip the filter now
    reported: Reported | None = None  # the agent's own report, if it sent one since the server started
    # No report yet, and the server started less than REPORT_GRACE ago: the agents re-send every 10 minutes, so
    # this one has not had its turn (an absent report is no sign of an old agent or a broken resolver yet).
    awaiting_report: bool = False


# How many computers one status request may name (the Devices page asks for the rows it shows, in chunks).
STATUS_IDS_MAX = 200


@router.get("/status", response_model=list[DeviceDns])
async def dns_status(
    ctx: Ctx = Depends(require(READ_DEVICES, any_room=True)),
    device_id: list[uuid.UUID] = Query(
        default=[], max_length=STATUS_IDS_MAX, description="only these computers (repeat the parameter); none: every one"
    ),
) -> list[DeviceDns]:
    stmt = ctx.select(Device).order_by(Device.hostname)
    if (rooms := ctx.principal.rooms_with(READ_DEVICES)) is not None:  # as in the Devices list
        stmt = stmt.where(Device.room_id.in_(rooms))
    if device_id:
        stmt = stmt.where(Device.id.in_(device_id))
    devices = list((await ctx.db.execute(stmt)).scalars())
    # Nobody assigned the policy yet (the usual case): off for all, without a lookup per computer.
    any_policy = await ctx.db.scalar(
        select(PolicyAssignment.id).join(Policy, Policy.id == PolicyAssignment.policy_id)
        .where(PolicyAssignment.org_id == ctx.org_id, Policy.kind == KIND).limit(1)
    ) is not None
    settings = await load_settings(ctx.db, ctx.org_id) if any_policy else None
    module = _module(ctx.request)
    reports = module.reports
    grace = time.monotonic() - module.started < REPORT_GRACE
    out: list[DeviceDns] = []
    for d in devices:
        # A retired computer runs no resolver: no policy is looked up for it.
        policy = await effective_policy(ctx.db, d) if any_policy and d.status != DeviceStatus.RETIRED else None
        on = policy is not None and policy.enabled
        unfiltered = (policy is not None and on and settings is not None
                      and await unfiltered_target(ctx.db, ctx.registry, d, settings) is not None)
        out.append(DeviceDns(device_id=d.id, enabled=on, failure_mode=policy.failure_mode if on and policy else None,
                             unfiltered=unfiltered, reported=reports.get(d.id),
                             awaiting_report=grace and on and d.id not in reports))
    return out
