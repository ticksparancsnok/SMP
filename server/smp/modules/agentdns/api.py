# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Agent DNS endpoints (mounted at /api/v1/agentdns).

For agents (signed requests, see proxy.py for how they are checked):
    POST /agent/query   one DNS query in wire format (application/dns-message), the answer back

For people:
    GET  /status        per computer: is the resolver on for it, and its failure mode (Devices page)
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import select

from smp.core.context import Ctx, require
from smp.core.errors import AppError
from smp.core.models import Device, Policy, PolicyAssignment
from smp.modules.agentdns import KIND, effective_policy
from smp.modules.agentdns.proxy import MAX_QUERY, DohProxy, check_query

router = APIRouter()

# Same scope as the Devices list (and the tunnel's status): whoever may see a computer there,
# and only those computers. It shows nothing beyond what the policies they can read imply.
READ_DEVICES = "core.devices.read"
CONTENT_TYPE = "application/dns-message"


def _proxy(request: Request) -> DohProxy:
    return request.app.state.registry.get(KIND).proxy


async def _read_body(request: Request) -> bytes:
    """The body, refusing to read more than a query can be (the proxy in front has its own limit)."""
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > MAX_QUERY:
            raise AppError(status.HTTP_400_BAD_REQUEST, "agentdns.bad_query", "the DNS query is too long")
    return bytes(buf)


@router.post("/agent/query", include_in_schema=False)
async def query(request: Request) -> Response:
    """Answer is the sinkhole's, byte for byte. Errors: 401 not a known, signed device; 403 the
    resolver is off for it; 400 not a single plain query; 415 wrong content type; 502/504 the
    sinkhole is unreachable / silent; 503 too many queries at once."""
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != CONTENT_TYPE:
        raise AppError(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "agentdns.bad_content_type", f"expected {CONTENT_TYPE}")
    proxy = _proxy(request)
    body = await _read_body(request)
    path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    entry = await proxy.authenticate(request.method, path, request.headers, body)
    if not entry.enabled:
        raise AppError(status.HTTP_403_FORBIDDEN, "agentdns.not_enabled", "DNS filtering is not enabled for this computer")
    try:
        check_query(body)
    except ValueError as e:
        raise AppError(status.HTTP_400_BAD_REQUEST, "agentdns.bad_query", str(e)) from None
    answer = await proxy.resolve(entry.upstream, body)
    return Response(answer, media_type=CONTENT_TYPE, headers={"Cache-Control": "no-store"})


# --------------------------------------------------------------------------- status


class DeviceDns(BaseModel):
    device_id: uuid.UUID
    enabled: bool  # the resolver is on for it by policy
    failure_mode: str | None = None  # fail_open / fail_closed while it is on


@router.get("/status", response_model=list[DeviceDns])
async def dns_status(ctx: Ctx = Depends(require(READ_DEVICES, any_room=True))) -> list[DeviceDns]:
    stmt = ctx.select(Device).order_by(Device.hostname)
    if (rooms := ctx.principal.rooms_with(READ_DEVICES)) is not None:  # as in the Devices list
        stmt = stmt.where(Device.room_id.in_(rooms))
    devices = list((await ctx.db.execute(stmt)).scalars())
    # Nobody assigned the policy yet (the usual case): off for all, without a lookup per computer.
    any_policy = await ctx.db.scalar(
        select(PolicyAssignment.id).join(Policy, Policy.id == PolicyAssignment.policy_id)
        .where(PolicyAssignment.org_id == ctx.org_id, Policy.kind == KIND).limit(1)
    ) is not None
    out: list[DeviceDns] = []
    for d in devices:
        policy = await effective_policy(ctx.db, d) if any_policy else None
        on = policy is not None and policy.enabled
        out.append(DeviceDns(device_id=d.id, enabled=on, failure_mode=policy.failure_mode if on and policy else None))
    return out
