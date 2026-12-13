# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""API token housekeeping."""

from __future__ import annotations

import uuid
from typing import Any

from smp.core.context import Ctx
from smp.core.db import utcnow
from smp.core.models import ApiToken


async def _tokens_from(ctx: Ctx, creators: set[uuid.UUID]) -> dict[uuid.UUID, ApiToken]:
    """Every API token created by `creators` (user or token ids), including tokens created
    *by* those tokens, and so on (a token with core.tokens.manage can mint more)."""
    found: dict[uuid.UUID, ApiToken] = {}
    while creators:
        rows = await ctx.db.execute(ctx.select(ApiToken).where(ApiToken.created_by.in_(creators)))
        new = [t for t in rows.scalars() if t.id not in found]
        found.update((t.id, t) for t in new)
        creators = {t.id for t in new}
    return found


def _described(tokens: dict[uuid.UUID, ApiToken], user_id: uuid.UUID) -> list[dict[str, Any]]:
    """A non-sensitive description of `tokens`, for the audit log: id, name and permissions.
    Never the token, its hash or its prefix."""
    return [
        {
            "id": str(t.id),
            "name": t.name,
            "permissions": t.permissions,
            "created_by_token": t.created_by != user_id,
            "was_revoked": t.revoked_at is not None,
        }
        for t in sorted(tokens.values(), key=lambda t: t.created_at)
    ]


async def delete_tokens_of(ctx: Ctx, user_id: uuid.UUID) -> list[dict[str, Any]]:
    """Delete every API token the user created, including tokens created *by* those
    tokens (a token with core.tokens.manage can mint more; they would otherwise
    outlive the person behind them). Runs in the caller's transaction.

    Returns a non-sensitive description of what was deleted, for the audit log: id,
    name and permissions. Never the token, its hash or its prefix."""
    doomed = await _tokens_from(ctx, {user_id})
    for t in doomed.values():
        await ctx.db.delete(t)
    return _described(doomed, user_id)


async def revoke_tokens_of(ctx: Ctx, user_id: uuid.UUID) -> list[dict[str, Any]]:
    """Revoke every API token the user created that still works, and the tokens those
    created (a disabled account or a reset password must not leave its tokens behind).
    They stay listed, as revoked. Runs in the caller's transaction; returns what was
    revoked, described as by delete_tokens_of."""
    now = utcnow()
    revoked = {i: t for i, t in (await _tokens_from(ctx, {user_id})).items() if t.revoked_at is None}
    described = _described(revoked, user_id)
    for t in revoked.values():
        t.revoked_at = now
    return described


async def revoke_children(ctx: Ctx, token: ApiToken) -> list[ApiToken]:
    """Revoke the tokens `token` created, and the tokens those created, that still work:
    revoking a token also revokes everything minted with it. Runs in the caller's
    transaction; returns the tokens it revoked."""
    now = utcnow()
    revoked = [t for t in (await _tokens_from(ctx, {token.id})).values() if t.revoked_at is None]
    for t in revoked:
        t.revoked_at = now
    return sorted(revoked, key=lambda t: t.created_at)
