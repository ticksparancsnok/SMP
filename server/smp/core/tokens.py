# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""API token housekeeping."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any

from fastapi import status
from sqlalchemy import select

from smp.core.context import Ctx, principal_for_user, session_token
from smp.core.db import utcnow
from smp.core.errors import AppError
from smp.core.models import ApiToken, AuthSession, User
from smp.core.security import hash_token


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


async def _lock_user(ctx: Ctx, user_id: uuid.UUID) -> None:
    """Lock the user's row until the caller's commit, before their tokens are looked up. A token the user is
    creating meanwhile holds a share lock on it (check_creator): either it is stored first and found here, or it
    waits and sees the change."""
    await ctx.db.execute(select(User.id).where(User.id == user_id).with_for_update())


async def check_creator(ctx: Ctx, permissions: Iterable[str]) -> None:
    """For a token a signed-in user creates: check the user's rights again on what is stored now, with their row
    share-locked until the commit. A demotion, a disable, a password reset or a delete may have been committed
    since the request was authenticated; each of them locks the row (delete_tokens_of, revoke_tokens_of) before it
    removes the user's tokens, so a token is either made first and removed with the others, or refused here.
    401 when the account or this session is gone or disabled, 403 for a permission the user no longer has."""
    p = ctx.principal
    user = (
        await ctx.db.execute(
            select(User).where(User.id == p.id).with_for_update(read=True).execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    session = None
    if cookie := session_token(ctx.request):  # a password reset ends every session
        session = await ctx.db.scalar(
            select(AuthSession.id).where(
                AuthSession.user_id == p.id, AuthSession.token_hash == hash_token(cookie[0]), AuthSession.expires_at > utcnow()
            )
        )
    if user is None or user.disabled or session is None:
        raise AppError(status.HTTP_401_UNAUTHORIZED, "auth.not_authenticated", "not authenticated")
    await ctx.db.refresh(user, ["roles"])
    fresh = await principal_for_user(ctx.db, user, ctx.registry)
    for perm in permissions:
        if not fresh.can(perm):
            raise AppError(status.HTTP_403_FORBIDDEN, "permission.missing", f"missing permission {perm}", permission=perm)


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
    await _lock_user(ctx, user_id)
    doomed = await _tokens_from(ctx, {user_id})
    for t in doomed.values():
        await ctx.db.delete(t)
    return _described(doomed, user_id)


async def revoke_tokens_of(ctx: Ctx, user_id: uuid.UUID) -> list[dict[str, Any]]:
    """Revoke every API token the user created that still works, and the tokens those
    created (a disabled account or a reset password must not leave its tokens behind).
    They stay listed, as revoked. Runs in the caller's transaction; returns what was
    revoked, described as by delete_tokens_of."""
    await _lock_user(ctx, user_id)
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
