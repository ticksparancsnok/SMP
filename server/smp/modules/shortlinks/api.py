# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import html
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import AfterValidator, AnyHttpUrl, BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text, update

from smp.core.context import Ctx, principal_for_user, public_ctx, require
from smp.core.db import utcnow
from smp.core.errors import AppError
from smp.core.models import User
from smp.modules.shortlinks import ShortlinksSettings
from smp.modules.shortlinks.models import ShortLink

router = APIRouter()  # mounted at /api/v1/shortlinks
public_router = APIRouter()  # mounted at /

CREATE = "shortlinks.links.create"
MANAGE_ALL = "shortlinks.links.manage_all"
_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789"  # no 0/o/1/l: codes get read aloud in class


def _sane_expiry(v: datetime | None) -> datetime | None:
    """An expiry the database can store: in UTC, years 2000-9999 (`0001-01-01T00:00+14:00` is no date in UTC)."""
    if v is None:
        return None
    try:
        utc = v.astimezone(UTC) if v.tzinfo is not None else v.replace(tzinfo=UTC)
    except OverflowError:
        raise ValueError("not a usable date") from None
    if not 2000 <= utc.year <= 9998:
        raise ValueError("not a usable date")
    return utc


Expiry = Annotated[datetime | None, AfterValidator(_sane_expiry)]


class LinkIn(BaseModel):
    target_url: AnyHttpUrl  # http/https only; rejects javascript: and friends
    # Shown as typed; followed whatever the case (codes are read aloud), so two codes may not differ only in case.
    code: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{3,64}$")
    title: str = Field("", max_length=200)
    expires_at: Expiry = None


class LinkUpdate(BaseModel):
    target_url: AnyHttpUrl | None = None
    title: str | None = Field(None, max_length=200)
    expires_at: Expiry = None
    disabled: bool | None = None


class LinkOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    code: str
    target_url: str
    title: str
    owner_id: uuid.UUID | None
    expires_at: datetime | None
    disabled: bool
    clicks: int
    created_at: datetime


async def _own_link(ctx: Ctx, link_id: uuid.UUID) -> ShortLink:
    link = await ctx.get(ShortLink, link_id)
    if link.owner_id != ctx.principal.id and not ctx.principal.can(MANAGE_ALL):
        raise AppError(status.HTTP_404_NOT_FOUND, "not_found", "ShortLink not found", entity="ShortLink")
    return link


@router.get("/links", response_model=list[LinkOut])
async def list_links(all: bool = False, ctx: Ctx = Depends(require(CREATE))):
    stmt = ctx.select(ShortLink).order_by(ShortLink.created_at.desc())
    if not (all and ctx.principal.can(MANAGE_ALL)):
        stmt = stmt.where(ShortLink.owner_id == ctx.principal.id)
    return list((await ctx.db.execute(stmt)).scalars())


@router.post("/links", response_model=LinkOut, status_code=201)
async def create_link(body: LinkIn, ctx: Ctx = Depends(require(CREATE))):
    settings: ShortlinksSettings = await ctx.settings("shortlinks")  # type: ignore[assignment]
    # One create at a time per school: the count below and the code check are then true when the row is added
    # (parallel creates can't each pass a limit only one of them may).
    await ctx.db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {
        "k": int.from_bytes(ctx.org_id.bytes[:8], "big", signed=True) ^ 0x53484F5254})  # "SHORT"
    owned = await ctx.db.scalar(
        select(func.count()).where(ShortLink.org_id == ctx.org_id, ShortLink.owner_id == ctx.principal.id)
    )
    if (owned or 0) >= settings.max_links_per_user:
        raise AppError(
            status.HTTP_409_CONFLICT, "shortlinks.limit_reached", "link limit reached", max=settings.max_links_per_user
        )

    expires_at = body.expires_at
    if expires_at is None and settings.default_expiry_days:
        expires_at = utcnow() + timedelta(days=min(settings.default_expiry_days, 36500))  # (a date the database can store)

    code = body.code or "".join(secrets.choice(_ALPHABET) for _ in range(6))
    if await ctx.db.scalar(select(ShortLink.id).where(ShortLink.org_id == ctx.org_id,
                                                      func.lower(ShortLink.code) == code.lower()).limit(1)) is not None:
        raise AppError(status.HTTP_409_CONFLICT, "shortlinks.code_taken", "this code is taken (also in other letter case)")
    link = ShortLink(
        org_id=ctx.org_id,
        code=code,
        target_url=str(body.target_url),
        title=body.title,
        owner_id=ctx.principal.id,
        expires_at=expires_at,
    )
    ctx.db.add(link)
    await ctx.db.flush()  # duplicate code -> IntegrityError -> 409
    ctx.audit("shortlinks.link.create", link, {"code": code, "target_url": link.target_url})
    ctx.emit("shortlinks.link.created", {"id": str(link.id), "code": code})
    await ctx.commit()
    return link


@router.patch("/links/{link_id}", response_model=LinkOut)
async def update_link(link_id: uuid.UUID, body: LinkUpdate, ctx: Ctx = Depends(require(CREATE))):
    link = await _own_link(ctx, link_id)
    changes = body.model_dump(mode="json", exclude_unset=True)
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(link, k, str(v) if k == "target_url" and v is not None else v)
    ctx.audit("shortlinks.link.update", link, changes)
    await ctx.commit()
    return link


@router.delete("/links/{link_id}", status_code=204)
async def delete_link(link_id: uuid.UUID, ctx: Ctx = Depends(require(CREATE))):
    link = await _own_link(ctx, link_id)
    ctx.audit("shortlinks.link.delete", link, {"code": link.code, "target_url": link.target_url})
    ctx.emit("shortlinks.link.deleted", {"id": str(link.id), "code": link.code})
    await ctx.db.delete(link)
    await ctx.commit()


async def _owner_stands_behind(ctx: Ctx, link: ShortLink) -> bool:
    """A link redirects only while the person who made it still may make links: it exists (a deleted user's links
    have no owner), isn't disabled, and still has the permission (not demoted to student, say). Their links come back
    when that is true again."""
    if link.owner_id is None:
        return False
    owner = await ctx.db.get(User, link.owner_id)
    if owner is None or owner.disabled or owner.org_id != ctx.org_id:
        return False
    return (await principal_for_user(ctx.db, owner, ctx.registry)).can(CREATE)


@public_router.get("/s/{code}", include_in_schema=False)
async def follow(code: str, request: Request, ctx: Ctx = Depends(public_ctx)) -> Response:
    """Redirect to the link's target. The code is matched whatever its letter case. No such link (or it is off,
    expired, or its owner may no longer make links): a page in the visitor's language for browsers, JSON otherwise."""
    now = utcnow()
    link = (await ctx.db.execute(
        select(ShortLink).where(ShortLink.org_id == ctx.org_id, func.lower(ShortLink.code) == code.lower())
        .order_by((ShortLink.code == code).desc()).limit(1)  # (an old pair differing only in case: the exact one)
    )).scalar_one_or_none()
    if (link is None or link.disabled or (link.expires_at is not None and link.expires_at <= now)
            or not await _owner_stands_behind(ctx, link)):
        if "text/html" in request.headers.get("accept", ""):
            return _not_found_page(request)
        raise AppError(status.HTTP_404_NOT_FOUND, "shortlinks.not_found_or_expired", "link not found or expired")
    await ctx.db.execute(update(ShortLink).where(ShortLink.id == link.id).values(clicks=ShortLink.clicks + 1))
    target = link.target_url
    await ctx.commit()
    return RedirectResponse(target, status_code=status.HTTP_302_FOUND)


_PAGE = {
    "hu": ("A link nem működik", "Ez a rövid link nem létezik, lejárt vagy ki van kapcsolva.",
           "Ellenőrizd, hogy jól írtad-e be, vagy kérj új linket a tanárodtól."),
    "en": ("This link doesn't work", "This short link doesn't exist, has expired or was switched off.",
           "Check that you typed it correctly, or ask your teacher for a new link."),
}


def _language(request: Request) -> str:
    """Hungarian or English, as the browser prefers (Accept-Language); Hungarian when it names neither."""
    best, best_q = "hu", -1.0
    for part in request.headers.get("accept-language", "").split(","):
        tag, _, params = part.strip().partition(";")
        lang = tag.strip().lower().split("-")[0]
        try:
            q = float(params.strip()[2:]) if params.strip().startswith("q=") else 1.0
        except ValueError:
            q = 0.0
        if lang in _PAGE and q > best_q:
            best, best_q = lang, q
    return best


def _not_found_page(request: Request) -> HTMLResponse:
    lang = _language(request)
    title, line1, line2 = (html.escape(x) for x in _PAGE[lang])
    page = (f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title>'
            '<style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222}'
            'h1{font-size:1.4rem}</style></head>'
            f'<body><h1>{title}</h1><p>{line1}</p><p>{line2}</p></body></html>')
    return HTMLResponse(page, status_code=status.HTTP_404_NOT_FOUND, headers={"Cache-Control": "no-store"})
