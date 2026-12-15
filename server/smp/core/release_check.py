# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The Versions page: what runs here (Version.toml) and whether GitHub has a newer release.

Looks only when an admin opens the page, and remembers the answer (a day's worth of nothing new is cheap to keep;
a failed look is retried soon). No internet is an answer too: `error` says so and the page still works.
What GitHub sends is untrusted: only a plain `vX.Y.Z` tag and a Version.toml that passes smp.version's rules count,
and the link is built here, never taken from the answer."""  # ruff: ignore[line-too-long]

import asyncio
import json
import re
import time
import tomllib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Literal

import httpx
from pydantic import BaseModel

from smp import version

REPO = "ticksparancsnok/SMP"
LATEST_URL = f"https://api.github.com/repos/{REPO}/releases/latest"  # never a draft or a prerelease
TOML_URL = f"https://raw.githubusercontent.com/{REPO}/{{tag}}/{version.FILE_NAME}"
RELEASE_URL = f"https://github.com/{REPO}/releases/tag/{{tag}}"
TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+)$")
TIMEOUT_S = 10.0
MAX_BYTES = 1024 * 1024
OK_CACHE_S = 6 * 3600
FAILED_CACHE_S = 15 * 60

Kind = Literal["major", "minor", "patch"]
Problem = Literal["unreachable", "bad_response"]


class UpdateOut(BaseModel):
    tag: str
    version: str
    kind: Kind  # major/minor: a new line of releases; patch: a fix of the running one
    url: str  # the release notes
    published_at: datetime | None
    components: dict[str, str]  # section of Version.toml -> version in that release


class VersionsOut(BaseModel):
    running: dict[str, str]  # section of Version.toml -> version here
    update: UpdateOut | None  # None: up to date, or the check failed (see `error`)
    checked_at: datetime | None  # None: never answered
    error: Problem | None


class _BadResponse(Exception):
    pass


_cache: tuple[float, VersionsOut] | None = None  # (monotonic time it expires, answer)
_lock = asyncio.Lock()


@asynccontextmanager
async def _client() -> AsyncIterator[httpx.AsyncClient]:  # tests replace this one
    async with httpx.AsyncClient(timeout=TIMEOUT_S, headers={"User-Agent": "smp-server"}) as c:
        yield c


async def _get(c: httpx.AsyncClient, url: str) -> bytes | None:
    """The body, or None for a 404. Anything else but a 200, or a body over MAX_BYTES, is a bad response."""  # ruff: ignore[docstring-missing-exception, line-too-long]
    async with c.stream("GET", url) as r:
        if r.status_code == httpx.codes.NOT_FOUND:
            return None
        if r.status_code != httpx.codes.OK:
            raise _BadResponse
        body = b""
        async for chunk in r.aiter_bytes():
            body += chunk
            if len(body) > MAX_BYTES:
                raise _BadResponse

    return body


def _kind(running: str, new: str) -> Kind:
    (a, b, _, _), (c, d, _, _) = version.sort_key(running), version.sort_key(new)
    return "major" if c != a else "minor" if d != b else "patch"


async def _look() -> UpdateOut | None:
    async with _client() as c:
        body = await _get(c, LATEST_URL)
        if body is None:  # no release published
            return None
        data = json.loads(body)
        if not isinstance(data, dict) or data.get("draft") or data.get("prerelease"):
            raise _BadResponse
        m = TAG_RE.match(str(data.get("tag_name")))
        if not m:
            raise _BadResponse
        tag, new = m.group(0), m.group(1)
        running = version.RELEASE_VERSION
        if version.sort_key(new) <= version.sort_key(running):
            return None
        toml = await _get(c, TOML_URL.format(tag=tag))
        if toml is None:
            raise _BadResponse
        components = version.parse(tomllib.loads(toml.decode()), tag)

    try:
        published = datetime.fromisoformat(str(data["published_at"])).astimezone(UTC)
    except (KeyError, ValueError):
        published = None

    return UpdateOut(tag=tag, version=new, kind=_kind(running, new), url=RELEASE_URL.format(tag=tag),
                     published_at=published, components=components)


async def check() -> VersionsOut:
    """The running versions and what GitHub offers. Never raises: a failed look is `error`."""
    global _cache  # noqa: PLW0603 - the one remembered answer
    async with _lock:
        if _cache and time.monotonic() < _cache[0]:
            return _cache[1].model_copy()
        out = VersionsOut(running=dict(version.VERSIONS), update=None, checked_at=datetime.now(UTC), error=None)
        try:
            out.update = await _look()
        except httpx.HTTPError:
            out.error = "unreachable"
        except (_BadResponse, ValueError, UnicodeError):  # JSONDecodeError, TOMLDecodeError and ours
            out.error = "bad_response"
        _cache = (time.monotonic() + (FAILED_CACHE_S if out.error else OK_CACHE_S), out)

    return out
