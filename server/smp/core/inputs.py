# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Checks every request input gets, and the shared string types of the request schemas.

Postgres can't store a NUL character in text (or in JSONB), so a value carrying one failed
deep inside a handler, with a 500 and a traceback in the log. `reject_nul` (a dependency
of every route, see main.py) answers 422 `input.invalid` first, for the path, the query
string and a JSON body FastAPI has read. What still reaches the database (an agent's
signed body, a value too long for its column, a number out of range) is answered 422
`input.invalid` by main.py's database error handler.

`check_timezone` is the test for a time zone name (schedules, `smp bootstrap --timezone`).

`Name` is the type of the names people give things (rooms, buildings, groups, policies,
schedules): stripped, in Unicode NFC (so a name typed on a Mac is the same name as one
typed on Windows), without control characters, 1 to 200 characters (the columns).
"""

import re
import unicodedata
from datetime import UTC, datetime
from functools import cache
from typing import Annotated, Any
from zoneinfo import ZoneInfo, available_timezones

from fastapi import status
from pydantic import AfterValidator, BeforeValidator, Field
from starlette.requests import HTTPConnection, Request

from smp.core.errors import AppError

# Longest name a person types (rooms, buildings, policies, schedules, tokens, display names): it must fit the
# tables and badges. The columns hold 200: older longer names stay until the record is saved again.
NAME_MAX = 50
TEXT_MAX = 10_000  # free text in a Text column: descriptions, notes
MAX_OFFSET = 1_000_000_000  # paging: far beyond any list, and inside the database's 64-bit range

# A JSON "\u0000" escape that is one (an odd number of backslashes before the "u"), not the text "\\u0000".
_JSON_NUL = re.compile(rb"(?<!\\)(?:\\\\)*\\u0000")


def _invalid(where: str) -> AppError:
    return AppError(
        status.HTTP_422_UNPROCESSABLE_CONTENT, "input.invalid", f"the {where} contains a NUL character, which can't be stored",
        where=where,
    )


async def reject_nul(conn: HTTPConnection) -> None:  # ruff: ignore[unused-async]
    """Dependency of every route: 422 when the path, the query string or the JSON body holds a NUL character.
    The body is only looked at when FastAPI has read it already (a route with a body model): a route that reads
    its body itself (uploads, the agents' signed requests) keeps its own size limit."""
    if "\x00" in conn.scope.get("path", ""):
        raise _invalid("path")
    if any("\x00" in k or "\x00" in v for k, v in conn.query_params.multi_items()):
        raise _invalid("query")
    body = getattr(conn, "_body", None) if isinstance(conn, Request) else None  # Starlette's copy of a body read once
    if isinstance(body, bytes) and b"\\u0000" in body and _JSON_NUL.search(body):
        raise _invalid("body")


def not_null(v: Any) -> Any:
    """For a PATCH body, `v_null = field_validator("name", ..., mode="before")(not_null)`: these fields may be
    left out, but an explicit null is a 422 (their columns can't be empty; the database would refuse it)."""
    if v is None:
        raise ValueError("may be left out, but not null")
    return v


def clean_name(v: Any) -> Any:
    """A name as stored: NFC, without surrounding spaces; control characters are refused."""
    if not isinstance(v, str):
        return v  # pydantic reports the wrong type
    v = unicodedata.normalize("NFC", v).strip()
    if any(unicodedata.category(c) == "Cc" for c in v):
        raise ValueError("must not contain control characters")
    return v


def name_key(name: str) -> str:
    """What two names are compared by when they must not be told apart by case or by the form of their accents
    ("9.a" and "9.A", an NFD-typed "é"): NFKC, casefolded, without surrounding spaces."""
    return unicodedata.normalize("NFKC", name).casefold().strip()


Name = Annotated[str, BeforeValidator(clean_name), Field(min_length=1, max_length=NAME_MAX)]
# A display name (users, devices): may be empty (the username or hostname is shown then).
DisplayName = Annotated[str, BeforeValidator(clean_name), Field(max_length=NAME_MAX)]
FreeText = Annotated[str, Field(max_length=TEXT_MAX)]


def _utc(v: datetime) -> datetime:
    try:
        return (v if v.tzinfo is not None else v.replace(tzinfo=UTC)).astimezone(UTC)
    except OverflowError as e:  # 0001-01-01T00:00+14:00 is before year 1 in UTC
        raise ValueError("the time is out of range") from e


# A point in time from a client, in UTC. One without a time zone is taken as UTC (not as the server's local time), so
# naive and aware times compare, and an API client gets the same moment whatever the server's zone. A time that is
# outside the years 1-9999 in UTC is a 422.
UtcDatetime = Annotated[datetime, AfterValidator(_utc)]


@cache
def _zones() -> frozenset[str]:
    # Not "localtime", "posixrules" (not zones but links, which differ between hosts) nor "Factory" (a placeholder
    # that means UTC): none of them is a place.
    return frozenset(available_timezones() - {"Factory"})


def check_timezone(name: str) -> str:
    """The name of an IANA time zone (e.g. "Europe/Budapest"), as given; ValueError for anything else (a pydantic
    validator turns it into a 422; ZoneInfo's own KeyError for an unknown zone would have become a 500)."""
    if name not in _zones():
        raise ValueError(f"unknown time zone {name!r} (an IANA name such as Europe/Budapest)")
    return name


def zone_name(name: str) -> str:
    """A stored zone name if it is one, else "UTC" (see zone_or_utc)."""
    try:
        return check_timezone(name)
    except ValueError:
        return "UTC"


def zone_or_utc(name: str) -> ZoneInfo:
    """The zone of a stored name; UTC when it isn't one (a value written before names were checked)."""
    try:
        return ZoneInfo(check_timezone(name))
    except ValueError:
        return ZoneInfo("UTC")


LIKE_ESCAPE = "\\"


def contains_pattern(q: str) -> str:
    """An ILIKE pattern for "contains `q`" in which q's own % and _ are plain characters (search `_` finds names with
    an underscore, not everything). Use it with `column.ilike(contains_pattern(q), escape=LIKE_ESCAPE)`."""
    escaped = q.replace(LIKE_ESCAPE, LIKE_ESCAPE * 2).replace("%", LIKE_ESCAPE + "%").replace("_", LIKE_ESCAPE + "_")
    return f"%{escaped}%"
