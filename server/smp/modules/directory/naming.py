# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Names in the directory. Pure functions, no database and no LDAP.

Limits that shape everything here (roadmap section 6):
  - a Windows logon name (sAMAccountName) has at most 20 characters and none of
    `" / \\ [ ] : ; | = , + * ? < > @`; it must not end with a dot or be only dots/spaces;
  - a relative DN (the CN or OU name) has at most 64 characters and special characters
    must be escaped (RFC 4514);
  - sAMAccountName and userPrincipalName are unique in the whole domain, case-insensitively.
"""

from __future__ import annotations

import hashlib
import re
import uuid

from smp.modules.directory.ldapclient import escape_rdn

SAM_MAX = 20
RDN_MAX = 64
_SAM_FORBIDDEN = frozenset('"/\\[]:;|=,+*?<>@')
_GENERATED_RE = re.compile(r"_[0-9a-f]{5}$")  # the tail of a generated user name: "<name>_<hex5>"
_UPN_BAD = re.compile(r"[^\w.+-]", re.UNICODE)


def sam_valid(name: str) -> bool:
    """May `name` be a sAMAccountName?"""
    if not 1 <= len(name) <= SAM_MAX or name != name.strip():
        return False
    if any(c in _SAM_FORBIDDEN or ord(c) < 32 for c in name):
        return False
    return not name.endswith(".") and bool(name.strip(" ."))


def is_generated_sam(name: str) -> bool:
    """Does `name` look like one made by generated_sam() (so it is kept while it stays unique)?"""
    return sam_valid(name) and bool(_GENERATED_RE.search(name)) and not name.startswith("del_")


def generated_sam(username: str, key: str, taken: set[str]) -> str | None:
    """`<sanitized[:14]>_<hex5>`, derived from the user's id so it is the same on every run; the
    first candidate not in `taken` (lower-case names). None only if 1000 candidates were taken."""
    base = re.sub(r"[^A-Za-z0-9._-]", "_", username)[:14].rstrip(".") or "u"
    for n in range(1000):
        candidate = f"{base}_{hashlib.sha1(f'{key}:{n}'.encode(), usedforsecurity=False).hexdigest()[:5]}"
        if candidate.lower() not in taken:
            return candidate
    return None


def deleted_sam(key: str) -> str:
    """The name a soft-deleted account is renamed to, which frees its logon name for reuse."""
    return "del_" + hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest()[:12]


def upn_local(username: str) -> str:
    """The part of the userPrincipalName before the `@`. A username made under the current rule is
    unchanged; an old one with an `@`, a space or another character a UPN should not have gets `_`."""
    return _UPN_BAD.sub("_", username) or "_"


def upn_of_username(username: str, domain: str) -> str:
    return f"{upn_local(username)}@{domain}"


def role_camel(role: str) -> str:
    """`unit_manager` -> `UnitManager`."""
    return "".join(p.capitalize() for p in role.split("_"))


def role_plural(role: str) -> str:
    """`unit_manager` -> `Unit managers` (for the readable name of a group)."""
    words = role.replace("_", " ")
    return (words[:1].upper() + words[1:]) + "s"


def role_group_sam(role: str) -> str:
    return f"SMP-{role_camel(role)}s"


def building_group_sam(building_id: uuid.UUID, role: str) -> str:
    return f"B{building_id.hex[:6]}-{role_camel(role)}s"


def class_group_sam(group_id: uuid.UUID) -> str:
    return f"G-{group_id.hex[:8]}"


def clean_rdn(text: str, max_len: int = RDN_MAX) -> str:
    """A value fit to be the CN or OU name of an object: no control characters, no leading or
    trailing space, at most `max_len` characters, never empty."""
    text = "".join(c for c in text if ord(c) >= 32 and c != "\x7f").strip()
    text = text[:max_len].rstrip()
    return text or "_"


def rdn(attr: str, value: str) -> str:
    """`CN=Anna\\, K` (the value escaped)."""
    return f"{attr}={escape_rdn(value)}"


class NameAllocator:
    """Hands out names that are unique among the children of one parent (RDNs are
    case-insensitive). The first caller gets the plain name, later ones get ` (<hex>)` from their
    key; callers must come in a fixed order (created_at, id) so the outcome is the same every run."""

    def __init__(self, reserved: tuple[str, ...] = ()) -> None:
        self.used = {r.lower() for r in reserved}

    def take(self, name: str, key: str, max_len: int = RDN_MAX) -> str:
        candidate = name
        n = 0
        while candidate.lower() in self.used:
            suffix = f" ({hashlib.sha1(f'{key}:{n}'.encode(), usedforsecurity=False).hexdigest()[: 6 + n]})"
            candidate = name[: max_len - len(suffix)].rstrip() + suffix
            n += 1
        self.used.add(candidate.lower())
        return candidate
