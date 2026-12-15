# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Names in the directory. Pure functions, no database and no LDAP.

Limits that shape everything here (Windows and LDAP naming rules):
  - a Windows logon name (sAMAccountName) has at most 20 characters and none of
    `" / \\ [ ] : ; | = , + * ? < > @`; it must not end with a dot or be only dots/spaces;
  - a relative DN (the CN or OU name) has at most 64 characters and special characters
    must be escaped (RFC 4514);
  - sAMAccountName and userPrincipalName are unique in the whole domain, case-insensitively.
Samba counts these lengths (and the 256 of displayName, the 1024 of description) in UTF-16 units, not in
characters: a character outside the BMP (most emoji) is two (`utf16_len`, `cut_utf16`).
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


def utf16_len(text: str) -> int:
    """The length of `text` as the domain counts it: UTF-16 units (a character outside the BMP is two)."""
    return len(text) + sum(1 for c in text if ord(c) > 0xFFFF)


def cut_utf16(text: str, max_units: int) -> str:
    """The longest start of `text` that is at most `max_units` UTF-16 units long (never half a character)."""
    if len(text) * 2 <= max_units:  # fits whatever it holds
        return text
    used = 0
    for i, c in enumerate(text):
        used += 2 if ord(c) > 0xFFFF else 1
        if used > max_units:
            return text[:i]
    return text


def sam_valid(name: str) -> bool:
    """May `name` be a sAMAccountName?"""
    if not 1 <= utf16_len(name) <= SAM_MAX or name != name.strip():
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


_SPACES = re.compile(r"\s+")


def clean_rdn(text: str, max_len: int = RDN_MAX) -> str:
    """A value fit to be the CN or OU name of an object: no control characters, runs of white space as one space, no
    leading or trailing space, at most `max_len` UTF-16 units, never empty."""
    text = _SPACES.sub(" ", "".join(c for c in text if ord(c) >= 32 and c != "\x7f")).strip()
    text = cut_utf16(text, max_len).rstrip()
    return text or "_"


def rdn_key(name: str) -> str:
    """When two RDN values are the same name to Samba: it compares them with runs of spaces as one and leading and
    trailing spaces ignored, and case-insensitively by its own table, which maps each character to one upper-case
    character (so `σ` and `ς` are the same, while `ß` is not `SS`). Samba's table is older than Python's: a few letters
    (`ı`, `ș`, ...) are the same here but not to Samba, which only costs a newcomer a suffix it would not need; nothing
    Samba sees as the same is different here (checked against Samba 4.19 for the case pairs of every BMP character)."""
    folded = "".join(u if len(u := c.upper()) == 1 else c for c in name)
    return _SPACES.sub(" ", folded).strip()


def same_rdn_but_spacing(current: str | None, wanted: str) -> bool:
    """Is `current` the name `wanted` apart from its white space (`Kiss  Anna` for `Kiss Anna`)? Such an object is
    left as it is: Samba sees no other name, and an older version of SMP made it so."""
    return current is not None and current != wanted and _SPACES.sub(" ", current).strip() == wanted


def rdn(attr: str, value: str) -> str:
    """`CN=Anna\\, K` (the value escaped)."""
    return f"{attr}={escape_rdn(value)}"


def suffixed(name: str, key: str, n: int = 0, max_len: int = RDN_MAX) -> str:
    """`name` with ` (<hex>)` from `key` (the n-th try), cut to fit `max_len`: what tells apart objects of the same name."""
    suffix = f" ({hashlib.sha1(f'{key}:{n}'.encode(), usedforsecurity=False).hexdigest()[: 6 + n]})"
    return cut_utf16(name, max_len - len(suffix)).rstrip() + suffix


class NameAllocator:
    """Hands out names that are unique among the children of one parent, as Samba compares RDNs (`rdn_key`). The first
    caller gets the plain name, later ones get ` (<hex>)` from their key; callers must come in a fixed order (created_at,
    id) so the outcome is the same every run. `claim` first: an object that has its name in the directory already keeps
    it, and a newcomer whose name is the same to Samba gets the suffix (a working object is not renamed for it)."""

    def __init__(self, reserved: tuple[str, ...] = ()) -> None:
        self.used: dict[str, str] = {rdn_key(r): "" for r in reserved}  # rdn_key -> the key of the caller that has it

    def claim(self, name: str, key: str) -> None:
        """`name` is `key`'s already (unless someone claimed it first): `take(name, key)` will hand it back."""
        self.used.setdefault(rdn_key(name), key)

    def free_for(self, name: str, key: str) -> bool:
        """May `key` have `name` (nobody has it, or `key` itself)?"""
        return self.used.get(rdn_key(name), key) == key

    def take(self, name: str, key: str, max_len: int = RDN_MAX, alternatives: tuple[str, ...] = ()) -> str:
        """The plain name if it is free, else the first free one of `alternatives` (more readable suffixes, such as a
        class's building), else ` (<hex>)` from the key."""
        candidate = name
        if not self.free_for(candidate, key):
            candidate = next((a for a in alternatives if self.free_for(a, key)), candidate)
        n = 0
        while not self.free_for(candidate, key):
            candidate = suffixed(name, key, n, max_len)
            n += 1
        self.used[rdn_key(candidate)] = key
        return candidate


HEX_TRIES = 4  # the ` (<hex>)` suffixes a name kept from earlier runs is recognised by (one try is almost always enough)


def hex_forms(name: str, key: str, max_len: int = RDN_MAX) -> list[str]:
    """The names `NameAllocator.take` may have given `key` for `name` with a ` (<hex>)` suffix."""
    return [suffixed(name, key, n, max_len) for n in range(HEX_TRIES)]


def with_buildings(name: str, buildings: list[str]) -> str | None:
    """`10.B (Main)`: a class named after its building(s), to tell it from another building's class of the same name.
    None when no building is known or the names leave no room for the class's own name."""
    if not buildings:
        return None
    suffix = f" ({cut_utf16(', '.join(clean_rdn(b) for b in buildings), RDN_MAX // 2).rstrip()})"
    return cut_utf16(name, RDN_MAX - len(suffix.encode("utf-16-le")) // 2).rstrip() + suffix
