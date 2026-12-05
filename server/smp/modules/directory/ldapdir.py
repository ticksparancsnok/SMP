# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The directory as the sync sees it: reading what is there, and the few write operations it needs.

Reading: one search below OU=SMP (everything with the attributes the sync compares) and one over the
whole domain for the names that are taken (sAMAccountName, userPrincipalName) and the accounts that
SMP does not manage. Writing: add, modify, rename/move, delete, group members. Every write is counted
(for "second run = zero writes") and refused unless it is strictly below OU=SMP: nothing outside it
is ever touched, even by a bug in the caller.

All of it is blocking (ldap3 is synchronous): call it from a thread.
"""

from __future__ import annotations

import logging
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ldap3 import BASE, MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, SUBTREE, Connection
from ldap3.core.exceptions import LDAPException
from ldap3.utils.dn import escape_rdn

from smp.modules.directory.ldapconn import DirectoryError, DirInfo

log = logging.getLogger(__name__)

PAGE_SIZE = 500
MEMBER_CHUNK = 400  # values per modify of a group's members

# The attributes read for every object below OU=SMP.
TREE_ATTRS = [
    "objectGUID", "objectSid", "objectClass", "sAMAccountName", "userPrincipalName", "displayName", "description",
    "mail", "userAccountControl", "cn", "ou", "pwdLastSet",
]
UAC_DISABLED = 0x2
UAC_PASSWD_CANT_CHANGE = 0x40
UAC_NORMAL = 0x200
GROUP_TYPE_GLOBAL_SECURITY = -2147483646  # 0x80000002

# Accounts of a domain that SMP never manages and does not list as "not managed by SMP".
BUILTIN_ACCOUNTS = frozenset({"administrator", "guest", "krbtgt", "defaultaccount"})


class LdapOpError(Exception):
    """The directory refused an operation (an LDAP result other than success)."""

    def __init__(self, op: str, dn: str, result: dict[str, Any]) -> None:
        self.op, self.dn, self.result = op, dn, result
        self.code = int(result.get("result", -1))
        text = result.get("message") or result.get("description") or "failed"
        super().__init__(f"{op} {dn}: {text} (LDAP {self.code})")


class WriteRefused(Exception):
    """A write outside OU=SMP was asked for: a bug, never a normal condition."""


# --------------------------------------------------------------------------- DN helpers


def split_dn(dn: str) -> list[str]:
    """The RDNs of a DN, split at unescaped commas."""
    parts: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(dn):
        c = dn[i]
        if c == "\\" and i + 1 < len(dn):
            cur.append(dn[i : i + 2])
            i += 2
            continue
        if c == ",":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur))
    return parts


def norm_parts(dn: str) -> list[str]:
    return [p.strip().lower() for p in split_dn(dn)]


def norm_dn(dn: str) -> str:
    return ",".join(norm_parts(dn))


def parent_dn(dn: str) -> str:
    return ",".join(split_dn(dn)[1:])


def is_below(dn: str, root: str) -> bool:
    """Is `dn` strictly below `root`? Compared RDN by RDN: a plain string suffix test would be fooled by an escaped
    comma (`CN=x\\,OU=SMP,DC=ad` is not below `OU=SMP,DC=ad`)."""
    a, b = norm_parts(dn), norm_parts(root)
    return len(a) > len(b) and a[len(a) - len(b):] == b


def escape(value: str) -> str:
    return escape_rdn(value)


# --------------------------------------------------------------------------- parsing


def parse_guid(raw: bytes) -> str:
    """objectGUID (16 bytes, the first three fields little-endian) as a dashed lower-case string."""
    return str(uuid.UUID(bytes_le=raw))


def parse_sid(raw: bytes) -> str:
    """objectSid (binary) as "S-1-5-21-...": revision, count, 6-byte big-endian authority, 4-byte LE sub-authorities."""
    revision, count = raw[0], raw[1]
    authority = int.from_bytes(raw[2:8], "big")
    subs = [int.from_bytes(raw[8 + 4 * i : 12 + 4 * i], "little") for i in range(count)]
    return "S-" + "-".join(str(x) for x in (revision, authority, *subs))


def _decode(v: Any) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, bytes | bytearray) else str(v)


@dataclass
class AObj:
    """An object of the directory under OU=SMP, as read."""

    dn: str
    guid: str
    kind: str  # ou | user | group | computer | other
    sid: str | None
    attrs: dict[str, list[str]]  # lower-case attribute name -> values
    members: list[str] = field(default_factory=list)  # group: the DNs in `member`

    def one(self, name: str) -> str | None:
        v = self.attrs.get(name.lower())
        return v[0] if v else None

    def all(self, name: str) -> list[str]:
        return self.attrs.get(name.lower(), [])

    @property
    def uac(self) -> int:
        try:
            return int(self.one("userAccountControl") or 0)
        except ValueError:
            return 0

    @property
    def pwd_last_set(self) -> int | None:
        """pwdLastSet as the FILETIME the directory holds: 0 is "must change at next logon", a positive number is when the
        password was last set. None: not readable (absent or not a number)."""
        try:
            return int(self.one("pwdLastSet") or "")
        except ValueError:
            return None


def read_pwd_last_set(conn: Connection, dn: str) -> int | None:
    """The account's pwdLastSet now (see AObj.pwd_last_set), None when it can't be read."""
    try:
        conn.search(dn, "(objectClass=*)", search_scope=BASE, attributes=["pwdLastSet"])
        entries = [e for e in conn.response or [] if e.get("type") == "searchResEntry"]
        decoded, _ = parse_entry(entries[0]) if entries else ({}, {})
        return int((decoded.get("pwdlastset") or [""])[0])
    except (LDAPException, ValueError):
        return None


def _kind(classes: set[str]) -> str:
    if "computer" in classes:
        return "computer"
    if "user" in classes:
        return "user"
    if "group" in classes:
        return "group"
    if "organizationalunit" in classes:
        return "ou"
    return "other"


def parse_entry(entry: dict[str, Any]) -> tuple[dict[str, list[str]], dict[str, list[bytes]]]:
    """(attributes decoded, raw attributes) of a search result entry, with lower-case names."""
    raw = {k.lower(): [bytes(v) if isinstance(v, bytes | bytearray) else str(v).encode() for v in vals]
           for k, vals in (entry.get("raw_attributes") or {}).items()}
    return {k: [_decode(v) for v in vals] for k, vals in raw.items()}, raw


@dataclass
class Tree:
    """Everything below OU=SMP (the root itself excluded), indexed for lookups."""

    root_dn: str
    objs: dict[str, AObj] = field(default_factory=dict)  # guid -> object
    by_dn: dict[str, AObj] = field(default_factory=dict)  # norm_dn -> object
    by_sam: dict[str, AObj] = field(default_factory=dict)  # lower-case sAMAccountName -> object (users, groups)
    by_computer_sam: dict[str, AObj] = field(default_factory=dict)  # lower-case "NAME$" -> computer account (a separate index:
    # a user's name may end in "$" too)

    def _index_sam(self, o: AObj) -> None:
        if sam := o.one("sAMAccountName"):
            if o.kind in ("user", "group"):
                self.by_sam[sam.lower()] = o
            elif o.kind == "computer":
                self.by_computer_sam[sam.lower()] = o

    def add(self, o: AObj) -> None:
        self.objs[o.guid] = o
        self.by_dn[norm_dn(o.dn)] = o
        self._index_sam(o)

    def remove(self, o: AObj) -> None:
        self.objs.pop(o.guid, None)
        if self.by_dn.get(norm_dn(o.dn)) is o:
            del self.by_dn[norm_dn(o.dn)]
        for index in (self.by_sam, self.by_computer_sam):
            if (sam := o.one("sAMAccountName")) and index.get(sam.lower()) is o:
                del index[sam.lower()]

    def reindex(self, o: AObj, old_dn: str, old_sam: str | None) -> None:
        """`o` was renamed or moved: refresh its entries in the indexes."""
        if self.by_dn.get(norm_dn(old_dn)) is o:
            del self.by_dn[norm_dn(old_dn)]
        for index in (self.by_sam, self.by_computer_sam):
            if old_sam and index.get(old_sam.lower()) is o:
                del index[old_sam.lower()]
        self.by_dn[norm_dn(o.dn)] = o
        self._index_sam(o)

    def children_of(self, dn: str) -> list[AObj]:
        return [o for o in self.objs.values() if is_below(o.dn, dn)]

    def rebase(self, old_dn: str, new_dn: str) -> None:
        """The OU at `old_dn` now is at `new_dn` (a rename or a move): its descendants' DNs follow."""
        old_len = len(split_dn(old_dn))
        new_parts = split_dn(new_dn)
        for o in list(self.objs.values()):
            if is_below(o.dn, old_dn):
                self.by_dn.pop(norm_dn(o.dn), None)
                o.dn = ",".join(split_dn(o.dn)[:-old_len] + new_parts)
                self.by_dn[norm_dn(o.dn)] = o


@dataclass
class Foreign:
    """The rest of the domain, for names that are taken and accounts SMP does not manage."""

    sam: set[str] = field(default_factory=set)  # lower-case sAMAccountNames outside OU=SMP (users, groups, computers)
    upn: set[str] = field(default_factory=set)
    users: list[dict[str, str]] = field(default_factory=list)  # {"sam", "dn", "display_name"}: accounts not managed by SMP


# --------------------------------------------------------------------------- the adapter


class LdapDir:
    """One bound connection plus the rules for using it."""

    def __init__(self, conn: Connection, info: DirInfo) -> None:
        self.conn = conn
        self.info = info
        self.root = info.smp_ou
        self.writes: Counter[str] = Counter()

    # -- reading

    def _paged(self, base: str, flt: str, attrs: list[str]) -> list[dict[str, Any]]:
        try:
            entries = self.conn.extend.standard.paged_search(
                base, flt, search_scope=SUBTREE, attributes=attrs, paged_size=PAGE_SIZE, generator=False
            )
        except LDAPException as e:
            raise DirectoryError("directory.unavailable", f"searching {base} failed: {e}") from e
        if self.conn.result and self.conn.result.get("result") not in (0, None):
            raise LdapOpError("search", base, self.conn.result)
        return [e for e in entries if e.get("type") == "searchResEntry"]

    def read_tree(self, *, with_members: bool = True) -> Tree:
        attrs = TREE_ATTRS + (["member"] if with_members else [])
        tree = Tree(self.root)
        root_n = norm_dn(self.root)
        for entry in self._paged(self.root, "(objectClass=*)", attrs):
            dn = entry["dn"]
            if norm_dn(dn) == root_n:
                continue
            decoded, raw = parse_entry(entry)
            guid_raw = (raw.get("objectguid") or [b""])[0]
            if len(guid_raw) != 16:
                log.warning("directory: %s has no objectGUID; ignored", dn)
                continue
            sid_raw = (raw.get("objectsid") or [b""])[0]
            obj = AObj(
                dn=dn, guid=parse_guid(guid_raw), kind=_kind({c.lower() for c in decoded.get("objectclass", [])}),
                sid=parse_sid(sid_raw) if len(sid_raw) >= 8 else None,
                attrs={k: v for k, v in decoded.items() if k not in ("objectguid", "objectsid", "member")},
            )
            if obj.kind == "group" and with_members:
                obj.members = self._all_members(dn, decoded, entry)
            tree.add(obj)
        return tree

    def _all_members(self, dn: str, decoded: dict[str, list[str]], entry: dict[str, Any]) -> list[str]:
        """The `member` values of a group. A big group comes in ranges ("member;range=0-1499"): ask for the rest."""
        members = list(decoded.get("member", []))
        for k, values in decoded.items():
            if k.startswith("member;range="):
                members += values
                last = k.rsplit("-", 1)[-1]
                while last != "*":
                    nxt = int(last) + 1
                    self.conn.search(dn, "(objectClass=*)", search_scope=BASE, attributes=[f"member;range={nxt}-*"])
                    got = [e for e in self.conn.response or [] if e.get("type") == "searchResEntry"]
                    if not got:
                        break
                    more_decoded, _ = parse_entry(got[0])
                    key = next((x for x in more_decoded if x.startswith("member;range=")), None)
                    if key is None:
                        break
                    members += more_decoded[key]
                    last = key.rsplit("-", 1)[-1]
        return members

    def read_foreign(self) -> Foreign:
        out = Foreign()
        root_n = norm_dn(self.root)
        for entry in self._paged(self.info.base_dn, "(|(objectClass=user)(objectClass=group))",
                                 ["sAMAccountName", "userPrincipalName", "objectClass", "displayName"]):
            dn = entry["dn"]
            if norm_dn(dn) == root_n or is_below(dn, self.root):
                continue
            decoded, _ = parse_entry(entry)
            sam = (decoded.get("samaccountname") or [""])[0]
            if sam:
                out.sam.add(sam.lower())
            if upn := (decoded.get("userprincipalname") or [""])[0]:
                out.upn.add(upn.lower())
            kind = _kind({c.lower() for c in decoded.get("objectclass", [])})
            if kind == "user" and sam and sam.lower() not in BUILTIN_ACCOUNTS and sam.lower() != self.info.sync_user.lower():
                out.users.append({"sam": sam, "dn": dn, "display_name": (decoded.get("displayname") or [""])[0]})
        out.users.sort(key=lambda u: u["sam"].lower())
        return out

    def ids_of(self, dn: str) -> tuple[str, str | None, str]:
        """(objectGUID, objectSid, dn as the directory spells it) of an object just created."""
        self.conn.search(dn, "(objectClass=*)", search_scope=BASE, attributes=["objectGUID", "objectSid"])
        entries = [e for e in self.conn.response or [] if e.get("type") == "searchResEntry"]
        if not entries:
            raise LdapOpError("search", dn, self.conn.result or {"result": 32, "message": "not found after creation"})
        _, raw = parse_entry(entries[0])
        guid_raw = (raw.get("objectguid") or [b""])[0]
        if len(guid_raw) != 16:
            raise LdapOpError("search", dn, {"result": -1, "message": "the new object has no objectGUID"})
        sid_raw = (raw.get("objectsid") or [b""])[0]
        return parse_guid(guid_raw), (parse_sid(sid_raw) if len(sid_raw) >= 8 else None), entries[0]["dn"]

    def read_pwd_last_set(self, dn: str) -> int | None:
        return read_pwd_last_set(self.conn, dn)

    # -- writing

    def _guard(self, dn: str) -> None:
        if not is_below(dn, self.root):
            raise WriteRefused(f"refusing to write {dn}: not below {self.root}")

    def _do(self, op: str, dn: str, ok: bool) -> None:
        if not ok:
            raise LdapOpError(op, dn, dict(self.conn.result or {}))
        self.writes[op] += 1

    def add(self, dn: str, classes: list[str], attrs: dict[str, Any]) -> None:
        self._guard(dn)
        try:
            self._do("add", dn, self.conn.add(dn, classes, attrs))
        except LDAPException as e:
            raise DirectoryError("directory.unavailable", f"adding {dn} failed: {e}") from e

    def modify(self, dn: str, changes: dict[str, list[Any]]) -> None:
        """Replace attributes; an empty list removes the attribute."""
        self._guard(dn)
        try:
            self._do("modify", dn, self.conn.modify(dn, {a: [(MODIFY_REPLACE, v)] for a, v in changes.items()}))
        except LDAPException as e:
            raise DirectoryError("directory.unavailable", f"modifying {dn} failed: {e}") from e

    def change_members(self, dn: str, add: list[str], remove: list[str]) -> None:
        self._guard(dn)
        try:
            for op, values in ((MODIFY_DELETE, remove), (MODIFY_ADD, add)):
                for i in range(0, len(values), MEMBER_CHUNK):
                    chunk = values[i : i + MEMBER_CHUNK]
                    self._do("members", dn, self.conn.modify(dn, {"member": [(op, chunk)]}))
        except LDAPException as e:
            raise DirectoryError("directory.unavailable", f"changing the members of {dn} failed: {e}") from e

    def rename(self, dn: str, new_rdn: str, new_superior: str | None) -> str:
        """Rename and/or move an object; returns the new DN."""
        self._guard(dn)
        if new_superior is not None:
            # the superior may be OU=SMP itself
            if not (norm_dn(new_superior) == norm_dn(self.root) or is_below(new_superior, self.root)):
                raise WriteRefused(f"refusing to move {dn} to {new_superior}: not below {self.root}")
        try:
            self._do("move", dn, self.conn.modify_dn(dn, new_rdn, delete_old_dn=True, new_superior=new_superior))
        except LDAPException as e:
            raise DirectoryError("directory.unavailable", f"moving {dn} failed: {e}") from e
        return f"{new_rdn},{new_superior if new_superior is not None else parent_dn(dn)}"

    def delete(self, dn: str) -> None:
        self._guard(dn)
        try:
            self._do("delete", dn, self.conn.delete(dn))
        except LDAPException as e:
            raise DirectoryError("directory.unavailable", f"deleting {dn} failed: {e}") from e
