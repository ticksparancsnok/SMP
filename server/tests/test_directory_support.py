# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""A fake domain controller for the directory tests: an in-memory directory behind the directory module's own
connection interface (smp/modules/directory/ldapclient.py `Connection`), behaving like Samba where the sync cares.

It generates objectGUID/objectSid, sets the RDN attribute (cn, ou) of what is added or renamed, moves the children of
a renamed or moved OU, makes `member` values follow a renamed, moved or deleted object, refuses to delete an object
that has children (unless the Tree Delete control is sent), and keeps sAMAccountName and userPrincipalName unique. Searches understand the filters the module
sends (&, |, !, equality, presence; values compared case-insensitively), not the extensible match of external.py
(tests/test_external_sync.py has its own stand-in for that). Every write is recorded so the tests can count them and
check where they went.

Not a test module itself (no tests): the directory tests import it.
"""

from __future__ import annotations

import functools
import json
import struct
import uuid
from collections.abc import Callable, Iterator, MutableMapping, Sequence
from pathlib import Path
from typing import Any

import ldap.dn

from smp.modules.directory.ldapclient import (
    MODIFY_ADD,
    MODIFY_DELETE,
    MODIFY_REPLACE,
    SCOPE_BASE,
    SCOPE_SUBTREE,
    Changes,
    Connection,
    Entry,
    LdapError,
    encode_values,
    success,
)
from smp.modules.directory.ldapconn import DirInfo
from smp.modules.directory.ldapdir import is_below, norm_dn, parent_dn, split_dn

DOMAIN = "ad.test"
BASE = "DC=ad,DC=test"
SMP_OU = f"OU=SMP,{BASE}"
SYNC_DN = f"CN=smp-sync,CN=Users,{BASE}"
SYNC_PASSWORD = "sync-secret-1"
DOMAIN_SID = "S-1-5-21-111-222-333"

_DESC = {0: "success", 16: "noSuchAttribute", 19: "constraintViolation", 32: "noSuchObject", 49: "invalidCredentials",
         50: "insufficientAccessRights", 53: "unwillingToPerform", 66: "notAllowedOnNonLeaf", 68: "entryAlreadyExists"}
# The fake looks through its whole directory at each search and add: with 1000 accounts that is millions of the same DN
# comparisons, most of the run time of the biggest sync tests. Both are pure, so their answers are kept.
_norm_dn = functools.cache(norm_dn)
_is_below = functools.cache(is_below)

# what Samba says to a wrong password (ldapconn.classify_bind_failure reads the "data" part)
BAD_PASSWORD_MESSAGE = "80090308: LdapErr: DSID-0C09041C, comment: AcceptSecurityContext error, data 52e, v1db1"


def sid_bytes(rid: int) -> bytes:
    subs = [21, 111, 222, 333, rid]
    return struct.pack("<BB", 1, len(subs)) + (5).to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


class CIDict[V](MutableMapping[str, V]):
    """A dict whose keys are compared in a normal form (attribute names: lower case; DNs: norm_dn), spelled as first
    stored."""

    def __init__(self, norm: Callable[[str], str] = str.lower, data: dict[str, V] | None = None) -> None:
        self._norm = norm
        self._d: dict[str, tuple[str, V]] = {}
        for k, v in (data or {}).items():
            self[k] = v

    def __getitem__(self, key: str) -> V:
        return self._d[self._norm(key)][1]

    def __setitem__(self, key: str, value: V) -> None:
        n = self._norm(key)
        self._d[n] = (self._d[n][0] if n in self._d else key, value)

    def __delitem__(self, key: str) -> None:
        del self._d[self._norm(key)]

    def __iter__(self) -> Iterator[str]:
        return iter([k for k, _ in self._d.values()])

    def __len__(self) -> int:
        return len(self._d)

    def __repr__(self) -> str:
        return repr(dict(self.items()))


Attrs = CIDict[list[bytes]]


def attrs_of(values: dict[str, Any]) -> Attrs:
    """An entry's attributes from what a test writes (a value or a list; str, int or bytes)."""
    return CIDict(data={k: encode_values(v) for k, v in values.items()})


def rdn_of(dn: str) -> tuple[str, str]:
    """(attribute, unescaped value) of a DN's first RDN."""
    attr, value, _ = ldap.dn.str2dn(dn)[0][0]
    return attr, value


def _text(v: bytes) -> str:
    return v.decode("utf-8", "replace")


# --------------------------------------------------------------------------- filters

Match = Callable[[Attrs], bool]


def _unescape(value: str) -> str:
    out = bytearray()
    i = 0
    while i < len(value):
        if value[i] == "\\":
            out.append(int(value[i + 1 : i + 3], 16))
            i += 3
        else:
            out += value[i].encode()
            i += 1
    return out.decode("utf-8", "replace")


def parse_filter(text: str) -> Match:
    """The filters the directory module sends: (&...), (|...), (!...), (a=v), (a=*). Anything else is a test bug."""
    pos = 0

    def one() -> Match:
        nonlocal pos
        if text[pos] != "(":
            raise ValueError(f"bad filter {text!r} at {pos}")
        pos += 1
        if text[pos] in "&|":
            op = text[pos]
            pos += 1
            parts = []
            while text[pos] == "(":
                parts.append(one())
            pos += 1  # ")"
            return (lambda e: all(p(e) for p in parts)) if op == "&" else (lambda e: any(p(e) for p in parts))
        if text[pos] == "!":
            pos += 1
            inner = one()
            pos += 1
            return lambda e: not inner(e)
        end = text.index(")", pos)
        attr, _, value = text[pos:end].partition("=")
        pos = end + 1
        if ":" in attr or attr.endswith(("~", ">", "<")) or (value != "*" and "*" in value):
            raise ValueError(f"the fake DC does not understand {text!r}")
        if value == "*":
            return lambda e: bool(e.get(attr))
        want = _unescape(value).lower()
        return lambda e: any(_text(v).lower() == want for v in e.get(attr, []))

    m = one()
    if pos != len(text):
        raise ValueError(f"bad filter {text!r}")
    return m


# --------------------------------------------------------------------------- the server and its connections


class FakeServer:
    """What the connections to one fake DC share: the entries and the log of the writes."""

    def __init__(self) -> None:
        self.dit: CIDict[Attrs] = CIDict(_norm_dn)
        self.write_log: list[tuple[str, str]] = []
        self.rid = 1000

    def add_entry(self, dn: str, values: dict[str, Any]) -> None:
        """An entry as it is, without the checks of add() and without logging a write (the test's own setup)."""
        attrs = attrs_of(values)
        attr, value = rdn_of(dn)
        if attr not in attrs:
            attrs[attr] = [value.encode()]
        self.dit[dn] = attrs


class DirMock(Connection):
    """A connection to the fake DC. Bound as `user` if that entry's userPassword is `password`."""

    def __init__(self, server: FakeServer, *, user: str, password: str) -> None:
        self.server = server
        self.user = user
        self.password = password
        self.result = success()
        self.bound = False

    # -- helpers
    @property
    def _dit(self) -> CIDict[Attrs]:
        return self.server.dit

    @property
    def _log(self) -> list[tuple[str, str]]:
        return self.server.write_log

    def _done(self, code: int, message: str = "") -> bool:
        self.result = {"result": code, "description": _DESC.get(code, str(code)), "message": message}
        return code == 0

    def _exists(self, dn: str) -> bool:
        return dn in self._dit

    def _used(self, attr: str, value: str, except_dn: str | None = None) -> bool:
        for dn, entry in self._dit.items():
            if except_dn is not None and _norm_dn(dn) == _norm_dn(except_dn):
                continue
            if value.lower() in (_text(v).lower() for v in entry.get(attr, [])):
                return True
        return False

    def next_rid(self) -> int:
        self.server.rid += 1
        return self.server.rid

    # -- the connection
    def bind(self) -> bool:
        entry = self._dit.get(self.user)
        if entry is None or self.password.encode() not in entry.get("userPassword", []):
            self.bound = False
            return self._done(49, BAD_PASSWORD_MESSAGE)
        self.bound = True
        return self._done(0)

    def unbind(self) -> None:
        self.bound = False

    def search(self, base: str, flt: str, scope: int, attributes: Sequence[str]) -> list[Entry]:
        if not self._exists(base):
            self._done(32, "no such object")
            return []
        match = parse_filter(flt)
        wanted = {a.lower() for a in attributes}
        out = []
        for dn, entry in self._dit.items():
            here = _norm_dn(dn) == _norm_dn(base)
            if (here or (scope != SCOPE_BASE and _is_below(dn, base))) and match(entry):
                out.append(Entry(dn, {k: list(v) for k, v in entry.items() if k.lower() in wanted}))
        self._done(0)
        return out

    def paged_search(self, base: str, flt: str, attributes: Sequence[str], page_size: int) -> list[Entry]:
        return self.search(base, flt, SCOPE_SUBTREE, attributes)

    def add(self, dn: str, attributes: dict[str, Any]) -> bool:
        attrs = attrs_of(attributes)
        classes = {_text(c).lower() for c in attrs.get("objectClass", [])}
        if not self._exists(parent_dn(dn)):
            return self._done(32, "the parent does not exist")
        if self._exists(dn):
            return self._done(68, "entry already exists")
        for attr in ("sAMAccountName", "userPrincipalName"):
            if attr in attrs and self._used(attr, _text(attrs[attr][0])):
                return self._done(19, f"{attr} is already in use")
        attrs["objectGUID"] = [uuid.uuid4().bytes_le]
        if classes & {"user", "group"}:
            attrs["objectSid"] = [sid_bytes(self.next_rid())]
        attr, value = rdn_of(dn)
        attrs[attr] = [value.encode()]
        self._dit[dn] = attrs
        self._log.append(("add", dn))
        return self._done(0)

    def modify(self, dn: str, changes: Changes) -> bool:
        entry = self._dit.get(dn)
        if entry is None:
            return self._done(32, "no such object")
        new = CIDict(data={k: list(v) for k, v in entry.items()})
        for attr, ops in changes.items():
            for op, values in ops:
                vals = encode_values(values)
                if attr.lower() in ("samaccountname", "userprincipalname") and vals and op != MODIFY_DELETE:
                    if self._used(attr, _text(vals[0]), except_dn=dn):
                        return self._done(19, f"{attr} is already in use")
                if op == MODIFY_REPLACE:
                    if vals:
                        new[attr] = vals
                    else:
                        new.pop(attr, None)
                elif op == MODIFY_ADD:
                    if attr.lower() == "member" and not all(self._exists(_text(v)) for v in vals):
                        return self._done(32, "a member does not exist")
                    new[attr] = new.get(attr, []) + [v for v in vals if v not in new.get(attr, [])]
                elif op == MODIFY_DELETE:
                    if not vals:
                        new.pop(attr, None)
                    else:
                        gone = {_norm_dn(_text(v)) if attr.lower() == "member" else v for v in vals}
                        kept = [v for v in new.get(attr, []) if (_norm_dn(_text(v)) if attr.lower() == "member" else v) not in gone]
                        if kept:
                            new[attr] = kept
                        else:
                            new.pop(attr, None)
                else:
                    raise ValueError(f"unknown modify operation {op!r}")
        self._dit[dn] = new
        self._log.append(("modify", dn))
        return self._done(0)

    def _drop_links(self, gone: str) -> None:
        for entry in self._dit.values():  # links to a deleted object vanish
            if "member" in entry:
                entry["member"] = [m for m in entry["member"] if _norm_dn(_text(m)) != _norm_dn(gone)]
                if not entry["member"]:
                    del entry["member"]

    def delete(self, dn: str, *, tree: bool = False) -> bool:
        if not self._exists(dn):
            return self._done(32, "no such object")
        below = [k for k in self._dit if _is_below(k, dn)]
        if below and not tree:
            return self._done(66, "not allowed on non-leaf")
        for k in below:  # the Tree Delete control: everything below goes too
            del self._dit[k]
            self._drop_links(k)
        del self._dit[dn]
        self._log.append(("delete", dn))
        self._drop_links(dn)
        return self._done(0)

    def modify_dn(self, dn: str, new_rdn: str, new_superior: str | None = None) -> bool:
        if not self._exists(dn):
            return self._done(32, "no such object")
        parent = new_superior if new_superior else parent_dn(dn)
        if new_superior and not self._exists(new_superior):
            return self._done(32, "the new superior does not exist")
        new_dn = f"{new_rdn},{parent}"
        if _norm_dn(new_dn) != _norm_dn(dn) and self._exists(new_dn):
            return self._done(68, "entry already exists")
        if new_superior and (_norm_dn(new_superior) == _norm_dn(dn) or _is_below(new_superior, dn)):
            return self._done(53, "cannot move below itself")
        old_len = len(split_dn(dn))
        new_parts = split_dn(new_dn)
        moves = []  # (old DN, new DN)
        for key in list(self._dit):
            if _norm_dn(key) == _norm_dn(dn):
                moves.append((key, new_dn))
            elif _is_below(key, dn):
                moves.append((key, ",".join(split_dn(key)[:-old_len] + new_parts)))
        mapping = {_norm_dn(old): new for old, new in moves}
        entries = [(new, self._dit.pop(old)) for old, new in moves]
        for new, entry in entries:
            self._dit[new] = entry
        attr, value = rdn_of(new_dn)
        self._dit[new_dn][attr] = [value.encode()]
        for entry in self._dit.values():  # member values follow the objects
            if "member" in entry:
                entry["member"] = [mapping.get(_norm_dn(_text(m)), _text(m)).encode() for m in entry["member"]]
        self._log.append(("move", dn))
        return self._done(0, "entry renamed or moved")


class UnreachableMock(DirMock):
    """A connection to a DC that is down: the bind fails as with no network."""

    def bind(self) -> bool:
        raise LdapError("down")


class FakeDC:
    """The domain `ad.test` with a few built-in accounts, the sync account and an empty OU=SMP."""

    def __init__(self, share: Path) -> None:
        self.server = FakeServer()
        self.share = share
        seed = self.server.add_entry
        seed(BASE, {"objectClass": ["top", "domain"]})
        seed(f"CN=Users,{BASE}", {"objectClass": ["top", "container"]})
        seed(SMP_OU, {"objectClass": ["top", "organizationalUnit"], "objectGUID": [uuid.uuid4().bytes_le]})
        seed(SYNC_DN, {"objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountName": "smp-sync",
                       "userPassword": SYNC_PASSWORD, "objectGUID": [uuid.uuid4().bytes_le], "objectSid": [sid_bytes(1100)]})
        for sam, rid in (("Administrator", 500), ("Guest", 501), ("krbtgt", 502)):
            seed(f"CN={sam},CN=Users,{BASE}", {"objectClass": ["top", "person", "organizationalPerson", "user"],
                                             "sAMAccountName": sam, "objectGUID": [uuid.uuid4().bytes_le],
                                             "objectSid": [sid_bytes(rid)]})
        self.conn = DirMock(self.server, user=SYNC_DN, password=SYNC_PASSWORD)
        assert self.conn.bind()  # the tests' own connection, to change the directory behind the sync's back
        share.mkdir(parents=True, exist_ok=True)
        self.write_files()

    def write_files(self) -> None:
        (self.share / "info.json").write_text(json.dumps({
            "domain": DOMAIN, "base_dn": BASE, "netbios": "AD", "sync_user": "smp-sync", "smp_ou": SMP_OU,
            "ldap_url": f"ldaps://dc.{DOMAIN}:636"}))
        (self.share / "ca.pem").write_text("not a real CA: the fake never does TLS")
        (self.share / "sync-password").write_text(SYNC_PASSWORD + "\n")

    @property
    def info(self) -> DirInfo:
        return DirInfo(DOMAIN, BASE, "AD", "smp-sync", SMP_OU, f"ldaps://dc.{DOMAIN}:636",
                       str(self.share / "ca.pem"), str(self.share / "sync-password"))

    def factory(self, info: DirInfo, user: str, password: str) -> DirMock:
        """What the code under test gets for every connection: bound as the sync account whatever the name."""
        return DirMock(self.server, user=SYNC_DN, password=SYNC_PASSWORD)

    def add_entry(self, dn: str, values: dict[str, Any]) -> None:
        """Put an entry in the directory behind the sync's back (no checks, not counted as a write)."""
        self.server.add_entry(dn, values)

    # -- looking at the result
    @property
    def writes(self) -> list[tuple[str, str]]:
        return self.server.write_log

    def clear_writes(self) -> None:
        self.server.write_log.clear()

    def entries(self, below: str = SMP_OU) -> dict[str, dict[str, list[str]]]:
        """Every entry strictly below `below`: DN -> attributes (decoded; binary ones left out)."""
        out = {}
        for dn, entry in self.server.dit.items():
            if _is_below(dn, below):
                out[dn] = {k: [_text(v) for v in vals] for k, vals in entry.items()
                           if k.lower() not in ("objectguid", "objectsid", "unicodepwd")}
        return out

    def raw(self, dn: str) -> Attrs:
        return self.server.dit[dn]

    def find(self, sam: str) -> tuple[str, dict[str, list[str]]]:
        for dn, attrs in self.entries(BASE).items():
            if sam.lower() in (v.lower() for v in attrs.get("sAMAccountName", [])):
                return dn, attrs
        raise KeyError(sam)

    def has(self, dn: str) -> bool:
        return dn in self.server.dit

    def members(self, group_sam: str) -> set[str]:
        _, attrs = self.find(group_sam)
        return {m for m in attrs.get("member", [])}

    def names_under(self, ou_dn: str) -> list[str]:
        """The RDNs of the direct children of an OU, sorted."""
        return sorted(split_dn(dn)[0] for dn in self.entries(ou_dn) if _norm_dn(parent_dn(dn)) == _norm_dn(ou_dn))

    def tree_text(self) -> list[str]:
        return sorted(dn for dn in self.entries())

    def add_foreign_user(self, sam: str, dn: str | None = None, upn: str | None = None) -> str:
        dn = dn or f"CN={sam},CN=Users,{BASE}"
        attrs: dict[str, Any] = {"objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountName": sam,
                                 "objectGUID": [uuid.uuid4().bytes_le], "objectSid": [sid_bytes(2000 + len(self.server.dit))]}
        if upn:
            attrs["userPrincipalName"] = upn
        self.add_entry(dn, attrs)
        return dn
