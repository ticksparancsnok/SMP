# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""A fake domain controller for the directory tests: ldap3's MOCK_SYNC plus what the mock lacks.

The mock does not generate objectGUID/objectSid, does not move the children of a renamed or moved OU,
does not follow a renamed or moved object in `member` values, ignores the new RDN of a combined
rename-and-move, deletes objects that have children, and enforces no uniqueness. DirMock adds all of that
(as Samba does it), and records every write so the tests can count them and check where they went.

Not a test module itself (no tests): test_directory.py imports it.
"""

from __future__ import annotations

import json
import struct
import uuid
from pathlib import Path

from ldap3 import MOCK_SYNC, NONE, Connection, Server
from ldap3.core.exceptions import LDAPSocketOpenError
from ldap3.utils.ciDict import CaseInsensitiveDict
from ldap3.utils.dn import safe_dn

from smp.modules.directory.ldapconn import DirInfo
from smp.modules.directory.ldapdir import is_below, norm_dn, parent_dn, split_dn

DOMAIN = "ad.test"
BASE = "DC=ad,DC=test"
SMP_OU = f"OU=SMP,{BASE}"
SYNC_DN = f"CN=smp-sync,CN=Users,{BASE}"
SYNC_PASSWORD = "sync-secret-1"
DOMAIN_SID = "S-1-5-21-111-222-333"

_DESC = {0: "success", 16: "noSuchAttribute", 19: "constraintViolation", 32: "noSuchObject", 66: "notAllowedOnNonLeaf",
         68: "entryAlreadyExists", 50: "insufficientAccessRights"}


def sid_bytes(rid: int) -> bytes:
    subs = [21, 111, 222, 333, rid]
    return struct.pack("<BB", 1, len(subs)) + (5).to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


class FakeServer(Server):
    """ldap3's Server, with what is kept on it: the entries (MOCK_SYNC adds them on the first connection) and
    FakeDC's log of the writes."""

    dit: CaseInsensitiveDict[str, CaseInsensitiveDict[str, list[bytes]]]
    write_log: list[tuple[str, str]]


class DirMock(Connection):
    """A MOCK_SYNC connection that behaves more like Samba (see the module docstring)."""

    def __init__(self, server: Server, **kw) -> None:
        super().__init__(server, client_strategy=MOCK_SYNC, raise_exceptions=False, **kw)

    # -- helpers
    @property
    def _dit(self):
        return self.server.dit

    @property
    def _log(self) -> list[tuple[str, str]]:
        return self.server.write_log

    def _done(self, code: int, message: str = "", type_: str = "modifyResponse") -> bool:
        self.result = {"result": code, "description": _DESC.get(code, str(code)), "dn": "", "message": message,
                       "referrals": None, "type": type_}
        self.response = None
        return code == 0

    def _exists(self, dn: str) -> bool:
        return safe_dn(dn) in self._dit

    def _values(self, entry, attr: str) -> list[str]:
        return [v.decode() if isinstance(v, bytes) else str(v) for v in entry.get(attr, [])]

    def _used(self, attr: str, value: str, except_dn: str | None = None) -> bool:
        for dn, entry in self._dit.items():
            if except_dn is not None and norm_dn(dn) == norm_dn(except_dn):
                continue
            if value.lower() in (v.lower() for v in self._values(entry, attr)):
                return True
        return False

    def next_rid(self) -> int:
        self.server.rid = getattr(self.server, "rid", 1000) + 1
        return self.server.rid

    # -- operations
    def add(self, dn, object_class=None, attributes=None, controls=None):
        attrs = dict(attributes or {})
        classes = [object_class] if isinstance(object_class, str) else list(object_class or [])
        if not self._exists(parent_dn(dn)):
            return self._done(32, "the parent does not exist", "addResponse")
        if self._exists(dn):
            return self._done(68, "entry already exists", "addResponse")
        for attr in ("sAMAccountName", "userPrincipalName"):
            if attr in attrs and self._used(attr, str(attrs[attr])):
                return self._done(19, f"{attr} is already in use", "addResponse")
        # the unique name of an RDN among its siblings is the DN itself (above)
        attrs["objectGUID"] = [uuid.uuid4().bytes_le]
        if {c.lower() for c in classes} & {"user", "group"}:
            attrs["objectSid"] = [sid_bytes(self.next_rid())]
        ok = super().add(dn, classes, attrs, controls)
        if ok:
            self._log.append(("add", dn))
        return ok

    def modify(self, dn, changes, controls=None):
        if not self._exists(dn):
            return self._done(32, "no such object")
        for attr, ops in changes.items():
            for op, values in ops:
                vals = values if isinstance(values, list | tuple) else [values]
                if attr in ("sAMAccountName", "userPrincipalName") and vals and op != "MODIFY_DELETE":
                    if self._used(attr, str(vals[0]), except_dn=dn):
                        return self._done(19, f"{attr} is already in use")
                if attr == "member" and op == "MODIFY_ADD":
                    for v in vals:
                        if not self._exists(v):
                            return self._done(32, f"member {v} does not exist")
        ok = super().modify(dn, changes, controls)
        if ok:
            self._log.append(("modify", dn))
        return ok

    def delete(self, dn, controls=None):
        if not self._exists(dn):
            return self._done(32, "no such object", "delResponse")
        if any(norm_dn(k).endswith("," + norm_dn(dn)) for k in self._dit):
            return self._done(66, "not allowed on non-leaf", "delResponse")
        ok = super().delete(dn, controls)
        if ok:
            self._log.append(("delete", dn))
            for entry in self._dit.values():  # links to a deleted object vanish
                if "member" in entry:
                    entry["member"] = [m for m in entry["member"] if norm_dn(m.decode()) != norm_dn(dn)]
        return ok

    def modify_dn(self, dn, relative_dn, delete_old_dn=True, new_superior=None, controls=None):
        if not self._exists(dn):
            return self._done(32, "no such object", "modDNResponse")
        parent = new_superior if new_superior else parent_dn(dn)
        if new_superior and not self._exists(new_superior):
            return self._done(32, "the new superior does not exist", "modDNResponse")
        new_dn = f"{relative_dn},{parent}"
        if norm_dn(new_dn) != norm_dn(dn) and self._exists(new_dn):
            return self._done(68, "entry already exists", "modDNResponse")
        if new_superior and (norm_dn(new_superior) == norm_dn(dn) or is_below(new_superior, dn)):
            return self._done(53, "cannot move below itself", "modDNResponse")
        old_n = norm_dn(dn)
        new_parts = split_dn(new_dn)
        moves = []  # (old key, new key)
        for key in list(self._dit.keys()):
            kn = norm_dn(key)
            if kn == old_n:
                moves.append((key, safe_dn(new_dn)))
            elif kn.endswith("," + old_n):
                parts = split_dn(key)
                moves.append((key, safe_dn(",".join(parts[: -len(split_dn(dn))] + new_parts))))
        mapping = {norm_dn(old): new for old, new in moves}
        for old, new in moves:
            entry = self._dit.pop(old)
            entry["entryDN"] = [new.encode()]
            self._dit[new] = entry
        rdn_attr, _, rdn_value = split_dn(new_dn)[0].partition("=")
        renamed = self._dit[safe_dn(new_dn)]
        renamed[rdn_attr] = [rdn_value.replace("\\", "").encode()]
        for entry in self._dit.values():  # member values follow the objects
            if "member" in entry:
                entry["member"] = [mapping.get(norm_dn(m.decode()), m.decode()).encode() for m in entry["member"]]
        self._log.append(("move", dn))
        return self._done(0, "entry renamed or moved", "modDNResponse")


class UnreachableMock(DirMock):
    """A connection to a DC that is down: the bind fails as with no network."""

    def bind(self, read_server_info: bool = True, controls=None) -> bool:
        raise LDAPSocketOpenError("down")


class FakeDC:
    """The domain `ad.test` with a few built-in accounts, the sync account and an empty OU=SMP."""

    def __init__(self, share: Path) -> None:
        self.server = FakeServer("dc.ad.test", get_info=NONE)
        self.server.write_log = []
        self.share = share
        self.conn = DirMock(self.server, user=SYNC_DN, password=SYNC_PASSWORD)
        seed = self.conn.strategy.add_entry
        seed(BASE, {"objectClass": ["top", "domain"]})
        seed(f"CN=Users,{BASE}", {"objectClass": ["top", "container"]})
        seed(SMP_OU, {"objectClass": ["top", "organizationalUnit"], "objectGUID": [uuid.uuid4().bytes_le]})
        seed(SYNC_DN, {"objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountName": "smp-sync",
                       "userPassword": SYNC_PASSWORD, "objectGUID": [uuid.uuid4().bytes_le], "objectSid": [sid_bytes(1100)]})
        for sam, rid in (("Administrator", 500), ("Guest", 501), ("krbtgt", 502)):
            seed(f"CN={sam},CN=Users,{BASE}", {"objectClass": ["top", "person", "organizationalPerson", "user"],
                                             "sAMAccountName": sam, "objectGUID": [uuid.uuid4().bytes_le],
                                             "objectSid": [sid_bytes(rid)]})
        assert self.conn.bind()  # the tests' own connection, to change the directory behind the sync's back
        self.bind_results: list[str] = []
        share.mkdir(parents=True, exist_ok=True)
        self.write_files()

    def write_files(self) -> None:
        (self.share / "info.json").write_text(json.dumps({
            "domain": DOMAIN, "base_dn": BASE, "netbios": "AD", "sync_user": "smp-sync", "smp_ou": SMP_OU,
            "ldap_url": f"ldaps://dc.{DOMAIN}:636"}))
        (self.share / "ca.pem").write_text("not a real CA: the mock never does TLS")
        (self.share / "sync-password").write_text(SYNC_PASSWORD + "\n")

    @property
    def info(self) -> DirInfo:
        return DirInfo(DOMAIN, BASE, "AD", "smp-sync", SMP_OU, f"ldaps://dc.{DOMAIN}:636",
                       str(self.share / "ca.pem"), str(self.share / "sync-password"))

    def factory(self, info: DirInfo, user: str, password: str) -> DirMock:
        """What the code under test gets for every connection: bound as the sync account whatever the name."""
        return DirMock(self.server, user=SYNC_DN, password=SYNC_PASSWORD)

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
            if is_below(dn, below):
                out[dn] = {k: [v.decode() if isinstance(v, bytes) else str(v) for v in vals]
                           for k, vals in entry.items() if k not in ("objectGUID", "objectSid", "entryDN", "unicodePwd")}
        return out

    def raw(self, dn: str):
        return self.server.dit[safe_dn(dn)]

    def find(self, sam: str) -> tuple[str, dict[str, list[str]]]:
        for dn, attrs in self.entries(BASE).items():
            if sam.lower() in (v.lower() for v in attrs.get("sAMAccountName", [])):
                return dn, attrs
        raise KeyError(sam)

    def has(self, dn: str) -> bool:
        return safe_dn(dn) in self.server.dit

    def members(self, group_sam: str) -> set[str]:
        _, attrs = self.find(group_sam)
        return {m for m in attrs.get("member", [])}

    def names_under(self, ou_dn: str) -> list[str]:
        """The RDNs of the direct children of an OU, sorted."""
        return sorted(split_dn(dn)[0] for dn in self.entries(ou_dn) if norm_dn(parent_dn(dn)) == norm_dn(ou_dn))

    def tree_text(self) -> list[str]:
        return sorted(dn for dn in self.entries())

    def add_foreign_user(self, sam: str, dn: str | None = None, upn: str | None = None) -> str:
        dn = dn or f"CN={sam},CN=Users,{BASE}"
        attrs = {"objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountName": sam,
                 "objectGUID": [uuid.uuid4().bytes_le], "objectSid": [sid_bytes(2000 + len(self.server.dit))]}
        if upn:
            attrs["userPrincipalName"] = upn
        self.conn.strategy.add_entry(dn, attrs)
        return dn
