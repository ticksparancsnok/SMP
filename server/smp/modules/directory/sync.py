# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Making the directory match the desired state (desired.py): the reconcile.

Synchronous (blocking LDAP): run it with asyncio.to_thread. It works on plain data: the desired state, the
tree read from the directory, and the mapping rows (SMP key -> objectGUID). Every step compares first and
writes only what differs, so a second run changes nothing (the writes are counted: LdapDir.writes).

Order, which matters:
  1. OUs, parents first (a rename or move of an OU carries its children along)
  2. users (create, rename/move, update, enable/disable)
  3. groups (create, rename, update)
  4. group memberships (an exact mirror, by objectGUID so a moved user is still the same member)
  5. users deleted in SMP: disabled, renamed (freeing the logon name), moved to OU=Disabled
  6. groups and OUs SMP no longer has (an OU only if it is empty)
  7. accounts that have been disabled for the retention period are deleted for good

Computer accounts (made by the domain-join phase, never here) are adopted by name below OU=SMP, mapped by objectGUID and
moved with their device's room (a modifyDN of the same object: deleting a computer account breaks the PC's trust). Their
password, SPNs and everything else are never written; only the location, the disabled flag and the description of an account
whose device was deleted in SMP (disabled, moved to OU=Unassigned, purged after the retention like a user), or retired while
its PC never left the domain (disabled where it is, enabled again when the device is reactivated; never purged).

Objects are found by objectGUID (the mapping). An object that is not mapped yet is adopted when it is
where we would create it: an OU by its DN, a user or group (below OU=SMP only) by sAMAccountName. That is
how a lost or restored database recovers. Only mapped objects are ever deleted. An account or group that another unit
has mapped (two units in one domain, which `smp unit add` no longer allows) is never adopted: that is an error of the
user or group instead, and the objects both units manage already are named in the warnings.
"""

from __future__ import annotations

import logging
import secrets
import string
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from smp.modules.directory import naming
from smp.modules.directory.desired import (
    OU_DISABLED,
    OU_UNASSIGNED,
    DComputer,
    Desired,
    DGroup,
    DOu,
    DUser,
)
from smp.modules.directory.ldapconn import DirectoryError, encode_password
from smp.modules.directory.ldapdir import (
    GROUP_TYPE_GLOBAL_SECURITY,
    UAC_DISABLED,
    UAC_NORMAL,
    UAC_PASSWD_CANT_CHANGE,
    AObj,
    Foreign,
    LdapDir,
    LdapOpError,
    Tree,
    WriteRefused,
    escape,
    norm_dn,
    parent_dn,
    split_dn,
)
from smp.modules.directory.models import (
    KIND_COMPUTER,
    KIND_GROUP,
    KIND_OU,
    KIND_ROLEGROUP,
    KIND_USER,
    STATE_ACTIVE,
    STATE_DELETED,
)

log = logging.getLogger(__name__)

# LDAP result codes after which creating a user is not retried the careful way
_NO_FALLBACK = {32, 50, 68}  # noSuchObject, insufficientAccessRights, entryAlreadyExists
RC_ALREADY_EXISTS = 68  # entryAlreadyExists: a rename or move to a name that is taken
MAX_ERRORS = 100
REMOVED_PREFIX = "device removed from SMP on "  # the description of the account of a deleted device
RETIRED_PREFIX = "device retired in SMP on "  # ... of a device retired while its PC still held the account


def random_password() -> str:
    """A password nobody knows, with all four character classes (the domain requires complexity)."""
    symbols = "!#$%&*+-=?@^_"
    alphabet = string.ascii_letters + string.digits + symbols
    chars = [secrets.choice(string.ascii_uppercase), secrets.choice(string.ascii_lowercase),
             secrets.choice(string.digits), secrets.choice(symbols), *(secrets.choice(alphabet) for _ in range(28))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _why(e: Exception) -> str:
    """An error as text for the status and the audit log: an LDAP refusal says what it is, a bug its type."""
    return str(e) if isinstance(e, LdapOpError) else f"{type(e).__name__}: {e}"


@dataclass
class MapEntry:
    """One row of directory_objects, as plain data."""

    kind: str
    key: str
    guid: str
    sid: str | None
    sam: str | None
    dn: str
    state: str = STATE_ACTIVE
    deleted_at: datetime | None = None
    data: dict[str, Any] = field(default_factory=dict)
    dirty: bool = False
    new: bool = False
    drop: bool = False


@dataclass
class AuditItem:
    action: str
    target_type: str
    target_id: str | None
    details: dict[str, Any]
    building_ids: list[str] | None = None  # buildings of the user's assignments (None: an org-level entry)


@dataclass
class Err:
    message: str
    user_key: str | None = None
    building_ids: list[str] | None = None


@dataclass
class Outcome:
    writes: Counter[str] = field(default_factory=Counter)
    errors: list[Err] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    unmanaged: list[dict[str, str]] = field(default_factory=list)  # objects below OU=SMP SMP did not make
    not_managed_users: list[dict[str, str]] = field(default_factory=list)  # accounts outside OU=SMP
    kept: list[str] = field(default_factory=list)  # OUs SMP no longer has but that are not empty
    audits: list[AuditItem] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    # SMP user key -> (pwdLastSet as read at the start of the run, the user's buildings): of the accounts that existed already.
    # The service uses it to notice a password changed in the domain (at a PC) after SMP set a one-time password.
    pwd_last_set: dict[str, tuple[int, list[str]]] = field(default_factory=dict)
    fatal: DirectoryError | None = None  # the run stopped: the connection or the sync account failed

    @property
    def total_writes(self) -> int:
        return sum(self.writes.values())


def current_names(tree: Tree, mapping: dict[tuple[str, str], MapEntry]) -> dict[tuple[str, str], tuple[str | None, str]]:
    """(kind, key) -> (key of the mapped OU it is in, else None; its CN or OU name) of every mapped object in the
    directory now: desired.build lets an object keep the name it has (BuildContext.current)."""
    objs = {k: o for k, m in mapping.items() if not m.drop and (o := tree.objs.get(m.guid)) is not None}
    ou_key = {norm_dn(o.dn): key for (kind, key), o in objs.items() if kind == KIND_OU}
    out: dict[tuple[str, str], tuple[str | None, str]] = {}
    for k, o in objs.items():
        if name := (o.one("ou") if o.kind == "ou" else o.one("cn")):
            out[k] = (ou_key.get(norm_dn(parent_dn(o.dn))), name)
    return out


class Reconciler:
    def __init__(
        self, ld: LdapDir, desired: Desired, tree: Tree, foreign: Foreign | None, mapping: dict[tuple[str, str], MapEntry],
        *, now: datetime, retention_days: int, domain: str, only_users: set[str] | None = None,
        only_ous: set[str] | None = None, elsewhere: dict[str, str] | None = None,
    ) -> None:
        self.ld, self.desired, self.tree, self.foreign = ld, desired, tree, foreign
        self.mapping = mapping
        # objectGUID -> slug of the other unit (in the same domain) that has the object mapped: never adopted here
        self.elsewhere = elsewhere or {}
        self.refused: dict[tuple[str, str], str] = {}  # (kind, key) -> the unit whose object was not adopted for it
        self.shared: dict[str, list[str]] = {}  # other unit -> names of objects this unit has mapped too (from before)
        self.now, self.retention_days, self.domain = now, retention_days, domain
        self.only_users = only_users  # a single-user sync: only the fixed OUs and these users
        self.need_ous = self._with_parents(only_ous or set())  # ... and these building/room OUs (with their parents)
        self.out = Outcome()
        # Renames that found their name taken (_relocate_safely): (object, RDN attribute, name, parent DN, what), tried again
        # at the end of the step (_retry_names)
        self._later: list[tuple[AObj, str, str, str, str]] = []
        self.obj: dict[tuple[str, str], AObj] = {}  # (kind, key) -> the directory object, as it is now
        self.owner: dict[str, tuple[str, str]] = {g: (m.kind, m.key) for (_, _), m in mapping.items() if (g := m.guid)}
        self.orig_dn_guid = {norm_dn(o.dn): o.guid for o in tree.objs.values()}  # member values name DNs as read

    def _with_parents(self, keys: set[str]) -> set[str]:
        parent = {d.key: d.parent for d in self.desired.ous}
        out: set[str] = set()
        for key in keys:
            k: str | None = key
            while k is not None and k not in out:
                out.add(k)
                k = parent.get(k)
        return out

    # ------------------------------------------------------------------ the run

    def run(self) -> Outcome:
        try:
            self._ous()
            if self.only_users is None:
                self._soft_delete_users()  # before the adds: a name freed by a deleted user/group is free for a new one
                self._delete_groups()
            self._users()
            if self.only_users is None:
                self._computers()
                self._groups()
                self._memberships()
                self._soft_delete_computers()
                self._delete_ous()
                self._purge()
                self._report_unmanaged()
        except DirectoryError as e:
            self.out.fatal = e
        except WriteRefused as e:  # a bug: never write outside OU=SMP
            log.error("directory: %s", e)
            self.out.fatal = DirectoryError("directory.internal", str(e), 500)
        except Exception as e:  # noqa: BLE001 - a bug; the mapping of what was done so far is still saved
            log.exception("directory: unexpected error in the sync")
            self.out.fatal = DirectoryError("directory.internal", f"unexpected error: {_why(e)}", 500)
        self._finish()
        return self.out

    def _err(self, message: str, user_key: str | None = None, buildings: tuple | list | None = None) -> None:
        log.warning("directory: %s", message)
        if len(self.out.errors) < MAX_ERRORS:
            self.out.errors.append(Err(message, user_key, [str(b) for b in buildings] if buildings else None))

    # ------------------------------------------------------------------ finding and mapping

    def _find(self, key: tuple[str, str], want: str, adopt) -> AObj | None:
        m = self.mapping.get(key)
        obj = self.tree.objs.get(m.guid) if m and not m.drop else None
        if obj is not None and obj.kind != want:
            obj = None
        if obj is not None and want != "ou" and (other := self.elsewhere.get(obj.guid)) is not None:
            self.shared.setdefault(other, []).append(obj.one("sAMAccountName") or obj.dn)  # mapped by both: left as it was
        if obj is None:
            cand = adopt()
            if cand is not None and cand.kind == want and self.owner.get(cand.guid, key) == key:
                if want != "ou" and (other := self.elsewhere.get(cand.guid)) is not None:
                    self.refused[key] = other  # another unit's account or group of the same name: never taken over
                else:
                    obj = cand  # not made by us (or its mapping was lost), but exactly where we would put it
        if obj is not None:
            self.owner[obj.guid] = key
            self.obj[key] = obj
        return obj

    def _map(self, key: tuple[str, str], obj: AObj, **extra: Any) -> MapEntry:
        kind, k = key
        sam = obj.one("sAMAccountName")
        m = self.mapping.get(key)
        if m is None:
            m = self.mapping[key] = MapEntry(kind, k, obj.guid, obj.sid, sam, obj.dn, new=True, dirty=True)
        for name, value in (("guid", obj.guid), ("sid", obj.sid), ("sam", sam), ("dn", obj.dn), *extra.items()):
            if getattr(m, name) != value:
                setattr(m, name, value)
                m.dirty = True
        self.owner[obj.guid] = key
        self.obj[key] = obj
        return m

    def _want(self, obj: AObj, changes: dict[str, list[Any]], attr: str, value: str | None) -> None:
        cur = obj.all(attr)
        if value is None:
            if cur:
                changes[attr] = []
        elif cur != [value]:
            changes[attr] = [value]

    def _apply_changes(self, obj: AObj, changes: dict[str, list[Any]]) -> None:
        if not changes:
            return
        old_sam = obj.one("sAMAccountName")
        self.ld.modify(obj.dn, changes)
        for attr, values in changes.items():
            if values:
                obj.attrs[attr.lower()] = [str(v) for v in values]
            else:
                obj.attrs.pop(attr.lower(), None)
        if "sAMAccountName" in changes:
            self.tree.reindex(obj, obj.dn, old_sam)

    def _relocate(self, obj: AObj, attr: str, name: str, parent: str) -> None:
        """Give `obj` the RDN `attr=name` below `parent` (one modifyDN renames and moves)."""
        moved = norm_dn(parent_dn(obj.dn)) != norm_dn(parent)
        if not moved and (obj.one(attr) == name or naming.same_rdn_but_spacing(obj.one(attr), name)):
            return  # (a name SMP made before it collapsed runs of spaces stays: to Samba it is the same name)
        old_dn, old_sam = obj.dn, obj.one("sAMAccountName")
        new_dn = self.ld.rename(old_dn, f"{attr}={escape(name)}", parent if moved else None)
        obj.dn = new_dn
        obj.attrs[attr.lower()] = [name]
        self.tree.reindex(obj, old_dn, old_sam)
        if obj.kind == "ou":
            self.tree.rebase(old_dn, new_dn)

    def _relocate_safely(self, obj: AObj, attr: str, name: str, parent: str, key: str, what: str) -> None:
        """_relocate, where a name that is taken blocks nothing: by an object SMP does not manage, or by one of its own that
        gets another name later in this run (two names swapped). The object then gets the name with a suffix of its key
        (naming.suffixed) for now, and the plain name is tried again at the end of the step (_retry_names) and in every
        later run."""
        try:
            self._relocate(obj, attr, name, parent)
        except LdapOpError as e:
            if e.code != RC_ALREADY_EXISTS:
                raise
            alt = naming.suffixed(name, key)
            if norm_dn(parent_dn(obj.dn)) != norm_dn(parent) or obj.one(attr) != alt:
                self._relocate(obj, attr, alt, parent)
            self._later.append((obj, attr, name, parent, what))

    def _add_safely(self, kind: str, attr: str, name: str, parent: str, classes: list[str], attrs: dict[str, Any],
                    key: str, what: str) -> AObj:
        """ld.add of `attr=name` below `parent`, where a taken name blocks nothing (as in _relocate_safely: e.g. a building
        renamed later in this run held it): the new object then gets the suffixed name, and the plain one is tried again
        by _retry_names."""
        got = name
        try:
            self.ld.add(f"{attr}={escape(name)},{parent}", classes, attrs)
        except LdapOpError as e:
            if e.code != RC_ALREADY_EXISTS:
                raise
            got = naming.suffixed(name, key)
            self.ld.add(f"{attr}={escape(got)},{parent}", classes,
                        {k: got if k == attr.lower() else v for k, v in attrs.items()})
        guid, sid, dn = self.ld.ids_of(f"{attr}={escape(got)},{parent}")
        obj = AObj(dn=dn, guid=guid, kind=kind, sid=sid, attrs={attr.lower(): [got]})
        if got != name:
            self._later.append((obj, attr, name, parent, what))
        return obj

    def _retry_names(self) -> None:
        """The plain names _relocate_safely could not give: free by now when their holder was renamed after them."""
        later, self._later = self._later, []
        for obj, attr, name, parent, what in later:
            try:
                self._relocate(obj, attr, name, parent)
            except (DirectoryError, WriteRefused):
                raise
            except LdapOpError as e:
                if e.code != RC_ALREADY_EXISTS:
                    self._err(f"{what}: {_why(e)}")
                    continue
                self.out.warnings.append(f"{what}: the name {name!r} is taken in the directory by an object SMP does not "
                                         f"manage; it is called {obj.one(attr)!r} until that name is free")

    # ------------------------------------------------------------------ 1. OUs

    def _ous(self) -> None:
        for d in self.desired.ous:
            if self.only_users is not None and d.key[:2] in ("b:", "r:") and d.key not in self.need_ous:
                continue
            try:
                self._ensure_ou(d)
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001 - one object must not stop the run
                self._err(f"OU {d.name!r}: {_why(e)}")
        self._retry_names()

    def _ensure_ou(self, d: DOu) -> None:
        if d.parent is None:
            parent = self.ld.root
        else:
            parent_obj = self.obj.get((KIND_OU, d.parent))
            if parent_obj is None:
                self._err(f"OU {d.name!r}: its parent OU does not exist")
                return
            parent = parent_obj.dn
        key = (KIND_OU, d.key)
        target = f"OU={escape(d.name)},{parent}"
        obj = self._find(key, "ou", lambda: self.tree.by_dn.get(norm_dn(target)))
        if obj is None:
            held = self.tree.by_dn.get(norm_dn(target))
            if held is not None and held.kind == "ou" and (old := self.owner.get(held.guid)) is not None \
                    and old[0] == KIND_OU and not any(x.key == old[1] for x in self.desired.ous):
                # the name is held by the OU of a deleted building/room (recreated under a new key): it moves aside, its
                # contents follow it and are moved out by the later steps; _delete_ous removes it when it is empty
                self._relocate(held, "OU", naming.suffixed(d.name, old[1]), parent)
            obj = self._add_safely("ou", "OU", d.name, parent, ["top", "organizationalUnit"], {"ou": d.name}, d.key,
                                   f"OU {d.name!r}")
            self.tree.add(obj)
        else:
            self._relocate_safely(obj, "OU", d.name, parent, d.key, f"OU {d.name!r}")
        self._map(key, obj)

    # ------------------------------------------------------------------ 2. users

    def _users(self) -> None:
        for d in self.desired.users:
            if self.only_users is not None and d.key not in self.only_users:
                continue
            try:
                self._ensure_user(d)
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001
                self._err(f"user {d.username!r}: {_why(e)}", d.key, d.building_ids)
        self._retry_names()

    def _ensure_user(self, d: DUser) -> None:
        parent_obj = self.obj.get((KIND_OU, d.ou))
        if parent_obj is None:
            self._err(f"user {d.username!r}: OU={d.ou} does not exist", d.key, d.building_ids)
            return
        key = (KIND_USER, d.key)
        obj = self._find(key, "user", lambda: self.tree.by_sam.get(d.sam.lower()))
        if obj is None and (other := self.refused.get(key)) is not None:
            self._err(f"user {d.username!r}: the logon name {d.sam} is an account of unit {other!r} (the two units share "
                      "the domain); not taken over", d.key, d.building_ids)
            return
        if obj is None:
            obj = self._create_user(d, f"CN={escape(d.name)},{parent_obj.dn}")
        else:
            # Each step on its own, the most important first: a name that can't be had (a rename, a logon name in use)
            # must never keep an account enabled that is disabled in SMP.
            want_bits = (UAC_DISABLED if d.disabled else 0) | (UAC_PASSWD_CANT_CHANGE if d.guest else 0)
            if obj.uac & (UAC_DISABLED | UAC_PASSWD_CANT_CHANGE) != want_bits:
                self._apply_changes(obj, {"userAccountControl": [
                    ((obj.uac or UAC_NORMAL) & ~(UAC_DISABLED | UAC_PASSWD_CANT_CHANGE)) | want_bits]})
            failed: list[str] = []
            changes: dict[str, list[Any]] = {}
            self._want(obj, changes, "sAMAccountName", d.sam)
            self._want(obj, changes, "userPrincipalName", d.upn)
            self._want(obj, changes, "displayName", d.display_name)
            self._want(obj, changes, "mail", d.mail)
            self._want(obj, changes, "description", d.description)
            try:
                self._apply_changes(obj, changes)
            except LdapOpError as e:
                failed.append(_why(e))
            try:
                self._relocate_safely(obj, "CN", d.name, parent_obj.dn, d.key, f"user {d.username!r}")
            except LdapOpError as e:
                failed.append(_why(e))
            if failed:  # reported, and the rest (the mapping, the guest's password) is done all the same
                self._err(f"user {d.username!r}: {'; '.join(failed)}", d.key, d.building_ids)
        buildings = [str(b) for b in d.building_ids]
        if (last_set := obj.pwd_last_set) is not None:  # a user made in this run has no value here (it is "must change" anyway)
            self.out.pwd_last_set[d.key] = (last_set, buildings)
        m = self.mapping.get(key)
        data = {**(m.data if m else {}), "buildings": buildings}
        if d.guest_password is not None and (set_at := self._keep_guest_password(d, obj, data.get("guest_pwd_set"))) is not None:
            data["guest_pwd_set"] = set_at
        self._map(key, obj, state=STATE_ACTIVE, deleted_at=None, data=data)

    def _keep_guest_password(self, d: DUser, obj: AObj, recorded: int | None) -> int | None:
        """A guest's password is fixed, but "user cannot change password" is only a flag Samba may not enforce: if the
        account's pwdLastSet is not the one recorded when SMP set the password (mapping data `guest_pwd_set`), someone
        changed it in the domain, so SMP puts its stored password back. Returns the new pwdLastSet when it did.
        An account made in this run is skipped (no pwdLastSet read; the next run sets the password if the API has not)."""
        assert d.guest_password is not None  # ruff: ignore[assert]
        if obj.pwd_last_set is None or obj.pwd_last_set == recorded:
            return None
        self.ld.modify(obj.dn, {"unicodePwd": [encode_password(d.guest_password)], "pwdLastSet": ["-1"]})  # one modify: all or nothing
        now_set = self.ld.read_pwd_last_set(obj.dn)
        obj.attrs["pwdlastset"] = [str(now_set)] if now_set is not None else []
        self.out.audits.append(AuditItem("directory.guest_password_restored", "user", d.key, {"username": d.username},
                                         [str(b) for b in d.building_ids] or None))
        return now_set

    def _create_user(self, d: DUser, dn: str) -> AObj:
        uac = UAC_NORMAL | (UAC_DISABLED if d.disabled else 0) | (UAC_PASSWD_CANT_CHANGE if d.guest else 0)
        password = encode_password(random_password())
        classes = ["top", "person", "organizationalPerson", "user"]
        attrs: dict[str, Any] = {
            "sAMAccountName": d.sam, "userPrincipalName": d.upn, "displayName": d.display_name,
            "description": d.description, "userAccountControl": uac,
        }
        if d.mail:
            attrs["mail"] = d.mail
        try:
            # One atomic add: the account never exists without its unusable password and "must change at next logon".
            self.ld.add(dn, classes, {**attrs, "unicodePwd": password, "pwdLastSet": 0})
        except LdapOpError as e:
            if e.code in _NO_FALLBACK:
                raise
            log.info("directory: the atomic add of %s was refused (%s); creating it in steps", dn, e)
            self.ld.add(dn, classes, {**attrs, "userAccountControl": UAC_NORMAL | UAC_DISABLED})
            try:
                self.ld.modify(dn, {"unicodePwd": [password]})
                self.ld.modify(dn, {"pwdLastSet": [0]})
                self.ld.modify(dn, {"userAccountControl": [uac]})
            except LdapOpError:
                self.ld.delete(dn)  # never leave an account without its unusable password, enabled by a later run
                raise
        guid, sid, real_dn = self.ld.ids_of(dn)
        stored = {k.lower(): [str(v)] for k, v in attrs.items()}
        stored["cn"] = [d.name]
        obj = AObj(dn=real_dn, guid=guid, kind="user", sid=sid, attrs=stored)
        self.tree.add(obj)
        return obj

    # ------------------------------------------------------------------ 2b. computers

    def _holder(self, obj: AObj | None) -> str | None:
        """The device whose domain join holds this computer account (its objectSid), if any."""
        return self.desired.computer_sids.get((obj.sid or "").upper()) if obj is not None and obj.sid else None

    def _release_taken_over(self) -> None:
        """A computer account whose SID another device's domain join holds (a PC that took over a retired PC's account with
        Retry join) is that device's. A mapping of it under any other device is let go (nothing is written to the account):
        the holder adopts it, and the other device, deleted later, doesn't disable the account in use."""
        for (kind, key), m in self.mapping.items():
            if kind != KIND_COMPUTER or m.drop:
                continue
            if (dev := self._holder(self.tree.objs.get(m.guid))) is not None and dev != key:
                log.warning("directory: the computer account %s is device %s's now; device %s lets go of it", m.sam, dev, key)
                m.drop = True
                self.owner.pop(m.guid, None)

    def _computers(self) -> None:
        self._release_taken_over()
        for d in self.desired.computers:
            try:
                self._ensure_computer(d)
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001
                self._err(f"computer {d.name or d.key!r}: {_why(e)}")

    def _move(self, obj: AObj, parent: str) -> None:
        """Move `obj` below `parent`, keeping its name (one modifyDN: the same object, so the PC's trust stays)."""
        if norm_dn(parent_dn(obj.dn)) == norm_dn(parent):
            return
        old_dn, old_sam = obj.dn, obj.one("sAMAccountName")
        obj.dn = self.ld.rename(old_dn, split_dn(old_dn)[0], parent)
        self.tree.reindex(obj, old_dn, old_sam)

    def _ensure_computer(self, d: DComputer) -> None:
        """Find the account (by the mapping, else by name below OU=SMP: the domain join made it there) and put it in the OU of
        its device's room. An account that is not there yet is not made here: the domain join creates it."""
        key = (KIND_COMPUTER, d.key)
        m = self.mapping.get(key)


        def by_name() -> AObj | None:
            cand = self.tree.by_computer_sam.get(d.sam.lower()) if d.sam else None
            # The retired device, which still has the name, doesn't get back the account its replacement holds.
            return None if self._holder(cand) not in (None, d.key) else cand

        obj = self._find(key, "computer", by_name)
        if obj is None and (other := self.refused.get(key)) is not None:
            self._err(f"computer {d.name or d.key!r}: {d.sam} is a computer account of unit {other!r} (the two units share the "
                      "domain); not taken over")
            return
        if obj is None:
            if m is not None and not m.drop and m.state == STATE_ACTIVE:
                m.drop = True  # it is gone from the directory (hand-deleted): forget it; adopted again if it comes back
            return
        parent_obj = self.obj.get((KIND_OU, d.ou))
        if parent_obj is None:
            self._err(f"computer {d.name or d.key!r}: OU={d.ou} does not exist")
            return
        self._move(obj, parent_obj.dn)
        changes: dict[str, list[Any]] = {}
        if d.disabled:
            # Retired while its PC may still hold the account's password (a forced retire: a lost or stolen PC): disabled,
            # so that password logs on to the domain no more. An account a person disabled already is left as it is.
            if not (obj.uac or 0) & UAC_DISABLED:
                changes["description"] = [f"{RETIRED_PREFIX}{self.now.date().isoformat()}"]
                changes["userAccountControl"] = [(obj.uac or UAC_NORMAL) | UAC_DISABLED]
                self.out.audits.append(AuditItem(
                    "directory.computer.disable", "device", d.key,
                    {"computer": d.sam or obj.one("sAMAccountName"), "reason": "device retired in SMP"},
                    [str(b) for b in d.building_ids] or None))
        elif (obj.one("description") or "").startswith((REMOVED_PREFIX, RETIRED_PREFIX)):
            # The device is in SMP (or active) again, or another PC took the account over: undo what the removal did
            changes["description"] = []
            if obj.uac & UAC_DISABLED:
                changes["userAccountControl"] = [obj.uac & ~UAC_DISABLED]
        self._apply_changes(obj, changes)
        data = {**(m.data if m else {}), "buildings": [str(b) for b in d.building_ids], "name": d.name or (m.data.get("name") if m else "")}
        self._map(key, obj, state=STATE_ACTIVE, deleted_at=None, data=data)

    # ------------------------------------------------------------------ 3. groups

    def _groups(self) -> None:
        for g in self.desired.groups:
            try:
                self._ensure_group(g)
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001
                self._err(f"group {g.name!r}: {_why(e)}")
        self._retry_names()

    def _ensure_group(self, g: DGroup) -> None:
        parent_obj = self.obj.get((KIND_OU, g.ou))
        if parent_obj is None:
            self._err(f"group {g.name!r}: OU={g.ou} does not exist")
            return
        key = (g.kind, g.key)
        obj = self._find(key, "group", lambda: self.tree.by_sam.get(g.sam.lower()))
        if obj is None and (other := self.refused.get(key)) is not None:
            self._err(f"group {g.name!r}: {g.sam} is a group of unit {other!r} (the two units share the domain); not taken over")
            return
        if obj is None:
            attrs = {"sAMAccountName": g.sam, "description": g.description, "groupType": GROUP_TYPE_GLOBAL_SECURITY}
            obj = self._add_safely("group", "CN", g.name, parent_obj.dn, ["top", "group"], attrs, g.key, f"group {g.name!r}")
            obj.attrs.update(samaccountname=[g.sam], description=[g.description])
            self.tree.add(obj)
        else:
            changes: dict[str, list[Any]] = {}
            self._want(obj, changes, "sAMAccountName", g.sam)
            self._want(obj, changes, "description", g.description or None)
            self._apply_changes(obj, changes)
            self._relocate_safely(obj, "CN", g.name, parent_obj.dn, g.key, f"group {g.name!r}")
        self._map(key, obj, state=STATE_ACTIVE)

    # ------------------------------------------------------------------ 4. memberships

    def _memberships(self) -> None:
        # Users that should be in the directory but are not there now (an error, a skipped name): their current
        # memberships are left alone rather than removed.
        unsure = {m.guid for (kind, key), m in self.mapping.items()
                  if kind == KIND_USER and key in self.desired.present_users and (kind, key) not in self.obj}
        for g in self.desired.groups:
            gobj = self.obj.get((g.kind, g.key))
            if gobj is None:
                continue
            try:
                self._sync_members(g, gobj, unsure)
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001
                self._err(f"members of {g.name!r}: {_why(e)}")

    def _sync_members(self, g: DGroup, gobj: AObj, unsure: set[str]) -> None:
        want: dict[str, AObj] = {}  # guid -> user object
        for ukey in g.members:
            u = self.obj.get((KIND_USER, ukey))
            if u is not None:
                want[u.guid] = u
        have: dict[str, str] = {}  # guid -> the DN the group lists it under
        foreign: list[str] = []
        for member_dn in gobj.members:
            guid = self.orig_dn_guid.get(norm_dn(member_dn))
            if guid is None or guid not in self.tree.objs:
                foreign.append(member_dn)  # not a thing below OU=SMP (or already gone): SMP does not allow it in its groups
            else:
                have[guid] = member_dn
        add = [u.dn for guid, u in want.items() if guid not in have]
        remove = [self.tree.objs[guid].dn for guid in have if guid not in want and guid not in unsure] + foreign
        if not add and not remove:
            return
        self.ld.change_members(gobj.dn, add, remove)
        kept = [self.tree.objs[guid].dn for guid in have if guid in want or guid in unsure]
        gobj.members = kept + add

    # ------------------------------------------------------------------ 5. deleted users

    def _soft_delete_users(self) -> None:
        for (kind, key), m in list(self.mapping.items()):
            if kind != KIND_USER or m.state != STATE_ACTIVE or m.drop or key in self.desired.present_users:
                continue
            buildings = m.data.get("buildings") or None
            try:
                self._soft_delete(m, buildings)
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001
                self._err(f"deleted user {m.sam or key}: {_why(e)}", key, buildings)

    def _soft_delete(self, m: MapEntry, buildings: list[str] | None) -> None:
        obj = self.tree.objs.get(m.guid)
        if obj is None:  # the account is gone already
            m.drop = True
            return
        disabled_ou = self.obj.get((KIND_OU, OU_DISABLED))
        if disabled_ou is None:
            self._err(f"deleted user {m.sam}: OU=Disabled does not exist", m.key, buildings)
            return
        self.owner[obj.guid] = (m.kind, m.key)
        sam = naming.deleted_sam(m.key)
        was = m.sam or obj.one("sAMAccountName") or ""
        changes: dict[str, list[Any]] = {}
        self._want(obj, changes, "sAMAccountName", sam)
        self._want(obj, changes, "userPrincipalName", f"{sam}@{self.domain}")
        if not (obj.one("description") or "").startswith("deleted in SMP on "):
            changes["description"] = [f"deleted in SMP on {self.now.date().isoformat()}"]
        if not obj.uac & UAC_DISABLED:
            changes["userAccountControl"] = [(obj.uac or UAC_NORMAL) | UAC_DISABLED]
        self._apply_changes(obj, changes)
        self._relocate(obj, "CN", sam, disabled_ou.dn)  # the CN too: it must not collide with a user of the same name
        self._map((m.kind, m.key), obj, state=STATE_DELETED, deleted_at=self.now)
        self.out.audits.append(AuditItem(
            "directory.user.disable", "user", m.key,
            {"username": was, "reason": "deleted in SMP", "purge_after_days": self.retention_days}, buildings))

    def _soft_delete_computers(self) -> None:
        for (kind, key), m in list(self.mapping.items()):
            if kind != KIND_COMPUTER or m.state != STATE_ACTIVE or m.drop or key in self.desired.present_computers:
                continue
            buildings = m.data.get("buildings") or None
            try:
                self._soft_delete_computer(m, buildings)
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001
                self._err(f"removed computer {m.sam or key}: {_why(e)}", None, buildings)

    def _soft_delete_computer(self, m: MapEntry, buildings: list[str] | None) -> None:
        """The device is gone from SMP: disable the account and move it to OU=Unassigned (so an empty room OU can go). Never
        deleted at once, and nothing but the flag, the description and the place is written."""
        obj = self.tree.objs.get(m.guid)
        if obj is None:  # the account is gone already
            m.drop = True
            return
        unassigned = self.obj.get((KIND_OU, OU_UNASSIGNED))
        if unassigned is None:
            self._err(f"removed computer {m.sam}: OU=Unassigned does not exist", None, buildings)
            return
        self.owner[obj.guid] = (m.kind, m.key)
        if m.data.get("left"):
            # The PC left the domain cleanly before it was removed: nothing uses the account, and a reinstall of the PC
            # would meet it ("name_taken": it belongs to another device). Deleted at once, not after the retention.
            self.ld.delete(obj.dn)
            self.tree.remove(obj)
            m.drop = True
            self.out.audits.append(AuditItem(
                "directory.computer.purge", "device", m.key,
                {"computer": m.sam or obj.one("sAMAccountName"), "reason": "device deleted in SMP after the PC left the domain"}, buildings))
            return
        changes: dict[str, list[Any]] = {}
        if not (obj.one("description") or "").startswith(REMOVED_PREFIX):
            changes["description"] = [f"{REMOVED_PREFIX}{self.now.date().isoformat()}"]
        if not obj.uac & UAC_DISABLED:
            changes["userAccountControl"] = [(obj.uac or UAC_NORMAL) | UAC_DISABLED]
        self._apply_changes(obj, changes)
        self._move(obj, unassigned.dn)
        self._map((m.kind, m.key), obj, state=STATE_DELETED, deleted_at=self.now)
        self.out.audits.append(AuditItem(
            "directory.computer.disable", "device", m.key,
            {"computer": m.sam or obj.one("sAMAccountName"), "reason": "device deleted in SMP",
             "purge_after_days": self.retention_days}, buildings))

    # ------------------------------------------------------------------ 6. groups and OUs SMP no longer has

    def _delete_groups(self) -> None:
        wanted = {(g.kind, g.key) for g in self.desired.groups} | {(KIND_ROLEGROUP, k) for k in self.desired.skipped_groups}
        wanted |= {(KIND_GROUP, k) for k in self.desired.skipped_groups}
        for (kind, key), m in list(self.mapping.items()):
            if kind not in (KIND_GROUP, KIND_ROLEGROUP) or (kind, key) in wanted or m.drop:
                continue
            obj = self.tree.objs.get(m.guid)
            try:
                if obj is not None:
                    self.ld.delete(obj.dn)
                    self.tree.remove(obj)
                m.drop = True
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001
                self._err(f"group {m.sam or key}: {_why(e)}")

    def _delete_ous(self) -> None:
        wanted = {(KIND_OU, d.key) for d in self.desired.ous}
        gone = [(m, self.tree.objs[m.guid]) for (kind, key), m in self.mapping.items()
                if kind == KIND_OU and (kind, key) not in wanted and not m.drop and m.guid in self.tree.objs]
        for m, obj in sorted(gone, key=lambda x: -len(split_dn(x[1].dn))):  # deepest first
            if self.tree.children_of(obj.dn):
                self.out.kept.append(obj.dn)  # something is still in it (a computer, a hand-made object): keep it
                continue
            try:
                self.ld.delete(obj.dn)
                self.tree.remove(obj)
                m.drop = True
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001
                self._err(f"OU {obj.one('ou') or m.key}: {_why(e)}")
        for (kind, key), m in self.mapping.items():  # the OU is gone from the directory already
            if kind == KIND_OU and (kind, key) not in wanted and m.guid not in self.tree.objs:
                m.drop = True

    # ------------------------------------------------------------------ 7. purge

    def _purge(self) -> None:
        limit = timedelta(days=self.retention_days)
        for (kind, key), m in list(self.mapping.items()):
            if kind not in (KIND_USER, KIND_COMPUTER) or m.state != STATE_DELETED or m.drop:
                continue
            if m.deleted_at is None:  # should not happen: start the clock now rather than delete at once
                m.deleted_at, m.dirty = self.now, True
                continue
            if self.now - m.deleted_at < limit:
                continue
            obj = self.tree.objs.get(m.guid)
            buildings = m.data.get("buildings") or None
            try:
                if obj is not None:
                    # With what is below it (a PC's BitLocker recovery keys, a published printer): AD refuses a plain
                    # delete of an object that has children, which would fail every run.
                    self.ld.delete(obj.dn, tree=True)
                    for child in self.tree.children_of(obj.dn):
                        self.tree.remove(child)
                    self.tree.remove(obj)
                m.drop = True
            except (DirectoryError, WriteRefused):
                raise
            except Exception as e:  # noqa: BLE001
                self._err(f"purging the account {m.sam or key}: {_why(e)}", key if kind == KIND_USER else None, buildings)
                continue
            # The account's SID stays in the entry: a PC that was off until now still has that user's local profile, and
            # the SID is what it can be found by once the account is gone from the domain.
            details: dict[str, Any] = {"reason": f"disabled for {self.retention_days} days after the deletion in SMP"}
            if m.sid:
                details["sid"] = m.sid
            self.out.audits.append(AuditItem(
                f"directory.{kind}.purge", "device" if kind == KIND_COMPUTER else "user", key, details, buildings))

    # ------------------------------------------------------------------ the end

    def _report_unmanaged(self) -> None:
        known = {m.guid for m in self.mapping.values() if not m.drop} | set(self.owner)
        for o in sorted(self.tree.objs.values(), key=lambda o: o.dn.lower()):
            if o.guid not in known and o.kind != "computer":  # computer accounts are the domain-join phase's
                self.out.unmanaged.append({"dn": o.dn, "kind": o.kind})
        if self.foreign is not None:
            self.out.not_managed_users = list(self.foreign.users)

    def _finish(self) -> None:
        for m in self.mapping.values():
            if m.drop:
                continue
            obj = self.tree.objs.get(m.guid)
            if obj is not None and m.dn != obj.dn:
                m.dn, m.dirty = obj.dn, True
        live = [m for m in self.mapping.values() if not m.drop]
        self.out.counts = {
            "users": sum(1 for m in live if m.kind == KIND_USER and m.state == STATE_ACTIVE),
            "pending_purge": sum(1 for m in live if m.kind == KIND_USER and m.state == STATE_DELETED),
            "computers": sum(1 for m in live if m.kind == KIND_COMPUTER and m.state == STATE_ACTIVE),
            "computers_pending_purge": sum(1 for m in live if m.kind == KIND_COMPUTER and m.state == STATE_DELETED),
            "groups": sum(1 for m in live if m.kind in (KIND_GROUP, KIND_ROLEGROUP)),
            "ous": sum(1 for m in live if m.kind == KIND_OU),
        }
        self.out.writes = self.ld.writes
        self.out.warnings = [*self.desired.warnings, *self.out.warnings]
        for other, names in sorted(self.shared.items()):
            self.out.warnings.append(
                f"{len(names)} accounts and groups are managed by unit {other!r} too, as the two units share the domain "
                f"{self.domain} (each unit needs a domain of its own); for example: {', '.join(sorted(names)[:10])}")
