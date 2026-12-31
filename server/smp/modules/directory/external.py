# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The read-only sync from an external domain controller (dc_mode "external"): users and roles come FROM the domain.

SMP never writes to the external directory. Per run (`sync_external`):

  1. the two groups of the directory settings (external_student_group, external_staff_group; a sAMAccountName or a DN;
     while one is empty, SMP_EXT_DC_STUDENT_GROUP / SMP_EXT_DC_STAFF_GROUP from .env stand in)
     are looked up, and their members, nested groups included (the AD matching rule 1.2.840.113556.1.4.1941), read;
  2. every member becomes an SMP user (`auth_source=ldap`, no password here, `external_id` = objectGUID), found again
     by that GUID, else by user name if that user is a domain user not bound to a directory object yet; a local user of
     the same name, and one bound to another object (a reused logon name), are left alone and the member is skipped;
  3. the sync owns only the school-wide `student` and `teacher` assignments of those users (never admin, manager,
     building- or room-scoped ones, never a `local_only` user) and makes them match the groups;
  4. a user disabled in the directory (userAccountControl bit 2), who left both groups and has no other role, or whose
     directory object is gone (deleted: its logon name may be given to someone else), is disabled in SMP and logged out,
     and enabled again when back (only if this sync disabled it). Nothing is ever deleted.

A group that cannot be found changes nothing for its role (a typo must not strip everyone) and is reported in "errors".
The staff group's objectSid is kept as the mapping row `rolegroup/staff`, which `lookup.staff_group_sid()` reads.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core import db
from smp.core.config import get_settings
from smp.core.events import Event
from smp.core.identity import LDAP_SOURCE
from smp.core.models import AuditLog, AuthSession, ModuleSetting, RoleAssignment, User
from smp.core.orgs import School
from smp.core.roles import STUDENT, TEACHER
from smp.core.usernames import BUILTIN_ACCOUNTS, check_username
from smp.modules.directory import DirectorySettings, ldapconn, lookup
from smp.modules.directory.desired import STAFF_GROUP_KEY
from smp.modules.directory.ldapclient import escape_filter
from smp.modules.directory.ldapdir import LdapDir, LdapOpError, norm_dn, parse_entry, parse_guid, parse_sid
from smp.modules.directory.models import KIND_ROLEGROUP, KIND_USER, STATE_ACTIVE, DirectoryObject

log = logging.getLogger(__name__)

IN_CHAIN = "1.2.840.113556.1.4.1941"  # LDAP_MATCHING_RULE_IN_CHAIN: transitive membership, done by the DC
UAC_DISABLED = 0x2
GROUP_ATTRS = ["sAMAccountName", "objectGUID", "objectSid"]
USER_ATTRS = ["sAMAccountName", "userPrincipalName", "displayName", "mail", "objectGUID", "objectSid", "userAccountControl"]
MAX_LISTED = 100  # names kept in the audit entry of a run
EXT_DISABLED = "ext_disabled"  # DirectoryObject.data flag: this sync disabled the user (and may enable it again)
REBIND_REFUSED = "rebind_refused"  # DirectoryObject.data: the objectGUID last refused for the user's name (audited once)


@dataclass
class _Group:
    dn: str
    guid: str
    sid: str | None
    sam: str | None


@dataclass
class _Person:
    dn: str
    guid: str
    sid: str | None
    sam: str
    name: str
    mail: str
    uac: int


@dataclass
class _Read:
    groups: dict[str, _Group] = field(default_factory=dict)  # role -> the group found
    members: dict[str, dict[str, _Person]] = field(default_factory=dict)  # role -> guid -> member
    errors: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- reading (blocking, in a thread)


def _first(raw: dict[str, list[bytes]], key: str) -> bytes:
    return (raw.get(key) or [b""])[0]


def _one(decoded: dict[str, list[str]], key: str) -> str:
    return (decoded.get(key) or [""])[0]


def _find_group(ld: LdapDir, base_dn: str, ref: str) -> _Group | None:
    try:
        if "=" in ref:  # a DN (a sAMAccountName cannot contain "=")
            entries = [e for e in ld._paged(ref, "(objectClass=group)", GROUP_ATTRS) if norm_dn(e.dn) == norm_dn(ref)]
        else:
            entries = ld._paged(base_dn, f"(&(objectClass=group)(sAMAccountName={escape_filter(ref)}))", GROUP_ATTRS)
    except LdapOpError:  # no such object, or not readable
        return None
    for e in entries:
        decoded, raw = parse_entry(e)
        guid, sid = _first(raw, "objectguid"), _first(raw, "objectsid")
        if len(guid) == 16:
            return _Group(e.dn, parse_guid(guid), parse_sid(sid) if len(sid) >= 8 else None,
                          next(iter(decoded.get("samaccountname") or []), None))
    return None


def _members(ld: LdapDir, base_dn: str, group_dn: str) -> dict[str, _Person]:
    # shortcut: memberOf leaves out the primary group (usually Domain Users); upgrade: also match primaryGroupID = the group's
    # RID if a school maps its students that way.
    flt = f"(&(objectCategory=person)(objectClass=user)(memberOf:{IN_CHAIN}:={escape_filter(group_dn)}))"
    out: dict[str, _Person] = {}
    for e in ld._paged(base_dn, flt, USER_ATTRS):
        decoded, raw = parse_entry(e)
        guid, sid = _first(raw, "objectguid"), _first(raw, "objectsid")
        if len(guid) != 16:
            continue
        try:
            uac = int(_one(decoded, "useraccountcontrol") or 0)
        except ValueError:
            uac = 0
        out[parse_guid(guid)] = _Person(e.dn, parse_guid(guid), parse_sid(sid) if len(sid) >= 8 else None,
                                        _one(decoded, "samaccountname"), _one(decoded, "displayname"), _one(decoded, "mail"), uac)
    return out


_guid_filter = ldapconn.guid_filter


GONE, OFF = "its directory object is gone", "disabled in the directory"


def _gone(school: School, guids: list[str]) -> dict[str, str]:
    """Which of these objectGUIDs name no object in the directory any more (deleted), or a disabled account: objectGUID ->
    GONE or OFF. One that can't be looked up counts as there: nothing is concluded from a failed read."""
    if not guids:
        return {}
    info = ldapconn.require_ready(school)
    out: dict[str, str] = {}
    with ldapconn.service_connection(school, patient=True) as conn:
        ld = LdapDir(conn, info)
        for guid in guids:
            try:
                found = ld._paged(info.base_dn, _guid_filter(guid), ["objectGUID", "userAccountControl"])
                if not found:
                    out[guid] = GONE
                elif int(_one(parse_entry(found[0])[0], "useraccountcontrol") or 0) & UAC_DISABLED:
                    out[guid] = OFF
            except (LdapOpError, ValueError):
                continue
    return out


def _read(school: School, refs: dict[str, str]) -> _Read:
    info = ldapconn.require_ready(school)
    out = _Read()
    try:
        with ldapconn.service_connection(school, patient=True) as conn:
            ld = LdapDir(conn, info)
            for role, ref in refs.items():
                if (g := _find_group(ld, info.base_dn, ref)) is None:
                    out.errors.append(f"the {role} group {ref!r} was not found in the directory")
                    continue
                out.groups[role] = g
                out.members[role] = _members(ld, info.base_dn, g.dn)
    except LdapOpError as e:
        raise ldapconn.DirectoryError("directory.unavailable", f"the directory refused to be read: {e}") from e
    return out


# --------------------------------------------------------------------------- applying


def _set_roles(u: User, want: dict[str, bool]) -> tuple[list[str], list[str]]:
    """Make the school-wide assignments of the roles in `want` match. Returns the roles added and removed."""
    org_wide = {ra.role: ra for ra in u.roles if ra.room_id is None and ra.building_id is None}
    added: list[str] = []
    removed: list[str] = []
    for role, wanted in want.items():
        if wanted and role not in org_wide:
            u.roles.append(RoleAssignment(org_id=u.org_id, role=role))
            added.append(role)
        elif not wanted and role in org_wide:
            u.roles.remove(org_wide[role])
            removed.append(role)
    return added, removed


async def _apply(app: Any, org_id: uuid.UUID, refs: dict[str, str], read: _Read,
                 gone: Callable[[list[str]], Awaitable[dict[str, str]]] | None = None) -> dict[str, Any]:
    """Make SMP's users match what was read. `gone`: which of the given objectGUIDs are deleted in the directory (None: not
    asked)."""
    counts: dict[str, Any] = {"users": 0, "created": 0, "updated": 0, "disabled": 0, "enabled": 0, "skipped": 0,
                              "students": len(read.members.get(STUDENT, {})), "staff": len(read.members.get(TEACHER, {}))}
    people: dict[str, _Person] = {g: p for m in read.members.values() for g, p in m.items()}
    in_role = {role: set(m) for role, m in read.members.items()}
    ext_guids = set(people)
    created: list[str] = []
    changed_users: dict[uuid.UUID, tuple[str, str]] = {}  # id -> (event subject, username)
    changes: dict[uuid.UUID, dict[str, Any]] = {}  # id -> what changed for an existing user (named in the audit entry)
    disabled: list[str] = []
    enabled: list[str] = []
    staff_sid: str | None | Literal[False] = False  # False: leave as is; None: no staff mapping any more

    async with db.sessionmaker()() as s:
        synced = {u.external_id: u for u in (await s.execute(select(User).where(
            User.org_id == org_id, User.auth_source == LDAP_SOURCE, User.external_id.is_not(None),
            User.local_only.is_(False)))).scalars() if u.external_id}
        for role in [r for r in read.groups if not read.members[r]]:
            # shortcut: a group truly emptied in AD keeps its last members until one remains (it is the same picture as a bind
            # account that cannot read the members); upgrade: an explicit "allow empty" setting if a school needs it.
            if any(ra.role == role and ra.room_id is None and ra.building_id is None for u in synced.values() for ra in u.roles):
                read.errors.append(f"the {role} group {refs[role]!r} returned no members; nothing removed "
                                   "(check that the bind account can read its members)")
                del read.groups[role]
        sams = {p.sam.lower() for p in people.values() if p.sam}
        named: dict[str, User] = {}
        if sams:
            named_rows = await s.execute(select(User).where(User.org_id == org_id, func.lower(User.username).in_(sams)))
            for named_user in named_rows.scalars():
                named.setdefault(named_user.username.lower(), named_user)
        mails = {p.mail.lower() for p in people.values() if p.mail}
        mail_owner: dict[str, uuid.UUID] = {}
        if mails:
            mail_owner = {m: uid for uid, m in (await s.execute(select(User.id, func.lower(User.email)).where(
                User.org_id == org_id, func.lower(User.email).in_(mails)))).all()}
        # Mapping rows by "<user id>" or "g:<role group key>"
        rows = {(r.smp_key if r.kind == KIND_USER else f"g:{r.smp_key}"): r for r in (await s.execute(
            select(DirectoryObject).where(DirectoryObject.org_id == org_id, DirectoryObject.kind.in_((KIND_USER, KIND_ROLEGROUP))))).scalars()}
        by_guid_row = {r.object_guid: r for r in rows.values()}

        async def put_row(kind: str, key: str, guid: str, sid: str | None, sam: str | None, dn: str) -> DirectoryObject:
            """The mapping row of `kind`/`key`, made or brought up to date."""
            rk = key if kind == KIND_USER else f"g:{key}"
            if (other := by_guid_row.get(guid)) is not None and other is not rows.get(rk):
                await s.delete(other)  # a stale row that held this GUID under another key
                rows.pop(next((k for k, v in rows.items() if v is other), ""), None)
                await s.flush()
            row = rows.get(rk)
            if row is None:
                row = rows[rk] = DirectoryObject(org_id=org_id, kind=kind, smp_key=key, object_guid=guid, state=STATE_ACTIVE, data={})
                s.add(row)
            row.object_guid, row.object_sid, row.sam_account_name, row.dn = guid, sid.upper() if sid else None, sam, dn
            by_guid_row[guid] = row
            return row

        def note(u: User, subject: str) -> None:
            if u.id not in changed_users or subject == "core.user.created":
                changed_users[u.id] = (subject, u.username)

        def note_roles(u: User, added: list[str], removed: list[str]) -> bool:
            """Record a role change of an existing user (for the audit entry); whether there was one."""
            if added or removed:
                change = changes.setdefault(u.id, {"user": u.username})
                change |= {k: v for k, v in (("roles_added", added), ("roles_removed", removed)) if v}
            return bool(added or removed)

        def note_fields(u: User, fields: list[str], **extra: Any) -> None:
            change = changes.setdefault(u.id, {"user": u.username})
            change["fields"] = [*change.get("fields", []), *fields]
            change |= extra

        async def set_disabled(u: User, off: bool, guid: str, why: str) -> None:
            row = rows.get(str(u.id)) or await put_row(KIND_USER, str(u.id), guid, None, None, "")
            if off and not u.disabled:
                u.disabled = True
                row.data = {**(row.data or {}), EXT_DISABLED: True}
                await s.execute(delete(AuthSession).where(AuthSession.user_id == u.id))
                disabled.append(u.username)
                counts["disabled"] += 1
                note(u, "core.user.updated")
                log.info("directory: external user %s disabled (%s)", u.username, why)
            elif not off and u.disabled and (row.data or {}).get(EXT_DISABLED):
                u.disabled = False
                row.data = {k: v for k, v in (row.data or {}).items() if k != EXT_DISABLED}
                enabled.append(u.username)
                counts["enabled"] += 1
                note(u, "core.user.updated")

        def want_of(guid: str) -> dict[str, bool]:
            return {role: guid in in_role[role] for role in read.groups}

        def free_mail(p: _Person, uid: uuid.UUID) -> str | None:
            """The member's address if no other user has it (one account per address within a school)."""
            m = p.mail.lower()
            return p.mail[:320] if m and mail_owner.setdefault(m, uid) == uid else None

        done: set[uuid.UUID] = set()
        for guid, p in people.items():
            if not p.sam:
                counts["skipped"] += 1
                continue
            sam = p.sam.lower()
            u = synced.get(guid)
            if u is None and (c := named.get(sam)) is not None:
                # Only a domain user is taken by name; a local one (or the break-glass admin) is not ours.
                if c.local_only or c.auth_source != LDAP_SOURCE:
                    log.warning("directory: external user %s not synced: a local user has that name", sam)
                    counts["skipped"] += 1
                    continue
                if c.external_id and c.external_id != guid:
                    # The SMP user follows another directory object (perhaps deleted, its logon name given to someone
                    # new): never bound to this one, which would get the user's SMP roles. Audited once per new object;
                    # a person renames or deletes the SMP user if the new account really is that person.
                    counts["skipped"] += 1
                    log.warning("directory: external user %s not synced: the SMP user of that name follows another "
                                "directory object", sam)
                    row = rows.get(str(c.id))
                    if row is not None and (row.data or {}).get(REBIND_REFUSED) != guid:
                        row.data = {**(row.data or {}), REBIND_REFUSED: guid}
                        s.add(AuditLog(
                            org_id=org_id, actor_type="system", actor_name="directory",
                            action="directory.external_rebind_refused", target_type="user", target_id=str(c.id),
                            details={"user": c.username, "bound_guid": c.external_id, "new_guid": guid, "dn": p.dn,
                                     "roles": sorted({ra.role for ra in c.roles})},
                        ))
                    continue
                u = c
                u.external_id = guid
            ad_off = bool(p.uac & UAC_DISABLED)
            name = p.name or p.sam
            if u is None:
                if ad_off:
                    counts["skipped"] += 1  # nothing to disable, and no reason to add it
                    continue
                if sam in BUILTIN_ACCOUNTS:  # the external domain's own accounts: never SMP users, nothing to report
                    counts["skipped"] += 1
                    continue
                try:
                    check_username(sam)
                except ValueError as e:
                    log.warning("directory: external user %s not synced: %s", sam, e)
                    counts["skipped"] += 1
                    continue
                uid = uuid.uuid4()
                u = User(id=uid, org_id=org_id, username=sam, display_name=name[:200], email=free_mail(p, uid),
                         auth_source=LDAP_SOURCE, external_id=guid, roles=[RoleAssignment(org_id=org_id, role=r) for r, w in want_of(guid).items() if w])
                s.add(u)
                created.append(sam)
                counts["created"] += 1
                note(u, "core.user.created")
            else:
                changed = note_roles(u, *_set_roles(u, want_of(guid)))
                if u.display_name != name[:200]:
                    u.display_name, changed = name[:200], True
                    note_fields(u, ["display_name"])
                if u.username != sam and named.get(sam) in (None, u):
                    note_fields(u, ["username"], old_username=u.username)
                    u.username, changed = sam, True
                    changes[u.id]["user"] = sam
                if (mail := free_mail(p, u.id)) and (u.email or "").lower() != mail.lower():
                    u.email, changed = mail, True
                    note_fields(u, ["email"])
                if changed:
                    note(u, "core.user.updated")
            done.add(u.id)
            counts["users"] += 1
            await put_row(KIND_USER, str(u.id), guid, p.sid, p.sam, p.dn)
            await set_disabled(u, ad_off, guid, OFF)
        if read.groups:
            # Members of no group any more. Nobody is disabled for it while a group is missing: absence proves nothing then.
            for guid, u in synced.items():
                if u.id in done or guid in ext_guids:
                    continue
                if note_roles(u, *_set_roles(u, want_of(guid))):
                    note(u, "core.user.updated")
                if not read.errors and not u.roles:
                    await set_disabled(u, True, guid, "left the groups")
        # Users kept enabled by roles SMP gave them whose directory object is gone (deleted) or disabled: nobody can log on
        # as them with it, and a deleted one's logon name may be given to someone new: disabled (and logged out) too.
        left = [guid for guid, u in synced.items() if u.id not in done and guid not in ext_guids and not u.disabled
                and any(ra.role not in (STUDENT, TEACHER) or ra.room_id or ra.building_id for ra in u.roles)]
        if gone is not None and left:
            for guid, why in sorted((await gone(left)).items()):
                await set_disabled(synced[guid], True, guid, why)

        if TEACHER in read.groups:
            g = read.groups[TEACHER]
            await put_row(KIND_ROLEGROUP, STAFF_GROUP_KEY, g.guid, g.sid, g.sam, g.dn)
            staff_sid = g.sid.strip().upper() if g.sid else None
        elif TEACHER not in refs and (row := rows.get(f"g:{STAFF_GROUP_KEY}")) is not None:
            await s.delete(row)  # the staff mapping was switched off
            staff_sid = None
        counts["updated"] = sum(1 for sub, _ in changed_users.values() if sub == "core.user.updated")
        if changed_users:
            s.add(AuditLog(
                org_id=org_id, actor_type="system", actor_name="directory", action="directory.external_sync",
                details={"created": created[:MAX_LISTED], "disabled": disabled[:MAX_LISTED], "enabled": enabled[:MAX_LISTED],
                         "updated": counts["updated"], "changes": list(changes.values())[:MAX_LISTED], "errors": read.errors},
            ))
        await s.commit()

    if staff_sid is not False:
        if staff_sid:
            lookup._staff_group_sids[org_id] = staff_sid
        else:
            lookup._staff_group_sids.pop(org_id, None)
    bus = getattr(app, "bus", None)  # service.ExternalApp (registry, bus)
    if bus is not None:
        for uid, (subject, username) in changed_users.items():
            await bus.publish(Event(subject=subject, org_id=org_id, payload={"id": str(uid), "username": username}))
    return counts


async def _settings(s: AsyncSession, org_id: uuid.UUID) -> DirectorySettings:
    row = await s.get(ModuleSetting, (org_id, "directory"))
    return DirectorySettings.model_validate(row.data if row else {})


async def sync_external(app: Any, school: School) -> dict[str, Any]:
    """One read-only sync of the school's users and roles from its external domain controller (see the module docstring).
    Returns the counts for the status: users, created, updated, disabled, enabled, skipped, students, staff, errors.
    Raises DirectoryError when the directory cannot be read (nothing is changed then)."""
    async with db.sessionmaker()() as s:
        cfg = await _settings(s, school.org_id)
    env = get_settings()  # the installer's answers (.env) count while the Settings field is empty
    refs = {role: ref.strip() for role, ref in ((STUDENT, cfg.external_student_group or env.ext_dc_student_group),
                                                (TEACHER, cfg.external_staff_group or env.ext_dc_staff_group))
            if ref.strip()}
    read = await asyncio.to_thread(_read, school, refs) if refs else _Read()

    async def gone(guids: list[str]) -> dict[str, str]:
        try:
            return await asyncio.to_thread(_gone, school, guids)
        except Exception:  # noqa: BLE001 - nobody is disabled on a failed read; the next run asks again
            log.warning("directory: could not check whether the directory objects of %d users still exist", len(guids),
                        exc_info=True)
            return {}

    counts = await _apply(app, school.org_id, refs, read, gone if refs else None)
    counts["errors"] = read.errors
    return counts
