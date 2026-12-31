# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Passwords of domain users: SMP sets them in Samba AD through its service account.

A domain user's password lives only in the domain (User.auth_source == "ldap", password_hash empty). SMP
never sees the NT hash: it sends the new password over LDAPS as `unicodePwd` (a "reset" by the service
account, which has that right on OU=SMP), and checks passwords by binding as the user (ldapconn.user_bind).

    set_password     an admin reset, a one-time password: the account is unlocked, and `pwdLastSet` is 0
                     ("must change at next logon") when `must_change`
    change_password  the user's own change: the old password is checked by a bind first
    adopt_users      new users and users that were local until now: account made, password set, made domain users

Everything blocking runs in a thread. Problems are DirectoryErrors; the identity provider (identity.py)
turns them into the API's AppErrors.

A password is written only while no directory sync of the school runs (`directory_lock`), and only to the account whose
objectGUID the mapping names: a sync moves and renames accounts, so the DN remembered for one user may by then be another
user's. An account that is not where the mapping says is found again (a sync) before anything is written. When it was
written is kept in the mapping row (`pwd_set_at`, committed before the lock is let go): the sync must not take a password
set just now for the one-time password that expired before it (retire_expired_otp).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from smp.core.config import get_settings
from smp.core.db import sessionmaker, utcnow
from smp.core.identity import LDAP_SOURCE
from smp.core.models import User
from smp.core.orgs import School
from smp.core.roles import is_guest
from smp.modules.directory import ldapconn
from smp.modules.directory.ldapclient import MODIFY_REPLACE, SCOPE_BASE, Connection, LdapError
from smp.modules.directory.ldapconn import DirectoryError, encode_password
from smp.modules.directory.ldapdir import parse_entry, parse_guid, read_pwd_last_set
from smp.modules.directory.lookup import account_of_user, directory_school, upn_of
from smp.modules.directory.models import KIND_USER, STATE_ACTIVE, DirectoryObject
from smp.modules.directory.service import directory_lock, ensure_users, external_refused

log = logging.getLogger(__name__)

RC_NO_SUCH_OBJECT = 32
RC_INSUFFICIENT_ACCESS = 50
RC_UNWILLING = 53  # what Samba and AD answer to a password that breaks the policy
RC_CONSTRAINT = 19

PASSWORD_RULES_HINT = (
    "The domain's password rules were not met (for example: at least 8 characters). Choose another password."
)


class PasswordRejected(DirectoryError):
    """The domain's password policy refused the password (complexity, length, history). `reason`: what AD said."""

    def __init__(self, reason: str = "") -> None:
        super().__init__("directory.password_rejected", PASSWORD_RULES_HINT, 422)
        self.reason = reason


class WrongPassword(DirectoryError):
    def __init__(self) -> None:
        super().__init__("auth.wrong_current_password", "The current password is incorrect.", 400)


class AccountLocked(DirectoryError):
    def __init__(self) -> None:
        super().__init__(
            "auth.account_locked", "This account is locked for a few minutes after too many wrong passwords.", 423
        )


class _NoSuchObject(DirectoryError):
    def __init__(self) -> None:
        super().__init__("directory.unavailable", "the account does not exist (any more) in the directory")


# --------------------------------------------------------------------------- blocking part


def _result_text(conn: Connection) -> str:
    r = conn.result or {}
    return str(r.get("message") or r.get("description") or "").strip()


def _fail(conn: Connection, what: str) -> DirectoryError:
    """The error for a modify that was refused."""
    code = (conn.result or {}).get("result")
    text = _result_text(conn)
    if code == RC_NO_SUCH_OBJECT:
        return _NoSuchObject()
    if code in (RC_UNWILLING, RC_CONSTRAINT):
        return PasswordRejected(text)
    return DirectoryError("directory.unavailable", f"the domain controller refused {what}: {text or code}")


def _modify(conn: Connection, dn: str, changes: dict, what: str) -> None:
    try:
        ok = conn.modify(dn, changes)
    except LdapError as e:
        raise DirectoryError("directory.unavailable", f"cannot reach the domain controller: {e}") from e
    if not ok:
        raise _fail(conn, what)


def _reset(conn: Connection, dn: str, password: str, *, must_change: bool, unlock: bool) -> None:
    """Reset-Password: unicodePwd replace, the "must change" flag and the unlock, in ONE modify: the directory applies all
    of it or nothing (two modifies could leave the new password set for good, as no one's to change, when the second
    failed)."""
    if "\x00" in password:
        raise PasswordRejected("the password contains a NUL character")
    changes: dict = {
        "unicodePwd": [(MODIFY_REPLACE, [encode_password(password)])],
        "pwdLastSet": [(MODIFY_REPLACE, ["0" if must_change else "-1"])],
    }
    if unlock:
        changes["lockoutTime"] = [(MODIFY_REPLACE, ["0"])]
    _modify(conn, dn, changes, "the password")


def _check_guid(conn: Connection, dn: str, guid: str) -> None:
    """Is the object at `dn` the account with this objectGUID? Else _NoSuchObject: the remembered DN is stale."""
    try:
        entries = conn.search(dn, "(objectClass=*)", SCOPE_BASE, ["objectGUID"])
    except LdapError as e:
        raise DirectoryError("directory.unavailable", f"cannot reach the domain controller: {e}") from e
    if not entries:
        if (conn.result or {}).get("result") == RC_NO_SUCH_OBJECT:
            raise _NoSuchObject
        raise _fail(conn, "reading the account")
    raw = (parse_entry(entries[0])[1].get("objectguid") or [b""])[0]
    if len(raw) != 16 or parse_guid(raw) != guid.lower():
        log.info("directory: %s is not the account SMP knows there any more; looking for it again", dn)
        raise _NoSuchObject


def _reset_one(school: School, dn: str, guid: str, password: str, *, must_change: bool, unlock: bool) -> int | None:
    """Returns pwdLastSet after the reset when the account is not left "must change" (else None)."""
    with ldapconn.service_connection(school) as conn:
        _check_guid(conn, dn, guid)
        _reset(conn, dn, password, must_change=must_change, unlock=unlock)
        return None if must_change else read_pwd_last_set(conn, dn)


def _reset_many(school: School, items: list[tuple[str, str, str, bool]]) -> list[tuple[DirectoryError | None, int | None]]:
    """One connection (to the school's DC) for many accounts (an import; `must_change` False for a guest), each item
    (dn, objectGUID, password, must_change): per account the error where it didn't work, else None and pwdLastSet (when
    not "must change")."""
    out: list[tuple[DirectoryError | None, int | None]] = []
    with ldapconn.service_connection(school) as conn:
        for dn, guid, password, must_change in items:
            try:
                _check_guid(conn, dn, guid)
                _reset(conn, dn, password, must_change=must_change, unlock=True)
                out.append((None, None if must_change else read_pwd_last_set(conn, dn)))
            except DirectoryError as e:
                out.append((e, None))
    return out


_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
PWD_SET_AT = "pwd_set_at"  # mapping row data: when SMP last wrote the account's password (ISO time)


def filetime_to_datetime(value: int) -> datetime | None:
    """pwdLastSet as a time (None for 0, "must change at next logon", and for what is no time at all)."""
    if value <= 0:
        return None
    try:
        return _FILETIME_EPOCH + timedelta(microseconds=value // 10)
    except OverflowError:
        return None


def _read_set_at(school: School, dn: str, guid: str) -> datetime | None:
    with ldapconn.service_connection(school) as conn:
        _check_guid(conn, dn, guid)
        value = read_pwd_last_set(conn, dn)
    return filetime_to_datetime(value) if value is not None else None


async def password_set_at(user: User) -> datetime | None:
    """When the user's domain password was last set, as the domain says now; None when it must be changed at the next
    logon, or the user has no account. Raises DirectoryError when the domain can't be asked."""
    async with sessionmaker()() as s:
        found = await account_of_user(s, user)
        school = await directory_school(s)
    if found is None:
        return None
    return await asyncio.to_thread(_read_set_at, school, *found)


def _retire_one(school: School, dn: str, guid: str, password: str) -> None:
    with ldapconn.service_connection(school) as conn:
        _check_guid(conn, dn, guid)
        _reset(conn, dn, password, must_change=True, unlock=False)


async def retire_expired_otp(school: School, dn: str, guid: str) -> None:
    """Take away a one-time password that expired: the account gets a random password nobody knows, still "must change at
    next logon", so neither the old login slip nor a password chosen with it at a PC works any more. Called by the sync
    (service.py) under its lock. Raises DirectoryError."""
    from smp.modules.directory.sync import random_password

    await asyncio.to_thread(_retire_one, school, dn, guid, random_password())


# --------------------------------------------------------------------------- the account


def _check_domain_user(user: User) -> None:
    if user.local_only:
        raise DirectoryError("directory.local_only", f"{user.username}: this user is not part of the domain (local only)", 409)


def _refuse_external() -> None:
    """An external domain controller is read-only for SMP: its passwords are changed there, never here."""
    if get_settings().external_dc:
        raise external_refused()


def _become_domain_user(user: User) -> None:
    """The password is in the domain now: nothing of it stays in SMP (a one-time password's encrypted copy does,
    for the login slips)."""
    user.auth_source = LDAP_SOURCE
    user.password_hash = None


async def _account(db, user: User, *, refresh: bool = False) -> tuple[str, str]:
    """(DN, objectGUID) of the user's account: as the last sync knew them, or (no account yet, or `refresh`) after making
    sure the account exists and is where it should be."""
    if not refresh and (found := await account_of_user(db, user)) is not None:
        return found
    await ensure_users(db, [user])
    if (found := await account_of_user(db, user)) is None:
        raise DirectoryError("directory.sync_failed", f"{user.username}: the account could not be created")
    return found


async def _record_guest_password(db, user: User, last_set: int | None) -> None:
    """A guest's password was just set: remember the account's pwdLastSet in the mapping row, so the sync can tell a later
    change in the domain from this one (sync.py, _keep_guest_password)."""
    await _record(db, user, {"guest_pwd_set": last_set} if last_set is not None else {})


async def _record(db, user: User, data: dict) -> None:
    """Add `data` to the user's mapping row (not committed)."""
    row = (await db.execute(select(DirectoryObject).where(
        DirectoryObject.org_id == user.org_id, DirectoryObject.kind == KIND_USER, DirectoryObject.smp_key == str(user.id),
    ))).scalar_one_or_none()
    if row is not None and data:
        row.data = {**(row.data or {}), **data}  # a new dict: JSON columns do not see in-place changes


async def _reset_account(db, user: User, password: str, *, must_change: bool, unlock: bool, release: bool = False) -> None:
    """`release`: `db` has nothing but reads so far; its connection goes back while this waits for its turn."""
    dn, guid = await _account(db, user)
    school = await directory_school(db)
    guest = is_guest(ra.role for ra in user.roles)

    async def reset(dn: str, guid: str) -> None:
        # Not while a sync runs (it moves and renames accounts: see the module docstring). A guest's pwdLastSet is committed
        # before the next may start: a sync that read the guest's old password from the database and this account after the
        # change would "restore" the old one and record it as SMP's.
        if release:
            await db.commit()
        async with directory_lock(user.org_id) as s:
            set_at = utcnow()
            last_set = await asyncio.to_thread(_reset_one, school, dn, guid, password, must_change=must_change, unlock=unlock)
            if guest:
                await _record_guest_password(s, user, last_set)
            await _record(s, user, {PWD_SET_AT: set_at.isoformat()})
            await s.commit()

    try:
        await reset(dn, guid)
    except _NoSuchObject:
        # The remembered DN is stale (the account moved, or was removed by hand): find or make it again.
        dn, guid = await _account(db, user, refresh=True)
        await reset(dn, guid)


async def set_password(db, user: User, password: str, *, must_change: bool) -> None:
    """Set the user's domain password through the service account (an admin reset or a one-time password), unlock the
    account, and make the user a domain user. Makes the account first when it is not there yet. The caller commits.

    Raises PasswordRejected (the domain's policy said no) or another DirectoryError (the directory can't be used)."""
    _refuse_external()
    _check_domain_user(user)
    await _reset_account(db, user, password, must_change=must_change, unlock=True)
    _become_domain_user(user)


async def change_password(db, user: User, old: str, new: str) -> None:
    """The user's own change: the old password is checked by a bind (a right one that "must change" is fine: that is
    the forced change after a one-time password), then the new one is set. The caller commits, and has changed nothing in
    `db` before: its transaction ends here (a whole class may be waiting for its turn, each with a connection).

    Raises WrongPassword, AccountLocked, PasswordRejected, or another DirectoryError."""
    _refuse_external()
    _check_domain_user(user)
    school = await directory_school(db)
    match await ldapconn.user_bind_async(upn_of(user, school), old, school):
        case ldapconn.BIND_OK | ldapconn.BIND_MUST_CHANGE:
            pass
        case ldapconn.BIND_LOCKED:
            raise AccountLocked()
        case ldapconn.BIND_UNAVAILABLE:
            raise DirectoryError("directory.unavailable", "cannot reach the domain controller")
        case _:  # bad, disabled
            raise WrongPassword
    await _reset_account(db, user, new, must_change=False, unlock=False, release=True)
    _become_domain_user(user)


async def adopt_users(db, accounts: Sequence[tuple[User, str]]) -> list[tuple[User, DirectoryError]]:
    """New users, or users that were local so far: make sure each has its account, set each one's password
    ("must change at next logon", the one-time password) and make them domain users. One directory read and one
    connection for all of them. A user that can't be switched stays as it was; the returned list says which and why."""
    todo = [(u, p) for u, p in accounts if not u.local_only]
    if todo and get_settings().external_dc:
        return [(u, external_refused()) for u, _ in todo]  # nothing is written, nobody is switched
    if not todo:
        return []
    failed: list[tuple[User, DirectoryError]] = []
    try:
        await ensure_users(db, [u for u, _ in todo])
    except DirectoryError as e:
        if e.code != "directory.sync_failed" or len(todo) == 1:
            return [(u, e) for u, _ in todo]
        # One account could not be made: the others were (and are remembered). Find out which, one by one (below).
    rows = await db.execute(select(DirectoryObject.smp_key, DirectoryObject.dn, DirectoryObject.object_guid).where(
        DirectoryObject.org_id == todo[0][0].org_id, DirectoryObject.kind == KIND_USER, DirectoryObject.state == STATE_ACTIVE,
        DirectoryObject.smp_key.in_([str(u.id) for u, _ in todo])))
    accounts_of = {key: (dn, guid) for key, dn, guid in rows}  # user id (text) -> (DN, objectGUID)
    for user, _ in todo:
        if str(user.id) not in accounts_of:
            try:
                accounts_of[str(user.id)] = await _account(db, user)
            except DirectoryError as e2:
                failed.append((user, e2))
    todo = [(u, p) for u, p in todo if str(u.id) in accounts_of]
    if not todo:
        return failed
    try:
        school = await directory_school(db)
        async with directory_lock(todo[0][0].org_id):  # not while a sync moves accounts (see the module docstring)
            results = await asyncio.to_thread(
                _reset_many, school, [(*accounts_of[str(u.id)], p, not is_guest(ra.role for ra in u.roles)) for u, p in todo])
    except DirectoryError as e:
        return failed + [(u, e) for u, _ in todo]
    for (user, _), (error, last_set) in zip(todo, results, strict=True):
        if error is None:
            _become_domain_user(user)
            if is_guest(ra.role for ra in user.roles):
                await _record_guest_password(db, user, last_set)
        else:
            failed.append((user, error))
    return failed
