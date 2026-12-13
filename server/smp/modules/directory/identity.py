# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The "ldap" identity provider (Phase 8): domain users log in to SMP with their domain password.

Login checks the password by binding to the domain controller as the user (ldapconn.user_bind), so the
same password works in the portal and at the Windows logon screen, and a wrong guess counts towards the
domain's lockout like a wrong guess at a PC. The one-time password's expiry is checked by the login
itself, for every provider (core/api/auth.py). Setting passwords: passwords.py.

A login answers a domain account that is locked like a wrong password (the server log says which it was): a
"locked" answer would tell anyone that the name is an account. With an external DC the bind names the very account the
user was synced from (its DN, found by its objectGUID), never a name the DC could resolve to another account.

A one-time password that expired is not made good by changing it at a PC after the expiry: such a change does not count
as the activation (the login then fails as "expired", and the sync takes the password away: service.py).

Besides verify_password this class offers what core/identity.py's DirectoryPasswords describes, with the
failures as AppErrors the API can answer with.
"""

from __future__ import annotations

import logging
import secrets
from collections.abc import Sequence
from datetime import datetime

from fastapi import status
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.config import get_settings
from smp.core.db import utcnow
from smp.core.errors import AppError
from smp.core.identity import LDAP_SOURCE
from smp.core.models import Organization, User
from smp.core.orgs import unit_of
from smp.core.otp import clear_otp
from smp.modules.directory import ldapconn, passwords
from smp.modules.directory.ldapconn import DirectoryError
from smp.modules.directory.lookup import unit_of_org_id, upn_of

log = logging.getLogger(__name__)


def app_error(e: DirectoryError) -> AppError:
    """The API's answer to a failure of the directory. What is the user's to know is kept (the password policy said no, the
    account is locked, the current password is wrong); anything else is "the directory can't be used" (the details are logged)."""
    if isinstance(e, passwords.PasswordRejected):
        if e.reason:
            return AppError(e.status, e.code, e.message, reason=e.reason)
        return AppError(e.status, e.code, e.message)
    if isinstance(e, passwords.WrongPassword | passwords.AccountLocked) or e.code == "directory.external":
        return AppError(e.status, e.code, e.message)
    log.warning("directory: %s: %s", e.code, e.message)
    return AppError(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        "directory.unavailable",
        "The domain controller cannot be reached right now, so the password was not changed. Try again in a moment.",
    )


def _unavailable() -> AppError:
    return AppError(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        "auth.directory_unavailable",
        "The domain controller cannot be reached, so domain accounts cannot log in right now.",
    )


class LdapIdentityProvider:
    source = LDAP_SOURCE

    async def verify_password(self, user: User, password: str) -> bool:
        # The user's own unit: its domain's DC is asked, never another school's.
        unit = await unit_of_org_id(user.org_id)
        principal = upn_of(user, unit)
        if get_settings().external_dc and user.external_id:
            try:
                dn = await ldapconn.account_dn_async(user.external_id, unit)
            except DirectoryError as e:
                log.warning("directory: %s", e.message)
                raise _unavailable() from e
            if dn is None:
                return False  # the account the user was synced from is gone (the next sync disables the user)
            principal = dn
        match await ldapconn.user_bind_async(principal, password, unit):
            case ldapconn.BIND_OK:
                # Not a one-time password any more (it was changed, e.g. at the PC): nothing left to force or to expire.
                if (user.must_change_password or user.otp_secret is not None) and await self._activated_in_time(user):
                    user.must_change_password = False
                    clear_otp(user)
                return True
            case ldapconn.BIND_MUST_CHANGE:
                # The right password, but the domain wants it changed first: SMP's forced change flow takes it from here.
                user.must_change_password = True
                return True
            case ldapconn.BIND_LOCKED:
                # Answered (and counted for SMP's own lockout) like a wrong password: "locked" would say that the name is
                # an account.
                log.info("directory: login of %s refused: the domain account is locked", user.username)
                return False
            case ldapconn.BIND_UNAVAILABLE:
                raise _unavailable()
            case _:  # bad, disabled
                return False

    async def login_outage(self, org: Organization, password: str) -> AppError | None:
        """For a login that failed without asking the domain controller (no such name, a disabled or local account, the
        wrong school): ask the unit's DC the way a domain user's check does, with a bind as an account that cannot exist.
        The 503 when it can't be reached, None when it answered or the unit has no domain. So while the DC is down every
        failed login of the unit gets the same 503, and the answer (and its time) says nothing about which names are
        domain accounts. The password is not sent: a random one is."""
        unit = unit_of(org)
        r = ldapconn.readiness(unit)
        if r.state == "not_configured" or not password:  # an empty password is refused before any DC is asked
            return None
        domain = r.info.domain if r.info is not None else unit.ad_domain.strip().lower()
        probe = f"smp-no-account-{secrets.token_hex(8)}@{domain or 'invalid'}"
        if await ldapconn.user_bind_async(probe, secrets.token_urlsafe(16), unit) == ldapconn.BIND_UNAVAILABLE:
            return _unavailable()
        return None

    @staticmethod
    async def _activated_in_time(user: User) -> bool:
        """The right password, and no longer the one SMP set: was it changed before the one-time password expired? A change
        after the expiry is somebody who had the expired login slip (see the module docstring): the OTP state stays, so
        the login fails as "expired". Asks the domain when the password was set (when it can't, the answer is no)."""
        expires: datetime | None = user.otp_expires_at
        if expires is None or expires > utcnow():
            return True
        try:
            set_at = await passwords.password_set_at(user)
        except DirectoryError as e:
            log.warning("directory: cannot tell when the password of %s was set: %s", user.username, e.message)
            return False
        return set_at is not None and set_at <= expires

    # --- DirectoryPasswords (core/identity.py)

    def directory_state(self, org: Organization | None = None) -> str:
        """`org`: the unit asked about (the request's); None: the install-wide settings (a single-unit install)."""
        return ldapconn.readiness(unit_of(org) if org is not None else None).state

    async def set_password(self, db: AsyncSession, user: User, password: str, *, must_change: bool) -> None:
        try:
            await passwords.set_password(db, user, password, must_change=must_change)
        except DirectoryError as e:
            raise app_error(e) from e

    async def change_password(self, db: AsyncSession, user: User, old: str, new: str) -> None:
        try:
            await passwords.change_password(db, user, old, new)
        except DirectoryError as e:
            raise app_error(e) from e

    async def adopt(self, db: AsyncSession, accounts: Sequence[tuple[User, str]]) -> list[tuple[User, AppError]]:
        return [(u, app_error(e)) for u, e in await passwords.adopt_users(db, accounts)]
