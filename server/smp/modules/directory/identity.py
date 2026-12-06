# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The "ldap" identity provider (Phase 8): domain users log in to SMP with their domain password.

Login checks the password by binding to the domain controller as the user (ldapconn.user_bind), so the
same password works in the portal and at the Windows logon screen, and a wrong guess counts towards the
domain's lockout like a wrong guess at a PC. The one-time password's expiry is checked by the login
itself, for every provider (core/api/auth.py). Setting passwords: passwords.py.

Besides verify_password this class offers what core/identity.py's DirectoryPasswords describes, with the
failures as AppErrors the API can answer with.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence

from fastapi import status
from sqlalchemy.ext.asyncio import AsyncSession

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


class LdapIdentityProvider:
    source = LDAP_SOURCE

    async def verify_password(self, user: User, password: str) -> bool:
        # The user's own unit: its domain's DC is asked, never another school's.
        unit = await unit_of_org_id(user.org_id)
        match await ldapconn.user_bind_async(upn_of(user, unit), password, unit):
            case ldapconn.BIND_OK:
                # Not a one-time password any more (it was changed, e.g. at the PC): nothing left to force or to expire.
                if user.must_change_password or user.otp_secret is not None:
                    user.must_change_password = False
                    clear_otp(user)
                return True
            case ldapconn.BIND_MUST_CHANGE:
                # The right password, but the domain wants it changed first: SMP's forced change flow takes it from here.
                user.must_change_password = True
                return True
            case ldapconn.BIND_LOCKED:
                raise AppError(
                    status.HTTP_423_LOCKED,
                    "auth.account_locked",
                    "This account is locked for a few minutes after too many wrong passwords.",
                )
            case ldapconn.BIND_UNAVAILABLE:
                raise AppError(
                    status.HTTP_503_SERVICE_UNAVAILABLE,
                    "auth.directory_unavailable",
                    "The domain controller cannot be reached, so domain accounts cannot log in right now.",
                )
            case _:  # bad, disabled
                return False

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
