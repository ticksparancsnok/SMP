# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Identity provider interface.

Login looks up the user in our DB first (users are always mirrored locally so that
roles, groups and audit work the same for everyone), then asks the provider named in
User.auth_source to verify the password. The identity module will add providers such
as "ldap" (bind against AD/lldap), and sync jobs for Google Workspace / Entra that
create users with auth_source="google" etc.
"""

from collections.abc import Sequence
from typing import Any, Protocol

from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.errors import AppError
from smp.core.models import AuthSource, Organization, User
from smp.core.security import verify_password_async

# A domain user (Samba AD): the password lives in the domain, not in password_hash.
LDAP_SOURCE = "ldap"


class IdentityProvider(Protocol):
    source: str

    async def verify_password(self, user: User, password: str) -> bool: ...


class LocalIdentityProvider:
    source = AuthSource.LOCAL

    async def verify_password(self, user: User, password: str) -> bool:
        return await verify_password_async(user.password_hash, password)


class DirectoryPasswords(Protocol):
    """What the "ldap" provider offers beyond checking passwords: it also owns them. The users and auth
    APIs reach it through the registered provider (password_directory), so the core never imports the
    directory module. Failures are AppErrors (503 directory.unavailable, 422 directory.password_rejected,
    400 auth.wrong_current_password, 423 auth.account_locked)."""

    def directory_state(self, org: Organization | None = None) -> str:
        """For the unit `org` (None: the install-wide settings): "ok", "dc_not_ready" (a domain is configured, its
        controller is not usable yet) or "not_configured"."""
        ...

    async def set_password(self, db: AsyncSession, user: User, password: str, *, must_change: bool) -> None:
        """Set the user's domain password (an admin reset, a one-time password); the user becomes a domain user."""
        ...

    async def change_password(self, db: AsyncSession, user: User, old: str, new: str) -> None:
        """The user's own change: checks `old` first."""
        ...

    async def adopt(self, db: AsyncSession, accounts: Sequence[tuple[User, str]]) -> list[tuple[User, AppError]]:
        """Give each user (not local_only) a domain account with this password, must change at first logon, and
        make them domain users. Returns the ones that could not be switched (they stay as they were) with why."""
        ...


def password_directory(app: FastAPI) -> DirectoryPasswords | None:
    """The registered "ldap" provider, or None when the directory module is off."""
    provider: Any = app.state.identity_providers.get(LDAP_SOURCE)
    return provider if provider is not None and hasattr(provider, "adopt") else None
