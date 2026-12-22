# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Module contract and registry.

A module is a Python package under smp/modules/ that exposes a subclass of `Module`.
Modules are compiled in (imported explicitly in smp/modules/__init__.py), not loaded
at runtime; this keeps things simple while the interfaces stay clean enough to move a
module into its own process later.

What a module declares (its "manifest"):
  - permissions   : RBAC permission codes it checks, with default role grants
  - settings_model: pydantic model for per-school settings (edited in the portal; admins, and holders
                    of settings_permission for this module's own)
  - policy_model  : pydantic model for Policy.data when Policy.kind == module name
  - ui_routes     : navigation entries for the web UI
  - events        : event subjects it publishes
What a module provides (optional hooks):
  - router()          : mounted under /api/v1/<name>
  - public_router()   : mounted at the site root (e.g. /s/{code} for short links)
  - subscribe(bus)    : register event handlers
  - identity_providers(): extra login backends (ldap, google, ...)
  - dashboard(ctx)    : cards for the portal's home page
  - agent_config(db, device): this module's section of the config the device agent
                        receives (e.g. "screen": interval, size); None = nothing
  - agent_config_off(db, device): the same, while the school has the module switched off
  - feature_available / toggle_check: checks before the school switches the module's feature
                        (smp/core/api/platform.py)
  - startup()/shutdown()
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar, Literal

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.context import Ctx
from smp.core.events import EventBus
from smp.core.identity import IdentityProvider
from smp.core.models import Device, Organization
from smp.core.roles import ADMIN, with_inherited
from smp.version import SERVER_VERSION

_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")


@dataclass(frozen=True)
class Permission:
    code: str  # "<module>.<thing>.<verb>", e.g. "dns.blocklist.write"
    description: str
    default_roles: tuple[str, ...] = ()  # roles that get it out of the box ("admin" always does)
    # Three kinds of permission, by how a scoped role assignment applies them:
    # - room_scoped: about things that live in a room (devices, screens, room policies).
    #   A role assigned for one room grants it only in that room; assigned for a
    #   building, in every room of that building.
    # - org_wide: inherently school-wide data (DNS lists, own short links). Any holder
    #   may use it school-wide, even through a room- or building-scoped role.
    # - neither ("building-level", the admin-type powers: users, groups, devices...):
    #   from a building-scoped role it applies only inside that building and the
    #   handler must check it per building/room; requiring it org-wide
    #   (`require(perm)`) denies such holders (fail-closed). A room-scoped role gives
    #   it inside the room's building (org-wide only for a room in no building).
    room_scoped: bool = False
    org_wide: bool = False
    # self_only: acts on the holder's own data and nobody else's (their own cloud folder). A sign-in that holds it
    # reaches no further, so a token may give and manage a role for it without holding it (users._grantable_roles).
    self_only: bool = False


@dataclass(frozen=True)
class UiRoute:
    path: str  # frontend route, e.g. "/dns"
    title: str
    icon: str = ""
    permission: str | None = None  # hide the entry unless the user has this
    section: str = "services"  # "overview" | "admin" | "services" | ...


@dataclass(frozen=True)
class EventSubject:
    subject: str  # "<module>.<entity>.<event>", e.g. "dns.domain.blocked"
    description: str


class WidgetItem(BaseModel):
    label: str
    value: str = ""
    link: str | None = None
    at: datetime | None = None


class Widget(BaseModel):
    """A home-page card. "stat" shows one big value, "list" shows `items`.
    The whole card links to `link` (a frontend route, may include a query string)."""

    id: str  # "<module>.<name>", e.g. "dns.top_blocked"
    kind: Literal["stat", "list"] = "stat"
    title: str  # English; the UI translates by `id`
    value: int | float | str | None = None
    hint: str = ""  # English; the UI rebuilds it in the user's language from `data`
    data: dict[str, int | float | str] = {}  # the numbers behind `hint`
    icon: str = ""
    link: str | None = None
    items: list[WidgetItem] = []
    order: int = 100  # lower comes first


class Module:
    name: ClassVar[str]
    title: ClassVar[str]
    # Modules are built with the server, so they all report its version ([server] in Version.toml).
    version: ClassVar[str] = SERVER_VERSION
    description: ClassVar[str] = ""
    permissions: ClassVar[Sequence[Permission]] = ()
    ui_routes: ClassVar[Sequence[UiRoute]] = ()
    events: ClassVar[Sequence[EventSubject]] = ()
    settings_model: ClassVar[type[BaseModel] | None] = None
    # A permission of this module that, besides core.settings.read/write, lets its holder read and change
    # THIS module's settings of the school (GET/PUT /modules/<name>/settings), e.g. a school manager's DNS servers.
    settings_permission: ClassVar[str | None] = None
    policy_model: ClassVar[type[BaseModel] | None] = None
    # An extra permission, needed school-wide, to create, change, delete, assign or unassign policies of this kind,
    # or change a schedule one is assigned with.
    policy_permission: ClassVar[str | None] = None
    # Per-school switch: modules with the same `feature` are switched together (Modules page). None = always on.
    feature: ClassVar[str | None] = None
    # Modules that must be on (and present) before this one's feature can be switched on.
    requires: ClassVar[tuple[str, ...]] = ()
    # Path suffixes (under this module's routers) that stay reachable while the module is off for the school.
    always_open: ClassVar[tuple[str, ...]] = ()
    registry: ModuleRegistry | None = None  # set by ModuleRegistry (for a module that needs to look at its siblings)

    def router(self) -> APIRouter | None:
        return None

    def public_router(self) -> APIRouter | None:
        return None

    def subscribe(self, bus: EventBus) -> None:  # noqa: B027 - optional hook
        pass

    def identity_providers(self) -> Sequence[IdentityProvider]:
        return ()

    async def dashboard(self, ctx: Ctx) -> Sequence[Widget]:
        """Home-page cards for the calling user. Check permissions here: only
        return what ctx.principal is allowed to see."""
        return ()

    async def validate_settings(self, db: AsyncSession, org_id: uuid.UUID, body: dict[str, Any]) -> None:  # noqa: B027
        """Checks on a raw settings body that need the database (e.g. other modules' settings), before the model
        fills in defaults. `body` is what was sent over the stored settings (a field left out keeps
        its stored value). Raise AppError(422, ...) to refuse. Default: nothing to check."""

    async def check_assignment(  # noqa: B027 - optional hook
        self, db: AsyncSession, org_id: uuid.UUID, kind: str, *, schedule_id: uuid.UUID | None, ends_at: datetime | None,
        during_lessons: bool = False,
    ) -> None:
        """Called on every module before a policy of `kind` is assigned (with this schedule / end, or only
        during lessons), so a module can
        refuse an assignment that would break another feature: raise AppError(422, ...). Default: nothing."""

    async def agent_config(self, db: AsyncSession, device: Device) -> dict[str, Any] | None:
        """This module's section of a device agent's config (see modules/agent). Return
        the same answer for the same state (database, or in-memory state such as who is
        watching a room): the agent module hashes the whole config to tell agents
        whether anything changed. Publish `agent.config.changed` when that state
        changes, so waiting agents ask again at once."""
        return None

    async def agent_config_off(self, db: AsyncSession, device: Device) -> dict[str, Any] | None:
        """Called instead of agent_config while the school has this module switched off
        (e.g. domainjoin tells the PC to leave the domain). Default: no section."""
        return None

    async def device_retiring(self, db: AsyncSession, device: Device) -> bool:
        """A device is being retired. Return True when the retire must wait for this module (e.g. the PC leaves
        the domain first); the device then stays ACTIVE with `retiring_at` set until the module finishes it.
        Only called while the module is on for the school. May change the session; the caller commits.
        Default: nothing to wait for."""
        return False

    async def device_removing(self, db: AsyncSession, device: Device) -> None:  # noqa: B027
        """The device is about to be deleted (every module is asked, on or off, before its rows go). Pick up what
        you will need once it is gone. May change the session; the caller commits. Must not raise. Default: nothing."""

    async def uninstall_blocked(self, db: AsyncSession, device: Device) -> bool:
        """The admin asked this device's agent to uninstall (`uninstall_requested_at`). Return True while the module
        needs the PC first (e.g. it still has to leave the domain): the agent is not told to uninstall yet.
        Asked of every module, on or off. Default: no."""
        return False

    async def feature_available(self, db: AsyncSession, org: Organization) -> str | None:  # noqa: B027
        """Why the feature can't be switched on for the school (a short English reason), or None."""
        return None

    async def toggle_check(self, db: AsyncSession, org: Organization, enabled: bool) -> dict[str, Any]:
        """Run before the school's feature is switched; raise AppError to refuse. The returned dict is
        merged into the `details` of the toggle answer (warning counts). Default: nothing."""
        return {}

    async def startup(self) -> None:  # noqa: B027
        pass

    async def shutdown(self) -> None:  # noqa: B027
        pass

    def manifest(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "version": self.version,
            "description": self.description,
            "permissions": [
                {
                    "code": p.code,
                    "description": p.description,
                    "default_roles": list(p.default_roles),
                    "room_scoped": p.room_scoped,
                    "org_wide": p.org_wide,
                }
                for p in self.permissions
            ],
            "ui_routes": [r.__dict__ for r in self.ui_routes],
            "events": [e.__dict__ for e in self.events],
            "settings_schema": self.settings_model.model_json_schema() if self.settings_model else None,
            "settings_permission": self.settings_permission,
            "policy_schema": self.policy_model.model_json_schema() if self.policy_model else None,
            "policy_permission": self.policy_permission,
        }


class ModuleRegistry:
    """The set of enabled modules plus everything derived from their manifests."""

    def __init__(self, modules: Iterable[Module]):
        self._modules: dict[str, Module] = {}
        self._permissions: dict[str, Permission] = {}
        for m in modules:
            self._add(m)
        # Permissions a role is given by name; role_permissions() adds the inherited ones.
        self._role_perms: dict[str, frozenset[str]] = {}
        for p in self._permissions.values():
            for role in p.default_roles:
                self._role_perms[role] = self._role_perms.get(role, frozenset()) | {p.code}

    def _add(self, m: Module) -> None:
        if not _NAME_RE.match(m.name):
            raise ValueError(f"invalid module name {m.name!r}")
        if m.name in self._modules:
            raise ValueError(f"duplicate module {m.name!r}")
        for p in m.permissions:
            if not p.code.startswith(m.name + "."):
                raise ValueError(f"permission {p.code!r} must start with '{m.name}.'")
            if p.code in self._permissions:
                raise ValueError(f"duplicate permission {p.code!r}")
            self._permissions[p.code] = p
        for e in m.events:
            if not e.subject.startswith(m.name + "."):
                raise ValueError(f"event subject {e.subject!r} must start with '{m.name}.'")
        self._modules[m.name] = m
        m.registry = self

    def __iter__(self):
        return iter(self._modules.values())

    def get(self, name: str) -> Module | None:
        return self._modules.get(name)

    @property
    def permissions(self) -> dict[str, Permission]:
        return dict(self._permissions)

    def is_room_scoped(self, perm: str) -> bool:
        p = self._permissions.get(perm)
        return p is not None and p.room_scoped

    def is_org_wide(self, perm: str) -> bool:
        p = self._permissions.get(perm)
        return p is not None and p.org_wide

    def role_permissions(self, role: str) -> frozenset[str]:
        """Permissions granted by a role: its own defaults plus those of every role it
        inherits (smp/core/roles.py). Admin is a wildcard."""
        if role == ADMIN:
            return frozenset({"*"})
        perms: frozenset[str] = frozenset()
        for name in with_inherited(role):
            perms |= self._role_perms.get(name, frozenset())
        return perms

    def feature_modules(self, feature: str) -> list[Module]:
        return [m for m in self._modules.values() if m.feature == feature]

    def policy_model(self, kind: str) -> type[BaseModel] | None:
        m = self._modules.get(kind)
        return m.policy_model if m else None
