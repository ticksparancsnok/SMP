# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Registry policies (issue #117): a list of HKLM values (text or number) the agent writes on the PCs the
policy reaches and takes back (restoring the old value) when it stops applying. One winner per kind, like every
policy: a room's registry policy replaces the school's list.

The agent writes as SYSTEM, so creating, changing, deleting and (un)assigning these policies needs
`registry.write` (school managers and admins; `policy_permission` makes the policy API ask for it). The deny
list below protects SMP's own keys and the security hives; it is no boundary against an admin.

Only agents that report the "registry" capability get the section, so 1.1.x agents never see it."""

from __future__ import annotations

import logging
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, ValidationError, field_validator, model_validator
from pydantic_core import PydanticCustomError
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.models import Device, DeviceStatus
from smp.core.module import Module, Permission
from smp.core.policy import effective_policies

log = logging.getLogger(__name__)

WRITE = "registry.write"

_HIVE_PREFIX = re.compile(r"^(HKLM|HKEY_LOCAL_MACHINE)\\", re.IGNORECASE)
_OTHER_HIVE = re.compile(r"^HK(EY_.*|CU|CR|U|CC|LM)$", re.IGNORECASE)
# Whole components, case-insensitive: SMP's own keys, the agent service, the network stack, the security hives.
_DENIED = re.compile(
    r"^(SOFTWARE\\(WOW6432Node\\)?SMP"
    r"|SYSTEM\\(CurrentControlSet|ControlSet\d{3})\\Services\\(SMPAgent|Tcpip|Tcpip6)"
    r"|SAM|SECURITY)(\\|$)",
    re.IGNORECASE,
)


def _invalid(reason: str) -> PydanticCustomError:
    # PydanticCustomError, not ValueError: the policy API puts pydantic's error list in a JSON response.
    return PydanticCustomError("registry_value", "{reason}", {"reason": reason})


class RegistryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(description="Key under HKEY_LOCAL_MACHINE, e.g. SOFTWARE\\Policies\\Example")
    name: str = Field("", description="Value name; empty is the key's (Default) value")
    type: Literal["string", "dword"] = Field(description="string = REG_SZ (text), dword = REG_DWORD (number)")
    data: StrictStr | StrictInt = Field(description="The text, or the number 0 to 4294967295")

    @field_validator("key")
    @classmethod
    def _key(cls, v: str) -> str:
        key = _HIVE_PREFIX.sub("", v.strip().replace("/", "\\")).strip("\\")
        parts = key.split("\\")
        if not key or any(not p.strip() for p in parts):
            raise _invalid("the key needs a path under HKEY_LOCAL_MACHINE, without empty parts")
        if _OTHER_HIVE.match(parts[0]):
            raise _invalid("only HKEY_LOCAL_MACHINE keys are supported")
        if len(key) > 512 or any(len(p) > 255 for p in parts):
            raise _invalid("the key is too long")
        if _DENIED.match(key):
            raise _invalid("this key belongs to SMP or Windows security and cannot be set")
        return key

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if len(v) > 255:
            raise _invalid("the value name is too long (255 characters at most)")
        return v

    @model_validator(mode="after")
    def _data(self) -> RegistryItem:
        if self.type == "dword":
            if not isinstance(self.data, int) or not 0 <= self.data <= 0xFFFFFFFF:
                raise _invalid("a number value needs a whole number from 0 to 4294967295")
        elif not isinstance(self.data, str) or len(self.data) > 2047 or "\0" in self.data:
            raise _invalid("a text value needs text of at most 2047 characters, without NUL")
        return self


class RegistryPolicy(BaseModel):
    """Per org / building / room / device. The winning policy's values are written on each PC."""

    model_config = ConfigDict(extra="forbid")

    items: list[RegistryItem] = Field([], max_length=100, description="Values to set under HKEY_LOCAL_MACHINE")

    @field_validator("items")
    @classmethod
    def _unique(cls, items: list[RegistryItem]) -> list[RegistryItem]:
        seen: set[tuple[str, str]] = set()
        for i in items:
            ident = (i.key.casefold(), i.name.casefold())
            if ident in seen:
                raise _invalid(f"{i.key} / {i.name or '(Default)'} is listed twice")
            seen.add(ident)
        return items


class RegistryModule(Module):
    name = "registry"
    title = "Registry values"
    description = "Set registry values on the school's Windows computers"
    permissions = (Permission(WRITE, "Create, change and assign registry policies", ("unit_manager",)),)
    policy_model = RegistryPolicy
    policy_permission = WRITE

    async def agent_config(self, db: AsyncSession, device: Device) -> dict[str, Any] | None:
        """The "registry" section: the winning policy's values, for an active PC whose agent reports the capability."""
        if device.status != DeviceStatus.ACTIVE or "registry" not in (device.agent_capabilities or []):
            return None
        if (ep := (await effective_policies(db, device.org_id, device=device, kinds={"registry"})).get("registry")) is None:
            return None
        try:
            return RegistryPolicy.model_validate(ep.policy.data).model_dump(mode="json")
        except ValidationError:
            log.warning("registry: policy %s has invalid data; nothing sent", ep.policy.id)
            return None
