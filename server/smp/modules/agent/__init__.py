# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Device agents: identity, join requests, heartbeats, config delivery.

The generic part every agent capability builds on. A capability module (e.g.
classroom: screen monitoring) contributes its section of the agent's config through
Module.agent_config(); this module delivers it and wakes long-polling agents when
something they depend on changes. Protocol details: crypto.py and api.py.
"""

import asyncio
import ipaddress
import uuid

from fastapi import APIRouter
from pydantic import BaseModel, Field, field_validator
from pydantic_core import PydanticCustomError

from smp.core.module import EventSubject, Module, Permission
from smp.core.roles import MANAGER, UNIT_MANAGER
from smp.modules.agent.crypto import MAX_SKEW_SECONDS
from smp.modules.agent.hub import AgentHub, ReplayGuard


class AgentSettings(BaseModel):
    auto_update: bool = Field(
        True, description="Computers install the agent version this server offers by themselves (it comes with SMP updates)"
    )
    update_spread_s: int = Field(
        300, ge=0, le=3600,
        description="Seconds: each computer waits a random time up to this long before downloading an update, "
        "so a whole school doesn't download at once",
    )
    lan_address: str = Field(
        "", description="Hybrid HTTPS: this server's address on the school network, an IPv4 address (e.g. 192.168.1.10). "
        "Computers then try it first and fall back to the public address, so in-school traffic stays in the school. "
        "Empty: public address only. Needs a Let's Encrypt (OS-trusted) certificate valid for the public host name: "
        "over the school network a computer accepts only a certificate its operating system trusts for that name, "
        "never the self-signed one, so without it the computers never use this address",
    )
    lan_port: int = Field(
        443, ge=1, le=65535,
        description="HTTPS port of the server on the school network (used with the address above; "
        "the same certificate requirement applies)",
    )
    repair_agent_at_boot: bool = Field(
        True, description="The domain controller's Group Policy puts a start-up script on every domain PC that checks "
        "the agent at boot and reinstalls it when it is missing or broken (it needs this server's public address). "
        "Off: the script is left out of the policy. Applies to a unit with its own domain controller; the change "
        "reaches the policy within about a minute",
    )

    # PydanticCustomError, not ValueError: the settings endpoint puts pydantic's error list
    # in a JSON response, and a ValueError inside it can't be serialised (a 500).
    @field_validator("lan_address")
    @classmethod
    def _v_lan_address(cls, v: str) -> str:
        v = v.strip()
        if not v:
            return ""
        try:
            addr = ipaddress.IPv4Address(v)
        except ValueError:
            raise PydanticCustomError(
                "agent_lan_address", "expected an IPv4 address such as 192.168.1.10 (not a host name or a port)"
            ) from None
        if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr == ipaddress.IPv4Address("255.255.255.255"):
            raise PydanticCustomError("agent_lan_address", "not a usable address for computers on the school network")
        return str(addr)


class RolloutSettings(BaseModel):
    """Staged rollout of agent updates. Stored apart from AgentSettings (ModuleSetting key
    "agent_rollout", not a module name): the generic module-settings endpoint can't reach it,
    so only agent.rollout.manage changes it."""

    staged_rollout: bool = False  # off: every computer is offered the current build
    pilot_room_ids: list[uuid.UUID] = []
    pilot_device_ids: list[uuid.UUID] = []
    promoted_version: str = ""  # the build version everyone else may install ("": none yet)


class AgentModule(Module):
    name = "agent"
    title = "Device agents"
    description = "Join requests, device identity keys, heartbeats and agent configuration"
    # Approving machines uses core.devices.write; agents themselves sign requests.
    settings_model = AgentSettings
    permissions = (
        Permission("agent.rollout.manage", "Set the pilot computers of agent updates and promote a build to all", (UNIT_MANAGER,)),
        Permission("agent.rollout.read", "See the pilot computers and agent versions of the staged rollout", (MANAGER,)),
    )
    events = (
        EventSubject("agent.config.changed", "Something agents' configs depend on changed (wakes heartbeats)"),
    )

    # Subjects after which agents should fetch their config again. Only the event's unit's agents wake (an event
    # without a unit wakes all); an agent.config.changed whose payload has "only_device_id" wakes that one computer
    # (a change only its own config carries, e.g. a remote control session).
    WAKE_ON = ("core.policy.changed", "core.settings.changed", "core.device.*", "core.room.*",
               "core.building.*", "agent.config.changed", "core.modules.changed")

    def __init__(self) -> None:
        self.hub = AgentHub()
        # Twice the allowed clock skew: a signature can't be valid for longer than that.
        self.replay = ReplayGuard(ttl_seconds=2 * MAX_SKEW_SECONDS)
        self._dc_settings: asyncio.Task[None] | None = None

    def router(self) -> APIRouter:
        from smp.modules.agent.api import router

        return router

    def public_router(self) -> APIRouter:
        from smp.modules.agent.api import public

        return public  # /downloads/smp-agent.exe (download.py)

    def subscribe(self, bus) -> None:
        async def wake(event) -> None:
            only = (event.payload or {}).get("only_device_id") if event.subject == "agent.config.changed" else None
            try:
                device_id = uuid.UUID(str(only)) if only else None
            except ValueError:
                device_id = None
            self.hub.notify(event.org_id, device_id)

        for subject in self.WAKE_ON:
            bus.subscribe(subject, wake)

        async def settings_changed(event) -> None:
            if (event.payload or {}).get("module") == self.name and event.org_id is not None:
                from smp.modules.agent import dcsettings

                await dcsettings.sync_one(event.org_id)

        bus.subscribe("core.settings.changed", settings_changed)

    async def startup(self) -> None:
        from smp.modules.agent import dcsettings

        self._dc_settings = asyncio.create_task(dcsettings.loop(), name="agent-dc-settings")

    async def shutdown(self) -> None:
        task, self._dc_settings = self._dc_settings, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


from smp.modules.agent import models  # noqa: E402, F401  (so Alembic sees the tables)
