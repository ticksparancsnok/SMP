# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Compile-time module list. To add a module: create smp/modules/<name>/, then add it
here. See docs/writing-a-module.md."""

from smp.core.core_module import CoreModule
from smp.core.module import Module, ModuleRegistry
from smp.modules.agent import AgentModule
from smp.modules.agentdns import AgentDnsModule
from smp.modules.classroom import ClassroomModule
from smp.modules.directory import DirectoryModule
from smp.modules.dns import DnsModule
from smp.modules.domainjoin import DomainJoinModule
from smp.modules.files import FilesModule
from smp.modules.registry import RegistryModule
from smp.modules.shortlinks import ShortlinksModule
from smp.modules.software import SoftwareModule
from smp.modules.timetable import TimetableModule
from smp.modules.tunnel import TunnelModule


def all_modules() -> list[Module]:
    return [
        CoreModule(),
        ShortlinksModule(),
        DnsModule(),
        AgentModule(),
        ClassroomModule(),
        TimetableModule(),
        SoftwareModule(),
        FilesModule(),
        TunnelModule(),
        RegistryModule(),
        AgentDnsModule(),
        DirectoryModule(),
        DomainJoinModule(),
        # IdentityModule(),
    ]


def build_registry(enabled: set[str] | None = None) -> ModuleRegistry:
    """enabled=None means all. Core is always enabled."""
    mods = [m for m in all_modules() if enabled is None or m.name == "core" or m.name in enabled]
    return ModuleRegistry(mods)
