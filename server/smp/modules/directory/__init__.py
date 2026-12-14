# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Directory sync (Phase 7): SMP -> the school's Windows domain (Samba AD), over LDAPS.

SMP is the source of truth, and the sync is one-way. Everything below OU=SMP of the domain is
generated from SMP and overwritten when someone edits it by hand; nothing outside OU=SMP is ever touched
(the layout is docs/plans/domain-tunnel-roadmap.md section 14.1):

    users        every SMP user except those flagged `local_only` (the bootstrap admin): OU=Staff for
                 anyone with the directory.staff_session permission, OU=Students for anyone else with a
                 role, OU=Disabled (account disabled) for a user with no role. A new account gets a
                 random password nobody knows and "must change at next logon" (Phase 8 sets real ones).
    groups       one security group per SMP group (class); generated role groups (SMP-Teachers, ...,
                 SMP-Staff) and, per building, B<hex>-<Role>s. They mirror their members exactly: a
                 member added by hand is removed.
    computers    OUs for buildings and rooms. Computer accounts are made by the domain-join phase (module domainjoin)
                 in the room OUs; the sync adopts them, moves them with their device's room, and disables and
                 purges the account of a deleted device
    deleted      a user deleted in SMP is disabled, renamed (freeing the logon name) and moved to
                 OU=Disabled at once, and deleted for good after `deleted_retention_days`.

What triggers a sync, how names are made, and how objects are found again after a rename: service.py,
naming.py, sync.py. The DC side (the smp-sync account, OU=SMP, the files in /dc-share): samba-dc/ and
docs/domain-controller.md. The module does nothing unless SMP_AD_DOMAIN is set and the DC has published
its files.
"""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.models import Device
from smp.core.module import EventSubject, Module, Permission

MANAGE = "directory.manage"
STAFF_PERMISSION = "directory.staff_session"


class DirectorySettings(BaseModel):
    sync_enabled: bool = Field(
        True, description="Keep the domain's accounts and groups in step with SMP. Off: nothing is written to the domain, "
        "not even by 'Sync now'",
    )
    reconcile_interval_minutes: int = Field(
        15, ge=5, le=1440, description="How often everything is compared with the domain, besides the sync after each "
        "change (catches what was changed by hand, and what happened while the server was down)",
    )
    deleted_retention_days: int = Field(
        30, ge=1, le=3650, description="A user deleted in SMP is disabled at once; the account is deleted for good after this "
        "many days",
    )
    external_student_group: str = Field(
        "", title="Student group (external domain)",
        description="Only with an external domain controller: the group (sAMAccountName or full DN) whose members, nested "
        "groups included, become SMP students. Empty: the group chosen at install (SMP_EXT_DC_STUDENT_GROUP), else no student mapping",
    )
    external_staff_group: str = Field(
        "", title="Staff group (external domain)",
        description="Only with an external domain controller: the group (sAMAccountName or full DN) whose members, nested "
        "groups included, become SMP teachers (school-wide). Empty: the group chosen at install (SMP_EXT_DC_STAFF_GROUP), else no staff mapping",
    )
    local_admins_are_staff: bool = Field(
        False, description="A local (non-domain) Windows account that is a member of the PC's Administrators group counts "
        "as staff at that PC: the staff exemptions (screen lock, monitoring, remote control, unfiltered DNS) apply while "
        "it is logged in. Off: a local account is never staff",
    )


class DirectoryModule(Module):
    name = "directory"
    title = "Domain directory"
    description = "Keeps the school's Windows domain (Samba AD) in step with SMP's users, classes, roles and rooms"
    # Neither room_scoped nor org_wide ("building-level"), like software.packages.write: the endpoints ask for it
    # org-wide, so only a unit manager or an admin gets in (a building manager does not).
    permissions = (
        Permission(MANAGE, "See the state of the domain directory sync and run it", ("unit_manager",)),
        # Not a power to use but a property of who is logged in at a PC: while such a user is (staff.py), the PC's
        # staff flag is set, which exempts it from screen locks, monitoring and remote control (classroom) and
        # from DNS filtering (agentdns). Here, not in classroom, so it doesn't vanish with Monitoring.
        Permission(STAFF_PERMISSION, "Be exempt from screen locks, monitoring and remote control "
                   "while logged in at a shared computer", ("teacher",), org_wide=True),
    )
    events = (EventSubject("directory.synced", "A run of the directory sync finished"),)
    settings_model = DirectorySettings

    def __init__(self) -> None:
        from smp.modules.directory.service import service
        from smp.modules.directory.staff import StaffTracker

        self.service = service  # one per process, see service.py
        self.staff = StaffTracker()  # which PCs have which domain user logged in, and who of them is staff (staff.py)
        self.bus = None  # this app's: the service has none of its own (a test process has several apps)

    def router(self) -> APIRouter:
        from smp.modules.directory.api import router

        return router

    def identity_providers(self):
        from smp.modules.directory.identity import LdapIdentityProvider

        return (LdapIdentityProvider(),)

    def subscribe(self, bus) -> None:
        self.bus = bus

        # Handlers never raise, and do nothing unless a domain is configured and its DC is up.
        async def on_event(event) -> None:
            await self.service.on_event(event, bus)

        async def on_settings_changed(event) -> None:
            await self.service.on_settings_changed(event, bus)

        async def on_policy_changed(event) -> None:
            await self.service.on_policy_changed(event, bus)

        # Devices (a room change arrives as core.device.updated) and the domain join's own events matter once there are
        # computer accounts; on_event ignores them when the domainjoin module is not enabled.
        for subject in ("core.user.*", "core.group.*", "core.room.*", "core.building.*", "core.device.*", "domainjoin.>"):
            bus.subscribe(subject, on_event)
        bus.subscribe("core.policy.changed", on_policy_changed)
        bus.subscribe("core.settings.changed", on_settings_changed)

        async def on_modules_changed(event) -> None:
            await self.service.on_modules_changed(event, bus)

        bus.subscribe("core.modules.changed", on_modules_changed)
        # What staff.py remembers per unit (wanted() answers, domain sessions) follows the unit's switches and settings.
        for subject in ("core.settings.changed", "core.modules.changed"):
            bus.subscribe(subject, self.staff.config_changed)

        async def user_changed(event) -> None:
            await self.staff.recheck(bus, event)

        # A role change (or a disabled or deleted user) can make a logged-in teacher a student or back.
        for subject in ("core.user.updated", "core.user.deleted"):
            bus.subscribe(subject, user_changed)

    async def device_removing(self, db: AsyncSession, device: Device) -> None:
        """A device whose PC left the domain cleanly is deleted: the sync then deletes its computer account at once
        instead of disabling it (it is not a PC's account any more, and a reinstall of the PC would meet it:
        "name taken"). Decided here, from the join row, because the sync only runs after the row is gone."""
        from smp.modules.directory.models import KIND_COMPUTER, DirectoryObject
        from smp.modules.directory.snapshot import has_left

        if not await has_left(db, device.id):
            return
        row = (await db.execute(select(DirectoryObject).where(
            DirectoryObject.org_id == device.org_id, DirectoryObject.kind == KIND_COMPUTER,
            DirectoryObject.smp_key == str(device.id)))).scalar_one_or_none()
        if row is not None:
            row.data = {**(row.data or {}), "left": True}

    async def startup(self) -> None:
        await self.service.start(self.bus)

    async def shutdown(self) -> None:
        await self.service.stop()


from smp.modules.directory import models  # noqa: E402, F401  (so Alembic sees the tables)
