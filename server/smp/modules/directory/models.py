# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from smp.core.db import Base, OrgScoped, Timestamps, UUIDPk
from smp.core.models import JSONType

# What `kind` can be. "ou": an organizational unit of the layout (smp_key "users", "staff", ...,
# "b:<building id>", "r:<room id>"); "user": an SMP user (smp_key = the user's id); "group": a
# class/group of SMP (smp_key = the group's id); "rolegroup": a generated security group
# (smp_key "role:<role>", "staff", "b:<building id>:<role>"); "computer": the computer account of an SMP
# device (smp_key = the device's id; made by the domain-join phase, adopted and kept in place by the sync).
KIND_OU = "ou"
KIND_USER = "user"
KIND_GROUP = "group"
KIND_ROLEGROUP = "rolegroup"
KIND_COMPUTER = "computer"

STATE_ACTIVE = "active"
STATE_DELETED = "deleted"  # the SMP user (or device) is gone; the account is disabled and kept until the retention ends


class DirectoryObject(UUIDPk, Timestamps, OrgScoped, Base):
    """The mapping between an SMP thing and its object in the directory (Samba AD).

    The object is found by `object_guid`, which survives renames and moves, so a building
    renamed in SMP stays one OU instead of becoming a delete plus a create. There is no
    foreign key to users: the row of a deleted user stays until the account is purged."""

    __tablename__ = "directory_objects"
    __table_args__ = (
        UniqueConstraint("org_id", "kind", "smp_key"),
        UniqueConstraint("org_id", "object_guid"),
        Index("ix_directory_objects_object_sid", "org_id", "object_sid"),  # user by SID (staff detection)
    )

    kind: Mapped[str] = mapped_column(String(16))
    smp_key: Mapped[str] = mapped_column(String(128))
    object_guid: Mapped[str] = mapped_column(String(36))  # lower-case, dashed
    object_sid: Mapped[str | None] = mapped_column(String(128))  # users and groups; "S-1-5-21-..."
    sam_account_name: Mapped[str | None] = mapped_column(String(64))
    dn: Mapped[str] = mapped_column(Text, default="")  # as the directory showed it last
    state: Mapped[str] = mapped_column(String(16), default=STATE_ACTIVE, server_default=STATE_ACTIVE)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Users: {"buildings": [ids]} (the buildings of the user's assignments when last synced, for
    # the audit entry of a user that is deleted later). Computers: {"buildings": [id of the room's building]}.
    data: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
