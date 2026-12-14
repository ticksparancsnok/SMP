# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from smp.core.db import Base, OrgScoped, Timestamps, UUIDPk


class DnsBlocklistEntry(UUIDPk, Timestamps, OrgScoped, Base):
    __tablename__ = "dns_blocklist_entries"
    __table_args__ = (UniqueConstraint("org_id", "domain"),)

    domain: Mapped[str] = mapped_column(String(253))
    include_subdomains: Mapped[bool] = mapped_column(Boolean, default=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    added_by: Mapped[str] = mapped_column(String(200))
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DnsAllowlistEntry(UUIDPk, Timestamps, OrgScoped, Base):
    """Domains that are never blocked. Checked before the blocklist (see
    domains.py and the Go schoolfilter's Match), on top of the built-in public
    suffixes (com, co.uk, hu, ...) which can't be blocked either."""

    __tablename__ = "dns_allowlist_entries"
    __table_args__ = (UniqueConstraint("org_id", "domain"),)

    domain: Mapped[str] = mapped_column(String(253))
    include_subdomains: Mapped[bool] = mapped_column(Boolean, default=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    added_by: Mapped[str] = mapped_column(String(200))
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DnsRoomAllowed(UUIDPk, Timestamps, OrgScoped, Base):
    """A site a teacher allowed for their room while an "allow only" DNS policy applies (dns/allowed.py). It counts
    until `expires_at` (the end of the room's allow-only window, or a number of minutes) and is ignored after that;
    expired rows are deleted when the next one is added."""

    __tablename__ = "dns_room_allowed"
    __table_args__ = (UniqueConstraint("room_id", "name"),)

    room_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("rooms.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(253))  # a domain, with its subdomains
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(255), default="")
