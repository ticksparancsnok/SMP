# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from smp.core.db import Base, OrgScoped, Timestamps, UUIDPk


class TunnelPeer(UUIDPk, Timestamps, OrgScoped, Base):
    """A PC's WireGuard identity: its public key and its address in the tunnel network.

    One per device. The address survives key rotation. Whether the gateway is told about
    the peer is not stored here: it is derived from the device and the policies each time
    peers.json is rendered (render.py), so there is no separate revocation step."""

    __tablename__ = "tunnel_peers"
    __table_args__ = (
        UniqueConstraint("device_id"),
        UniqueConstraint("org_id", "public_key"),
        UniqueConstraint("org_id", "address"),
    )

    device_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("devices.id", ondelete="CASCADE"))
    public_key: Mapped[str] = mapped_column(String(64))  # X25519, standard base64 (44 characters)
    address: Mapped[str] = mapped_column(String(45))  # dotted quad inside the tunnel subnet
    last_handshake_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
