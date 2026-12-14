# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from smp.core.db import Base, OrgScoped, Timestamps, UUIDPk

# States of a join (the column is a plain string, like Device.status).
REQUESTED = "requested"  # waiting for the domain controller (first try, or after a failure once the backoff is over)
PROVISIONING = "provisioning"  # a request is with the domain controller
READY = "ready"  # the blob waits for the PC to pick it up
JOINED_PENDING_REBOOT = "joined_pending_reboot"  # the PC joined, waits for a safe moment to reboot
JOINED = "joined"
UNSUPPORTED_EDITION = "unsupported_edition"  # Windows Home cannot join a domain
INVALID_NAME = "invalid_name"  # the PC's name is not a NetBIOS name: "rename the PC"
JOINED_OTHER_DOMAIN = "joined_other_domain"
TRUST_BROKEN = "trust_broken"
FAILED = "failed"  # the domain controller failed (no blob), or the PC failed to join with the blob (blob kept)
# Leaving the domain (the Domain switch is off for the unit, or the device is being retired). The computer account is kept.
LEAVING = "leaving"  # told to leave; the agent has not confirmed anything yet
LEFT_PENDING_REBOOT = "left_pending_reboot"  # unjoined on the PC, waits for the restart
LEFT = "left"  # the PC is in a workgroup
LEAVE_FAILED = "leave_failed"  # the PC could not unjoin (the agent retries)
# Shown (never stored): the PC is not in the domain yet and agentdns does not apply to it, so it would
# find no domain controller (the LAN sinkhole has no AD zone). Nothing is provisioned until it applies.
NEEDS_AGENT_DNS = "needs_agent_dns"
# The states a PC is still on its way in from: only these are held back by NEEDS_AGENT_DNS.
NOT_JOINED = (REQUESTED, PROVISIONING, READY, FAILED)

# Joined to our domain: leaving means unjoining on the PC. The leave states in progress: it still has to.
JOINED_TO_OURS = (JOINED_PENDING_REBOOT, JOINED, TRUST_BROKEN)
LEAVE_IN_PROGRESS = (LEAVING, LEFT_PENDING_REBOOT, LEAVE_FAILED)
NEEDS_LEAVE = JOINED_TO_OURS + LEAVE_IN_PROGRESS

# What the agent may report (its own view; the server adds requested, provisioning and ready).
REPORTED_STATES = (UNSUPPORTED_EDITION, INVALID_NAME, JOINED_OTHER_DOMAIN, JOINED_PENDING_REBOOT, JOINED, TRUST_BROKEN, FAILED,
                   LEFT_PENDING_REBOOT, LEFT, LEAVE_FAILED)


class DomainJoin(UUIDPk, Timestamps, OrgScoped, Base):
    """Where a PC is on its way into the school's domain. One row per device; the row is made
    when the "domainjoin" policy first applies to an approved PC (service.py) or when the PC
    reports something (api.py).

    blob_enc is the offline-join blob, encrypted at rest (core/security.encrypt_secret). It is
    kept from the moment the domain controller made it until the PC reports that it joined (it
    may have to fetch it again after a crash), and for 24 hours at most."""

    __tablename__ = "domain_joins"
    __table_args__ = (UniqueConstraint("device_id"),)

    device_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("devices.id", ondelete="CASCADE"))
    state: Mapped[str] = mapped_column(String(24), default=REQUESTED)
    # The name the account was (or will be) made for: the PC's host name when it was decided.
    # A rename after joining is ignored (Windows keeps the account), so this is not kept in step.
    machine_name: Mapped[str] = mapped_column(String(255), default="")
    computer_dn: Mapped[str | None] = mapped_column(Text)
    computer_sid: Mapped[str | None] = mapped_column(String(128))
    blob_enc: Mapped[str | None] = mapped_column(Text)
    blob_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # the first time the PC fetched the blob
    last_error: Mapped[str | None] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The next request may find the account already there (an earlier try may have made it
    # without us getting the answer, or a person pressed "retry"): ask the DC to reuse it.
    reuse: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    # Trust repair (P9-4): the PC was told to leave (and, once it has left, to join again with its account) because its
    # trust was broken. Counts as "leave wanted" until it left; cleared when it is `left` and the join is requested.
    repairing: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    # Counts the admin's "retry leaving" presses; the leave section carries it (when > 0) so an agent that never saw the
    # `leave_failed` state still notices the press and drops its back-off.
    leave_retry: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # What the agent last reported.
    reported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reported_domain: Mapped[str | None] = mapped_column(String(255))
    edition: Mapped[str | None] = mapped_column(String(64))
