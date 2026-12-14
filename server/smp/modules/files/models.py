# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Cloud folders: one space per user, and the files (and empty folders) in it.

Every change to a space bumps its `revision`, and the entry it changed takes that number: "what changed since N"
(the PCs' sync, api.py) is then one indexed query. A deleted entry stays as a tombstone (`deleted`) for a while so
that a PC that was off learns about the deletion; the clean-up loop (storage.collect_garbage) removes old ones.
"""

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from smp.core.db import Base, OrgScoped, Timestamps, UUIDPk


class FileSpace(UUIDPk, Timestamps, OrgScoped, Base):
    """A user's cloud folder: its change counter and how many bytes its files use (kept with each change, so the
    quota check doesn't add up every file)."""

    __tablename__ = "files_spaces"
    __table_args__ = (UniqueConstraint("owner_id"),)

    owner_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"))
    revision: Mapped[int] = mapped_column(BigInteger, default=0)
    used_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    # The newest tombstone the clean-up has forgotten: a PC whose last sync is older than this may have missed a
    # deletion, so it gets the whole list (api.agent_changes).
    purged_revision: Mapped[int] = mapped_column(BigInteger, default=0)
    # The database restore (storage.restore_id) this space was last checked against, and its revision then: a PC
    # that synced past that revision remembers files the restored database lost (api.agent_changes).
    restore_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    restored_revision: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")


class FileEntry(UUIDPk, Timestamps, OrgScoped, Base):
    """One file or folder of a user's space.

    `path` is relative and "/"-separated ("Maths/essay.docx"), as the user wrote it; `path_key` is its casefolded
    form, unique per owner, because Windows (where the files are synced to) treats "Essay.docx" and "essay.docx" as
    one file. Folders that hold files exist through their files; a folder entry (`is_folder`) is kept for a folder
    the user made, so it stays (empty) when its last file is deleted. A file's content is the blob named by
    `sha256` (storage.blob_path); a folder has none."""

    __tablename__ = "files_entries"
    __table_args__ = (
        UniqueConstraint("owner_id", "path_key"),
        Index("ix_files_entries_owner_id_revision", "owner_id", "revision"),
    )

    owner_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"))
    path: Mapped[str] = mapped_column(String(400))
    path_key: Mapped[str] = mapped_column(String(400))
    is_folder: Mapped[bool] = mapped_column(Boolean, default=False)
    sha256: Mapped[str | None] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger, default=0)
    # When the content last changed (an upload; a rename keeps it).
    modified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(BigInteger, default=0)
    deleted: Mapped[bool] = mapped_column(Boolean, default=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
