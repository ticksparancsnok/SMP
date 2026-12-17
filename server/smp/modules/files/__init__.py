# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Cloud folders (issue #58, first step): every user except guests gets a folder of their own on the SMP server.

  - In the portal ("My files", api.py): upload, download, rename, move, delete, from any browser, at school or
    at home.
  - On the school's domain PCs: the agent keeps Documents\\SMP of the user logged on in step with it, both ways
    (agent capability "files"). Which user that is comes from the PC's heartbeat (Device.logged_in_sid, the
    domain account's SID), mapped to an SMP user through the directory module; local accounts get nothing.

    files/
      __init__.py  manifest (this file): permission, settings, the PCs' config section, clean-up
      models.py    files_spaces (one per user) and files_entries (its files, with tombstones)
      storage.py   contents on disk (SMP_FILES_DIR), the path rules, clean-up, the check of a file server
      api.py       the portal's endpoints and the PCs' signed ones
      backup.py    the files in the scheduled backups (smp files-backup)
      move.py      moving the files to or from a file server (smp files-store, tools/files-storage.sh)

Sending files to a class and collecting their work (the rest of #58) will be built on these folders.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import logging
import shutil
from pathlib import Path
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from smp.core.module import Module, Permission, UiRoute, Widget

log = logging.getLogger(__name__)

OWN = "files.own"
# How often the clean-up runs (old tombstones, unused contents).
GARBAGE_EVERY_S = 6 * 3600


class FilesSettings(BaseModel):
    max_file_mb: int = Field(25, ge=1, le=25, description="Largest file a user can upload (MB, at most 25)")
    user_quota_mb: int = Field(500, ge=1, le=1_000_000, description="How much each user's files may use together (MB)")
    school_quota_gb: int = Field(0, ge=0, le=1_000_000,
                               description="How much all users' files of this school may use together (GB, 0: no limit)")

    @property
    def max_file_bytes(self) -> int:
        from smp.modules.files.storage import MAX_FILE_BYTES_CAP

        return min(self.max_file_mb * 1024**2, MAX_FILE_BYTES_CAP)

    @property
    def user_quota_bytes(self) -> int:
        return self.user_quota_mb * 1024**2

    @property
    def school_quota_bytes(self) -> int:
        return self.school_quota_gb * 1024**3


async def settings_for(db: AsyncSession, org_id) -> FilesSettings:
    from smp.core.models import ModuleSetting

    row = await db.get(ModuleSetting, (org_id, "files"))
    return FilesSettings.model_validate(row.data if row else {})


class StoreChecker:
    """Checks the store on a file server every STORE_CHECK_EVERY_S (storage.check_store), in a thread of its own:
    a hung mount blocks that thread, never the server. A check that takes longer than STORE_CHECK_TIMEOUT_S counts
    as failed, and no new one starts until it has ended (hung threads never pile up)."""

    def __init__(self, base: Path, expected: str) -> None:
        self.base, self.expected = base, expected
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="files-store")
        self._running: concurrent.futures.Future | None = None

    def _probe(self) -> tuple[str | None, tuple[int, int] | None]:
        from smp.modules.files.storage import check_store

        problem = check_store(self.base, self.expected)
        if problem is not None:
            return problem, None
        usage = shutil.disk_usage(self.base)
        return None, (usage.total, usage.free)

    async def check(self) -> None:
        from smp.modules.files.storage import STORE_CHECK_TIMEOUT_S, note_check, timed_out

        if self._running is not None and not self._running.done():
            note_check(timed_out())  # the last one still hangs
            return
        self._running = self._pool.submit(self._probe)
        try:
            problem, usage = await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(self._running)),
                                                    STORE_CHECK_TIMEOUT_S)
        except TimeoutError:
            problem, usage = timed_out(), None
        except Exception as e:  # noqa: BLE001 - whatever it was, the store doesn't work
            problem, usage = f"the check failed: {e}", None
        note_check(problem, usage)

    async def run(self) -> None:
        from smp.modules.files.storage import STORE_CHECK_EVERY_S

        while True:
            await self.check()
            await asyncio.sleep(STORE_CHECK_EVERY_S)

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)


class FilesModule(Module):
    name = "files"
    feature = "files"
    title = "Cloud folders"
    description = "A folder of their own for every user, in the portal and in Documents\\SMP on the school's PCs"
    permissions = (
        # Students and teachers (and up); guests are shared accounts and get none. Always one's own folder.
        Permission(OWN, "Use own cloud folder (My files, Documents\\SMP on the school's PCs)",
                   ("student", "teacher"), org_wide=True, self_only=True),
    )
    ui_routes = (UiRoute("/files", "My files", "📁", OWN, "services"),)
    settings_model = FilesSettings

    def __init__(self) -> None:
        self._gc: asyncio.Task[None] | None = None
        self._store: asyncio.Task[None] | None = None
        self._checker: StoreChecker | None = None

    def router(self) -> APIRouter:
        from smp.modules.files.api import router

        return router

    def subscribe(self, bus) -> None:
        async def user_deleted(event) -> None:
            # The rows go with the user (ON DELETE CASCADE); the contents with the next clean-up.
            if event.org_id is not None:
                await self._collect()

        bus.subscribe("core.user.deleted", user_deleted)

    async def _collect(self) -> None:
        from smp.core import db
        from smp.modules.files.storage import collect_garbage

        try:
            async with db.sessionmaker()() as s:
                await collect_garbage(s)
        except Exception:  # noqa: BLE001 - leftovers wait for the next run
            log.exception("files: clean-up failed")

    async def startup(self) -> None:
        from smp.core import db
        from smp.core.config import get_settings
        from smp.modules.files.api import note_restore
        from smp.modules.files.storage import store_id

        # A store on a file server: checked at once, then every 30 s; until a check passes the files answer 503
        # (not awaited here: a hung mount must not hold up the server's start).
        settings = get_settings()
        if (expected := store_id()) and settings.files_dir:
            self._checker = StoreChecker(Path(settings.files_dir), expected)
            self._store = asyncio.create_task(self._checker.run(), name="files-store")

        # Before any change: after a database restore, every space notes the revision it went back to.
        try:
            async with db.sessionmaker()() as s:
                if n := await note_restore(s):
                    log.warning("files: the database was restored: %d cloud folder(s) noted it", n)
                await s.commit()
        except Exception:  # noqa: BLE001 - agent_changes and every change note it too
            log.exception("files: noting a database restore failed")

        async def loop() -> None:
            while True:
                await self._collect()
                await asyncio.sleep(GARBAGE_EVERY_S)

        self._gc = asyncio.create_task(loop(), name="files-gc")

    async def shutdown(self) -> None:
        for task in (self._gc, self._store):
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        if self._checker is not None:
            self._checker.close()

    async def agent_config(self, db: AsyncSession, device) -> dict[str, Any] | None:
        """The "files" section while a user with a folder is logged on at this PC: whose folder (their SID, which
        the PC checks against the session it syncs for), its revision (so every change in the portal changes the
        config, which wakes the PC's long poll at once) and the size limit. None: nobody is logged on, the account
        is local or unknown, or its user has no folder (guests): the PC stops syncing."""
        from smp.modules.files.api import space_owner

        found = await space_owner(db, self.registry, device.org_id, device.logged_in_sid)
        if found is None:
            return None
        user, space = found
        settings = await settings_for(db, device.org_id)
        return {
            "user_sid": device.logged_in_sid,
            "revision": space.revision if space is not None else 0,
            "max_file_bytes": settings.max_file_bytes,
            "folder": "SMP",
        }

    async def dashboard(self, ctx) -> list[Widget]:
        if not ctx.principal.can(OWN) or ctx.principal.kind != "user":
            return []
        from smp.modules.files.api import usage

        used, quota = await usage(ctx)
        mb = used / 1024**2
        return [Widget(id="files.usage", title="My files", value=f"{mb:.1f} MB" if mb < 100 else f"{mb:.0f} MB",
                       hint=f"of {quota // 1024**2} MB", data={"used_bytes": used, "quota_bytes": quota},
                       icon="📁", link="/files", order=75)]


from smp.modules.files import models  # noqa: E402, F401  (so Alembic sees the tables)
