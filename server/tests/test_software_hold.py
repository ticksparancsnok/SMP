# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""After a database restore, installers the restored database doesn't know are kept for a while
(storage.HOLD_FILE, written by tools/db-backup.sh smp_software_hold) instead of being deleted at the next start."""

import os
import time
import uuid
from pathlib import Path

from smp.modules.software import storage


def _old(p: Path) -> Path:
    os.utime(p, (time.time() - 7200, time.time() - 7200))  # past FILE_GRACE_S
    return p


def _school(base: Path) -> tuple[str, Path, Path]:
    org = str(uuid.uuid4())
    (base / org / "files").mkdir(parents=True)
    (base / org / "incoming").mkdir()
    known = base / org / "files" / ("a" * 64)
    known.write_bytes(b"x")
    _old(known)
    unknown = base / org / "files" / ("b" * 64)
    unknown.write_bytes(b"y")
    _old(unknown)
    return org, known, unknown


def test_without_a_hold_unknown_installers_go(tmp_path: Path) -> None:
    org, known, unknown = _school(tmp_path)
    assert storage._remove_unused_files(tmp_path, {org: {known.name}}) == 1
    assert known.exists() and not unknown.exists()


def test_a_hold_keeps_every_installer_but_not_partial_uploads(tmp_path: Path) -> None:
    org, known, unknown = _school(tmp_path)
    part = tmp_path / org / "incoming" / "abandoned.part"
    part.write_bytes(b"z")
    _old(part)
    (tmp_path / storage.HOLD_FILE).write_text(f"{int(time.time()) + 86400}\n", encoding="ascii")
    assert storage._remove_unused_files(tmp_path, {org: {known.name}}) == 1
    assert known.exists() and unknown.exists() and not part.exists()
    assert (tmp_path / storage.HOLD_FILE).exists()


def test_a_hold_that_has_run_out_is_removed(tmp_path: Path) -> None:
    org, known, unknown = _school(tmp_path)
    (tmp_path / storage.HOLD_FILE).write_text(f"{int(time.time()) - 1}\n", encoding="ascii")
    assert storage._remove_unused_files(tmp_path, {org: {known.name}}) == 1
    assert not unknown.exists() and not (tmp_path / storage.HOLD_FILE).exists()


def test_an_unreadable_hold_keeps_everything(tmp_path: Path) -> None:
    org, known, unknown = _school(tmp_path)
    (tmp_path / storage.HOLD_FILE).write_text("soon\n", encoding="ascii")
    assert storage._remove_unused_files(tmp_path, {org: {known.name}}) == 0
    assert unknown.exists()
