# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Moving the users' files to a file server (smp/modules/files/move.py, `smp files-store`): a store is made only of
an empty folder or one that is already this store, and a copy moves exactly what is missing, checked twice. No
database."""

import hashlib
import uuid
from pathlib import Path

import pytest

from smp import cli
from smp.core.config import get_settings
from smp.modules.files import move, storage
from smp.modules.files.storage import HOLD_FILE, RESTORE_ID_FILE, STORE_MARKER

ORG = str(uuid.uuid4())
STORE = "store-0001-test"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def put(base: Path, data: bytes, org: str = ORG, name: str | None = None) -> Path:
    h = name or sha(data)
    p = base / org / "blobs" / h[:2] / h
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def blobs(base: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in base.glob("*/blobs/??/*")}


# --------------------------------------------------------------------------- prepare


def test_an_empty_folder_becomes_the_store(tmp_path):
    (tmp_path / "lost+found").mkdir()  # a fresh file system has one
    move.prepare(tmp_path, STORE)
    assert (tmp_path / STORE_MARKER).read_text().strip() == STORE
    assert sorted(p.name for p in tmp_path.iterdir()) == [STORE_MARKER, "lost+found"]  # the check cleaned up
    move.prepare(tmp_path, STORE)  # again: it is this store already


def test_a_folder_with_files_is_refused(tmp_path):
    (tmp_path / "someones-data.docx").write_text("x")
    with pytest.raises(move.MoveError, match="isn't empty"):
        move.prepare(tmp_path, STORE)
    assert not (tmp_path / STORE_MARKER).exists()


def test_another_store_is_refused(tmp_path):
    (tmp_path / STORE_MARKER).write_text("store-9999-other\n")
    with pytest.raises(move.MoveError, match="another store already.*store-9999-other"):
        move.prepare(tmp_path, STORE)


@pytest.mark.parametrize("bad", ["", "short", "has space in it", "../../../etc", "x" * 65])
def test_a_bad_store_id_is_refused(tmp_path, bad):
    with pytest.raises(move.MoveError, match="store id"):
        move.prepare(tmp_path, bad)


def test_a_missing_folder_is_refused(tmp_path):
    with pytest.raises(move.MoveError, match="mounted"):
        move.prepare(tmp_path / "nope", STORE)


# --------------------------------------------------------------------------- copy


def test_copy_moves_what_is_missing_and_runs_again_cheaply(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    dst.mkdir()
    put(src, b"essay")
    put(src, b"photo", org=str(uuid.uuid4()))
    (src / "not-an-org").mkdir()
    (src / ORG / "incoming").mkdir()
    (src / ORG / "incoming" / "x.part").write_bytes(b"half")  # an upload under way: never copied
    (src / HOLD_FILE).write_text("2000000000")
    (src / RESTORE_ID_FILE).write_text("restore-1")
    r = move.copy(src, dst)
    assert (r.copied, r.already, r.problems, r.copied_bytes) == (2, 0, [], 10)
    assert blobs(dst) == blobs(src)
    assert (dst / HOLD_FILE).read_text() == "2000000000" and (dst / RESTORE_ID_FILE).read_text() == "restore-1"
    assert not list(dst.glob("*/incoming/*"))

    put(src, b"came in meanwhile")
    (src / HOLD_FILE).unlink()  # the hold ran out in the source: the target's goes too
    r = move.copy(src, dst)
    assert (r.copied, r.already) == (1, 2)
    assert blobs(dst) == blobs(src) and not (dst / HOLD_FILE).exists()


def test_a_damaged_content_is_reported_not_copied(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "dst"
    dst.mkdir()
    put(src, b"rotten", name=sha(b"what it was"))
    put(src, b"fine")
    r = move.copy(src, dst)
    assert r.copied == 1 and len(r.problems) == 1 and "damaged in the source" in r.problems[0]
    assert list(blobs(dst)) == [sha(b"fine")]
    assert not list(dst.glob("*/incoming/*"))


def test_a_content_that_reads_back_wrong_is_removed_from_the_target(tmp_path, monkeypatch):
    src, dst = tmp_path / "src", tmp_path / "dst"
    dst.mkdir()
    put(src, b"essay")
    monkeypatch.setattr(move, "_hash_file", lambda path: "0" * 64)  # the share gave back something else
    r = move.copy(src, dst)
    assert r.copied == 0 and "read back differently" in r.problems[0]
    assert blobs(dst) == {}


def test_copy_refuses_the_same_folder_and_a_missing_target(tmp_path):
    put(tmp_path, b"x")
    with pytest.raises(move.MoveError, match="same folder"):
        move.copy(tmp_path, tmp_path)
    with pytest.raises(move.MoveError, match="mounted"):
        move.copy(tmp_path, tmp_path / "nope")


# --------------------------------------------------------------------------- the commands


@pytest.fixture
def settings(tmp_path, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "files_dir", str(tmp_path))
    monkeypatch.setattr(s, "files_store_id", STORE)
    monkeypatch.setattr(s, "backup_key", "k" * 20 + "0123456789abcdef")
    return s


def test_files_store_check_says_what_is_wrong(settings, tmp_path, capsys):
    with pytest.raises(SystemExit, match="not mounted"):
        cli.main(["files-store", "check"])
    (tmp_path / STORE_MARKER).write_text(STORE)
    cli.main(["files-store", "check"])
    assert "files store ok" in capsys.readouterr().out


def test_a_hung_store_times_out_on_the_command_line(settings, tmp_path, monkeypatch):
    import threading

    release = threading.Event()
    monkeypatch.setattr(storage, "STORE_CHECK_TIMEOUT_S", 0.2)
    monkeypatch.setattr(storage, "check_store", lambda base, expected: release.wait(10))
    try:
        assert "didn't answer" in (storage.check_store_now(tmp_path) or "")
    finally:
        release.set()


@pytest.mark.parametrize("action", ["export", "missing", "import"])
def test_backups_refuse_a_store_that_isnt_there(settings, tmp_path, action, monkeypatch):
    # an unmounted share: an empty folder whose backup would list no files at all
    monkeypatch.setattr("sys.stdin", open("/dev/null"))  # noqa: SIM115
    with pytest.raises(SystemExit, match="users' files are unavailable.*not mounted"):
        cli.main(["files-backup", action])


def test_files_store_prepare_and_copy(settings, tmp_path, capsys):
    src, dst = tmp_path / "src", tmp_path / "dst"
    dst.mkdir()
    put(src, b"essay")
    cli.main(["files-store", "prepare", "--dir", str(dst), "--store-id", "store-0002-new"])
    cli.main(["files-store", "copy", "--from", str(src), "--to", str(dst)])
    assert "1 content(s) copied" in capsys.readouterr().out
    assert blobs(dst) == blobs(src)
    with pytest.raises(SystemExit, match="another store"):
        cli.main(["files-store", "prepare", "--dir", str(dst), "--store-id", STORE])
