# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The users' files in the scheduled backups (smp/modules/files/backup.py): only new contents are exported, the
store's names say nothing without the key, and a restore puts back exactly what the index lists. No database."""

import hashlib
import io
import tarfile
import uuid
from pathlib import Path

import pytest

from smp.core.backup import BackupError
from smp.modules.files import backup as fb

KEY = "k" * 20 + "0123456789abcdef"
ORG_A, ORG_B = str(uuid.uuid4()), str(uuid.uuid4())


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def put(base: Path, org: str, data: bytes) -> str:
    h = sha(data)
    p = base / org / "blobs" / h[:2] / h
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return h


def unpack(raw: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|") as tar:
        return {i.name: f.read() for i in tar if i.isfile() and (f := tar.extractfile(i)) is not None}


def export(base: Path, have: frozenset[str] | set[str] = frozenset(), key: str = KEY) -> dict[str, bytes]:
    out = io.BytesIO()
    fb.export(base, set(have), out, key)
    return unpack(out.getvalue())


def pack(members: list[tuple[str, bytes]]) -> io.BytesIO:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    out.seek(0)
    return out


@pytest.fixture
def volume(tmp_path):
    base = tmp_path / "files"
    put(base, ORG_A, b"essay")
    put(base, ORG_A, b"notes")
    put(base, ORG_B, b"essay")  # the same content in another school: its own entry
    (base / ORG_A / "incoming").mkdir()
    (base / ORG_A / "incoming" / "x.part").write_bytes(b"half an upload")
    (base / ".restore-id").write_text("r")
    return base


def test_a_backup_holds_every_content_once_under_names_that_say_nothing(volume):
    got = export(volume)
    index = fb.read_index(io.BytesIO(got.pop(fb.INDEX)), KEY)
    assert sorted(index) == sorted([(ORG_A, sha(b"essay")), (ORG_A, sha(b"notes")), (ORG_B, sha(b"essay"))])
    names = {fb.store_name(KEY, o, h) for o, h in index}
    assert set(got) == {fb.store_member(n) for n in names}
    for member in got:
        assert sha(b"essay") not in member and ORG_A not in member and ORG_B not in member
    # another key, other names
    assert fb.store_name(KEY, ORG_A, sha(b"essay")) != fb.store_name("x" * 20 + "0123456789abcdef", ORG_A, sha(b"essay"))

    # the next run adds only what the store lacks; the index still lists everything
    put(volume, ORG_B, b"new")
    again = export(volume, have=names)
    assert set(again) == {fb.INDEX, fb.store_member(fb.store_name(KEY, ORG_B, sha(b"new")))}
    assert len(fb.read_index(io.BytesIO(again[fb.INDEX]), KEY)) == 4


def test_a_restore_puts_back_what_the_volume_lacks(volume, tmp_path):
    got = export(volume)
    index = got[fb.INDEX]
    contents = fb.read_index(io.BytesIO(index), KEY)
    fresh = tmp_path / "rebuilt"
    need = fb.missing(contents, fresh, KEY)
    assert len(need) == 3
    written, already, problems = fb.import_(
        pack([(fb.INDEX, index), *((fb.store_member(n), got[fb.store_member(n)]) for n in need)]), fresh, KEY)
    assert (written, already, problems) == (3, 0, [])
    assert (fresh / ORG_B / "blobs" / sha(b"essay")[:2] / sha(b"essay")).read_bytes() == b"essay"
    assert fb.missing(contents, fresh, KEY) == []
    # again: nothing to write, nothing changed
    assert fb.import_(pack([(fb.INDEX, index), *got.items()]), fresh, KEY)[:2] == (0, 3)


def test_a_damaged_content_is_left_out_and_a_swapped_one_is_refused(volume, tmp_path):
    h = sha(b"notes")
    (volume / ORG_A / "blobs" / h[:2] / h).write_bytes(b"bit rot")
    got = export(volume)
    assert (ORG_A, h) not in fb.read_index(io.BytesIO(got[fb.INDEX]), KEY)
    assert len(got) == 3  # two contents and the index

    # a store file put under another content's name: its SHA-256 gives it away, nothing is written for it
    a, b = fb.store_member(fb.store_name(KEY, ORG_A, sha(b"essay"))), fb.store_member(fb.store_name(KEY, ORG_B, sha(b"essay")))
    put(tmp_path / "src", ORG_A, b"other")
    other = export(tmp_path / "src")
    stray = next(v for k, v in other.items() if k != fb.INDEX)
    fresh = tmp_path / "rebuilt"
    written, _, problems = fb.import_(pack([(fb.INDEX, got[fb.INDEX]), (a, stray), (b, got[b])]), fresh, KEY)
    assert written == 1 and len(problems) == 1 and "SHA-256" in problems[0]
    assert not (fresh / ORG_A / "blobs" / sha(b"essay")[:2] / sha(b"essay")).exists()
    assert not list((fresh / ORG_A / "incoming").iterdir())  # (nothing half-written left behind)


def test_the_wrong_key_and_a_missing_index_are_refused(volume, tmp_path):
    got = export(volume)
    with pytest.raises(BackupError, match="wrong SMP_BACKUP_KEY"):
        fb.read_index(io.BytesIO(got[fb.INDEX]), "y" * 20 + "0123456789abcdef")
    with pytest.raises(fb.FilesBackupError, match="first file"):
        fb.import_(pack([(k, v) for k, v in got.items() if k != fb.INDEX]), tmp_path / "x", KEY)


def test_the_store_keeps_what_any_index_lists(volume):
    first = export(volume)[fb.INDEX]
    h = sha(b"notes")
    (volume / ORG_A / "blobs" / h[:2] / h).unlink()
    put(volume, ORG_B, b"later")
    second = export(volume)[fb.INDEX]
    kept = fb.keep(pack([("a/" + fb.INDEX, first), ("b/" + fb.INDEX, second)]), KEY)
    assert kept == {fb.store_name(KEY, o, s) for o, s in
                    [(ORG_A, sha(b"essay")), (ORG_A, h), (ORG_B, sha(b"essay")), (ORG_B, sha(b"later"))]}
    assert fb.keep(pack([("b/" + fb.INDEX, second)]), KEY) == kept - {fb.store_name(KEY, ORG_A, h)}


def test_no_files_folder_backs_up_an_empty_index(tmp_path):
    got = export(tmp_path / "nothing")
    assert list(got) == [fb.INDEX] and fb.read_index(io.BytesIO(got[fb.INDEX]), KEY) == []
