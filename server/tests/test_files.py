# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Cloud folders (the files module, #58): the portal's own-folder API, its limits and path rules, and the PCs'
sync endpoints, bound to the user logged on at the PC."""

import asyncio
import hashlib
import itertools
import json
import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from sqlalchemy import delete, insert, select, update

from smp.core import db
from smp.core.config import get_settings
from smp.core.models import Organization, RoleAssignment, User
from smp.modules.agent.api import agent_config
from smp.modules.agent.crypto import signed_message
from smp.modules.directory.models import KIND_USER, DirectoryObject
from smp.modules.files import storage
from smp.modules.files.models import FileEntry, FileSpace
from tests.conftest import login_as
from tests.test_agent import FakeAgent, approve, b64url

F = "/api/v1/files"
_n = itertools.count(1)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def age_files(folder) -> None:
    """Every stored content older than the clean-up's grace (it spares what an upload may still be committing)."""
    old = time.time() - storage.FILE_GRACE_S - 60
    for p in folder.rglob("*"):
        if p.is_file():
            os.utime(p, (old, old))


@pytest.fixture(autouse=True)
def files_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "files_dir", str(tmp_path))
    return tmp_path


async def put(c: httpx.AsyncClient, path: str, data: bytes, base: str = "new") -> httpx.Response:
    return await c.put(f"{F}/content", params={"path": path, "base": base}, content=data)


async def tree(c: httpx.AsyncClient) -> dict:
    r = await c.get(f"{F}/tree")
    assert r.status_code == 200, r.text
    return r.json()


async def paths(c: httpx.AsyncClient) -> list[str]:
    return [e["path"] for e in (await tree(c))["entries"]]


async def user_id(username: str) -> uuid.UUID:
    async with db.sessionmaker()() as s:
        return (await s.execute(select(User.id).where(User.username == username))).scalar_one()


async def link_sid(username: str, sid: str) -> None:
    """The user's domain account, as the directory sync records it."""
    uid = await user_id(username)
    async with db.sessionmaker()() as s:
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        s.add(DirectoryObject(org_id=org_id, kind=KIND_USER, smp_key=str(uid), object_guid=str(uuid.uuid4()),
                              object_sid=sid, sam_account_name=username[:20]))
        await s.commit()


async def set_limits(admin, **values) -> None:
    r = await admin.put("/api/v1/modules/files/settings", json=values)
    assert r.status_code == 200, r.text


# --------------------------------------------------------------------------- a PC


class PC(FakeAgent):
    async def call(self, method: str, path: str, params: dict, body: bytes = b"", headers: dict | None = None) -> httpx.Response:
        url = f"{path}?{urlencode(params)}" if params else path
        ts = str(int(time.time()))
        der = self.key.sign(signed_message(method, url, ts, body), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        h = {"x-smp-key": self.fingerprint, "x-smp-time": ts,
             "x-smp-signature": b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big")), **(headers or {})}
        transport = httpx.ASGITransport(app=self.app, client=(self.ip, 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            return await c.request(method, url, content=body, headers=h)

    async def files_config(self) -> dict | None:
        async with db.sessionmaker()() as s:
            from smp.core.models import Device

            device = (await s.execute(select(Device).where(Device.agent_id == self.fingerprint))).scalar_one()
            return (await agent_config(self.app.state.registry, s, device))[0].get("files")


async def pc_of(app, admin, user: str | None, sid: str | None) -> PC:
    """An approved PC with `user` (domain SID `sid`) logged on."""
    n = next(_n)
    pc = PC(app, hostname=f"FILES-PC{n}", mac=f"aa:bb:cc:7f:{n >> 8:02x}:{n & 255:02x}")
    await pc.join()
    room = (await admin.post("/api/v1/rooms", json={"name": f"Files room {n}"})).json()
    await approve(admin, pc, room_mode="fixed", room_id=room["id"])
    r = await pc.heartbeat(user=user, user_sid=sid)
    assert r.status_code == 200, r.text
    return pc


# --------------------------------------------------------------------------- the portal


async def test_upload_download_replace_and_delete(app, admin):
    async with login_as(app, admin, "f.student1", [{"role": "student"}]) as st:
        assert await tree(st) == {"revision": 0, "used_bytes": 0, "quota_bytes": 500 * 1024**2,
                                  "max_file_bytes": 25 * 1024**2, "entries": []}
        r = await put(st, "Essays/essay.docx", b"first draft")
        assert r.status_code == 200, r.text
        assert r.json()["sha256"] == sha(b"first draft") and r.json()["size"] == 11

        t = await tree(st)
        assert t["revision"] == 1 and t["used_bytes"] == 11
        assert [(e["path"], e["is_folder"]) for e in t["entries"]] == [("Essays/essay.docx", False)]

        r = await st.get(f"{F}/content", params={"path": "essays/ESSAY.docx"})  # any letter case
        assert r.status_code == 200 and r.content == b"first draft"
        assert r.headers["content-type"] == "application/octet-stream"
        assert r.headers["content-disposition"].startswith('attachment; filename="essay.docx"')
        assert r.headers["content-security-policy"] == "sandbox" and r.headers["x-content-type-options"] == "nosniff"
        r = await st.get(f"{F}/content", params={"path": "Essays/essay.docx"}, headers={"Range": "bytes=6-"})
        assert r.status_code == 206 and r.content == b"draft" and r.headers["content-range"] == "bytes 6-10/11"

        # someone else changed it meanwhile: the old base is refused, with the current version
        r = await put(st, "Essays/essay.docx", b"other", base="new")
        assert r.status_code == 409 and r.json()["code"] == "files.conflict"
        assert r.json()["params"]["current"] == sha(b"first draft")
        r = await put(st, "Essays/essay.docx", b"second draft!", base=sha(b"first draft"))
        assert r.status_code == 200, r.text
        assert (await tree(st))["used_bytes"] == 13

        # the same content again changes nothing
        rev = (await tree(st))["revision"]
        assert (await put(st, "Essays/essay.docx", b"second draft!", base=sha(b"second draft!"))).status_code == 200
        assert (await tree(st))["revision"] == rev

        r = await st.delete(f"{F}/content", params={"path": "Essays/essay.docx", "base": sha(b"first draft")})
        assert r.status_code == 409
        r = await st.delete(f"{F}/content", params={"path": "Essays/essay.docx", "base": sha(b"second draft!")})
        assert r.status_code == 204
        assert await tree(st) | {"revision": 0} == {"revision": 0, "used_bytes": 0, "quota_bytes": 500 * 1024**2,
                                                     "max_file_bytes": 25 * 1024**2, "entries": []}
        assert (await st.get(f"{F}/content", params={"path": "Essays/essay.docx"})).status_code == 404

    actions = [e["action"] for e in (await admin.get("/api/v1/audit", params={"action": "files."})).json()]
    assert {"files.file.upload", "files.file.delete"} <= set(actions)


async def test_folders_moves_and_what_may_not_overlap(app, admin):
    async with login_as(app, admin, "f.student2", [{"role": "student"}]) as st:
        assert (await st.post(f"{F}/folder", json={"path": "Math"})).status_code == 201
        assert (await st.post(f"{F}/folder", json={"path": "math"})).status_code == 201  # exists: fine
        assert (await put(st, "Math/a.txt", b"a")).status_code == 200
        assert (await put(st, "Math/sub/b.txt", b"bb")).status_code == 200
        assert (await put(st, "notes.txt", b"n")).status_code == 200

        r = await put(st, "Math", b"x")
        assert r.status_code == 409 and r.json()["code"] == "files.is_folder"
        r = await put(st, "notes.txt/inside.txt", b"x")
        assert r.status_code == 409 and r.json()["code"] == "files.not_a_folder"
        r = await st.post(f"{F}/folder", json={"path": "notes.txt"})
        assert r.status_code == 409 and r.json()["code"] == "files.exists"

        r = await st.post(f"{F}/move", json={"from_path": "Math", "to_path": "Math/sub/deeper"})
        assert r.status_code == 422 and r.json()["code"] == "files.into_itself"
        r = await st.post(f"{F}/move", json={"from_path": "notes.txt", "to_path": "Math/a.txt"})
        assert r.status_code == 409 and r.json()["code"] == "files.exists"

        assert (await st.post(f"{F}/move", json={"from_path": "Math", "to_path": "Maths 2026"})).status_code == 204
        assert await paths(st) == ["Maths 2026", "Maths 2026/a.txt", "Maths 2026/sub/b.txt", "notes.txt"]
        r = await st.get(f"{F}/content", params={"path": "Maths 2026/sub/b.txt"})
        assert r.content == b"bb"
        assert (await st.post(f"{F}/move", json={"from_path": "notes.txt", "to_path": "NOTES.txt"})).status_code == 204
        assert "NOTES.txt" in await paths(st)
        assert (await tree(st))["used_bytes"] == 4

        assert (await st.delete(f"{F}/folder", params={"path": "Maths 2026"})).status_code == 204
        assert await paths(st) == ["NOTES.txt"] and (await tree(st))["used_bytes"] == 1
        assert (await st.delete(f"{F}/folder", params={"path": "Maths 2026"})).status_code == 404

        # a folder without an entry of its own (only its file implies it) can't take a file's name either
        assert (await put(st, "implied/x.txt", b"x")).status_code == 200
        r = await st.post(f"{F}/move", json={"from_path": "implied", "to_path": "notes.txt"})
        assert r.status_code == 409 and r.json()["code"] == "files.exists"


@pytest.mark.parametrize(("path", "reason"), [
    ("../x.txt", "empty_part"), ("a//b.txt", "empty_part"), ("/", "empty"), ("a/CON.txt", "reserved_name"),
    ("lpt1", "reserved_name"), ("a:b.txt", "bad_character"), ("a/./b.txt", "empty_part"),
    ("x.", "trailing_dot_or_space"), ("x ", "trailing_dot_or_space"), (".smp-sync/x", "reserved_name"),
    ("/".join("d" * 9) + "/f", "too_deep"), ("n" * 256, "name_too_long"), ("tab\there", "bad_character"),
])
async def test_paths_windows_cannot_hold_are_refused(app, admin, path, reason):
    async with login_as(app, admin, f"f.paths{next(_n)}", [{"role": "student"}]) as st:
        r = await put(st, path, b"x")
        assert r.status_code == 422, r.text
        assert r.json()["code"] == "files.bad_path" and r.json()["params"]["reason"] == reason


def test_clean_path_normalizes():
    assert storage.clean_path("/Essays\\ essay.docx/") == "Essays/ essay.docx"  # a PC's separators too
    assert storage.clean_path("e\u0301.txt") == "\u00e9.txt"  # NFC: macOS and Windows spell é differently
    assert storage.path_key("Árvíztűrő/ß.txt") == storage.path_key("ÁRVÍZTŰRŐ/ß.TXT")


async def test_limits_per_file_and_per_user(app, admin):
    await set_limits(admin, max_file_mb=1, user_quota_mb=2)
    async with login_as(app, admin, "f.student3", [{"role": "student"}]) as st:
        r = await put(st, "big.bin", b"x" * (1024**2 + 1))
        assert r.status_code == 413 and r.json()["code"] == "files.too_large"
        assert (await put(st, "a.bin", b"x" * 1024**2)).status_code == 200
        assert (await put(st, "b.bin", b"x" * 1024**2)).status_code == 200
        r = await put(st, "c.bin", b"x")
        assert r.status_code == 507 and r.json()["code"] == "files.quota_exceeded" and r.json()["params"]["scope"] == "user"
        # replacing a file with a smaller one is always fine
        assert (await put(st, "a.bin", b"small", base=sha(b"x" * 1024**2))).status_code == 200
        assert (await tree(st))["used_bytes"] == 1024**2 + 5
    r = await admin.put("/api/v1/modules/files/settings", json={"max_file_mb": 26})
    assert r.status_code == 422  # never past what a PC can send signed


async def test_each_user_sees_only_their_own_folder(app, admin):
    async with (login_as(app, admin, "f.anna", [{"role": "student"}]) as anna,
                login_as(app, admin, "f.bela", [{"role": "teacher"}]) as bela):
        assert (await put(anna, "secret.txt", b"anna's")).status_code == 200
        assert await paths(bela) == []
        assert (await bela.get(f"{F}/content", params={"path": "secret.txt"})).status_code == 404
        assert (await put(bela, "secret.txt", b"bela's")).status_code == 200  # his own file of that name
        assert (await anna.get(f"{F}/content", params={"path": "secret.txt"})).content == b"anna's"


async def test_guests_have_no_folder(app, admin):
    async with db.sessionmaker()() as s:  # in the DB: the API hands out guest only with SMP's own domain controller
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        s.add(User(org_id=org_id, username="f.guest", password_hash="!",
                   roles=[RoleAssignment(org_id=org_id, role="guest")]))
        await s.commit()
    await link_sid("f.guest", "S-1-5-21-1-2-3-2001")
    pc = await pc_of(app, admin, "f.guest", "S-1-5-21-1-2-3-2001")
    assert await pc.files_config() is None
    r = await pc.call("GET", f"{F}/agent/changes", {"sid": "S-1-5-21-1-2-3-2001", "since": 0})
    assert r.status_code == 403 and r.json()["code"] == "files.not_logged_on"


async def test_deleting_a_user_deletes_their_files(app, admin, files_dir):
    async with login_as(app, admin, "f.leaver", [{"role": "student"}]) as st:
        assert (await put(st, "x.txt", b"leaving")).status_code == 200
    age_files(files_dir)
    uid = await user_id("f.leaver")
    assert (await admin.delete(f"/api/v1/users/{uid}")).status_code == 204
    await app.state.bus.drain()
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(FileEntry).where(FileEntry.owner_id == uid))).first() is None
    assert not list(files_dir.rglob(sha(b"leaving")))  # the clean-up after core.user.deleted


# --------------------------------------------------------------------------- the PCs

SID = "S-1-5-21-1-2-3-1105"


async def test_a_pc_syncs_the_folder_of_the_user_logged_on(app, admin):
    async with login_as(app, admin, "f.pc", [{"role": "student"}]) as st:
        await link_sid("f.pc", SID)
        pc = await pc_of(app, admin, "AD\\f.pc", SID.lower())  # however the agent spells it
        cfg = await pc.files_config()
        assert cfg == {"user_sid": SID, "revision": 0, "max_file_bytes": 25 * 1024**2, "folder": "SMP"}

        assert (await put(st, "Docs/a.txt", b"from the portal")).status_code == 200
        assert (await pc.files_config() or {})["revision"] == 1  # the PC's config changed: it wakes and syncs

        r = await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 0})
        assert r.status_code == 200, r.text
        assert r.json()["revision"] == 1 and r.json()["full"] is True
        assert [(e["path"], e["sha256"]) for e in r.json()["entries"]] == [("Docs/a.txt", sha(b"from the portal"))]
        r = await pc.call("GET", f"{F}/agent/content", {"sid": SID, "path": "Docs/a.txt"})
        assert r.status_code == 200 and r.content == b"from the portal"
        assert r.headers["x-checksum-sha256"] == sha(b"from the portal")

        # the user saves a file in Documents\SMP and edits the portal's one
        r = await pc.call("PUT", f"{F}/agent/content", {"sid": SID, "path": "Docs/b.txt", "base": "new"}, b"from the PC")
        assert r.status_code == 200, r.text and r.json()["revision"] == 2
        r = await pc.call("PUT", f"{F}/agent/content", {"sid": SID, "path": "Docs/a.txt", "base": "new"}, b"clash")
        assert r.status_code == 409 and r.json()["params"]["current"] == sha(b"from the portal")
        r = await pc.call("DELETE", f"{F}/agent/content", {"sid": SID, "path": "Docs/a.txt", "base": sha(b"from the portal")})
        assert r.status_code == 204
        assert (await pc.call("PUT", f"{F}/agent/folder", {"sid": SID, "path": "Empty"})).status_code == 200

        r = await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 1})
        assert r.json()["full"] is False and r.json()["revision"] == 4
        assert [(e["path"], e["deleted"]) for e in r.json()["entries"]] == [
            ("Docs/b.txt", False), ("Docs/a.txt", True), ("Empty", False)]
        assert await paths(st) == ["Docs/b.txt", "Empty"]
        assert (await st.get(f"{F}/content", params={"path": "Docs/b.txt"})).content == b"from the PC"

        # a folder deleted on the PC: only its own entry (its files are deleted one by one)
        assert (await pc.call("DELETE", f"{F}/agent/folder", {"sid": SID, "path": "Empty"})).status_code == 204
        assert (await pc.call("DELETE", f"{F}/agent/folder", {"sid": SID, "path": "Docs"})).status_code == 204
        assert await paths(st) == ["Docs/b.txt"]


async def test_a_pc_reaches_no_folder_but_the_logged_on_users(app, admin):
    async with login_as(app, admin, "f.who", [{"role": "student"}]) as st:
        await link_sid("f.who", SID)
        assert (await put(st, "mine.txt", b"mine")).status_code == 200
        pc = await pc_of(app, admin, "AD\\f.who", SID)
        assert (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 0})).status_code == 200

        other = "S-1-5-21-1-2-3-9999"
        r = await pc.call("GET", f"{F}/agent/changes", {"sid": other, "since": 0})
        assert r.status_code == 403 and r.json()["code"] == "files.not_logged_on"

        # another PC where someone else is logged on can't name this user's SID
        pc2 = await pc_of(app, admin, "AD\\someone", "S-1-5-21-1-2-3-4242")
        assert (await pc2.call("GET", f"{F}/agent/content", {"sid": SID, "path": "mine.txt"})).status_code == 403

        # the user logs off: the folder is out of reach and out of the config
        await pc.heartbeat(user=None)
        assert await pc.files_config() is None
        assert (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 0})).status_code == 403

        # a local account (no domain SID known): no folder
        pc3 = await pc_of(app, admin, "PC\\local", "S-1-5-21-9-9-9-1001")
        assert await pc3.files_config() is None

        # unsigned: refused
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
            assert (await c.get(f"{F}/agent/changes", params={"sid": SID})).status_code == 401


async def test_a_pc_upload_is_held_to_the_limits(app, admin):
    await set_limits(admin, max_file_mb=1)
    async with login_as(app, admin, "f.big", [{"role": "student"}]):
        await link_sid("f.big", SID)
        pc = await pc_of(app, admin, "AD\\f.big", SID)
        assert (await pc.files_config() or {})["max_file_bytes"] == 1024**2
        r = await pc.call("PUT", f"{F}/agent/content", {"sid": SID, "path": "big.bin", "base": "new"}, b"x" * (1024**2 + 1))
        assert r.status_code == 413 and r.json()["code"] == "files.too_large"
        r = await pc.call("PUT", f"{F}/agent/content", {"sid": SID, "path": "CON", "base": "new"}, b"x")
        assert r.status_code == 422 and r.json()["code"] == "files.bad_path"


async def test_old_deletions_are_forgotten_and_their_content_collected(app, admin, files_dir):
    async with login_as(app, admin, "f.gc", [{"role": "student"}]) as st:
        await link_sid("f.gc", SID)
        pc = await pc_of(app, admin, "AD\\f.gc", SID)
        assert (await put(st, "keep.txt", b"keep")).status_code == 200
        assert (await put(st, "gone.txt", b"gone")).status_code == 200
        r = await st.delete(f"{F}/content", params={"path": "gone.txt", "base": sha(b"gone")})
        assert r.status_code == 204
        uid = await user_id("f.gc")
        async with db.sessionmaker()() as s:
            await s.execute(update(FileEntry).where(FileEntry.owner_id == uid, FileEntry.deleted.is_(True))
                            .values(deleted_at=datetime.now(UTC) - timedelta(days=31)))
            await s.commit()
            age_files(files_dir)
            await storage.collect_garbage(s)
            space = (await s.execute(select(FileSpace).where(FileSpace.owner_id == uid))).scalar_one()
            assert space.purged_revision == 3
        assert not list(files_dir.rglob(sha(b"gone"))) and list(files_dir.rglob(sha(b"keep")))

        # a PC that last synced before the forgotten deletion gets the whole list again
        r = await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 2})
        assert r.json()["full"] is True and [e["path"] for e in r.json()["entries"]] == ["keep.txt"]
        r = await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 3})
        assert r.json()["full"] is False and r.json()["entries"] == []


async def test_after_a_restore_contents_are_kept_and_pcs_give_back_what_was_lost(app, admin, files_dir):
    async with login_as(app, admin, "f.rs", [{"role": "student"}]) as st:
        await link_sid("f.rs", SID)
        pc = await pc_of(app, admin, "AD\\f.rs", SID)
        uid = await user_id("f.rs")
        assert (await put(st, "a.txt", b"monday")).status_code == 200
        assert (await put(st, "b.txt", b"b")).status_code == 200
        # the backup: what the database holds at revision 2
        async with db.sessionmaker()() as s:
            rows = [{c.name: getattr(e, c.name) for c in FileEntry.__table__.columns}
                    for e in (await s.execute(select(FileEntry).where(FileEntry.owner_id == uid))).scalars()]
        # after it: a new file and an edit, both synced to the PC (revision 4)
        assert (await put(st, "essay.txt", b"tuesday")).status_code == 200
        assert (await put(st, "a.txt", b"tuesday edit", base=sha(b"monday"))).status_code == 200
        assert (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 0})).json()["revision"] == 4

        # the restore (tools/backup.sh --restore): the database goes back, smp_files_restored writes the two files
        async with db.sessionmaker()() as s:
            await s.execute(delete(FileEntry).where(FileEntry.owner_id == uid))
            await s.execute(insert(FileEntry), rows)
            await s.execute(update(FileSpace).where(FileSpace.owner_id == uid).values(revision=2))
            await s.commit()
        (files_dir / storage.HOLD_FILE).write_text(str(int(time.time()) + 86400))
        (files_dir / storage.RESTORE_ID_FILE).write_text("restore-1")

        # the clean-up keeps the contents the restored database doesn't know
        age_files(files_dir)
        async with db.sessionmaker()() as s:
            await storage.collect_garbage(s)
        assert list(files_dir.rglob(sha(b"tuesday"))) and list(files_dir.rglob(sha(b"tuesday edit")))

        # SMP starts: the space notes the restore at the revision it went back to
        from smp.modules.files.api import note_restore

        async with db.sessionmaker()() as s:
            assert await note_restore(s) >= 1
            await s.commit()
            space = (await s.execute(select(FileSpace).where(FileSpace.owner_id == uid))).scalar_one()
            assert (space.restore_id, space.restored_revision) == ("restore-1", 2)

        # the PC synced after the backup: it is told to give back what it has, not to delete
        r = (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 4, "epoch": ""})).json()
        assert (r["reset"], r["full"], r["epoch"], r["revision"]) == (True, True, "restore-1", 2)
        assert [(e["path"], e["sha256"], e["fresh"]) for e in r["entries"]] == [
            ("a.txt", sha(b"monday"), False), ("b.txt", sha(b"b"), False)]
        # what was written after the restore is "fresh" (another PC, or the portal, gave it back already)
        assert (await put(st, "essay.txt", b"tuesday")).status_code == 200
        r = (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 4, "epoch": ""})).json()
        assert r["reset"] is True and {e["path"]: e["fresh"] for e in r["entries"]} == {
            "a.txt": False, "b.txt": False, "essay.txt": True}
        # at the backup's revision: reset too (the PC's uploads after that pass don't move its `since`)
        r = (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 2, "epoch": ""})).json()
        assert r["reset"] is True
        # a PC that last synced before the backup's time gets the plain changes
        r = (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 1, "epoch": ""})).json()
        assert (r["reset"], r["full"]) == (False, False) and [e["path"] for e in r["entries"]] == ["b.txt", "essay.txt"]
        # one that saw this restore already: plain changes too
        r = (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 3, "epoch": "restore-1"})).json()
        assert (r["reset"], r["full"], r["entries"]) == (False, False, [])
        # a database put back by hand (no new restore id): a PC ahead of the server is reset, nothing is fresh
        r = (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 9, "epoch": "restore-1"})).json()
        assert r["reset"] is True and not any(e["fresh"] for e in r["entries"])

        # the hold runs out: unused contents go, and so does the hold file
        (files_dir / storage.HOLD_FILE).write_text(str(int(time.time()) - 1))
        async with db.sessionmaker()() as s:
            await storage.collect_garbage(s)
        assert not list(files_dir.rglob(sha(b"tuesday edit"))) and list(files_dir.rglob(sha(b"tuesday")))
        assert not (files_dir / storage.HOLD_FILE).exists()


async def test_a_new_folder_after_a_restore_is_not_taken_as_restored(app, admin, files_dir):
    (files_dir / storage.RESTORE_ID_FILE).write_text("restore-2")
    async with login_as(app, admin, "f.nw", [{"role": "student"}]) as st:
        await link_sid("f.nw", SID)
        pc = await pc_of(app, admin, "AD\\f.nw", SID)
        assert (await put(st, "a.txt", b"a")).status_code == 200
        r = (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 0, "epoch": ""})).json()
        assert (r["reset"], r["epoch"]) == (False, "restore-2")
        r = (await pc.call("GET", f"{F}/agent/changes", {"sid": SID, "since": 1, "epoch": "restore-2"})).json()
        assert (r["reset"], r["full"], r["entries"]) == (False, False, [])


async def test_without_storage_uploads_are_refused(app, admin, monkeypatch):
    monkeypatch.setattr(get_settings(), "files_dir", None)
    async with login_as(app, admin, "f.nostore", [{"role": "student"}]) as st:
        r = await put(st, "a.txt", b"x")
        assert r.status_code == 503 and r.json()["code"] == "files.no_storage"


async def test_api_tokens_have_no_folder(app, admin):
    r = await admin.post("/api/v1/tokens", json={"name": "f-token", "permissions": ["files.own"]})
    if r.status_code != 201:
        pytest.skip(f"tokens can't carry files.own here: {r.status_code}")
    token = r.json()["token"]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test",
                                 headers={"Authorization": f"Bearer {token}"}) as c:
        r = await c.get(f"{F}/tree")
        assert r.status_code == 403, r.text


def test_the_dashboard_widget_and_settings_are_json_safe():
    from smp.modules.files import FilesSettings

    s = FilesSettings()
    assert json.loads(s.model_dump_json()) == {"max_file_mb": 25, "user_quota_mb": 500, "school_quota_gb": 0}
    assert s.max_file_bytes == storage.MAX_FILE_BYTES_CAP


# --------------------------------------------------------------------------- the files on a file server

STORE = "store-0001-test"


@pytest.fixture
def store(files_dir, monkeypatch):
    """The files folder as a store on a file server (SMP_FILES_STORE_ID set, its marker written), not checked yet."""
    from smp.modules.files.storage import STORE_MARKER, StoreState

    monkeypatch.setattr(get_settings(), "files_store_id", STORE)
    monkeypatch.setattr(storage, "STATE", StoreState())
    (files_dir / STORE_MARKER).write_text(STORE + "\n")
    return files_dir


async def check(folder) -> None:
    from smp.modules.files import StoreChecker

    checker = StoreChecker(folder, STORE)
    try:
        await checker.check()
    finally:
        checker.close()


def unavailable(r: httpx.Response) -> bool:
    return r.status_code == 503 and r.json()["code"] == "files.storage_unavailable"


async def test_a_file_server_is_used_only_once_a_check_passed(app, admin, store):
    async with login_as(app, admin, "f.store", [{"role": "student"}]) as st:
        assert unavailable(await put(st, "a.txt", b"before the check"))  # not checked yet
        assert not list(store.rglob(sha(b"before the check")))
        await check(store)
        assert storage.STATE.ok and storage.STATE.free_bytes
        assert (await put(st, "a.txt", b"stored")).status_code == 200
        assert [p.name for p in store.iterdir() if p.name.startswith(".smp-files-check")] == []  # the probe is gone

        # the share goes away: the marker is no longer there (an empty folder in its place)
        (store / storage.STORE_MARKER).unlink()
        await check(store)
        assert "not mounted" in storage.STATE.problem
        assert unavailable(await st.get(f"{F}/content", params={"path": "a.txt"}))
        assert unavailable(await put(st, "b.txt", b"while away"))
        assert (await st.get(f"{F}/tree")).status_code == 200  # the list is in the database

        # back by itself once a check passes
        (store / storage.STORE_MARKER).write_text(STORE)
        await check(store)
        r = await st.get(f"{F}/content", params={"path": "a.txt"})
        assert r.status_code == 200 and r.content == b"stored"


async def test_another_installs_store_is_refused(app, admin, store):
    (store / storage.STORE_MARKER).write_text("store-9999-other\n")
    await check(store)
    assert not storage.STATE.ok and "another store" in storage.STATE.problem
    async with login_as(app, admin, "f.other", [{"role": "student"}]) as st:
        assert unavailable(await put(st, "a.txt", b"x"))
    assert not list(store.rglob(sha(b"x")))


async def test_a_check_that_hangs_counts_as_unavailable_and_never_piles_up(store, monkeypatch):
    import threading

    from smp.modules.files import StoreChecker

    monkeypatch.setattr(storage, "STORE_CHECK_TIMEOUT_S", 0.2)
    release, calls = threading.Event(), []

    def hung(base, expected):
        calls.append(1)
        release.wait(10)  # a hard NFS mount whose server is gone
        return None

    monkeypatch.setattr(storage, "check_store", hung)
    checker = StoreChecker(store, STORE)
    try:
        await checker.check()
        assert not storage.STATE.ok and "didn't answer" in storage.STATE.problem
        await checker.check()  # the first one still hangs: no second thread
        assert calls == [1] and not storage.STATE.ok
        release.set()
        assert checker._running is not None
        checker._running.result(5)
        await checker.check()  # it ended: the next check runs (and passes)
        assert calls == [1, 1] and storage.STATE.ok
    finally:
        release.set()
        checker.close()


async def test_a_store_whose_checks_stopped_counts_as_unavailable(store):
    await check(store)
    assert storage.store_reachable()
    storage.STATE.ok_at = time.time() - storage.STORE_STALE_S - 1
    assert not storage.store_reachable()


async def test_while_the_file_server_is_away_nothing_is_removed_nor_taken_as_a_restore(app, admin, store):
    await check(store)
    async with login_as(app, admin, "f.gc", [{"role": "student"}]) as st:
        assert (await put(st, "a.txt", b"old")).status_code == 200
        assert (await put(st, "a.txt", b"new", sha(b"old"))).status_code == 200
    age_files(store)
    (store / storage.STORE_MARKER).unlink()
    await check(store)
    with pytest.raises(storage.AppError) as e:
        storage.restore_id()  # never "": that would look like a restore to every folder
    assert e.value.code == "files.storage_unavailable"
    async with db.sessionmaker()() as s:
        assert await storage.collect_garbage(s) == 0
    assert list(store.rglob(sha(b"old")))  # unused, but the store wasn't known to be the real one
    (store / storage.STORE_MARKER).write_text(STORE)
    await check(store)
    async with db.sessionmaker()() as s:
        assert await storage.collect_garbage(s) == 1
    assert not list(store.rglob(sha(b"old")))


async def test_settings_show_where_the_files_are(app, admin, files_dir, monkeypatch):
    r = await admin.get(f"{F}/storage")
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "local" and r.json()["reachable"] and r.json()["free_bytes"] > 0
    async with login_as(app, admin, "f.notadmin", [{"role": "student"}]) as st:
        assert (await st.get(f"{F}/storage")).status_code == 403

    from smp.modules.files.storage import STORE_MARKER, StoreState

    monkeypatch.setattr(get_settings(), "files_store_id", STORE)
    monkeypatch.setattr(get_settings(), "files_store_kind", "smb")
    monkeypatch.setattr(get_settings(), "files_store_addr", "//nas/smp")
    monkeypatch.setattr(storage, "STATE", StoreState())
    await check(files_dir)  # no marker
    out = (await admin.get(f"{F}/storage")).json()
    assert (out["kind"], out["address"], out["reachable"]) == ("smb", "//nas/smp", False)
    assert STORE_MARKER in out["problem"] and out["checked_at"]
    (files_dir / STORE_MARKER).write_text(STORE)
    await check(files_dir)
    out = (await admin.get(f"{F}/storage")).json()
    assert out["reachable"] and out["problem"] == "" and out["free_bytes"] > 0


async def test_uploads_side_by_side_do_not_pass_the_school_quota(app, admin):
    """Each user's space has its own lock: the school's sum must be taken one at a time too."""
    from smp.modules.files import api as files_api

    async with login_as(app, admin, "f.q1", [{"role": "student"}]) as a, login_as(app, admin, "f.q2", [{"role": "student"}]) as b:
        ids = [uuid.UUID((await c.get("/api/v1/auth/me")).json()["id"]) for c in (a, b)]
    settings = files_api.FilesSettings(school_quota_gb=1)
    big = 700 * 1024**2
    settings.user_quota_mb = 1000

    async def upload(user_id) -> str:
        async with db.sessionmaker()() as s:
            org_id = (await s.execute(select(User.org_id).where(User.id == user_id))).scalar_one()
            space = await files_api._lock_space(s, org_id, user_id)
            try:
                await files_api._check_quota(s, org_id, space, big, settings)
            except files_api.AppError as e:
                return e.code
            space.used_bytes += big
            await asyncio.sleep(0.2)
            await s.commit()
            return "ok"

    assert sorted(await asyncio.gather(*map(upload, ids))) == ["files.quota_exceeded", "ok"]
