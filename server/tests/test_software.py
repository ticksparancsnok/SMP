# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Software deployment: uploads, packages, assignments, what agents get and report."""

import hashlib
import os
import time
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from sqlalchemy import update

from smp.core import db
from smp.core.config import get_settings
from smp.modules.agent.crypto import signed_message
from smp.modules.software import storage
from smp.modules.software.desired import PENDING, Target, effective_state, pick
from smp.modules.software.models import SoftwareDeviceState, SoftwareUpload
from tests.conftest import login_as
from tests.test_agent import FakeAgent, approve, b64url
from tests.test_software_msi import CODE as MSI_CODE
from tests.test_software_msi import msi_file

MSI = storage.MSI_MAGIC + os.urandom(4000)
EXE = b"MZ" + os.urandom(3000)


@pytest.fixture
def software_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "software_dir", str(tmp_path))
    return tmp_path


async def upload(admin, content: bytes = MSI, name: str = "7z2408-x64.msi") -> httpx.Response:
    return await admin.post("/api/v1/software/uploads", params={"filename": name}, content=content,
                            headers={"content-type": "application/octet-stream"})


async def make_package(admin, content: bytes = MSI, file_name: str = "7z.msi", **fields) -> dict:
    r = await upload(admin, content, file_name)
    assert r.status_code == 201, r.text
    r = await admin.post("/api/v1/software/packages", json={"upload_id": r.json()["id"], "name": "7-Zip", **fields})
    assert r.status_code == 201, r.text
    return r.json()


async def assign(admin, package: dict, target_type: str = "org", target_id: str | None = None,
                 action: str = "install") -> httpx.Response:
    return await admin.post("/api/v1/software/assignments", json={
        "package_id": package["id"], "target_type": target_type, "target_id": target_id, "action": action})


async def pc(app, admin, hostname: str, room: dict | None, n: int) -> tuple[FakeAgent, str]:
    agent = FakeAgent(app, hostname=hostname, mac=f"aa:bb:cc:00:10:{n:02x}")
    await agent.join()
    device_id = await approve(admin, agent, room_mode="fixed", room_id=room["id"] if room else None)
    return agent, device_id


async def software_config(agent: FakeAgent) -> dict | None:
    agent.config_version = None
    r = await agent.heartbeat()
    assert r.status_code == 200, r.text
    return r.json()["config"].get("software")


async def software_section(agent: FakeAgent) -> dict:
    """software_config() for a PC that must have a section."""
    cfg = await software_config(agent)
    assert cfg is not None
    return cfg


async def signed(agent: FakeAgent, method: str, path: str, raw: bytes = b"", headers: dict | None = None) -> httpx.Response:
    ts = str(int(time.time()))
    der = agent.key.sign(signed_message(method, path, ts, raw), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    h = {"x-smp-key": agent.fingerprint, "x-smp-time": ts,
         "x-smp-signature": b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big")),
         "content-type": "application/json", **(headers or {})}
    transport = httpx.ASGITransport(app=agent.app, client=(agent.ip, 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        return await c.request(method, path, content=raw, headers=h)


async def report(agent: FakeAgent, *reports: dict) -> httpx.Response:
    import json

    return await signed(agent, "POST", "/api/v1/software/agent/status", json.dumps({"reports": list(reports)}).encode())


# --------------------------------------------------------------------------- uploads and packages


async def test_an_msis_product_code_is_read_at_upload_and_sent_with_the_package(app, admin, software_dir):
    content = msi_file()
    r = await upload(admin, content, "7z2408-x64.msi")
    assert r.status_code == 201, r.text
    assert r.json()["product_code"] == MSI_CODE
    async with db.sessionmaker()() as s:
        row = await s.get(SoftwareUpload, uuid.UUID(r.json()["id"]))
        assert row is not None and row.product_code == MSI_CODE
    p = (await admin.post("/api/v1/software/packages", json={"upload_id": r.json()["id"], "name": "7-Zip"})).json()
    # Not made the rule's code: with one of its own the agent would stop looking for an older file's code too.
    assert p["detection"] == {"type": "msi", "product_code": None}
    a1, _ = await pc(app, admin, "PC01", None, 1)
    assert (await assign(admin, p, action="remove")).status_code == 201
    (entry,) = (await software_section(a1))["packages"]
    assert entry["file_product_code"] == MSI_CODE and entry["action"] == "remove"
    assert entry["detection"] == {"type": "msi", "product_code": None}
    # an upload from before the code was read (or one it couldn't be read from): none sent
    async with db.sessionmaker()() as s:
        await s.execute(update(SoftwareUpload).values(product_code=None))
        await s.commit()
    (entry,) = (await software_section(a1))["packages"]
    assert entry["file_product_code"] is None
    assert (await upload(admin, b"MZ" + content[2:], "setup.exe")).json()["product_code"] is None


async def test_upload_and_describe_a_package(app, admin, org, software_dir):
    r = await upload(admin)
    assert r.status_code == 201, r.text
    up = r.json()
    assert up["kind"] == "msi" and up["size"] == len(MSI) and up["sha256"] == hashlib.sha256(MSI).hexdigest()
    assert (software_dir / str(org.id) / "files" / up["sha256"]).read_bytes() == MSI
    assert list((software_dir / str(org.id) / "incoming").iterdir()) == []
    # The same content again: a new upload row, one file.
    again = (await upload(admin, name=r"C:\Users\admin\Downloads\copy.msi")).json()
    assert again["sha256"] == up["sha256"] and again["file_name"] == "copy.msi"
    assert len(list((software_dir / str(org.id) / "files").iterdir())) == 1

    r = await admin.post("/api/v1/software/packages", json={
        "upload_id": up["id"], "name": "7-Zip", "version": "24.08", "install_args": "INSTALLDIR=\"C:\\7z\"",
        "reboot": "if_required"})
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["detection"] == {"type": "msi", "product_code": None}  # the .msi default
    assert p["removable"] is True and p["kind"] == "msi" and p["reboot"] == "if_required"
    (listed,) = (await admin.get("/api/v1/software/packages")).json()
    assert listed["id"] == p["id"] and listed["counts"] == {} and listed["assignments"] == 0
    actions = {e["action"] for e in (await admin.get("/api/v1/audit", params={"action": "software."})).json()}
    assert {"software.upload.create", "software.package.create"} <= actions


async def test_only_installers_are_accepted(app, admin, org, software_dir, monkeypatch):
    for content, name in [(MSI, "setup.zip"), (EXE, "setup.msi"), (MSI, "setup.exe"), (b"", "empty.msi"),
                          (b"PK\x03\x04" + os.urandom(100), "fake.exe")]:
        r = await upload(admin, content, name)
        assert r.status_code == 422 and r.json()["code"] == "software.bad_file", (name, r.text)
    assert (await upload(admin, EXE, "setup.EXE")).json()["kind"] == "exe"
    monkeypatch.setattr(get_settings(), "software_max_upload_bytes", 1000)
    r = await upload(admin)
    assert r.status_code == 413 and r.json()["code"] == "software.too_large"
    assert list((software_dir / str(org.id) / "incoming").iterdir()) == []  # nothing half-written left
    monkeypatch.setattr(get_settings(), "software_dir", None)
    assert (await upload(admin)).json()["code"] == "software.no_storage"


async def test_exe_packages_need_detection_and_an_uninstall_command_to_be_removed(app, admin, software_dir):
    up = (await upload(admin, EXE, "vlc-3.0.21-win64.exe")).json()
    base = {"upload_id": up["id"], "name": "VLC", "install_args": "/L=1038 /S"}
    r = await admin.post("/api/v1/software/packages", json=base)
    assert r.status_code == 422 and r.json()["code"] == "software.detection_required"
    r = await admin.post("/api/v1/software/packages", json={**base, "detection": {"type": "msi"}})
    assert r.json()["code"] == "software.msi_detection_needs_msi"
    for bad in [
        {"type": "registry", "key": r"HKCU\Software\VLC"},  # the agent runs as SYSTEM
        {"type": "registry", "key": r"HKLM\SOFTWARE\VLC", "equals": "3.0"},  # equals without value
        {"type": "registry", "key": r"HKLM\SOFTWARE\VLC", "at_least": "3.0"},  # at_least without value
        {"type": "registry", "key": r"HKLM\SOFTWARE\VLC", "value": "DisplayVersion", "equals": "3.0", "at_least": "3.0"},
        {"type": "registry", "key": r"HKLM\SOFTWARE\VLC", "value": "DisplayVersion", "at_least": "latest"},  # no version
        {"type": "file", "path": r"vlc\vlc.exe"},  # not absolute
        {"type": "file", "path": "C:\\VLC\\vlc.exe\n"},
        {"type": "file", "path": r"C:\VLC\vlc.exe", "min_version": "latest"},  # no version
        {"type": "file", "path": r"C:\VLC\vlc.exe", "min_version": "3." + "0" * 300},  # too long
        {"type": "file", "path": r"C:\VLC\vlc.exe", "min_version": "3.0\r\n"},
    ]:
        assert (await admin.post("/api/v1/software/packages", json={**base, "detection": bad})).status_code == 422, bad
    r = await admin.post("/api/v1/software/packages", json={**base, "install_args": "/S\r\ndel C:\\x"})
    assert r.status_code == 422  # one line only

    det = {"type": "registry", "key": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VLC media player",
           "value": "DisplayVersion", "equals": "3.0.21"}
    p = (await admin.post("/api/v1/software/packages", json={**base, "detection": det})).json()
    assert p["removable"] is False and p["detection"] == {**det, "at_least": None}
    r = await assign(admin, p, action="remove")
    assert r.status_code == 409 and r.json()["code"] == "software.not_removable"

    uninstall = r'"%ProgramFiles%\VideoLAN\VLC\uninstall.exe" /S'
    r = await admin.patch(f"/api/v1/software/packages/{p['id']}", json={"uninstall_command": uninstall})
    assert r.status_code == 200 and r.json()["removable"] is True
    assert (await assign(admin, p, action="remove")).status_code == 201
    r = await admin.patch(f"/api/v1/software/packages/{p['id']}", json={"uninstall_command": ""})
    assert r.status_code == 409 and r.json()["code"] == "software.not_removable"
    r = await admin.patch(f"/api/v1/software/packages/{p['id']}", json={"name": None})
    assert r.status_code == 422

    # "at least this version": a program that updated itself to a newer version still counts as installed
    newer = {**det, "equals": None, "at_least": "3.0.21"}
    r = await admin.patch(f"/api/v1/software/packages/{p['id']}", json={"detection": newer})
    assert r.status_code == 200 and r.json()["detection"] == newer

    # a file rule: without a minimum version any copy of the file counts (stored as null, which
    # the agent leaves out of the package's fingerprint); with one, only a new enough file does
    file_rule = {"type": "file", "path": r"%ProgramFiles%\VideoLAN\VLC\vlc.exe"}
    r = await admin.patch(f"/api/v1/software/packages/{p['id']}", json={"detection": file_rule})
    assert r.status_code == 200 and r.json()["detection"] == {**file_rule, "min_version": None}
    r = await admin.patch(f"/api/v1/software/packages/{p['id']}", json={"detection": {**file_rule, "min_version": "3.0.21"}})
    assert r.status_code == 200 and r.json()["detection"] == {**file_rule, "min_version": "3.0.21"}
    # and that is what computers get (it is assigned to be removed, above)
    a1, _ = await pc(app, admin, "PC01", None, 1)
    (entry,) = (await software_section(a1))["packages"]
    assert entry["detection"] == {**file_rule, "min_version": "3.0.21"}


# --------------------------------------------------------------------------- what computers get


def test_the_most_specific_assignment_wins():
    pkg, other, room, dev = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    targets = [
        Target(pkg, "org", None, None, None, "install"),
        Target(pkg, "room", None, room, None, "remove"),
        Target(pkg, "device", None, None, dev, "install"),
        Target(other, "room", None, uuid.uuid4(), None, "install"),  # another room
    ]
    assert pick(targets, dev, room) == {pkg: "install"}  # the computer's own assignment
    assert pick(targets, uuid.uuid4(), room) == {pkg: "remove"}  # its room's
    assert pick(targets, uuid.uuid4(), None) == {pkg: "install"}  # the school's
    assert pick([], dev, room) == {}


def test_a_building_sits_between_the_school_and_a_room():
    pkg, building, room, dev = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    targets = [
        Target(pkg, "org", None, None, None, "install"),
        Target(pkg, "building", building, None, None, "remove"),
    ]
    assert pick(targets, dev, room, building) == {pkg: "remove"}  # the building beats the school
    assert pick(targets, dev, room, uuid.uuid4()) == {pkg: "install"}  # another building's computer
    assert pick(targets, dev, None) == {pkg: "install"}  # in no room, so in no building
    targets.append(Target(pkg, "room", None, room, None, "install"))
    assert pick(targets, dev, room, building) == {pkg: "install"}  # the room beats the building
    targets.append(Target(pkg, "device", None, None, dev, "remove"))
    assert pick(targets, dev, room, building) == {pkg: "remove"}  # the computer beats the room


async def test_agents_get_their_packages(app, admin, software_dir):
    lab = (await admin.post("/api/v1/rooms", json={"name": "Lab 1"})).json()
    office = (await admin.post("/api/v1/rooms", json={"name": "Office"})).json()
    a1, _ = await pc(app, admin, "LAB1-PC01", lab, 1)
    a2, d2 = await pc(app, admin, "LAB1-PC02", lab, 2)
    o1, _ = await pc(app, admin, "OFFICE-PC01", office, 3)
    assert await software_config(a1) is None  # nothing assigned: no section at all

    zip7 = await make_package(admin, reboot="always")
    vlc = await make_package(admin, EXE, "vlc.exe", name="VLC", detection={"type": "file", "path": r"%ProgramFiles%\VLC\vlc.exe"},
                             uninstall_command=r'"C:\Program Files\VLC\uninstall.exe" /S')
    assert (await assign(admin, zip7)).status_code == 201  # everywhere
    assert (await assign(admin, vlc, "room", lab["id"])).status_code == 201
    assert (await assign(admin, zip7, "room", office["id"], "remove")).status_code == 201
    assert (await assign(admin, vlc, "device", d2, "remove")).status_code == 201
    r = await assign(admin, vlc, "room", lab["id"])
    assert r.status_code == 409 and r.json()["code"] == "software.assignment_exists"

    cfg = await software_section(a1)
    assert [(p["name"], p["action"]) for p in cfg["packages"]] == [("7-Zip", "install"), ("VLC", "install")]
    entry = cfg["packages"][0]
    assert entry["url"] == f"/api/v1/software/agent/packages/{zip7['id']}" and entry["sha256"] == zip7["sha256"]
    assert entry["reboot"] == "always" and entry["kind"] == "msi" and entry["detection"]["type"] == "msi"
    assert entry["file_product_code"] is None  # not an installer database: the computer reads the file itself
    assert cfg["packages"][1]["file_product_code"] is None  # an .exe
    assert cfg["status_path"] == "/api/v1/software/agent/status" and cfg["spread_s"] == 120
    assert [(p["name"], p["action"]) for p in (await software_section(a2))["packages"]] == \
        [("7-Zip", "install"), ("VLC", "remove")]
    assert [(p["name"], p["action"]) for p in (await software_section(o1))["packages"]] == [("7-Zip", "remove")]

    # Deleting an assignment doesn't uninstall: the computer just isn't told anything.
    (office_remove,) = [a for a in (await admin.get(f"/api/v1/software/packages/{zip7['id']}/assignments")).json()
                        if a["target_type"] == "room"]
    assert office_remove["target_name"] == "Office"
    assert (await admin.delete(f"/api/v1/software/assignments/{office_remove['id']}")).status_code == 204
    assert [(p["name"], p["action"]) for p in (await software_section(o1))["packages"]] == [("7-Zip", "install")]
    r = await admin.patch(f"/api/v1/software/assignments/{office_remove['id']}", json={"action": "remove"})
    assert r.status_code == 404


async def test_assignment_changes_wake_waiting_agents(app, admin, software_dir, monkeypatch):
    import asyncio

    monkeypatch.setattr(get_settings(), "agent_longpoll_seconds", 5)
    agent, _ = await pc(app, admin, "LAB1-PC01", None, 1)
    await agent.heartbeat()
    package = await make_package(admin)
    waiting = asyncio.create_task(agent.heartbeat(wait=True))
    await asyncio.sleep(0.2)
    started = time.monotonic()
    assert (await assign(admin, package)).status_code == 201
    r = await waiting
    assert time.monotonic() - started < 3
    assert r.json()["config"]["software"]["packages"][0]["id"] == package["id"]


# --------------------------------------------------------------------------- downloads


async def test_only_assigned_computers_download_the_file(app, admin, software_dir):
    lab = (await admin.post("/api/v1/rooms", json={"name": "Lab 1"})).json()
    a1, _ = await pc(app, admin, "LAB1-PC01", lab, 1)
    other, _ = await pc(app, admin, "OFFICE-PC01", None, 2)
    package = await make_package(admin)
    path = f"/api/v1/software/agent/packages/{package['id']}"
    assert (await signed(a1, "GET", path)).status_code == 404  # not assigned yet
    await assign(admin, package, "room", lab["id"])

    r = await signed(a1, "GET", path)
    assert r.status_code == 200 and r.content == MSI and r.headers["x-checksum-sha256"] == package["sha256"]
    assert r.headers["accept-ranges"] == "bytes"
    # An interrupted download continues where it stopped.
    r = await signed(a1, "GET", path, headers={"range": "bytes=1000-"})
    assert r.status_code == 206 and r.content == MSI[1000:]
    assert r.headers["content-range"] == f"bytes 1000-{len(MSI) - 1}/{len(MSI)}"
    assert (await signed(a1, "GET", path, headers={"range": f"bytes={len(MSI)}-"})).status_code == 416

    r = await signed(other, "GET", path)
    assert r.status_code == 404 and r.json()["code"] == "software.not_assigned"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as anon:
        assert (await anon.get(path)).status_code == 401  # not public: installers can hold license keys
    assert (await admin.get(path)).status_code == 401  # nor for a browser session


async def test_downloads_wait_their_turn(app, admin, org, software_dir):
    r = await admin.put("/api/v1/modules/software/settings", json={"max_parallel_downloads": 1})
    assert r.status_code == 200, r.text
    agent, _ = await pc(app, admin, "LAB1-PC01", None, 1)
    package = await make_package(admin)
    await assign(admin, package)
    slots = app.state.registry.get("software").slots
    elsewhere = slots.try_acquire(1, uuid.uuid4())  # another school's download takes none of this school's slots
    r = await signed(agent, "GET", f"/api/v1/software/agent/packages/{package['id']}")
    assert r.status_code == 200, r.text
    assert elsewhere is not None
    elsewhere.release()
    busy = slots.try_acquire(1, org.id)  # another computer of this school is downloading
    try:
        r = await signed(agent, "GET", f"/api/v1/software/agent/packages/{package['id']}")
        assert r.status_code == 503 and r.json()["code"] == "software.busy"
        assert 20 <= int(r.headers["retry-after"]) <= 60
    finally:
        busy.release()
    r = await signed(agent, "GET", f"/api/v1/software/agent/packages/{package['id']}")
    assert r.status_code == 200 and slots.active == 0  # the slot is free again afterwards


def test_download_slots_and_ranges():
    now = [0.0]
    slots = storage.DownloadSlots(stale_after=100, clock=lambda: now[0])
    a = slots.try_acquire(2)
    b = slots.try_acquire(2)
    assert a and b and slots.try_acquire(2) is None
    a.release()
    a.release()  # twice is fine
    assert slots.active == 1 and slots.try_acquire(2) is not None
    now[0] = 101  # leases that were never released expire
    assert slots.try_acquire(1) is not None

    assert storage.parse_range(None, 100) is None
    assert storage.parse_range("bytes=10-", 100) == (10, 99)
    assert storage.parse_range("bytes=10-19", 100) == (10, 19)
    assert storage.parse_range("bytes=90-500", 100) == (90, 99)
    assert storage.parse_range("bytes=-30", 100) == (70, 99)
    assert storage.parse_range("bytes=0-1,5-6", 100) is None  # several ranges: whole file
    for bad in ("bytes=100-", "bytes=20-10", "bytes=-0"):
        with pytest.raises(storage.RangeNotSatisfiable):
            storage.parse_range(bad, 100)


# --------------------------------------------------------------------------- reports and status


async def test_reports_show_up_per_package_and_computer(app, admin, software_dir):
    lab = (await admin.post("/api/v1/rooms", json={"name": "Lab 1"})).json()
    a1, d1 = await pc(app, admin, "LAB1-PC01", lab, 1)
    a2, d2 = await pc(app, admin, "LAB1-PC02", lab, 2)
    package = await make_package(admin)
    await assign(admin, package, "room", lab["id"])
    counts = lambda: admin.get(f"/api/v1/software/packages/{package['id']}")  # noqa: E731
    assert (await counts()).json()["counts"] == {"pending": 2}

    assert (await report(a1, {"package_id": package["id"], "state": "installed", "sha256": package["sha256"],
                              "exit_code": 0})).status_code == 204
    assert (await report(a2, {"package_id": package["id"], "state": "installing", "sha256": package["sha256"]},
                         {"package_id": package["id"], "state": "failed", "sha256": package["sha256"],
                          "exit_code": 1603, "message": "Fatal error\nduring installation"})).status_code == 204
    assert (await counts()).json()["counts"] == {"installed": 1, "failed": 1}
    rows = {r["hostname"]: r for r in (await admin.get(f"/api/v1/software/packages/{package['id']}/devices")).json()}
    assert rows["LAB1-PC02"]["state"] == "failed" and rows["LAB1-PC02"]["exit_code"] == 1603
    assert rows["LAB1-PC02"]["message"] == "Fatal error during installation" and rows["LAB1-PC01"]["room_name"] == "Lab 1"
    (state,) = (await admin.get(f"/api/v1/software/devices/{d1}")).json()
    assert state["name"] == "7-Zip" and state["action"] == "install" and state["state"] == "installed"
    widgets = {w["id"]: w for w in (await admin.get("/api/v1/dashboard")).json()}
    assert widgets["software.installations"]["value"] == 1

    # A new version of the file: everyone is pending again until they report on it.
    new = (await upload(admin, storage.MSI_MAGIC + os.urandom(5000), "7z2409-x64.msi")).json()
    r = await admin.patch(f"/api/v1/software/packages/{package['id']}", json={"upload_id": new["id"], "version": "24.09"})
    assert r.status_code == 200 and r.json()["sha256"] == new["sha256"] and r.json()["counts"] == {"pending": 2}
    (entry,) = (await software_section(a1))["packages"]
    assert entry["sha256"] == new["sha256"] and entry["version"] == "24.09"

    # Nonsense is refused; reports about other schools' or unknown packages are ignored.
    assert (await report(a1, {"package_id": package["id"], "state": "hacked"})).status_code == 422
    assert (await report(a1, {"package_id": str(uuid.uuid4()), "state": "installed"})).status_code == 204
    async with db.sessionmaker()() as s:
        assert len((await s.execute(SoftwareDeviceState.__table__.select())).all()) == 2
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as anon:
        r = await anon.post("/api/v1/software/agent/status", json={"reports": []})
        assert r.status_code == 401


def test_effective_state():
    row = SoftwareDeviceState(state="installed", sha256="a" * 64)
    assert effective_state("install", row, "a" * 64) == "installed"
    assert effective_state("install", row, "b" * 64) == PENDING  # about an older file
    assert effective_state("install", None, "a" * 64) == PENDING
    assert effective_state("remove", row, "a" * 64) == PENDING  # not removed yet
    assert effective_state("remove", SoftwareDeviceState(state="removed", sha256=None), "a" * 64) == "removed"
    assert effective_state(None, row, "b" * 64) == "installed"  # unassigned: what it last said
    assert effective_state(None, None, "a" * 64) is None


async def test_teachers_see_their_rooms_and_change_nothing(app, admin, software_dir):
    lab = (await admin.post("/api/v1/rooms", json={"name": "Lab 1"})).json()
    other = (await admin.post("/api/v1/rooms", json={"name": "Lab 2"})).json()
    a1, d1 = await pc(app, admin, "LAB1-PC01", lab, 1)
    _, d2 = await pc(app, admin, "LAB2-PC01", other, 2)
    package = await make_package(admin)
    await assign(admin, package)
    await assign(admin, package, "room", other["id"], "remove")
    await report(a1, {"package_id": package["id"], "state": "failed", "sha256": package["sha256"], "exit_code": 1603})

    async with login_as(app, admin, "tanar", [{"role": "teacher", "room_id": lab["id"]}]) as teacher:
        (listed,) = (await teacher.get("/api/v1/software/packages")).json()
        assert listed["counts"] == {"failed": 1}  # Lab 2's computer isn't counted
        hosts = [r["hostname"] for r in (await teacher.get(f"/api/v1/software/packages/{package['id']}/devices")).json()]
        assert hosts == ["LAB1-PC01"]
        assert [a["target_type"] for a in (await teacher.get(
            f"/api/v1/software/packages/{package['id']}/assignments")).json()] == ["org"]
        assert (await teacher.get(f"/api/v1/software/devices/{d1}")).status_code == 200
        assert (await teacher.get(f"/api/v1/software/devices/{d2}")).status_code == 403
        widgets = {w["id"]: w for w in (await teacher.get("/api/v1/dashboard")).json()}
        assert widgets["software.installations"]["value"] == 1
        # Installing software runs code as SYSTEM: admins only.
        assert (await assign(teacher, package, "room", lab["id"])).status_code == 403
        assert (await upload(teacher)).status_code == 403
        assert (await teacher.patch(f"/api/v1/software/packages/{package['id']}", json={"name": "x"})).status_code == 403
    async with login_as(app, admin, "diak", [{"role": "student"}]) as student:
        assert (await student.get("/api/v1/software/packages")).status_code == 403


async def test_deleting_packages_and_cleaning_up_files(app, admin, org, software_dir):
    package = await make_package(admin)
    r = await assign(admin, package)
    r = await admin.delete(f"/api/v1/software/packages/{package['id']}")
    assert r.status_code == 409 and r.json()["code"] == "software.package_in_use"
    (a,) = (await admin.get(f"/api/v1/software/packages/{package['id']}/assignments")).json()
    await admin.delete(f"/api/v1/software/assignments/{a['id']}")
    assert (await admin.delete(f"/api/v1/software/packages/{package['id']}")).status_code == 204

    file = software_dir / str(org.id) / "files" / package["sha256"]
    async with db.sessionmaker()() as s:
        assert await storage.collect_garbage(s) == 0  # a day's grace: the form may still be open
        assert file.exists()
        long_ago = datetime.now(UTC) - timedelta(days=2)
        await s.execute(update(SoftwareUpload).values(created_at=long_ago))
        await s.commit()
        os.utime(file, (time.time() - 7200, time.time() - 7200))
        assert await storage.collect_garbage(s) == 1
    assert not file.exists()


# --------------------------------------------------------------------------- schools sharing one stack


class _Body:
    """The part of a Request that storage.receive() uses."""

    def __init__(self, content: bytes) -> None:
        self.headers = {"content-length": str(len(content))}
        self._content = content

    async def stream(self):
        yield self._content


async def _other_school(content: bytes):
    """A second school with an uploaded installer and a package using it: (org, package).
    With two schools, a request's Host picks one: the test client's "test" stays the first's."""
    from smp.core.models import Organization
    from smp.modules.software.models import SoftwarePackage

    async with db.sessionmaker()() as s:
        await s.execute(update(Organization).values(hostname="test"))
        b = Organization(slug="school-b", name="School B", hostname="b.test")
        s.add(b)
        await s.flush()
        got = await storage.receive(_Body(content), "b.msi", b.id)
        up = SoftwareUpload(org_id=b.id, sha256=got.sha256, size=got.size, kind=got.kind, file_name=got.file_name)
        s.add(up)
        await s.flush()
        pkg = SoftwarePackage(org_id=b.id, name="B's 7-Zip", upload_id=up.id)
        s.add(pkg)
        await s.commit()
        return b, pkg.id


async def test_the_same_file_in_two_schools_lands_in_two_folders(app, admin, org, software_dir):
    package = await make_package(admin)
    b, _ = await _other_school(MSI)
    a_file = software_dir / str(org.id) / "files" / package["sha256"]
    b_file = software_dir / str(b.id) / "files" / package["sha256"]
    assert a_file.read_bytes() == MSI and b_file.read_bytes() == MSI and a_file != b_file
    assert sorted(p.name for p in software_dir.iterdir()) == sorted([str(org.id), str(b.id)])


async def test_deleting_in_one_school_leaves_the_others_file(app, admin, org, software_dir):
    package = await make_package(admin)
    assert (await admin.delete(f"/api/v1/software/packages/{package['id']}")).status_code == 204
    b, _ = await _other_school(MSI)
    a_file = software_dir / str(org.id) / "files" / package["sha256"]
    b_file = software_dir / str(b.id) / "files" / package["sha256"]
    long_ago = datetime.now(UTC) - timedelta(days=2)
    async with db.sessionmaker()() as s:
        await s.execute(update(SoftwareUpload).where(SoftwareUpload.org_id == org.id).values(created_at=long_ago))
        await s.commit()
        for f in (a_file, b_file):
            os.utime(f, (time.time() - 7200, time.time() - 7200))
        assert await storage.collect_garbage(s) == 1
    assert not a_file.exists() and b_file.read_bytes() == MSI
    (software_dir / "files").mkdir()  # an old-layout folder is not a school's: left alone
    (software_dir / "files" / "x").write_bytes(b"x")
    os.utime(software_dir / "files" / "x", (time.time() - 7200, time.time() - 7200))
    async with db.sessionmaker()() as s:
        await storage.collect_garbage(s)
    assert (software_dir / "files" / "x").exists()


async def test_an_agent_cannot_fetch_another_schools_file(app, admin, org, software_dir):
    a1, _ = await pc(app, admin, "OFFICE-PC01", None, 1)
    b, b_package = await _other_school(storage.MSI_MAGIC + os.urandom(500))
    # Not assigned (and not even its school's): the same answer as for a package that doesn't exist.
    r = await signed(a1, "GET", f"/api/v1/software/agent/packages/{b_package}")
    assert r.status_code == 404 and r.json()["code"] == "software.not_assigned"
    # Its own school's package whose file is only in the other school's folder: missing, never served from there.
    package = await make_package(admin, MSI)
    await assign(admin, package)
    (software_dir / str(org.id) / "files" / package["sha256"]).rename(software_dir / "moved")
    (software_dir / str(b.id) / "files" / package["sha256"]).write_bytes(MSI)
    r = await signed(a1, "GET", f"/api/v1/software/agent/packages/{package['id']}")
    assert r.status_code == 404 and r.json()["code"] == "software.file_missing"


async def test_a_missing_school_folder_is_not_a_crash(app, admin, org, software_dir):
    package = await make_package(admin)
    assert await assign(admin, package)
    import shutil

    shutil.rmtree(software_dir / str(org.id))
    a1, _ = await pc(app, admin, "OFFICE-PC02", None, 2)
    assert (await signed(a1, "GET", f"/api/v1/software/agent/packages/{package['id']}")).json()["code"] == "software.file_missing"
    async with db.sessionmaker()() as s:
        assert await storage.collect_garbage(s) == 0


# --------------------------------------------------------------------------- package fields, status, storage


async def test_c1_control_characters_and_unquoted_uninstall_paths_are_refused(admin, software_dir):
    up = (await upload(admin, EXE, "tool.exe")).json()
    base = {"upload_id": up["id"], "name": "Tool", "detection": {"type": "file", "path": "C:\\Tools\\tool.exe"}}
    r = await admin.post("/api/v1/software/packages", json={**base, "install_args": "/S\u0085/D=C:\\x"})
    assert r.status_code == 422  # NEL (U+0085): the agent would skip the package
    for command in ("D:\\Apps\\My Tool\\uninst.exe /S", "%ProgramFiles%\\My App\\un.exe /S", "C:\\Program Files\\X\\un.exe"):
        r = await admin.post("/api/v1/software/packages", json={**base, "uninstall_command": command})
        assert r.status_code == 422 and r.json()["code"] == "software.uninstall_needs_quotes", command
    for command in ('"D:\\Apps\\My Tool\\uninst.exe" /S', "C:\\Tools\\un.exe /S", "msiexec /x {11111111-2222-3333-4444-555555555555} /qn"):
        r = await admin.post("/api/v1/software/packages", json={**base, "uninstall_command": command})
        assert r.status_code == 201, (command, r.text)
    p = r.json()
    r = await admin.patch(f"/api/v1/software/packages/{p['id']}", json={"uninstall_command": "C:\\My Apps\\un.exe"})
    assert r.status_code == 422


async def test_teachers_dont_see_command_lines_and_a_missing_file_is_marked(app, admin, org, software_dir):
    room = (await admin.post("/api/v1/rooms", json={"name": "Lab S"})).json()
    package = await make_package(admin, install_args="PIDKEY=ABCDE-12345", notes="key from the office")
    assert package["install_args"] == "PIDKEY=ABCDE-12345" and package["file_missing"] is False
    async with login_as(app, admin, "teacher.sw", [{"role": "teacher", "room_id": room["id"]}]) as t:
        (seen,) = (await t.get("/api/v1/software/packages")).json()
        assert seen["install_args"] is None and seen["uninstall_command"] is None and seen["notes"] is None
        assert (await t.get(f"/api/v1/software/packages/{package['id']}")).json()["install_args"] is None
    (software_dir / str(org.id) / "files" / package["sha256"]).unlink()  # e.g. restored onto a new server
    (listed,) = (await admin.get("/api/v1/software/packages")).json()
    assert listed["file_missing"] is True and listed["install_args"] == "PIDKEY=ABCDE-12345"


async def test_the_dashboard_counts_only_what_still_counts(app, admin, software_dir):
    agent, _ = await pc(app, admin, "LAB1-PC09", None, 9)
    await agent.heartbeat()
    package = await make_package(admin)
    a = (await assign(admin, package)).json()
    assert (await report(agent, {"package_id": package["id"], "state": "failed", "sha256": package["sha256"],
                                 "message": "1603"})).status_code == 204

    async def card() -> dict:
        widgets = (await admin.get("/api/v1/dashboard")).json()
        return next(w for w in widgets if w["id"] == "software.installations")

    assert (await card())["value"] == 1
    # a new file for the package: the old failure is history
    new = (await upload(admin, storage.MSI_MAGIC + os.urandom(100), "8z.msi")).json()
    assert (await admin.patch(f"/api/v1/software/packages/{package['id']}", json={"upload_id": new["id"]})).status_code == 200
    assert (await card())["value"] == 0
    # back to the failed file, then unassigned: history too
    assert (await admin.patch(f"/api/v1/software/packages/{package['id']}", json={"upload_id": package["upload_id"]})).status_code == 200
    assert (await card())["value"] == 1
    assert (await admin.delete(f"/api/v1/software/assignments/{a['id']}")).status_code == 204
    assert (await card())["value"] == 0


class _Chunked:
    """A body without a declared length, in pieces."""

    headers: dict[str, str] = {}

    def __init__(self, pieces: int, size: int) -> None:
        self.pieces, self.size = pieces, size

    async def stream(self):
        yield storage.MSI_MAGIC + b"\0" * (self.size - len(storage.MSI_MAGIC))
        for _ in range(self.pieces - 1):
            yield b"\0" * self.size


async def test_free_space_is_checked_while_an_upload_arrives(org, software_dir, monkeypatch):
    import shutil
    from collections import namedtuple

    usage = namedtuple("usage", "total used free")
    free = [storage.FREE_MARGIN + 3 * storage.WRITE_CHUNK]

    def disk_usage(_path):
        return usage(0, 0, free[0])

    monkeypatch.setattr(shutil, "disk_usage", disk_usage)
    # no Content-Length: the first check passes; the disk fills while it arrives
    got = await storage.receive(_Chunked(2, storage.WRITE_CHUNK), "a.msi", org.id)
    assert got.size == 2 * storage.WRITE_CHUNK
    free[0] = storage.FREE_MARGIN + storage.WRITE_CHUNK // 2
    with pytest.raises(storage.AppError) as e:
        await storage.receive(_Chunked(8, storage.WRITE_CHUNK), "b.msi", org.id)
    assert e.value.code == "software.disk_full"
    assert list((software_dir / str(org.id) / "incoming").iterdir()) == []  # nothing left behind


async def test_a_school_quota_counts_what_it_stored(org, software_dir, monkeypatch):
    monkeypatch.setattr(get_settings(), "software_unit_quota_bytes", 3 * storage.WRITE_CHUNK)
    with pytest.raises(storage.AppError) as e:
        await storage.receive(_Body(storage.MSI_MAGIC + b"\0" * storage.WRITE_CHUNK), "a.msi", org.id,
                              stored=2 * storage.WRITE_CHUNK + 1)
    assert e.value.code == "software.quota_exceeded"
    with pytest.raises(storage.AppError):  # a body without a length is stopped once it is over
        await storage.receive(_Chunked(4, storage.WRITE_CHUNK), "b.msi", org.id)
    assert (await storage.receive(_Chunked(2, storage.WRITE_CHUNK), "c.msi", org.id)).size == 2 * storage.WRITE_CHUNK


async def test_deleting_a_package_and_assigning_it_dont_both_succeed(app, admin, software_dir):
    import asyncio

    package = await make_package(admin)
    deleted, assigned = await asyncio.gather(admin.delete(f"/api/v1/software/packages/{package['id']}"),
                                             assign(admin, package))
    if deleted.status_code == 204:
        assert assigned.status_code == 404
    else:
        assert deleted.status_code == 409 and assigned.status_code == 201
    left = (await admin.get(f"/api/v1/software/packages/{package['id']}")).json()
    assert deleted.status_code == 204 or left["assignments"] == 1
