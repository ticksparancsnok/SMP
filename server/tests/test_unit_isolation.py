# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Unit isolation: one server, two schools with the same names, and nothing crosses over.

Unit A and unit B share user names ("admin", "teacher1"), a building ("Main"), rooms ("Lab 1"),
device host names ("PC-01") and so on; only their ids (and the free-text notes) differ. The tests
walk the server's own route table, so a route added tomorrow is covered the day it is added:

  * every route a signed-in person can call is called as A's admin, on A's host, with B's ids in
    the path, the query and the body (and once more with A's own id in the path and B's ids
    elsewhere): 403 or 404 when the path names a B object, never a 5xx, never a B id or B's
    notes in the answer, B's rows untouched, and no row of A ending up pointing at a B id;
  * every route that needs no session is listed with the reason it is skipped, or tested on its
    own: a device of A presenting to B's host (agents), the short-link redirect (public), the
    remote-control WebSocket;
  * a session cookie or API token of A means nothing on B's host, A's credentials do not log in on
    B's host, and failed logins on A do not lock the same user name on B.

A route this file cannot classify fails `test_every_route_is_classified` / the id lookup with a
message that says what to add."""

import asyncio
import base64
import io
import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from sqlalchemy import select, text, update

from smp.core import db
from smp.core.config import get_settings
from smp.core.context import get_principal
from smp.core.db import Base
from smp.core.events import InProcessEventBus
from smp.core.models import (
    ApiToken,
    AuditLog,
    Building,
    Device,
    DeviceStatus,
    Group,
    GroupBuilding,
    GroupMember,
    GroupTeacher,
    ModuleSetting,
    Organization,
    Policy,
    PolicyAssignment,
    Role,
    RoleAssignment,
    Room,
    Schedule,
    User,
)
from smp.core.module import ModuleRegistry
from smp.core.security import hash_password, new_token
from smp.main import create_app
from smp.modules import all_modules
from smp.modules.agent.crypto import signed_message
from smp.modules.agent.models import AgentJoinRequest
from smp.modules.classroom.models import ClassroomLayout, ClassroomLock, ClassroomLockLogo
from smp.modules.dns.models import DnsAllowlistEntry, DnsBlocklistEntry, DnsRoomAllowed
from smp.modules.domainjoin.models import DomainJoin
from smp.modules.shortlinks.models import ShortLink
from smp.modules.software.models import SoftwareAssignment, SoftwareDeviceState, SoftwarePackage, SoftwareUpload
from tests.conftest import ADMIN_PW
from tests.test_agent import FakeAgent, b64url
from tests.test_multiunit import A_HOST, B_HOST, B_PW, at, login

A_ONLY_PW = "only-a-password-1"
NOTE_A, NOTE_B = "note-of-unit-A-xyzzy", "note-of-unit-B-plugh"  # free text only that unit may ever show
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==")
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


@pytest.fixture(autouse=True)
def _fast_failures(monkeypatch):
    monkeypatch.setattr("smp.core.api.auth.LOGIN_PENALTY_SECONDS", 0.0)


# --------------------------------------------------------------------------- the route table


@dataclass(frozen=True)
class Route:
    method: str  # "WEBSOCKET" for a WebSocket
    path: str
    needs_session: bool  # depends on get_principal (cookie or bearer token)
    query: tuple[tuple[str, bool], ...]  # (name, required)
    has_body: bool

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}"


def _depends_on(dependant, target: Callable) -> bool:
    return any(d.call is target or _depends_on(d, target) for d in dependant.dependencies)


def _flat(routes) -> list[Any]:
    """app.routes with the included routers expanded: FastAPI >= 0.16x keeps a router that was
    `include_router`ed as one `_IncludedRouter` entry (with its prefix applied lazily); older
    versions had the flat list. Both end at objects with .path/.methods or a .starlette_route."""
    out: list[Any] = []
    for r in routes:
        if hasattr(r, "effective_candidates"):
            out.extend(_flat(r.effective_candidates()))
        else:
            out.append(r)
    return out


def route_table(app) -> list[Route]:
    spec = app.openapi()
    table: list[Route] = []
    for r in _flat(app.routes):
        sr = getattr(r, "starlette_route", None)
        if not getattr(r, "methods", None):
            path = getattr(sr, "path", None) or getattr(r, "path", None)
            if path and type(sr or r).__name__ in {"APIWebSocketRoute", "WebSocketRoute"}:
                table.append(Route("WEBSOCKET", path, True, (), False))
            continue  # mounts (static files) have no methods
        dep = getattr(r, "dependant", None)
        for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
            op = spec["paths"].get(r.path, {}).get(m.lower(), {})
            q = tuple((p["name"], bool(p.get("required"))) for p in op.get("parameters", []) if p["in"] == "query")
            table.append(Route(m, r.path, bool(dep) and _depends_on(dep, get_principal), q, "requestBody" in op))
    return table


def _collection_app():
    """A second app just to read its routes while pytest collects (nothing is started)."""
    return create_app(registry=ModuleRegistry(all_modules()), bus=InProcessEventBus())


_APP = _collection_app()
ROUTES = route_table(_APP)
_SPEC = _APP.openapi()

# Routes that need no session. Each is either skipped (with the reason) or tested on its own.
LOGIN = "login: covered by the login and throttle tests below"
SKIPPED: dict[tuple[str, str], str] = {
    ("POST", "/api/v1/auth/login"): LOGIN,
    ("POST", "/api/v1/auth/logout"): "only drops the session of the cookie it carries (a token hash, no ids), and that cookie is the caller's own",
    ("GET", "/healthz"): "public, answers {status, version}; no school data",
    ("GET", "/readyz"): "public, answers {status, version} after a SELECT 1; no school data",
    ("GET", "/downloads/{file_name}"): "public: the agent installer builds, the same file for every school",
    ("GET", "/s/{code}"): "public: tested in test_short_links_are_per_unit",
}
WEBSOCKETS = {"/api/v1/classroom/devices/{device_id}/remote"}  # tested in test_remote_control_websocket_is_per_unit
# Signed by the device's key: tested in test_a_device_of_one_unit_is_refused_on_the_others_host.
AGENT_ROUTES = {
    ("POST", "/api/v1/agent/join"), ("POST", "/api/v1/agent/join/status"), ("POST", "/api/v1/agent/heartbeat"),
    ("POST", "/api/v1/agent/uninstalled"),
    ("PUT", "/api/v1/classroom/frames"), ("GET", "/api/v1/classroom/agent/lock-logo"),
    ("PUT", "/api/v1/classroom/agent/remote/frame"), ("GET", "/api/v1/classroom/agent/remote/input"),
    ("POST", "/api/v1/classroom/agent/screen-state"),
    ("GET", "/api/v1/software/agent/packages/{package_id}"), ("POST", "/api/v1/software/agent/status"),
    ("POST", "/api/v1/tunnel/agent/register"), ("POST", "/api/v1/agentdns/agent/query"),
    ("POST", "/api/v1/agentdns/agent/state"),
    ("POST", "/api/v1/domainjoin/agent/blob"), ("POST", "/api/v1/domainjoin/agent/report"),
    ("GET", "/api/v1/files/agent/changes"), ("GET", "/api/v1/files/agent/content"), ("PUT", "/api/v1/files/agent/content"),
    ("DELETE", "/api/v1/files/agent/content"), ("PUT", "/api/v1/files/agent/folder"), ("DELETE", "/api/v1/files/agent/folder"),
}

SESSION_ROUTES = [r for r in ROUTES if r.needs_session and r.method != "WEBSOCKET"]
AGENT_ROUTE_LIST = [r for r in ROUTES if (r.method, r.path) in AGENT_ROUTES]

# What a path parameter, query parameter or body field names. Kinds are the keys of `Seed.ids`.
PATH_KIND = {
    "user_id": "user", "group_id": "group", "building_id": "building", "room_id": "room", "device_id": "device",
    "policy_id": "policy", "schedule_id": "schedule", "token_id": "token", "link_id": "link", "package_id": "package",
    "request_id": "join_request", "job_id": "dns_job", "item_id": "room_allowed",
}
GLOBAL_PATH_PARAMS = {"name": "classroom"}  # a module's name: the same in every unit, only its settings differ
FIELD_KIND = {
    "user_id": "user", "owner_id": "user", "actor_id": "user", "group_id": "group", "group_ids": "group",
    "building_id": "building", "building_ids": "building", "room_id": "room", "device_id": "device",
    "detail_device_id": "device", "device_ids": "device", "policy_id": "policy", "schedule_id": "schedule",
    "package_id": "package", "upload_id": "upload", "target_id": "room",
}
REQUIRED_QUERY = {"domain": "evil.example", "session": "session-1", "filename": "setup.exe",
                  "added_by": "imported by: admin", "added_at": "2026-01-01T00:00:00+00:00", "path": "notes/essay.txt",
                  "base": "new"}
RAW_BODIES: dict[tuple[str, str], tuple[bytes, str]] = {
    ("POST", "/api/v1/dns/blocklist/imports"): (b"0.0.0.0 imported-by-a.example\n", "text/plain"),
    ("POST", "/api/v1/software/uploads"): (b"MZ" + bytes(200), "application/octet-stream"),
    ("POST", "/api/v1/classroom/lock-logo"): (PNG, "image/png"),
    ("PUT", "/api/v1/files/content"): (b"a file of A's admin", "application/octet-stream"),
}
STRINGS = {"kind": "dns", "username": "new-user", "code": "newcode1", "role": "teacher", "target_type": "room",
           "action": "install", "mode": "auto", "locale": "en", "reboot": "never", "room_mode": "fixed"}


def path_param_kinds(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in path.split("/"):
        if not (part.startswith("{") and part.endswith("}")):
            continue
        p = part[1:-1]
        if p in GLOBAL_PATH_PARAMS:
            continue
        if p == "assignment_id":
            out[p] = "sw_assignment" if "/software/" in path else "assignment"
        elif p == "entry_id":
            out[p] = "block_entry" if "/blocklist" in path else "allow_entry"
        elif p in PATH_KIND:
            out[p] = PATH_KIND[p]
        else:
            pytest.fail(f"route {path}: path parameter {{{p}}} has no B object to try; add it to PATH_KIND in {__file__}")
    return out


def _operation(r: Route) -> dict:
    return _SPEC["paths"].get(r.path, {}).get(r.method.lower(), {})


def _json_body_schema(r: Route) -> dict | None:
    content = (_operation(r).get("requestBody") or {}).get("content", {})
    return content["application/json"]["schema"] if "application/json" in content else None


def _resolve(schema: dict) -> dict:
    while "$ref" in schema:
        schema = _SPEC["components"]["schemas"][schema["$ref"].split("/")[-1]]
    return schema


def body_carries_ids(r: Route) -> bool:
    """Does the JSON body (or a query parameter) take ids of other objects?"""
    if any(name in FIELD_KIND for name, _ in r.query):
        return True
    schema = _json_body_schema(r)
    if schema is None:
        return False
    s = _resolve(schema)
    return s.get("type") == "array" or any(k in FIELD_KIND for k in s.get("properties", {}))


@dataclass(frozen=True)
class Case:
    route: Route
    variant: str  # "b" (B's ids everywhere) or "own-path" (A's id in the path, B's ids in the body/query)

    def __str__(self) -> str:
        return f"{self.route.label}" + ("" if self.variant == "b" else f" [{self.variant}]")


def _cases() -> list[Case]:
    out = [Case(r, "b") for r in SESSION_ROUTES]
    out += [Case(r, "own-path") for r in SESSION_ROUTES if path_param_kinds(r.path) and body_carries_ids(r)]
    return out


CASES = _cases()


def test_every_route_is_classified(app):
    """A new route that needs no session must be skipped, tested or listed as an agent route on purpose."""
    assert route_table(app) == ROUTES  # the table the tests are built from is the running app's
    assert len(ROUTES) > 100
    for r in ROUTES:
        if r.needs_session:
            continue
        key = (r.method, r.path)
        assert key in SKIPPED or key in AGENT_ROUTES, (
            f"{r.label} needs no session: add it to SKIPPED (with the reason) or AGENT_ROUTES in {__file__}"
        )
    for key in [*SKIPPED, *AGENT_ROUTES]:
        assert any((r.method, r.path) == key for r in ROUTES), f"{key} is listed but no longer a route"
    for p in WEBSOCKETS:
        assert any(r.method == "WEBSOCKET" and r.path == p for r in ROUTES)
    assert {r.path for r in ROUTES if r.method == "WEBSOCKET"} == WEBSOCKETS
    # the guard against a silently shrunk table: every documented operation is in it
    documented = {(m.upper(), p) for p, ops in _SPEC["paths"].items() for m in ops}
    assert documented <= {(r.method, r.path) for r in ROUTES}


# --------------------------------------------------------------------------- two schools


_PW_HASHES: dict[str, str] = {}


def pw_hash(pw: str) -> str:
    if pw not in _PW_HASHES:
        _PW_HASHES[pw] = hash_password(pw)
    return _PW_HASHES[pw]


@dataclass
class Seed:
    """What one unit holds: ids by kind, its device's agent key, a token, and its free-text note."""

    org_id: uuid.UUID
    note: str
    agent: FakeAgent
    ids: dict[str, str] = field(default_factory=dict)
    token: str = ""

    def secrets(self) -> set[str]:
        """Everything that must never show up in the other unit: ids, the key, the note."""
        return {*self.ids.values(), self.agent.fingerprint, self.agent.public_key, self.note}


async def seed_unit(app, org_id: uuid.UUID, note: str, *, admin_pw: str | None, a_only_user: bool = False) -> Seed:
    """The same school, twice: only the ids, keys and `note` differ between the two."""
    agent = FakeAgent(app, hostname="PC-01", mac="aa:bb:cc:00:00:01")
    sd = Seed(org_id, note, agent)
    now = datetime.now(UTC)
    async with db.sessionmaker()() as s:
        def add(model, **kw):
            row = model(org_id=org_id, **kw)
            s.add(row)
            return row

        main = add(Building, name="Main", description=note)
        lab1 = add(Room, name="Lab 1", description=note)
        lab2 = add(Room, name="Lab 2")
        await s.flush()
        lab1.building_id = main.id
        if admin_pw is None:
            admin_id = (await s.execute(select(User.id).where(User.org_id == org_id, User.username == "admin"))).scalar_one()
            sd.ids["admin"] = str(admin_id)
        else:
            admin = User(org_id=org_id, username="admin", display_name="Administrator", password_hash=pw_hash(admin_pw),
                         roles=[RoleAssignment(org_id=org_id, role=Role.ADMIN)])
            s.add(admin)
        teacher = User(org_id=org_id, username="teacher1", display_name="Teacher One", email="teacher1@school.example",
                       password_hash=pw_hash(ADMIN_PW), roles=[RoleAssignment(org_id=org_id, role=Role.TEACHER, room_id=lab1.id)])
        student = User(org_id=org_id, username="student1", display_name="Student One", password_hash=pw_hash(ADMIN_PW),
                       roles=[RoleAssignment(org_id=org_id, role=Role.STUDENT)])
        s.add_all([teacher, student])
        if a_only_user:
            s.add(User(org_id=org_id, username="only-in-a", password_hash=pw_hash(A_ONLY_PW)))
        group = add(Group, name="10.B", kind="class", description=note)
        device = Device(org_id=org_id, hostname="PC-01", display_name="Front PC", mac=agent.mac, last_ip="10.20.0.5",
                        room_id=lab1.id, status=DeviceStatus.ACTIVE, agent_id=agent.fingerprint,
                        agent_public_key=agent.public_key, agent_capabilities=["classroom", "remote"], notes=note,
                        last_seen_at=now)
        device2 = Device(org_id=org_id, hostname="PC-02", mac="aa:bb:cc:00:00:02", notes=note)
        schedule = add(Schedule, name="Lessons", windows=[{"days": [0], "start": "08:00", "end": "08:45"}])
        policy = add(Policy, kind="dns", name="Strict", description=note, data={})
        upload = SoftwareUpload(org_id=org_id, sha256="a" * 64, size=200, kind="exe", file_name="setup.exe")
        join_agent = FakeAgent(app, hostname="PC-03", mac="aa:bb:cc:00:00:03")
        plain, digest = new_token("smpt")
        sd.token = plain
        tok = ApiToken(org_id=org_id, name="svc", prefix=plain[:12], token_hash=digest, permissions=["core.rooms.read"])
        s.add_all([device, device2, upload, tok, join_agent_row := AgentJoinRequest(
            org_id=org_id, fingerprint=join_agent.fingerprint, public_key=join_agent.public_key, hostname="PC-03",
            mac=join_agent.mac, ip="10.20.0.9", building_hint=note, expires_at=now + timedelta(days=1))])
        await s.flush()
        pkg = SoftwarePackage(org_id=org_id, name="7-Zip", version="24.1", notes=note, upload_id=upload.id, success_codes=[0])
        link = ShortLink(org_id=org_id, code="go", target_url=f"https://{'a' if note == NOTE_A else 'b'}.example/go",
                         title=note, owner_id=teacher.id)
        own_link = ShortLink(org_id=org_id, code="only-" + ("a" if note == NOTE_A else "b"), target_url="https://x.example/",
                             title=note, owner_id=teacher.id)
        s.add_all([pkg, link, own_link])
        await s.flush()
        sw_assign = SoftwareAssignment(org_id=org_id, package_id=pkg.id, target_type="org", action="install")
        assign = PolicyAssignment(org_id=org_id, policy_id=policy.id, target_type="room", target_id=lab1.id, label=note)
        blocked = DnsBlocklistEntry(org_id=org_id, domain="evil.example", reason=note, added_by="admin", added_at=now)
        allowed = DnsAllowlistEntry(org_id=org_id, domain="good.example", reason=note, added_by="admin", added_at=now)
        room_allowed = DnsRoomAllowed(org_id=org_id, room_id=lab1.id, name="quick.example", expires_at=now + timedelta(hours=1),
                                      created_by="teacher1")
        s.add_all([
            sw_assign, assign, blocked, allowed, room_allowed,
            GroupMember(org_id=org_id, group_id=group.id, user_id=student.id),
            GroupTeacher(org_id=org_id, group_id=group.id, user_id=teacher.id),
            GroupBuilding(org_id=org_id, group_id=group.id, building_id=main.id),
            SoftwareDeviceState(org_id=org_id, device_id=device.id, package_id=pkg.id, state="installed", message=note),
            ClassroomLayout(org_id=org_id, room_id=lab1.id, mode="auto", rows=4, cols=6, positions={}),
            ClassroomLock(org_id=org_id, room_id=lab1.id, device_id=device.id, message=note, locked_by="teacher1"),
            ClassroomLockLogo(org_id=org_id, png=PNG, sha256="b" * 64, size=len(PNG), width=1, height=1),
            DomainJoin(org_id=org_id, device_id=device.id, machine_name="PC-01"),
            ModuleSetting(org_id=org_id, module="classroom", data={"lock_message": note}),
            AuditLog(org_id=org_id, actor_type="user", actor_name="admin", action="core.test.seed", target_type="room",
                     target_id=str(lab1.id), details={"note": note}),
        ])
        await s.flush()
        seeded = dict(
            building=main.id, room=lab1.id, group=group.id, user=teacher.id, student=student.id, device=device.id,
            device2=device2.id, schedule=schedule.id, policy=policy.id, assignment=assign.id, token=tok.id, link=link.id,
            own_link=own_link.id, package=pkg.id, upload=upload.id, sw_assignment=sw_assign.id, block_entry=blocked.id,
            allow_entry=allowed.id, join_request=join_agent_row.id, room2=lab2.id, room_allowed=room_allowed.id,
        )
        sd.ids = {k: str(v) for k, v in {**sd.ids, **seeded}.items()}
        await s.commit()
    return sd


@dataclass
class Units:
    a: Seed
    b: Seed
    ca: httpx.AsyncClient  # unit A's admin, signed in on A's host
    cb: httpx.AsyncClient  # unit B's admin, signed in on B's host


@pytest.fixture
async def units(app, org, tmp_path, monkeypatch):
    """Unit A (the `org` fixture's school: admin/ADMIN_PW) on a.smp.tools and unit B on b.smp.tools,
    each with the same users, rooms, devices, policies ... and a DNS import in progress in B."""
    monkeypatch.setattr(get_settings(), "software_dir", str(tmp_path))  # uploads and installer downloads work
    monkeypatch.setattr(get_settings(), "files_dir", str(tmp_path / "files"))  # users' own files can be stored
    async with db.sessionmaker()() as s:
        await s.execute(update(Organization).where(Organization.id == org.id).values(hostname=A_HOST))
        b = Organization(slug="b", name="School B", hostname=B_HOST)
        s.add(b)
        await s.commit()
        b_id = b.id
    sa = await seed_unit(app, org.id, NOTE_A, admin_pw=None, a_only_user=True)
    sb = await seed_unit(app, b_id, NOTE_B, admin_pw=B_PW)
    # the DoH proxy and the agent module cache what they learned about hosts and devices
    proxy = app.state.registry.get("agentdns").proxy
    proxy._devices.clear()
    proxy._units.clear()
    async with at(app, A_HOST) as ca, at(app, B_HOST, ip="10.2.2.2") as cb:
        assert (await login(ca, "admin", ADMIN_PW)).status_code == 200
        assert (await login(cb, "admin", B_PW)).status_code == 200
        r = await cb.post("/api/v1/dns/blocklist/imports", content=b"0.0.0.0 from-b.example\n", headers={"content-type": "text/plain"})
        assert r.status_code == 202, r.text
        sb.ids["dns_job"] = r.json()["id"]
        for _ in range(100):  # the check runs in the background
            if (await cb.get(f"/api/v1/dns/blocklist/imports/{sb.ids['dns_job']}")).json()["state"] == "ready":
                break
            await asyncio.sleep(0.05)
        yield Units(sa, sb, ca, cb)


# --------------------------------------------------------------------------- bookkeeping: B must not change


ORG_TABLES = [t.name for t in Base.metadata.sorted_tables if "org_id" in t.c]


async def fingerprint_of(org_id: uuid.UUID) -> dict[str, str]:
    """A hash of every row a unit owns, table by table (the unit's own row too)."""
    out: dict[str, str] = {}
    async with db.sessionmaker()() as s:
        for t in ORG_TABLES:
            q = text(f'SELECT coalesce(md5(string_agg(x::text, \'|\' ORDER BY x::text)), \'\') FROM "{t}" x WHERE org_id = :o')
            out[t] = (await s.execute(q, {"o": org_id})).scalar_one()
        out["organizations"] = (await s.execute(
            text("SELECT md5(x::text) FROM organizations x WHERE id = :o"), {"o": org_id})).scalar_one()
    return out


async def rows_pointing_at(org_id: uuid.UUID, needles: set[str]) -> list[str]:
    """Tables of `org_id` with a row that mentions any of `needles` (ids, keys, the other unit's note)."""
    pattern = "|".join(sorted(needles))
    found: list[str] = []
    async with db.sessionmaker()() as s:
        for t in ORG_TABLES:
            q = text(f'SELECT count(*) FROM "{t}" x WHERE org_id = :o AND x::text ~ :p')
            if (await s.execute(q, {"o": org_id, "p": pattern})).scalar_one():
                found.append(t)
    return found


def readable(resp: httpx.Response) -> str:
    """The answer as text, also for a spreadsheet."""
    if XLSX_MIME in resp.headers.get("content-type", ""):
        from openpyxl import load_workbook

        wb = load_workbook(io.BytesIO(resp.content))
        return "\n".join(str(c.value) for ws in wb for row in ws.iter_rows() for c in row if c.value is not None)
    return resp.content.decode("utf-8", "replace")


def leaks(resp: httpx.Response, secrets: set[str], echoed: str = "") -> list[str]:
    """Which of `secrets` the answer shows, apart from what the request itself said (an error message
    may quote the id it was asked about)."""
    body = readable(resp)
    return sorted(x for x in secrets if x in body and x not in echoed)


# --------------------------------------------------------------------------- building requests


def example(schema: dict, ids: dict[str, str], name: str = "") -> Any:
    """A valid value for a JSON schema; id-like fields carry `ids` (the other unit's)."""
    s = _resolve(schema)
    if "enum" in s:
        return s["enum"][0]
    for key in ("anyOf", "oneOf", "allOf"):
        if key in s:
            options = [o for o in s[key] if _resolve(o).get("type") != "null"]
            return example(options[0], ids, name)
    t = s.get("type")
    kind = FIELD_KIND.get(name)
    if t == "array":
        item = _resolve(s.get("items", {}))
        if kind and item.get("type") == "string":
            return [ids[kind]]
        return [example(s.get("items", {}), ids, name)] if s.get("items") else []
    if t == "object" or "properties" in s:
        out = {}
        for k, v in s.get("properties", {}).items():
            if k in s.get("required", []) or k in FIELD_KIND:
                out[k] = example(v, ids, k)
        return out
    if t == "string":
        if kind:
            return ids[kind]
        if s.get("format") == "uuid":
            return ids["room"]
        formats: dict[str | None, str] = {
            "date-time": "2031-01-01T00:00:00Z", "email": "someone@example.test", "uri": "https://example.test/"}
        return formats.get(s.get("format"), STRINGS.get(name, "x" * max(1, s.get("minLength", 1))))
    if t == "integer":
        lo, hi = s.get("minimum", 1), s.get("maximum", 10**6)
        return min(max(lo, 1), hi)
    if t == "number":
        return 0.5
    if t == "boolean":
        return False
    return {}


# Bodies the generic builder cannot guess (a bare list, ids as keys): (method, path) -> function(b ids) -> JSON.
BODIES: dict[tuple[str, str], Callable[[dict[str, str]], Any]] = {
    ("PUT", "/api/v1/users/{user_id}/roles"): lambda b: [{"role": "teacher", "room_id": b["room"]}],
    ("PUT", "/api/v1/users/{user_id}/groups"): lambda b: [b["group"]],
    ("PUT", "/api/v1/groups/{group_id}/members"): lambda b: [b["user"]],
    ("PUT", "/api/v1/groups/{group_id}/teachers"): lambda b: [b["user"]],
    ("PUT", "/api/v1/modules/{name}/settings"): lambda b: {"lock_message": "new text"},
    ("PUT", "/api/v1/classroom/rooms/{room_id}/layout"): lambda b: {"mode": "grid", "rows": 2, "cols": 2,
                                                                       "positions": {b["device"]: [0, 0]}},
    ("POST", "/api/v1/users"): lambda b: {"username": "new-user", "roles": [{"role": "manager", "building_id": b["building"]}],
                                          "group_ids": [b["group"]]},
    ("POST", "/api/v1/tokens"): lambda b: {"name": "t", "permissions": ["core.rooms.read"]},
    ("POST", "/api/v1/policy-assignments"): lambda b: {"policy_id": b["policy"], "target_type": "room", "target_id": b["room"],
                                                       "schedule_id": b["schedule"]},
    ("POST", "/api/v1/software/assignments"): lambda b: {"package_id": b["package"], "target_type": "room", "target_id": b["room"],
                                                         "action": "install"},
    ("POST", "/api/v1/software/packages"): lambda b: {"upload_id": b["upload"], "name": "New package"},
}


def build_request(case: Case, u: Units) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """(url, httpx kwargs, the B ids the request carries): the path names B's objects, or A's own
    for the "own-path" variant, which then carries B's ids in the body and query instead."""
    r, a, b = case.route, u.a.ids, u.b.ids
    url = r.path
    for param, kind in path_param_kinds(r.path).items():
        url = url.replace(f"{{{param}}}", (b if case.variant == "b" else a)[kind])
    for param, value in GLOBAL_PATH_PARAMS.items():
        url = url.replace(f"{{{param}}}", value)
    params: dict[str, Any] = {}
    for name, required in r.query:
        if name in FIELD_KIND:
            params[name] = [b[FIELD_KIND[name]]] if name.endswith("_ids") else b[FIELD_KIND[name]]
        elif required:
            params[name] = REQUIRED_QUERY[name]
    if r.method == "GET" and r.path == "/api/v1/audit":
        params["target_id"] = b["room"]
    kw: dict[str, Any] = {"params": params}
    if (raw := RAW_BODIES.get((r.method, r.path))) is not None:
        kw["content"], kw["headers"] = raw[0], {"content-type": raw[1]}
    elif (maker := BODIES.get((r.method, r.path))) is not None:
        kw["json"] = maker(b)
    elif (schema := _json_body_schema(r)) is not None:
        kw["json"] = example(schema, b)
    elif r.method == "POST" and r.path == "/api/v1/users/import":
        kw["content"], kw["headers"] = xlsx_bytes(), {"content-type": XLSX_MIME}
    return url, kw, b


def xlsx_bytes() -> bytes:
    from openpyxl import Workbook
    from openpyxl.worksheet.worksheet import Worksheet

    wb = Workbook()
    ws = wb.active
    assert isinstance(ws, Worksheet)
    ws.append(["username", "display_name"])
    ws.append(["imported-by-a", "Imported"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# --------------------------------------------------------------------------- every route, as A's admin


@pytest.mark.parametrize("case", CASES, ids=str)
async def test_route_never_reaches_the_other_unit(units: Units, case: Case):
    """A's admin, on A's host, names B's objects: the answer is a refusal, shows nothing of B, and changes nothing."""
    r = case.route
    url, kw, _ = build_request(case, units)
    before = await fingerprint_of(units.b.org_id)
    try:
        resp = await units.ca.request(r.method, url, **kw)
    except Exception as e:  # noqa: BLE001  an unhandled error is a 500
        pytest.fail(f"{case}: crashed with {e!r}")
    where = f"{case}: {resp.status_code} {resp.text[:300]}"
    echoed = f"{url} {kw.get('params')} {json.dumps(kw.get('json'))}"

    assert resp.status_code < 500, where
    assert not leaks(resp, units.b.secrets(), echoed), f"{where}\nB's data in the answer: {leaks(resp, units.b.secrets(), echoed)}"
    path_names_b = case.variant == "b" and any(p not in GLOBAL_PATH_PARAMS for p in path_param_kinds(r.path))
    if path_names_b:
        assert resp.status_code in (403, 404), f"B's object answered: {where}"
    assert await fingerprint_of(units.b.org_id) == before, f"{case}: B's rows changed"
    if r.method != "GET":
        assert not await rows_pointing_at(units.a.org_id, units.b.secrets() - {NOTE_B}), (
            f"{case}: a row of A now points at a B id: {await rows_pointing_at(units.a.org_id, units.b.secrets() - {NOTE_B})}"
        )


@pytest.mark.parametrize("case", [c for c in CASES if c.variant == "b" and c.route.method == "GET" and not path_param_kinds(c.route.path)], ids=str)
async def test_listing_shows_only_this_units_rows(units: Units, case: Case):
    """The same calls as above, plain: what A's admin reads on A's host holds nothing of B."""
    url = case.route.path
    params = {"target_type": "room"} if url == "/api/v1/audit" else {}
    params.update({n: REQUIRED_QUERY[n] for n, req in case.route.query if req})
    resp = await units.ca.get(url.replace("{name}", "classroom"), params=params)
    assert resp.status_code < 500, f"{case}: {resp.status_code} {resp.text[:300]}"
    assert not leaks(resp, units.b.secrets()), f"{case}: B's data in the answer: {leaks(resp, units.b.secrets())}"


# Lists whose rows carry an id: A's own row is there, B's (same name, other id) is not.
LISTS = {
    "/api/v1/users": "user", "/api/v1/groups": "group", "/api/v1/buildings": "building", "/api/v1/rooms": "room",
    "/api/v1/devices": "device", "/api/v1/policies": "policy", "/api/v1/schedules": "schedule",
    "/api/v1/policy-assignments": "assignment", "/api/v1/tokens": "token", "/api/v1/software/packages": "package",
    "/api/v1/dns/blocklist": "block_entry", "/api/v1/dns/allowlist": "allow_entry", "/api/v1/agent/join-requests": "join_request",
    "/api/v1/classroom/rooms": "room", "/api/v1/shortlinks/links": "link",
}


@pytest.mark.parametrize("path", LISTS)
async def test_lists_hold_this_units_object_once(units: Units, path: str):
    resp = await units.ca.get(path, params={"all": "true"} if "shortlinks" in path else {})
    assert resp.status_code == 200, resp.text
    kind = LISTS[path]
    body = resp.text
    assert units.a.ids[kind] in body, f"{path}: A's own {kind} is missing"
    assert units.b.ids[kind] not in body
    rows = resp.json()
    rows = rows.get("items", rows) if isinstance(rows, dict) else rows
    names = [x.get("name") or x.get("hostname") or x.get("domain") for x in rows if isinstance(x, dict)]
    for name in ("Main", "Lab 1", "10.B", "Strict", "Lessons", "7-Zip", "evil.example", "teacher1"):
        assert names.count(name) <= 1, f"{path}: {name!r} twice (the other unit's?)"


# --------------------------------------------------------------------------- sessions, logins, throttle


@pytest.mark.parametrize("route", SESSION_ROUTES, ids=lambda r: r.label)
async def test_a_session_or_token_of_one_unit_is_nothing_on_the_other(app, units: Units, route: Route):
    """A's cookie, and a token of A with every permission, on B's host: 401 on every route, B untouched."""
    async with db.sessionmaker()() as s:
        plain, digest = new_token("smpt")
        s.add(ApiToken(org_id=units.a.org_id, name="all", prefix=plain[:12], token_hash=digest,
                       permissions=sorted(app.state.registry.permissions)))
        await s.commit()
    case = Case(route, "b")
    url, kw, _ = build_request(case, units)
    before = await fingerprint_of(units.b.org_id)
    cookie = units.ca.cookies.get(get_settings().session_cookie_name)
    assert cookie is not None
    async with at(app, B_HOST) as stolen:
        stolen.cookies.set(get_settings().session_cookie_name, cookie)
        r1 = await stolen.request(route.method, url, **kw)
    async with at(app, B_HOST) as bearer:
        r2 = await bearer.request(route.method, url, headers={"authorization": f"Bearer {plain}", **kw.pop("headers", {})}, **kw)
    for what, resp in (("cookie", r1), ("token", r2)):
        assert resp.status_code == 401, f"{route.label}: A's {what} on B's host: {resp.status_code} {resp.text[:200]}"
        assert not leaks(resp, units.b.secrets() | units.a.secrets())
    assert await fingerprint_of(units.b.org_id) == before


async def test_a_session_of_one_unit_is_nothing_on_the_other_websocket(app, units: Units):
    """Same for the one WebSocket: A's cookie, B's host."""
    cookie = units.ca.cookies.get(get_settings().session_cookie_name)
    code = await ws_close_code(app, B_HOST, f"/api/v1/classroom/devices/{units.b.ids['device']}/remote", cookie)
    assert code == 4401


async def test_logins_do_not_cross_over(app, units: Units):
    async with at(app, B_HOST) as cb:
        for user, pw in (("admin", ADMIN_PW), ("only-in-a", A_ONLY_PW), ("teacher1", B_PW)):
            r = await login(cb, user, pw)
            assert r.status_code == 401 and r.json()["code"] == "auth.invalid_credentials", (user, r.text)
        assert (await login(cb, "admin", B_PW)).status_code == 200
    async with at(app, A_HOST) as ca:
        r = await login(ca, "admin", B_PW)
        assert r.status_code == 401
        r = await login(ca, "admin", ADMIN_PW, org="b")  # naming the other school never picks it
        assert r.status_code == 401
        r = await login(ca, "admin", ADMIN_PW)
        assert r.status_code == 200 and r.json()["org_name"] == "Test School"


async def test_the_login_throttle_is_per_unit(app, units: Units):
    """Both ways: failures of "admin" on one unit lock that unit's "admin" only."""
    for locked, other, locked_pw, other_pw, locked_host, other_host in (
        ("a", "b", ADMIN_PW, B_PW, A_HOST, B_HOST), ("b", "a", B_PW, ADMIN_PW, B_HOST, A_HOST),
    ):
        app.state.login_throttle.reset()
        async with at(app, locked_host, ip="10.7.7.7") as c1, at(app, other_host, ip="10.8.8.8") as c2:
            for _ in range(get_settings().login_max_failures):
                assert (await login(c1, "admin", "wrong")).status_code == 401
            assert (await login(c1, "admin", locked_pw)).status_code == 429, f"unit {locked} was not locked"
            assert (await login(c2, "admin", other_pw)).status_code == 200, f"unit {other} was locked by unit {locked}"
            # and failing on the other one never counted against the locked one's neighbour
            assert (await login(c2, "teacher1", "wrong")).status_code == 401
        assert not app.state.login_throttle.locked("teacher1", units.b.org_id if locked == "a" else units.a.org_id)


# --------------------------------------------------------------------------- public routes


async def test_short_links_are_per_unit(app, units: Units):
    async with at(app, A_HOST) as ca, at(app, B_HOST) as cb, at(app, "c.smp.tools") as cc:
        r = await ca.get("/s/go")
        assert r.status_code == 302 and r.headers["location"] == "https://a.example/go"
        r = await cb.get("/s/go")  # the same code, the other school's target
        assert r.status_code == 302 and r.headers["location"] == "https://b.example/go"
        assert (await ca.get("/s/only-b")).status_code == 404
        assert (await cb.get("/s/only-a")).status_code == 404
        assert (await ca.get("/s/only-a")).status_code == 302 and (await cb.get("/s/only-b")).status_code == 302
        assert (await cc.get("/s/go")).status_code == 404  # no school on that host
    async with db.sessionmaker()() as s:
        per_org = dict((await s.execute(select(ShortLink.org_id, ShortLink.clicks).where(ShortLink.code == "go"))).all())
    assert per_org == {units.a.org_id: 1, units.b.org_id: 1}  # each unit's own link counted its own click


# --------------------------------------------------------------------------- agents


def signed_headers(agent: FakeAgent, method: str, path: str, raw: bytes, content_type: str) -> dict[str, str]:
    ts = str(int(time.time()))
    der = agent.key.sign(signed_message(method, path, ts, raw), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return {"x-smp-key": agent.fingerprint, "x-smp-time": ts,
            "x-smp-signature": b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big")), "content-type": content_type}


def agent_request(route: Route, agent: FakeAgent, ids: dict[str, str]) -> tuple[str, bytes, str]:
    """(path, body, content type) of a plausible request of `agent` to `route`."""
    path = route.path.replace("{package_id}", ids["package"])
    if route.path == "/api/v1/agent/join":
        body = {"public_key": agent.public_key, "hostname": agent.hostname, "mac": agent.mac, "os_name": "Windows 11 Pro",
                "os_version": "10.0.26100", "agent_version": "0.1.0"}
    elif route.path == "/api/v1/agent/heartbeat":
        body = {"hostname": agent.hostname, "user": "diak01", "agent_version": "0.1.0"}
    elif route.path == "/api/v1/tunnel/agent/register":
        body = {"public_key": base64.b64encode(bytes(32)).decode()}
    elif route.path == "/api/v1/agentdns/agent/query":
        return path, bytes(20), "application/dns-message"
    elif route.path in ("/api/v1/classroom/frames", "/api/v1/classroom/agent/remote/frame"):
        return path, b"\xff\xd8\xff\xd9", "image/jpeg"
    elif route.path.startswith("/api/v1/files/agent/"):
        # nobody is logged on at the device: its own host answers files.not_logged_on, the other one 401
        query = "?sid=S-1-5-21-111-222-333-1105" + ("&since=0" if route.path.endswith("/changes") else "&path=notes%2Fessay.txt")
        if route.path.endswith("/content") and route.method != "GET":
            query += "&base=new"
        if route.method == "PUT" and route.path.endswith("/content"):
            return path + query, b"a file", "application/octet-stream"
        return path + query, b"", "application/json"
    else:
        body = {}
    return path, json.dumps(body).encode(), "application/json"


async def send_signed(app, host: str, route: Route, agent: FakeAgent, ids: dict[str, str]) -> httpx.Response:
    path, raw, ctype = agent_request(route, agent, ids)
    transport = httpx.ASGITransport(app=app, client=("10.20.0.5", 50000))
    async with httpx.AsyncClient(transport=transport, base_url=f"http://{host}") as c:
        return await c.request(route.method, path, content=raw, headers=signed_headers(agent, route.method, path, raw, ctype))


@pytest.mark.parametrize("route", AGENT_ROUTE_LIST, ids=lambda r: r.label)
async def test_a_device_of_one_unit_is_refused_on_the_others_host(app, units: Units, route: Route):
    """The same signed request that works on the device's own host is refused on the other unit's,
    both ways round, and the other unit learns nothing and stores nothing."""
    for own, other in ((units.a, units.b), (units.b, units.a)):
        own_host, other_host = (A_HOST, B_HOST) if own is units.a else (B_HOST, A_HOST)
        sane = await send_signed(app, own_host, route, own.agent, own.ids)
        assert sane.status_code != 401, f"{route.label}: the device's own host refused it ({sane.status_code} {sane.text[:200]}): the test request is wrong"
        assert sane.status_code < 500, f"{route.label}: {sane.status_code} {sane.text[:200]}"
        before = await fingerprint_of(other.org_id)
        resp = await send_signed(app, other_host, route, own.agent, own.ids)
        where = f"{route.label} of {'A' if own is units.a else 'B'}'s device on the other host: {resp.status_code} {resp.text[:200]}"
        if route.path in ("/api/v1/agent/join", "/api/v1/agent/join/status"):
            # the join endpoints answer for any key; for one enrolled elsewhere it is "rejected" / "unknown"
            assert resp.status_code == 200 and resp.json()["status"] in ("rejected", "unknown"), where
        else:
            assert resp.status_code in (401, 404), where
        # (a join answer quotes the fingerprint the device itself presented)
        assert not leaks(resp, other.secrets() | (own.secrets() - {own.agent.fingerprint, own.agent.public_key})), where
        assert await fingerprint_of(other.org_id) == before, f"{where}: the other unit's rows changed"


async def ws_close_code(app, host: str, path: str, cookie: str | None) -> int | None:
    """Open a WebSocket on the ASGI app by hand; the close code the server ends it with (None: never closed)."""
    headers = [(b"host", host.encode()), (b"origin", f"http://{host}".encode())]
    if cookie:
        headers.append((b"cookie", f"{get_settings().session_cookie_name}={cookie}".encode()))
    scope = {"type": "websocket", "asgi": {"version": "3.0"}, "scheme": "ws", "path": path, "raw_path": path.encode(),
             "query_string": b"", "headers": headers, "client": ("10.1.1.1", 40000), "server": (host, 80),
             "subprotocols": [], "root_path": ""}
    inbox: asyncio.Queue = asyncio.Queue()
    inbox.put_nowait({"type": "websocket.connect"})
    sent: list[dict] = []
    closed = asyncio.Event()

    async def send(msg):
        sent.append(msg)
        if msg["type"] == "websocket.close":
            closed.set()

    task = asyncio.create_task(app(scope, inbox.get, send))
    try:
        await asyncio.wait_for(closed.wait(), 5)
    except TimeoutError:
        return None
    finally:
        inbox.put_nowait({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(task, 5)
    return next(m["code"] for m in sent if m["type"] == "websocket.close")


async def test_remote_control_websocket_is_per_unit(app, units: Units):
    cookie_a = units.ca.cookies.get(get_settings().session_cookie_name)
    cookie_b = units.cb.cookies.get(get_settings().session_cookie_name)
    path = "/api/v1/classroom/devices/{}/remote"
    # A's admin asks for B's device (also with the key rights of A's own: the id is not A's): not found
    assert await ws_close_code(app, A_HOST, path.format(units.b.ids["device"]), cookie_a) == 4404
    assert await ws_close_code(app, B_HOST, path.format(units.a.ids["device"]), cookie_b) == 4404
    # A's cookie on B's host, either device: not signed in
    assert await ws_close_code(app, B_HOST, path.format(units.b.ids["device"]), cookie_a) == 4401
    assert await ws_close_code(app, B_HOST, path.format(units.a.ids["device"]), cookie_a) == 4401
    assert await ws_close_code(app, "c.smp.tools", path.format(units.a.ids["device"]), cookie_a) == 4401
    # sanity: A's own device is not "not found" for A (it may be refused for another reason, e.g. a lock)
    assert await ws_close_code(app, A_HOST, path.format(units.a.ids["device"]), cookie_a) not in (4401, 4404)
