# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The admin CLI as install.sh uses it: preflight, status, bootstrap --otp.

Run as real subprocesses (the commands manage their own DB engine) against the
test database, in an organization of their own ("cli-school")."""

import os
import subprocess
import sys

import httpx
from sqlalchemy import select
from sqlalchemy.engine import make_url

from smp.core import db
from tests.conftest import TEST_DB_URL, _empty_tables


def smp(*args: str, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "smp", *args],
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=60,
    )


def kv(output: str) -> dict[str, str]:
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def test_preflight_ok_and_explains_problems(org):
    r = smp("preflight", "--fail-delay", "0")
    assert r.returncode == 0 and "OK" in r.stdout

    r = smp("preflight", "--fail-delay", "0", SMP_SECRET_KEY="change-me-change-me-change-me-change-me")
    assert r.returncode == 1
    assert "SMP can't start" in r.stderr and "placeholder" in r.stderr and "install.sh" in r.stderr

    wrong_pw = make_url(TEST_DB_URL).set(password="not-the-password").render_as_string(hide_password=False)
    r = smp("preflight", "--fail-delay", "0", SMP_DATABASE_URL=wrong_pw)
    assert r.returncode == 1
    assert "wrong password" in r.stderr and "SMP_DB_PASSWORD" in r.stderr and "docker compose down -v" in r.stderr
    assert "not-the-password" not in r.stderr  # never echo secrets


def test_preflight_reports_a_broken_external_dc(org):
    r = smp("preflight", "--fail-delay", "0", SMP_DC_MODE="external", SMP_AD_DOMAIN="school.test", SMP_EXT_DC_URL="http://dc.school.test")
    assert r.returncode == 1 and "SMP_EXT_DC_URL must be ldaps://" in r.stderr and "SMP_EXT_DC_*" in r.stderr
    # another mode is not affected by the external settings
    assert smp("preflight", "--fail-delay", "0", SMP_DC_MODE="samba", SMP_EXT_DC_URL="http://x").returncode == 0


async def test_before_bootstrap(app, org):
    await _empty_tables()  # the school this test makes is the only one
    before = smp("status")
    assert before.returncode == 0 and kv(before.stdout)["bootstrapped"] == "no"
    r = smp("directory-sync")  # no school yet: nothing to do, not an error
    assert r.returncode == 0 and "not set up" in r.stdout

    r = smp("bootstrap", "--otp", "--org-name", "X", "--admin-username", "igazgato", SMP_DEFAULT_ORG="Not A Slug")
    assert r.returncode != 0 and "SMP_DEFAULT_ORG" in r.stderr
    assert kv(smp("status").stdout)["bootstrapped"] == "no"


async def test_bootstrap_with_otp_then_status(app, org):
    await _empty_tables()  # the school this test makes is the only one
    r = smp("bootstrap", "--otp", "--machine", "--org-name", "Teszt Gimnázium és Kollégium", "--admin-username", "igazgato",
            SMP_DEFAULT_ORG="cli-school")
    assert r.returncode == 0, r.stderr
    out = kv(r.stdout)
    assert out["SMP_ADMIN_USERNAME"] == "igazgato" and out["SMP_SCHOOL_NAME"] == "Teszt Gimnázium és Kollégium"
    assert len(out["SMP_ADMIN_OTP"]) == 14 and out["SMP_ADMIN_OTP_VALID_UNTIL"]

    after = kv(smp("status").stdout)
    assert after["bootstrapped"] == "yes" and after["school_name"] == "Teszt Gimnázium és Kollégium" and after["admins"] == "1"

    # running it again doesn't touch the existing admin (install.sh re-runs rely on this)
    again = smp("bootstrap", "--otp", "--machine", "--org-name", "X", "--admin-username", "igazgato", SMP_DEFAULT_ORG="cli-school")
    assert again.returncode == 3 and "already exists" in again.stderr

    # the one-time password works once, and forces a password change
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        resp = await c.post("/api/v1/auth/login", json={"org": "cli-school", "username": "igazgato", "password": out["SMP_ADMIN_OTP"]})
        assert resp.status_code == 200 and resp.json()["must_change_password"] is True
        assert resp.json()["org_name"] == "Teszt Gimnázium és Kollégium"
        assert (await c.get("/api/v1/users")).status_code == 403  # nothing else until the password is changed
        resp = await c.post("/api/v1/auth/password", json={"current_password": out["SMP_ADMIN_OTP"], "new_password": "Sajat-Jelszo-2026"})
        assert resp.status_code == 204
        assert (await c.get("/api/v1/users")).status_code == 200
        # the school name also lands in the core settings (Settings page)
        assert (await c.get("/api/v1/modules/core/settings")).json()["school_name"] == "Teszt Gimnázium és Kollégium"


def test_bootstrap_rejects_empty_school_name(org):
    r = smp("bootstrap", "--otp", "--org-name", "   ")
    assert r.returncode != 0 and "can't be empty" in r.stderr


async def test_dns_sync_pushes_the_database_lists(admin):
    """install.sh runs `smp dns-sync` so a new/emptied sinkhole volume gets the lists back."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    # entries saved through the API (its own push fails here: no sinkhole in tests)
    await admin.post("/api/v1/dns/blocklist", json={"domain": "games.example"})
    await admin.post("/api/v1/dns/allowlist", json={"domain": "school.example"})
    assert [e["domain"] for e in (await admin.get("/api/v1/dns/blocklist")).json()["items"]] == ["games.example"]

    received: list[tuple[str, str, dict]] = []

    class Sinkhole(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received.append((self.path, self.headers.get("Authorization", ""), body))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Sinkhole)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}"
        r = smp("dns-sync", SMP_DNS_SINKHOLE_URL=url, SMP_DNS_SYNC_TOKEN="sync-secret-123")
        assert r.returncode == 0, r.stderr
        assert "1 blocked and 1 allowed" in r.stdout
    finally:
        srv.shutdown()
    ((path, auth, body),) = received
    assert path == "/api/blocklist/sync" and auth == "Bearer sync-secret-123"
    assert [e["domain"] for e in body["entries"]] == ["games.example"]
    assert [e["domain"] for e in body["allowlist"]] == ["school.example"]

    r = smp("dns-sync", SMP_DNS_SINKHOLE_URL="http://127.0.0.1:9")  # nothing listens there
    assert r.returncode == 1 and "didn't take the lists" in r.stderr
    from smp.core.models import AuditLog

    async with db.sessionmaker()() as s:  # both pushes are in the audit log, with whether the sinkhole took them
        rows = (await s.execute(select(AuditLog).where(AuditLog.action == "dns.sync").order_by(AuditLog.id))).scalars().all()
    assert [(a.actor_name, a.details) for a in rows] == [("cli", {"blocked": 1, "allowed": 1, "ok": True}),
                                                         ("cli", {"blocked": 1, "allowed": 1, "ok": False})]


async def test_tunnel_seed_is_kept_for_old_scripts_but_writes_nothing(org):
    """The tunnel's endpoints come from .env now: the command is still accepted (older install.sh / scripts) and does nothing."""
    from smp.core.models import ModuleSetting

    for args in ((), ("--lan", "192.168.1.10", "--public", "iskola.example.org", "--public-port", "7001", "--port", "51820")):
        r = smp("tunnel-seed", *args)
        assert r.returncode == 0, r.stderr
        assert "from .env" in r.stdout
    async with db.sessionmaker()() as s:
        assert await s.get(ModuleSetting, (org.id, "tunnel")) is None


async def test_modules_switches_a_feature_off_and_on(org):
    """`smp modules --disable/--enable` crashed (NameError) before any switch: found on the lab 2026-12-07."""
    off = smp("modules", "--disable", "shortlinks")
    assert off.returncode == 0, off.stderr
    assert "shortlinks=off" in off.stdout
    on = smp("modules", "--enable", "shortlinks")
    assert on.returncode == 0, on.stderr
    assert "shortlinks=on" in on.stdout


async def test_create_token_prints_it_once_and_stores_only_a_hash(app, org, anon):
    from smp.core.models import ApiToken, AuditLog

    r = smp("create-token", "--name", "monitor", "--perm", "core.nope")
    assert r.returncode != 0 and "unknown permissions" in r.stderr and "core.nope" in r.stderr

    r = smp("create-token", "--name", "monitor", "--perm", "core.devices.read", "--perm", "core.devices.read")
    assert r.returncode == 0, r.stderr
    plain = r.stdout.strip()
    assert plain.startswith("smpt") and "\n" not in plain

    hdr = {"authorization": f"Bearer {plain}"}
    assert (await anon.get("/api/v1/devices", headers=hdr)).status_code == 200
    assert (await anon.get("/api/v1/users", headers=hdr)).status_code == 403  # only what it was given

    async with db.sessionmaker()() as s:
        token = (await s.execute(select(ApiToken))).scalar_one()
        audit = (await s.execute(select(AuditLog).where(AuditLog.action == "core.token.create"))).scalar_one()
    assert token.permissions == ["core.devices.read"] and token.prefix == plain[:12]
    assert plain not in token.token_hash and plain not in str(audit.details)  # the token itself is kept nowhere
    assert audit.actor_name == "cli" and audit.details == {"name": "monitor", "permissions": ["core.devices.read"]}


async def test_reencrypt_otps_moves_stored_passwords_to_the_new_key(org):
    from cryptography.fernet import Fernet

    from smp.core.config import get_settings
    from smp.core.models import User
    from smp.core.security import _derive, encrypt_secret

    old_key = get_settings().secret_key
    new_key = "rotated-secret-key-0123456789-abcdefghijklm"
    lost = Fernet(Fernet.generate_key()).encrypt(b"made with a key nobody kept").decode()
    async with db.sessionmaker()() as s:
        s.add_all([
            User(org_id=org.id, username="otp-user", otp_secret=encrypt_secret("Otp-1234")),
            User(org_id=org.id, username="guest-user", guest_password=encrypt_secret("Guest-5678")),
            User(org_id=org.id, username="lost-user", otp_secret=lost),
        ])
        await s.commit()

    # Without the old key the stored values can't be read: nothing is written, the admin is told.
    r = smp("reencrypt-otps", SMP_SECRET_KEY=new_key, SMP_SECRET_KEY_PREVIOUS="")
    assert r.returncode == 0, r.stderr
    assert "re-encrypted 0 " in r.stdout and "3 could not be decrypted" in r.stdout

    r = smp("reencrypt-otps", SMP_SECRET_KEY=new_key, SMP_SECRET_KEY_PREVIOUS=old_key)
    assert r.returncode == 0, r.stderr
    assert "re-encrypted 2 " in r.stdout and "1 could not be decrypted" in r.stdout
    assert "SMP_SECRET_KEY_PREVIOUS" not in r.stdout  # one is still unreadable: no "you can now remove" yet
    assert "Otp-1234" not in r.stdout + r.stderr and "Guest-5678" not in r.stdout + r.stderr

    new_only = _derive(new_key)
    async with db.sessionmaker()() as s:
        users = {u.username: u for u in (await s.execute(select(User).where(User.username.like("%-user")))).scalars()}
    otp, guest = users["otp-user"].otp_secret, users["guest-user"].guest_password
    assert otp is not None and guest is not None
    assert new_only.decrypt(otp.encode()) == b"Otp-1234" and new_only.decrypt(guest.encode()) == b"Guest-5678"
    assert users["lost-user"].otp_secret == lost  # left alone

    # a domain-join file that waits for its PC is encrypted with the key too
    from smp.core.models import Device
    from smp.modules.domainjoin.models import DomainJoin

    async with db.sessionmaker()() as s:
        device = Device(org_id=org.id, hostname="PC-ROT", status="approved")
        s.add(device)
        await s.flush()
        s.add(DomainJoin(org_id=org.id, device_id=device.id, state="provisioning", blob_enc=_derive(new_key).encrypt(b"blob").decode()))
        await s.commit()
    newer_key = "rotated-again-key-0123456789-abcdefghijklmn"
    r = smp("reencrypt-otps", SMP_SECRET_KEY=newer_key, SMP_SECRET_KEY_PREVIOUS=new_key)
    assert r.returncode == 0, r.stderr
    assert "re-encrypted 1 waiting domain-join file(s); 0 unreadable" in r.stdout
    async with db.sessionmaker()() as s:
        blob = (await s.execute(select(DomainJoin.blob_enc))).scalar_one()
    assert blob is not None and _derive(newer_key).decrypt(blob.encode()) == b"blob"

    r = smp("reencrypt-otps", SMP_SECRET_KEY="", SMP_SECRET_KEY_FILE="")
    assert r.returncode != 0 and "SMP_SECRET_KEY" in r.stderr

    from smp.core.models import AuditLog

    async with db.sessionmaker()() as s:  # every run is in the audit log, with what it did (never a secret)
        runs = (await s.execute(select(AuditLog).where(AuditLog.action == "core.secrets.reencrypt").order_by(AuditLog.id))).scalars().all()
    assert [a.details for a in runs] == [{"unreadable_passwords": 3}, {"passwords": 2, "unreadable_passwords": 1},
                                         {"passwords": 2, "unreadable_passwords": 1, "join_files": 1}]
    assert {a.actor_name for a in runs} == {"cli"} and {a.org_id for a in runs} == {org.id}


async def test_modules_refuses_what_cannot_be_switched_on(org):
    domain = smp("modules", "--enable", "domain")  # no domain controller here: the module's own check refuses
    assert domain.returncode != 0 and "domain controller" in domain.stderr
    assert smp("modules", "--enable", "nosuch").returncode != 0


async def test_modules_runs_the_toggle_checks(org):
    """`smp modules --enable dns` refuses like the web route while the school's sinkhole doesn't answer."""
    assert smp("modules", "--disable", "dns").returncode == 0
    on = smp("modules", "--enable", "dns")
    assert on.returncode != 0 and "sinkhole" in on.stderr
    assert "dns=off" in smp("modules").stdout
