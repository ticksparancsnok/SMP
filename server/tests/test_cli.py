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
from sqlalchemy import select, update
from sqlalchemy.engine import make_url

from smp.core import db
from smp.core.models import Organization
from tests.conftest import TEST_DB_URL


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


async def test_bootstrap_with_otp_then_status(app, org):
    before = smp("status", "--org-slug", "cli-school")
    assert before.returncode == 0 and kv(before.stdout)["bootstrapped"] == "no"

    r = smp("bootstrap", "--otp", "--machine", "--org-slug", "cli-school",
            "--org-name", "Teszt Gimnázium és Kollégium", "--admin-username", "igazgato")
    assert r.returncode == 0, r.stderr
    out = kv(r.stdout)
    assert out["SMP_ADMIN_USERNAME"] == "igazgato" and out["SMP_SCHOOL_NAME"] == "Teszt Gimnázium és Kollégium"
    assert len(out["SMP_ADMIN_OTP"]) == 14 and out["SMP_ADMIN_OTP_VALID_UNTIL"]

    after = kv(smp("status", "--org-slug", "cli-school").stdout)
    assert after["bootstrapped"] == "yes" and after["school_name"] == "Teszt Gimnázium és Kollégium" and after["admins"] == "1"

    # running it again doesn't touch the existing admin (install.sh re-runs rely on this)
    again = smp("bootstrap", "--otp", "--machine", "--org-slug", "cli-school", "--org-name", "X", "--admin-username", "igazgato")
    assert again.returncode == 3 and "already exists" in again.stderr

    # Two schools now (the `org` fixture's and this one): a request is for the school whose host
    # name it carries, so give this one a host name and log in on it.
    async with db.sessionmaker()() as s:
        await s.execute(update(Organization).where(Organization.slug == "cli-school").values(hostname="cli-school.test"))
        await s.commit()

    # the one-time password works once, and forces a password change
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://cli-school.test") as c:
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
    r = smp("bootstrap", "--otp", "--org-slug", "cli-empty", "--org-name", "   ")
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


async def test_tunnel_seed_sets_the_endpoints_only_while_nothing_is_saved(org):
    """install.sh's first-time setup: without an endpoint no PC gets a tunnel (lab 2026-12-06)."""
    from smp.core.models import ModuleSetting

    assert smp("tunnel-seed").returncode != 0  # nothing to set
    bad = smp("tunnel-seed", "--public", "not a host name")
    assert bad.returncode != 0 and "tunnel-seed:" in bad.stderr

    r = smp("tunnel-seed", "--lan", "192.168.1.10", "--public", "iskola.example.org", "--public-port", "7001")
    assert r.returncode == 0, r.stderr
    assert "school network 192.168.1.10:51820, public iskola.example.org:7001" in r.stdout
    async with db.sessionmaker()() as s:
        row = await s.get(ModuleSetting, (org.id, "tunnel"))
    assert row is not None  # tunnel-seed stored the settings
    data = row.data
    assert (data["endpoint_lan"], data["endpoint_public"], data["port"], data["public_port"]) == (
        "192.168.1.10", "iskola.example.org", 51820, 7001)

    # an admin's own settings (here: the first seed) are never changed
    again = smp("tunnel-seed", "--lan", "10.0.0.5")
    assert again.returncode == 0 and "left as they are" in again.stdout
    async with db.sessionmaker()() as s:
        row = await s.get(ModuleSetting, (org.id, "tunnel"))
    assert row is not None and row.data == data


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

    r = smp("reencrypt-otps", SMP_SECRET_KEY="", SMP_SECRET_KEY_FILE="")
    assert r.returncode != 0 and "SMP_SECRET_KEY" in r.stderr


async def test_modules_runs_the_toggle_checks(org):
    """`smp modules --enable dns` refuses like the web route while the unit's sinkhole doesn't answer."""
    domain = smp("modules", "--enable", "domain")  # no domain controller here: the module's own check refuses
    assert domain.returncode != 0 and "domain controller" in domain.stderr
    assert smp("modules", "--disable", "dns").returncode == 0
    on = smp("modules", "--enable", "dns")
    assert on.returncode != 0 and "sinkhole" in on.stderr
    assert "dns=off" in smp("modules").stdout
    assert smp("modules", "--enable", "nosuch").returncode != 0
