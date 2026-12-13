"""What the shipped docker-compose.yml must not expose: the server's secret key stays out of
the container's environment (where `docker inspect` and every process in the container would
see it; it reaches the server as a Compose secret, a file only the server's user can read),
and the database isn't published on the host (only docker-compose.dev-db.yml does that)."""

import stat
import subprocess
from pathlib import Path

import yaml
from sqlalchemy.engine import make_url

COMPOSE = Path(__file__).resolve().parents[2] / "docker-compose.yml"


def _compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text())


def test_the_secret_key_is_a_file_not_an_environment_variable():
    doc = _compose()
    server = doc["services"]["server"]
    env = server["environment"]
    assert "SMP_SECRET_KEY" not in env
    assert env["SMP_SECRET_KEY_FILE"] == "/run/secrets/smp_secret_key"
    (secret,) = [s for s in server["secrets"] if isinstance(s, dict) and s["source"] == "smp_secret_key"]
    assert secret["mode"] == 0o400
    assert doc["secrets"]["smp_secret_key"] == {"environment": "SMP_SECRET_KEY"}


def test_no_service_gets_the_secret_key_in_its_environment():
    for name, service in _compose()["services"].items():
        env = service.get("environment") or {}
        values = env.values() if isinstance(env, dict) else env
        assert not any("SMP_SECRET_KEY}" in str(v) or "SMP_SECRET_KEY:" in str(v) for v in values), name


def test_the_database_is_not_published_on_the_host():
    assert "ports" not in _compose()["services"]["db"]
    dev = yaml.safe_load((COMPOSE.parent / "docker-compose.dev-db.yml").read_text())
    assert all(p.startswith("127.0.0.1:") for p in dev["services"]["db"]["ports"])


# The other secrets of .env: none reaches a container's environment (`docker inspect`).
ENV_SECRETS = ("SMP_SECRET_KEY", "SMP_DB_PASSWORD", "SMP_DNS_SYNC_TOKEN", "SMP_FRP_TOKEN", "CLOUDFLARE_API_TOKEN", "SMP_BACKUP_KEY")


def test_no_service_gets_a_secret_of_env_in_its_environment():
    for name, service in _compose()["services"].items():
        env = service.get("environment") or {}
        values = env.values() if isinstance(env, dict) else env
        for secret in ENV_SECRETS:
            assert not any(f"{{{secret}}}" in str(v) or f"{{{secret}:" in str(v) for v in values), (name, secret)


def test_read_only_services_only_get_secrets_from_files():
    """Compose copies a secret taken from .env (`environment:`) into the container, which a read-only one refuses
    ("`file` is the sole supported option"): those get a file, written by install.sh."""
    doc = _compose()
    for name, service in doc["services"].items():
        for ref in service.get("secrets") or []:
            source = ref if isinstance(ref, str) else ref["source"]
            if service.get("read_only"):
                assert "file" in doc["secrets"][source], (name, source)


def test_install_writes_every_secret_file_from_env(tmp_path):
    files = {s["file"].removeprefix("./secrets/") for s in _compose()["secrets"].values() if "file" in s}
    files.discard("ad_admin_password")  # its own file (install.sh dc_save), not in .env
    (tmp_path / ".env").write_text('SMP_DNS_SYNC_TOKEN=dns-tok\nSMP_FRP_TOKEN="frp-tok"\n')
    script = f'source "{COMPOSE.parent / "install.sh"}"; env_secrets'
    r = subprocess.run(["bash", "-c", script], cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    written = {p.name: p for p in (tmp_path / "secrets").iterdir()}
    assert set(written) == files == {"dns_sync_token", "frp_token", "cloudflare_api_token"}
    assert written["dns_sync_token"].read_text() == "dns-tok"
    assert written["frp_token"].read_text() == "frp-tok"  # without the quotes, as compose reads .env
    assert written["cloudflare_api_token"].read_text() == ""  # not set: an empty file (compose needs it to exist)
    assert stat.S_IMODE((tmp_path / "secrets").stat().st_mode) == 0o700
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o644 for p in written.values())  # (uid 10001 and root read them)


def test_the_server_reads_its_secrets_from_the_files(tmp_path):
    from smp.core.config import Settings

    (tmp_path / "pw").write_text("p@ss/word\n")
    (tmp_path / "tok").write_text("sync-token\n")
    s = Settings(database_url="postgresql+asyncpg://smp@db:5432/smp", database_password_file=str(tmp_path / "pw"),
                 dns_sync_token="", dns_sync_token_file=str(tmp_path / "tok"))
    assert make_url(s.database_url).password == "p@ss/word" and make_url(s.database_url).host == "db"
    assert s.dns_sync_token == "sync-token"
    # a missing file is not set: the settings' own checks say so (`smp preflight`), instead of a traceback
    s = Settings(dns_sync_token="", dns_sync_token_file=str(tmp_path / "nope"), secret_key="",
                 secret_key_file=str(tmp_path / "nope"))
    assert s.dns_sync_token == "" and s.secret_key_problem() == "SMP_SECRET_KEY (or SMP_SECRET_KEY_FILE) is not set"
    env = _compose()["services"]["server"]["environment"]
    assert env["SMP_DATABASE_PASSWORD_FILE"] == "/run/secrets/smp_db_password" and "@db:" in env["SMP_DATABASE_URL"]
    assert make_url(env["SMP_DATABASE_URL"]).password is None
