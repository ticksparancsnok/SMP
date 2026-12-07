"""What the shipped docker-compose.yml must not expose: the server's secret key stays out of
the container's environment (where `docker inspect` and every process in the container would
see it; it reaches the server as a Compose secret, a file only the server's user can read),
and the database isn't published on the host (only docker-compose.dev-db.yml does that)."""

from pathlib import Path

import yaml

COMPOSE = Path(__file__).resolve().parents[2] / "docker-compose.yml"


def _compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text())


def test_the_secret_key_is_a_file_not_an_environment_variable():
    doc = _compose()
    server = doc["services"]["server"]
    env = server["environment"]
    assert "SMP_SECRET_KEY" not in env
    assert env["SMP_SECRET_KEY_FILE"] == "/run/secrets/smp_secret_key"
    (secret,) = [s for s in server["secrets"] if s["source"] == "smp_secret_key"]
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
