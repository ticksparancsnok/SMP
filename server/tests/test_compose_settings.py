# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The server settings docker-compose.yml passes from .env: their fallbacks are the server's own defaults, and a
setting server/README.md documents either reaches the container or is listed there as not settable in Docker."""

import re
from pathlib import Path

import yaml

from smp.core.config import Settings

ROOT = Path(__file__).resolve().parents[2]
FALLBACK = re.compile(r"\$\{(SMP_\w+):-([^}]*)\}")


def _server_env() -> dict[str, str]:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    return {k: str(v) for k, v in compose["services"]["server"]["environment"].items()}


def _same(text: str, default: object) -> bool:
    if isinstance(default, bool):
        return text.lower() == str(default).lower()
    if isinstance(default, (int, float)):
        return float(text) == float(default)
    return text == ("" if default is None else str(default))


def test_compose_fallbacks_are_the_servers_defaults() -> None:
    fields = Settings.model_fields
    checked = 0
    for key, value in _server_env().items():
        m = FALLBACK.fullmatch(value)
        name = key.removeprefix("SMP_").lower()
        if not m or m.group(1) != key or name not in fields:
            continue
        if name in ("cookie_secure", "dns_sinkhole_url"):  # deliberately other than outside Docker (see the comments there)
            continue
        assert _same(m.group(2), fields[name].default), f"{key}: compose falls back to {m.group(2)!r}, the server to {fields[name].default!r}"
        checked += 1
    assert checked >= 8


# Documented in server/README.md but on purpose not passed by docker-compose.yml: the README says so.
NOT_IN_DOCKER = {
    "SMP_DB_ECHO",  # logs every statement with its values: debugging only
    "SMP_DEFAULT_ORG",  # the CLI's school before any exists; `smp bootstrap` names it
    "SMP_CORS_ORIGINS",  # the bundled nginx serves the UI and the API from one origin
    "SMP_SESSION_COOKIE_NAME",
}
# Not passed from .env either, but set otherwise: by the image, as a secret file, or only for `smp backup`.
SET_OTHERWISE = {"SMP_VERSION_FILE", "SMP_BACKUP_KEY", "SMP_BACKUP_KEY_FILE", "SMP_SECRET_KEY", "SMP_DNS_SYNC_TOKEN"}


def test_documented_settings_reach_the_container_or_say_they_dont() -> None:
    readme = (ROOT / "server" / "README.md").read_text(encoding="utf-8")
    documented = set(re.findall(r"^\| `(SMP_[A-Z0-9_]+)`", readme, flags=re.M))
    documented |= set(re.findall(r"^\| `SMP_[A-Z0-9_]+` / `(SMP_[A-Z0-9_]+)`", readme, flags=re.M))
    env = _server_env()
    image = (ROOT / "server" / "Dockerfile").read_text(encoding="utf-8")
    missing = sorted(k for k in documented if k not in env.keys() | NOT_IN_DOCKER | SET_OTHERWISE and k not in image)
    assert not missing, f"documented, but docker-compose.yml doesn't pass them: {missing}"
    for key in NOT_IN_DOCKER & documented:
        row = next(line for line in readme.splitlines() if f"`{key}`" in line)
        assert "not in Docker" in row, f"{key}: say in server/README.md that it can't be set in the Docker stack"
