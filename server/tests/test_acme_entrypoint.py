# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""acme/entrypoint.sh against a fake lego (SMP_ACME_LEGO), one cycle each (SMP_ACME_ONCE=1), without Docker.

The script's two fixed paths (/etc/nginx/certs, /run/acme) point into tmp_path in a copy of it. The fake logs its
arguments (and for `migrate` its working directory and stdin), and `run` writes the certificate lineage."""

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "acme" / "entrypoint.sh"
SH = shutil.which("dash") or shutil.which("sh") or "sh"
pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs sh")

FAKE = """#!/bin/sh
echo "$*" >>"$LOG"
case $1 in
    migrate) echo "cwd=$PWD stdin=$(cat)" >>"$LOG"
             a=$(find "$3/accounts" -path '*/keys/*.key'); mv "$a" "${a%/keys/*}/"; rmdir "${a%/*}" ;;
    run) mkdir -p "$3/certificates"; echo "crt $*" >"$3/certificates/smp.example.org.crt"
         echo key >"$3/certificates/smp.example.org.key" ;;
esac
"""


def cycle(tmp_path: Path, names: str = "", **state: str) -> tuple[list[str], subprocess.CompletedProcess[str]]:
    """One cycle; state maps a path under nginx/certs/acme/ to its content. Returns (the lego calls, the result)."""
    certs, run = tmp_path / "certs", tmp_path / "run"
    run.mkdir()
    for rel, text in state.items():
        (certs / "acme" / rel).parent.mkdir(parents=True, exist_ok=True)
        (certs / "acme" / rel).write_text(text)
    script = tmp_path / "entrypoint.sh"
    script.write_text(SCRIPT.read_text().replace("/etc/nginx/certs", str(certs)).replace("/run/acme", str(run)))
    fake = tmp_path / "lego"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    env = {"PATH": "/usr/bin:/bin", "LOG": str(tmp_path / "log"), "SMP_ACME_LEGO": str(fake), "SMP_ACME_ONCE": "1",
           "SMP_CERT_MODE": "letsencrypt-cloudflare", "SMP_PUBLIC_HOSTNAME": "smp.example.org", "SMP_CERT_NAMES": names,
           "SMP_ACME_EMAIL": "admin@example.org", "CF_DNS_API_TOKEN": "t"}
    r = subprocess.run([SH, str(script)], capture_output=True, text=True, timeout=30, env=env)
    log = tmp_path / "log"
    return (log.read_text().splitlines() if log.exists() else []), r


def test_first_issue_runs_lego_v5_run_and_installs_the_certificate(tmp_path: Path) -> None:
    calls, r = cycle(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(calls) == 1
    assert calls[0].startswith(f"run --path {tmp_path}/certs/acme ")  # v5: the options follow the command
    assert "--domains smp.example.org --dns cloudflare --dns.propagation.disable-rns --key-type ec256" in calls[0]
    assert "--renew" not in calls[0]
    assert (tmp_path / "certs" / "fullchain.pem").read_text().startswith("crt run ")


def test_an_existing_certificate_is_only_renewed_when_due(tmp_path: Path) -> None:
    calls, r = cycle(tmp_path, **{"certificates/smp.example.org.crt": "old", "certificates/smp.example.org.key": "k"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(calls) == 1 and calls[0].startswith("run ") and calls[0].endswith(" --renew-days 30")


def test_changed_names_force_a_new_certificate(tmp_path: Path) -> None:
    calls, r = cycle(tmp_path, "smp.example.org,*.smp.example.org",
                     **{"certificates/smp.example.org.crt": "old", "certificates/smp.example.org.key": "k"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(calls) == 1 and calls[0].endswith(" --renew-force --no-random-sleep")
    assert "--domains smp.example.org --domains *.smp.example.org" in calls[0]
    assert (tmp_path / "certs" / "acme" / "names").read_text() == "smp.example.org *.smp.example.org"


def test_a_lego_v4_state_is_migrated_once_in_the_tmpfs(tmp_path: Path) -> None:
    key = "accounts/acme-v02.api.letsencrypt.org/admin@example.org/keys/admin@example.org.key"
    calls, r = cycle(tmp_path, **{key: "k", "certificates/smp.example.org.crt": "c", "certificates/smp.example.org.key": "k"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls[0] == f"migrate --path {tmp_path}/certs/acme"
    assert calls[1] == f"cwd={tmp_path}/run/migrate stdin=Y"  # its .yml note lands in the tmpfs, not the read-only root
    assert calls[2].startswith("run ") and calls[2].endswith(" --renew-days 30")
    assert not (tmp_path / "run" / "migrate").exists()
    # migrated: the next start does not migrate again
    shutil.rmtree(tmp_path / "run")
    (tmp_path / "log").unlink()
    calls, _ = cycle(tmp_path)
    assert [c.split()[0] for c in calls] == ["run"]
