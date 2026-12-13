# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""upgrade.sh (its lock, the rollback after a failed upgrade) and tools/backup.sh (restore, pruning), without
Docker: a stand-in `docker` logs every call and answers from a folder of state files. No database needed."""

import io
import os
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("flock") is None or shutil.which("bzip2") is None,
    reason="needs bash, flock (util-linux) and bzip2",
)

# docker as the scripts call it. $FAKE holds: calls (the log), services (compose config --services), cid-<service>
# (its running container), stopped-<service> (after `compose stop`), revision (the database's), refuse (dc-restore
# --check refuses, as with a second domain controller). "decrypt" passes the file through as it is.
FAKE_DOCKER = r"""#!/bin/sh
echo "$*" >>"$FAKE/calls"
case "$*" in
    "compose config --services") cat "$FAKE/services" ;;
    "compose ps -q --status running "*)
        svc=${*##* }
        [ -e "$FAKE/stopped-$svc" ] || cat "$FAKE/cid-$svc" 2>/dev/null || true ;;
    "compose stop "*) for s in ${*#compose stop }; do touch "$FAKE/stopped-$s"; done ;;
    *"smp backup decrypt") cat ;;
    *"/smp/dc-restore "*" --check")
        cat >/dev/null
        if [ -e "$FAKE/refuse" ]; then echo "smp-dc: restore failed: the domain in the volume knows 2 domain controllers" >&2; exit 1; fi ;;
    *alembic_version*) cat "$FAKE/revision" ;;
    *) cat >/dev/null ;;
esac
"""


def dc_backup_file(path: Path) -> None:
    """What a domain controller backup decrypts to: a tar.bz2 with something in it."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:bz2") as tar:
        data = b"sam"
        info = tarfile.TarInfo("private/sam.ldb")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    path.write_bytes(buf.getvalue())


def folder(tmp_path: Path, services: str = "server\nsamba-dc\n") -> tuple[Path, dict[str, str]]:
    """An SMP install folder with the real scripts, a stub install.sh, and the stand-in docker first on PATH."""
    smp = tmp_path / "smp"
    for rel in ("upgrade.sh", "tools/backup.sh", "tools/db-backup.sh", "tools/release.sh", "tools/version.sh"):
        (smp / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, smp / rel)
    (smp / "Version.toml").write_text('[release]\nversion = "1.1.0"\n')
    # --fetch (upgrade.sh's download) fails: nothing after the checks and the lock is wanted
    (smp / "install.sh").write_text('#!/usr/bin/env bash\necho "install.sh $*"\n[ "${1:-}" != --fetch ]\n')
    (smp / "docker-compose.yml").write_text("services: {}\n")
    (smp / ".smp-manifest").write_text("")
    (smp / ".env").write_text("SMP_BACKUP_KEY=" + "k" * 40 + "\n")
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "services").write_text(services)
    (fake / "revision").write_text("0042\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(FAKE_DOCKER)
    (bin_dir / "docker").chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE": str(fake), "SMP_BACKUP_NO_REPORT": "1"}
    return smp, env


def calls(tmp_path: Path) -> list[str]:
    log = tmp_path / "fake" / "calls"
    return log.read_text().splitlines() if log.exists() else []


def installed_version(smp: Path) -> str:
    return subprocess.run(["sh", "tools/version.sh", "release"], cwd=smp, capture_output=True, text=True, check=True).stdout.strip()


# ---- upgrade.sh: one run at a time

def hold_lock(smp: Path, note: str, then: str = "sleep 30") -> subprocess.Popen[str]:
    """Holds backups/.lock with `note` in it, as a backup or an upgrade does, until `then` has run."""
    (smp / "backups").mkdir(exist_ok=True)
    p = subprocess.Popen(["bash", "-c", f'exec 9>>backups/.lock; flock 9; printf "%s\\n" "{note}" >backups/.lock; echo locked; {then}'],
                         cwd=smp, stdout=subprocess.PIPE, text=True)
    assert p.stdout is not None and p.stdout.readline().strip() == "locked"
    return p


def test_a_second_upgrade_stops_at_once_instead_of_waiting(tmp_path):
    smp, env = folder(tmp_path)
    holder = hold_lock(smp, "upgrade, pid 1, since 2026-01-01 03:00:00")
    try:
        start = time.monotonic()
        r = subprocess.run(["bash", "upgrade.sh", "--yes"], cwd=smp, env=env, capture_output=True, text=True, timeout=30)
        assert time.monotonic() - start < 10
    finally:
        holder.kill()
        holder.wait()
    assert r.returncode == 1
    assert "another ./upgrade.sh is running" in r.stderr and "upgrade, pid 1" in r.stderr
    assert "installed:" not in r.stdout  # it stopped before reading anything of the installation


def test_an_upgrade_that_waited_for_a_backup_reads_the_version_after_the_wait(tmp_path):
    smp, env = folder(tmp_path)
    # What finishes while this run waits: an upgrade to another version (as if it had held the lock as a backup).
    (tmp_path / "next.toml").write_text('[release]\nversion = "9.9.9"\n')
    holder = hold_lock(smp, "backup, pid 1, since 2026-01-01 03:00:00", f'sleep 2; cp "{tmp_path / "next.toml"}" Version.toml')
    try:
        r = subprocess.run(["bash", "upgrade.sh", "--yes"], cwd=smp, env=env, capture_output=True, text=True, timeout=60)
    finally:
        holder.wait(timeout=30)
    assert "a scheduled backup is running; waiting" in r.stdout
    assert "installed: SMP 9.9.9" in r.stdout
    assert (smp / "backups" / ".lock").read_text().startswith("upgrade, pid ")  # it says who holds the lock now


# ---- upgrade.sh: going back after a failed upgrade

def upgrade_backup(smp: Path, containers: str, units: tuple[str, ...] = ()) -> Path:
    d = smp / "backups" / "20260101-030000-from-1.0.0"
    d.mkdir(parents=True)
    for n in ("added", "changed", "removed"):
        (d / f"{n}-files.txt").write_text("")
    (d / "installed-version").write_text("1.0.0\n")
    (d / "db-revision").write_text("0042\n")  # the database's now: no migration ran, it is kept
    (d / "dc-containers").write_text(containers)
    dc_backup_file(d / "domain.smpbackup")
    for slug in units:
        dc_backup_file(d / f"domain-{slug}.smpbackup")
    return d


def auto_rollback(smp: Path, env: dict[str, str], backup: Path) -> subprocess.CompletedProcess[str]:
    script = f'source upgrade.sh; source tools/db-backup.sh; rollback_to "{backup.relative_to(smp)}" 1.1.0 yes auto'
    return subprocess.run(["bash", "-c", script], cwd=smp, env=env, capture_output=True, text=True, timeout=60)


def test_a_failed_build_keeps_the_domain_controller_that_still_runs(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")  # the same container as before the upgrade
    r = auto_rollback(smp, env, upgrade_backup(smp, "samba-dc c0ffee\n"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "domain:    kept as it is" in r.stdout
    log = calls(tmp_path)
    assert "compose stop samba-dc" not in log
    assert not [c for c in log if "/smp/dc-restore" in c]
    assert "install.sh --local" in r.stdout and (smp / "backups" / "20260101-030000-from-1.0.0" / "ROLLED-BACK").exists()


def test_a_replaced_domain_controller_goes_back_to_its_backup(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("beef00\n")  # `up -d` had started a new one
    r = auto_rollback(smp, env, upgrade_backup(smp, "samba-dc c0ffee\n"))
    assert r.returncode == 0, r.stdout + r.stderr
    log = calls(tmp_path)
    assert any(c.endswith("--entrypoint /smp/dc-restore samba-dc --check") for c in log)  # checked first
    assert "compose stop samba-dc" in log
    assert log.index("compose stop samba-dc") < [i for i, c in enumerate(log) if c.endswith("/smp/dc-restore samba-dc")][0]
    assert "domain controller restored" in r.stdout


def test_a_domain_controller_the_restore_would_refuse_is_left_alone(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("beef00\n")
    (tmp_path / "fake" / "refuse").write_text("")
    r = auto_rollback(smp, env, upgrade_backup(smp, "samba-dc c0ffee\n"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "knows 2 domain controllers" in r.stderr and "It is left as it is" in r.stdout
    assert "compose stop samba-dc" not in calls(tmp_path)


def test_only_the_units_whose_container_was_replaced_go_back(tmp_path):
    smp, env = folder(tmp_path, "server\nsamba-dc\nsamba-dc-a\nsamba-dc-b\n")
    fake = tmp_path / "fake"
    for svc, cid in (("samba-dc", "c0"), ("samba-dc-a", "a0"), ("samba-dc-b", "b1")):
        (fake / f"cid-{svc}").write_text(cid + "\n")
    r = auto_rollback(smp, env, upgrade_backup(smp, "samba-dc c0\nsamba-dc-a a0\nsamba-dc-b b0\n", ("a", "b")))
    assert r.returncode == 0, r.stdout + r.stderr
    log = calls(tmp_path)
    assert "compose stop samba-dc-b" in log and any(c.endswith("/smp/dc-restore samba-dc-b") for c in log)
    assert "compose stop samba-dc-a" not in log and not [c for c in log if "dc-restore samba-dc-a" in c]
    assert "compose stop samba-dc" not in log
    assert "units:     kept as they are (the upgrade hadn't replaced their containers): samba-dc-a" in r.stdout


def test_a_manual_rollback_still_restores_the_domain_controller(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")  # unchanged, but a manual rollback goes back anyway
    backup = upgrade_backup(smp, "samba-dc c0ffee\n")
    script = f'source upgrade.sh; source tools/db-backup.sh; rollback_to "{backup.relative_to(smp)}" 1.1.0 yes manual'
    r = subprocess.run(["bash", "-c", script], cwd=smp, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "compose stop samba-dc" in calls(tmp_path)


def test_a_manual_rollback_with_yes_stops_before_anything_if_the_domain_controller_would_be_refused(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "refuse").write_text("")
    backup = upgrade_backup(smp, "samba-dc c0ffee\n")
    script = f'source upgrade.sh; source tools/db-backup.sh; rollback_to "{backup.relative_to(smp)}" 1.1.0 yes manual'
    r = subprocess.run(["bash", "-c", script], cwd=smp, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "nothing was changed" in r.stderr
    assert not [c for c in calls(tmp_path) if c.startswith(("compose stop", "compose build"))]


# ---- tools/backup.sh --restore

def scheduled_backup(smp: Path, name: str = "20260101-030000") -> Path:
    d = smp / "backups" / "scheduled" / name
    d.mkdir(parents=True)
    (d / "database.smpbackup").write_text("dump")
    (d / "installed-version").write_text(installed_version(smp) + "\n")
    dc_backup_file(d / "domain.smpbackup")
    return d


def restore(smp: Path, env: dict[str, str], backup: Path, assume_yes: str, answers: str = "") -> subprocess.CompletedProcess[str]:
    script = f'source tools/backup.sh; here=$(pwd -P); restore_backup "{backup}" {assume_yes} "$here"'
    return subprocess.run(["bash", "-c", script], cwd=smp, env=env, input=answers, capture_output=True, text=True, timeout=60)


def test_restore_with_a_domain_controller_that_would_be_refused_stops_before_anything(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    (tmp_path / "fake" / "refuse").write_text("")
    r = restore(smp, env, scheduled_backup(smp), "yes")
    assert r.returncode == 1
    assert "knows 2 domain controllers" in r.stderr and "nothing was changed" in r.stderr
    log = calls(tmp_path)
    assert not [c for c in log if c.startswith("compose stop")]  # SMP and the domain controller keep running
    assert not [c for c in log if "pg_restore -U" in c]  # the database was not touched


def test_restore_can_put_back_only_the_database(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    (tmp_path / "fake" / "refuse").write_text("")
    r = restore(smp, env, scheduled_backup(smp), "no", "y\ny\n")  # restore? only the database?
    assert r.returncode == 0, r.stdout + r.stderr
    log = calls(tmp_path)
    assert "compose stop server" in log and "compose stop samba-dc" not in log
    assert not [c for c in log if c.endswith("/smp/dc-restore samba-dc")]
    assert "install.sh --local" in r.stdout


def test_restore_checks_the_domain_controller_and_then_restores_it(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    r = restore(smp, env, scheduled_backup(smp), "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    log = calls(tmp_path)
    check = [i for i, c in enumerate(log) if c.endswith("/smp/dc-restore samba-dc --check")]
    assert check and check[0] < log.index("compose stop server") < log.index("compose stop samba-dc")
    assert (smp / "backups" / ".lock").read_text().startswith("restore, pid ")


# ---- tools/backup.sh: pruning

def aged(d: Path, days: int) -> None:
    t = time.time() - days * 86400
    os.utime(d, (t, t))


def prune(smp: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", "-c", "source tools/backup.sh; prune 14"], cwd=smp, env=env, capture_output=True, text=True, timeout=30)


def made(smp: Path, name: str, cluster: str | None, days: int) -> Path:
    d = smp / "backups" / "scheduled" / name
    d.mkdir(parents=True)
    (d / "database.smpbackup").write_text("dump")
    if cluster is not None:
        (d / "db-cluster").write_text(cluster + "\n")
    aged(d, days)
    return d


def test_backups_copied_from_another_server_are_not_pruned(tmp_path):
    smp, env = folder(tmp_path)
    # A rebuilt server: the old server's backups copied back with their dates, and the new install's first run.
    old = [made(smp, f"2026010{i}-030000", "7300000000000000001", 60 - i) for i in range(1, 4)]
    legacy = made(smp, "20251201-030000", None, 90)  # from before db-cluster was recorded: by its age, as before
    made(smp, "20261213-030000", "7400000000000000002", 0)
    r = prune(smp, env)
    assert r.returncode == 0, r.stderr
    assert all(d.exists() for d in old)
    assert not legacy.exists()
    assert "3 scheduled backup(s) of another database server" in r.stdout


def test_old_backups_of_the_same_server_are_pruned(tmp_path):
    smp, env = folder(tmp_path)
    old = made(smp, "20260101-030000", "7300000000000000001", 30)
    young = made(smp, "20261210-030000", "7300000000000000001", 3)
    made(smp, "20261213-030000", "7300000000000000001", 0)
    r = prune(smp, env)
    assert r.returncode == 0, r.stderr
    assert not old.exists() and young.exists()
    assert "of another database server" not in r.stdout
