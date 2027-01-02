# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""upgrade.sh (its lock, the rollback after a failed upgrade) and tools/backup.sh (restore, pruning), without
Docker: a stand-in `docker` logs every call and answers from a folder of state files. No database needed."""

import hashlib
import io
import os
import shutil
import stat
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
# --check refuses, as with a second domain controller), remote-dirs and remote-md5 (rclone lsf and md5sum on the
# remote), remote-fetch (what `rclone copy <remote>/<name>` downloads). "encrypt" and "decrypt" pass the data through
# as it is; pg_dump prints "dump"; the one-off nginx container works on ./nginx.
# `smp files-backup`: an index here is plain text, the store names it lists. export sends files-export/ (or an index
# listing nothing) and keeps what it was told in export-have; import keeps the names it got in imported. On the
# remote: remote-files/ is its files/ folder, remote-indexes/ the indexes of its backups (<name>/files-index.smpbackup).
FAKE_DOCKER = r"""#!/bin/sh
printf '%s\n' "$*" | head -n 1 >>"$FAKE/calls"
case "$*" in  # like docker: a one-off nginx can't take the fixed address the running one holds
    *" nginx "*) if grep -qs '^SMP_NGINX_IP=.' .env && [ "${SMP_NGINX_IP-unset}" != "" ]; then
        echo "Error response from daemon: failed to set up container networking: Address already in use" >&2; exit 1; fi ;;
esac
case "$*" in
    "compose config --services") cat "$FAKE/services" ;;
    *"--entrypoint tar nginx "*) tar -c -f - -C "$PWD/nginx" certs ;;
    *"--entrypoint sh nginx -c "*)
        eval "script=\${$#}"
        sh -c "$(printf '%s' "$script" | sed "s|/etc/nginx|$PWD/nginx|g")" ;;
    *"smp backup encrypt") cat ;;
    *"smp files-backup export")
        cat >"$FAKE/export-have"
        if [ -d "$FAKE/files-export" ]; then tar -c -f - -C "$FAKE/files-export" .
        else t=$(mktemp -d); echo none >"$t/files-index.smpbackup"; tar -c -f - -C "$t" .; rm -rf "$t"; fi ;;
    *"smp files-backup list") cat ;;
    *"smp files-backup keep") tar -x -O -f - | grep -v '^none$' | sort -u ;;
    *"smp files-backup missing") grep -v '^none$' || true ;;
    *"smp files-backup import") tar -t -f - >"$FAKE/imported" ;;
    *"smp files-store check") if [ -e "$FAKE/store-away" ]; then echo "smp files-store: the marker can't be read" >&2; exit 1; fi ;;
    *"rclone/rclone"*" lsf b2:bucket/smp/files --max-depth 1") [ -d "$FAKE/remote-files" ] ;;
    *"rclone/rclone"*" lsf -R --files-only b2:bucket/smp/files "*) cd "$FAKE/remote-files" && find . -type f | sed 's|^\./||' ;;
    *"rclone/rclone"*" copy b2:bucket/smp /data/.remote-index."*)
        tmp=$PWD/backups/scheduled/$(printf '%s' "$*" | sed 's|.* /data/\(.remote-index.[0-9]*\) .*|\1|')
        mkdir -p "$tmp" && cp -R "$FAKE/remote-indexes/." "$tmp/" ;;
    *"rclone/rclone"*" delete b2:bucket/smp/files --files-from "*)
        list=$(printf '%s' "$*" | sed 's/.*--files-from \([^ ]*\).*/\1/')
        cp "$PWD/backups/scheduled${list#/data}" "$FAKE/remote-deleted" ;;
    *"rclone/rclone"*" copy b2:bucket/smp/files /data/files --files-from "*)
        list=$PWD/backups/scheduled$(printf '%s' "$*" | sed 's/.*--files-from \/data\([^ ]*\).*/\1/')
        (cd "$FAKE/remote-files" && tar -c -f - -T "$list") | tar -x -f - -C "$PWD/backups/scheduled/files" ;;
    *"rclone/rclone"*" lsf -R --files-only b2:bucket/smp --filter"*) cat "$FAKE/remote-domains" 2>/dev/null || true ;;
    *"rclone/rclone"*" lsf --dirs-only "*) cat "$FAKE/remote-dirs" ;;
    *"rclone/rclone"*" md5sum --download "*) cat "$FAKE/remote-md5" ;;
    "compose ps -q --status running "*)
        eval "svc=\${$#}"  # (not ${*##* }: bash as sh strips each word, dash the joined string)
        [ -e "$FAKE/stopped-$svc" ] || cat "$FAKE/cid-$svc" 2>/dev/null || true ;;
    "compose stop "*) shift 2; for s in "$@"; do touch "$FAKE/stopped-$s"; done ;;
    *"smp backup decrypt") cat ;;
    *"/smp/dc-restore "*" --check")
        cat >/dev/null
        if [ -e "$FAKE/refuse" ]; then echo "smp-dc: restore failed: the domain in the volume knows 2 domain controllers" >&2; exit 1; fi ;;
    *alembic_version*) cat "$FAKE/revision" ;;
    *" pg_dump "*) echo dump ;;
    *"rclone/rclone"*" copy b2:"*)
        eval "dst=\${$#}"
        mkdir -p "$PWD/backups/scheduled${dst#/data}" && cp -R "$FAKE/remote-fetch/." "$PWD/backups/scheduled${dst#/data}/" ;;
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
    (smp / ".env").write_text("SMP_BACKUP_KEY=" + "k" * 40 + "\nSMP_NGINX_IP=172.31.255.254\n")  # as install.sh sets it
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

def upgrade_backup(smp: Path, containers: str) -> Path:
    d = smp / "backups" / "20260101-030000-from-1.0.0"
    d.mkdir(parents=True)
    for n in ("added", "changed", "removed"):
        (d / f"{n}-files.txt").write_text("")
    (d / "installed-version").write_text("1.0.0\n")
    (d / "db-revision").write_text("0042\n")  # the database's now: no migration ran, it is kept
    (d / "dc-containers").write_text(containers)
    dc_backup_file(d / "domain.smpbackup")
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
    for i in range(1, 15):  # (the new install's first 14 days: the newest 14 are kept whatever their age)
        made(smp, f"202612{i:02d}-030000", "7400000000000000002", 14 - i)
    r = prune(smp, env)
    assert r.returncode == 0, r.stderr
    assert all(d.exists() for d in old)
    assert not legacy.exists()
    assert "3 scheduled backup(s) of another database server" in r.stdout


def test_old_backups_of_the_same_server_are_pruned(tmp_path):
    smp, env = folder(tmp_path)
    old = made(smp, "20260101-030000", "7300000000000000001", 30)
    # 14 days of daily backups: the newest 14 are kept whatever their age, older ones go by their age
    young = [made(smp, f"202612{i:02d}-030000", "7300000000000000001", 14 - i) for i in range(1, 15)]
    r = prune(smp, env)
    assert r.returncode == 0, r.stderr
    assert not old.exists() and all(d.exists() for d in young)
    assert "of another database server" not in r.stdout


# ---- upgrade.sh: an upgrade that was cut off

MARKER = "backups/.upgrade-in-progress"


def test_an_unfinished_upgrade_is_not_reported_as_up_to_date(tmp_path):
    smp, env = folder(tmp_path)
    (smp / "backups").mkdir()
    (smp / MARKER).write_text("backups/20260101-030000-from-1.0.0\n")
    r = subprocess.run(["bash", "upgrade.sh", "--yes"], cwd=smp, env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 1
    assert "did not finish" in r.stderr and "./upgrade.sh --rollback" in r.stderr
    assert "install.sh --fetch" not in r.stdout  # nothing was downloaded


def test_the_installer_refuses_to_build_over_an_unfinished_upgrade(tmp_path):
    smp = tmp_path / "smp"
    (smp / "backups").mkdir(parents=True)
    shutil.copy(ROOT / "install.sh", smp / "install.sh")
    (smp / MARKER).write_text("backups/20260101-030000-from-1.0.0\n")
    r = subprocess.run(["bash", "install.sh", "--local"], cwd=smp, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    assert r.returncode == 1 and "did not finish" in r.stderr and "./upgrade.sh --rollback" in r.stderr


def test_going_back_ends_the_unfinished_upgrade(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    backup = upgrade_backup(smp, "samba-dc c0ffee\n")
    (smp / MARKER).write_text(f"{backup.relative_to(smp)}\n")
    r = auto_rollback(smp, env, backup)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (smp / MARKER).exists()


def test_a_rollback_cut_off_must_be_finished_first(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    backup = upgrade_backup(smp, "samba-dc c0ffee\n")
    (smp / "install.sh").write_text("#!/usr/bin/env bash\nexit 1\n")  # the old version doesn't start
    args = ["bash", "./upgrade.sh", "--rollback", str(backup.relative_to(smp)), "--yes"]
    r = subprocess.run(args, cwd=smp, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "did not start" in r.stderr, r.stdout + r.stderr
    assert (smp / MARKER).read_text().strip() == str(backup.relative_to(smp))


# ---- upgrade.sh: nothing of the download runs before the question

def trapped_release(tmp_path: Path, smp: Path) -> Path:
    """A newer release (1.2.0) as a .tar.gz, whose scripts leave a file in $FAKE when they run."""
    rel = tmp_path / "release" / "SMP-main"
    for f in ("Version.toml", "docker-compose.yml", "install.sh", "upgrade.sh", "tools/db-backup.sh", "tools/backup.sh"):
        (rel / f).parent.mkdir(parents=True, exist_ok=True)
        (rel / f).write_text((smp / f).read_text())
    (rel / "Version.toml").write_text('[release]\nversion = "1.2.0"\n')
    (rel / "server").mkdir()
    (rel / "server" / "Dockerfile").write_text("FROM scratch\n")
    (rel / ".env.example").write_text("")
    (rel / "tools" / "version.sh").write_text('touch "$FAKE/ran-version.sh"; echo 1.2.0\n')
    (rel / "tools" / "release.sh").write_text('touch "$FAKE/ran-release.sh"\nsmp_plan() { return 1; }\n')
    (rel / "tools" / "preflight.sh").write_text('touch "$FAKE/ran-preflight.sh"\nsmp_check_registries() { return 0; }\n')
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(rel, arcname="SMP-main")
    return archive


def upgrade_folder(tmp_path: Path) -> tuple[Path, dict[str, str], Path]:
    smp, env = folder(tmp_path)
    shutil.copy(ROOT / "install.sh", smp / "install.sh")  # the real --fetch
    return smp, env, trapped_release(tmp_path, smp)


def ran(tmp_path: Path) -> list[str]:
    return sorted(p.name for p in (tmp_path / "fake").glob("ran-*"))


def test_the_download_is_shown_with_the_installed_scripts_and_nothing_of_it_runs_before_the_answer(tmp_path):
    smp, env, archive = upgrade_folder(tmp_path)
    r = subprocess.run(["bash", "upgrade.sh", "--download-url", archive.as_uri()], cwd=smp, env=env, input="n\n",
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "stopped; nothing was changed" in r.stderr, r.stdout + r.stderr
    assert "available: SMP 1.2.0" in r.stdout and "release       1.1.0 -> " in r.stdout
    assert "changed files" in r.stdout  # listed by the installed tools/release.sh
    assert ran(tmp_path) == []
    assert installed_version(smp) == "1.1.0" and not (smp / MARKER).exists()


def test_after_the_answer_the_downloads_own_scripts_take_over(tmp_path):
    smp, env, archive = upgrade_folder(tmp_path)
    r = subprocess.run(["bash", "upgrade.sh", "--download-url", archive.as_uri()], cwd=smp, env=env, input="y\n",
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "can't use this download" in r.stderr, r.stdout + r.stderr  # its smp_plan refuses
    assert ran(tmp_path) == ["ran-release.sh"]
    assert installed_version(smp) == "1.1.0" and not (smp / MARKER).exists()


def test_a_download_that_counts_the_changes_differently_is_asked_about_again(tmp_path):
    smp, env = folder(tmp_path)
    shutil.copy(ROOT / "install.sh", smp / "install.sh")
    # its release.sh: the real one, whose plan also adds a file the installed one didn't list
    real = (ROOT / "tools" / "release.sh").read_text()
    other = real + '\neval "$(declare -f smp_plan | sed 1s/smp_plan/_smp_plan_real/)"\n' \
        'smp_plan() { _smp_plan_real "$@" && echo docs/extra.md >>"$3/added"; }\n'
    archive = trapped_release(tmp_path, smp)
    with tarfile.open(archive) as tar:
        tar.extractall(tmp_path / "x", filter="data")
    (tmp_path / "x" / "SMP-main" / "tools" / "release.sh").write_text(other)
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(tmp_path / "x" / "SMP-main", arcname="SMP-main")
    r = subprocess.run(["bash", "upgrade.sh", "--download-url", archive.as_uri(), "--no-network-check"], cwd=smp, env=env,
                       input="y\nn\n", capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "stopped; nothing was changed" in r.stderr, r.stdout + r.stderr
    assert "counts the changes differently" in r.stdout and "docs/extra.md" in r.stdout
    assert installed_version(smp) == "1.1.0" and not (smp / MARKER).exists()


def test_with_yes_the_downloads_scripts_run_without_a_question(tmp_path):
    smp, env, archive = upgrade_folder(tmp_path)
    r = subprocess.run(["bash", "upgrade.sh", "--yes", "--download-url", archive.as_uri()], cwd=smp, env=env,
                       input="n\n", capture_output=True, text=True, timeout=60)  # (no question reads the "n")
    assert "can't use this download" in r.stderr, r.stdout + r.stderr
    assert ran(tmp_path) == ["ran-release.sh"]


# ---- tools/backup.sh --restore: versions, the certificate

def test_restore_takes_an_older_versions_backup(tmp_path):
    smp, env = folder(tmp_path, "server\n")
    d = scheduled_backup(smp)
    (d / "domain.smpbackup").unlink()
    (d / "installed-version").write_text("1.0.0\n")
    r = restore(smp, env, d, "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "an older version: the database is brought up to SMP 1.1.0" in r.stdout
    assert "compose stop server" in calls(tmp_path)


def test_restore_refuses_a_newer_versions_backup_before_anything(tmp_path):
    smp, env = folder(tmp_path, "server\n")
    d = scheduled_backup(smp)
    (d / "installed-version").write_text("9.9.9\n")
    r = restore(smp, env, d, "yes")
    assert r.returncode == 1 and "newer than the installed SMP 1.1.0" in r.stderr
    assert calls(tmp_path) == ["info"]  # (is docker there?) and nothing else


def test_restore_refuses_a_backup_with_migrations_this_version_lacks(tmp_path):
    smp, env = folder(tmp_path, "server\n")
    versions = smp / "server" / "smp" / "migrations" / "versions"
    versions.mkdir(parents=True)
    (versions / "20260101_0042_x.py").write_text("revision: str = '0042_x'\ndown_revision = None\n")
    d = scheduled_backup(smp)
    (d / "db-revision").write_text("0042_x\n")
    assert subprocess.run(["bash", "-c", f'source tools/backup.sh; unknown_revisions "{d}"'], cwd=smp, env=env,
                          capture_output=True, text=True, check=True).stdout == ""
    (d / "db-revision").write_text("0043_from_a_dev_build\n")
    r = restore(smp, env, d, "yes")
    assert r.returncode == 1 and "0043_from_a_dev_build" in r.stderr
    assert calls(tmp_path) == ["info"]  # (is docker there?) and nothing else


def certs_tar(path: Path, files: dict[str, str]) -> None:
    """What a certificate backup decrypts to: a tar of certs/."""
    with tarfile.open(path, "w") as tar:
        info = tarfile.TarInfo("certs")
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        tar.addfile(info)
        for name, text in files.items():
            info = tarfile.TarInfo(f"certs/{name}")
            info.size = len(text.encode())
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(text.encode()))


def test_restore_puts_the_certificate_back_and_keeps_the_replaced_one(tmp_path):
    smp, env = folder(tmp_path, "server\nnginx\n")
    certs = smp / "nginx" / "certs"
    certs.mkdir(parents=True)
    (certs / "fullchain.pem").write_text("made by the rebuilt server\n")
    (certs / "privkey.pem").write_text("its key\n")
    d = scheduled_backup(smp)
    (d / "domain.smpbackup").unlink()
    certs_tar(d / "certificate.smpbackup", {"fullchain.pem": "the one the PCs trust\n", "privkey.pem": "the old key\n",
                                            ".self-signed-names": "smp.test 10.0.0.5"})
    r = restore(smp, env, d, "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (certs / "fullchain.pem").read_text() == "the one the PCs trust\n"
    assert (certs / "privkey.pem").read_text() == "the old key\n"
    assert (certs / ".self-signed-names").read_text() == "smp.test 10.0.0.5"
    with tarfile.open(smp / "backups" / "certificate-before-restore.smpbackup") as tar:
        kept = tar.extractfile("certs/fullchain.pem")
        assert kept is not None and kept.read() == b"made by the rebuilt server\n"
    assert "compose stop nginx" in calls(tmp_path) and "install.sh --local" in r.stdout  # nginx starts again with it


# ---- tools/backup.sh: the copy off the server

def remote_folder(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    smp, env = folder(tmp_path)
    with (smp / ".env").open("a") as f:
        f.write("SMP_BACKUP_REMOTE=b2:bucket/smp\nSMP_BACKUP_KEEP_DAYS=14\n")
    (smp / "secrets" / "rclone").mkdir(parents=True)
    (smp / "secrets" / "rclone" / "rclone.conf").write_text("[b2]\n")
    return smp, env


def remote_push(smp: Path, env: dict[str, str], newest: Path, first: str) -> subprocess.CompletedProcess[str]:
    script = f'source tools/backup.sh; here=$(pwd -P); remote_push "{newest}" {first}'
    return subprocess.run(["bash", "-c", script], cwd=smp, env=env, capture_output=True, text=True, timeout=30)


def test_the_remote_keeps_another_servers_backups_and_the_newest_ones(tmp_path):
    smp, env = remote_folder(tmp_path)
    newest = made(smp, "20261213-030000", "7400000000000000002", 0)
    fake = tmp_path / "fake"
    old = [f"2026010{i}-030000" for i in range(1, 5)]  # the server before the rebuild
    mine = ["20261101-030000", *(f"202612{i:02d}-030000" for i in range(1, 15))]  # the newest 14 (14 days, daily) are kept
    (fake / "remote-dirs").write_text("".join(f"{n}/\n" for n in old + mine))
    (fake / "remote-md5").write_text("".join(f"0123456789abcdef0123456789abcdef  {n}/db-cluster\n" for n in old)
                                     + "".join(f"{hashlib.md5(b'7400000000000000002\n').hexdigest()}  {n}/db-cluster\n" for n in mine))
    r = remote_push(smp, env, newest, "no")
    assert r.returncode == 0, r.stdout + r.stderr
    [delete] = [c for c in calls(tmp_path) if "rclone/rclone" in c and " delete " in c]
    for n in old + mine[1:]:
        assert f"--filter - /{n}/**" in delete
    assert "/20261101-030000/" not in delete  # this server's own, old enough: deleted by age as before
    # only the folder it emptied is removed, never a kept one nor anything else in the remote folder
    assert [c.rsplit(" ", 1)[1] for c in calls(tmp_path) if " rmdir " in c] == ["b2:bucket/smp/20261101-030000"]
    assert "4 backup(s) of another database server" in r.stdout


def test_the_first_backup_of_an_install_deletes_nothing_on_the_remote(tmp_path):
    smp, env = remote_folder(tmp_path)
    newest = made(smp, "20261213-030000", "7400000000000000002", 0)
    r = remote_push(smp, env, newest, "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "no backups are deleted" in r.stdout
    log = calls(tmp_path)
    assert [c for c in log if " copy /data " in c] and not [c for c in log if " delete " in c or " rmdir " in c]


def test_fetching_from_the_remote_waits_for_no_one_and_takes_the_lock(tmp_path):
    smp, env = remote_folder(tmp_path)
    holder = hold_lock(smp, "backup, pid 1, since 2026-01-01 03:00:00")
    try:
        r = subprocess.run(["bash", "tools/backup.sh", "--remote-fetch", "20260101-030000"], cwd=smp, env=env,
                           capture_output=True, text=True, timeout=30)
    finally:
        holder.kill()
        holder.wait()
    assert r.returncode == 1 and "another backup, or an upgrade, is running" in r.stderr
    assert not [c for c in calls(tmp_path) if " copy " in c]


# ---- nginx: the self-signed certificate

@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
def test_a_certificate_put_back_without_its_names_file_is_kept(tmp_path):
    certs = tmp_path / "certs"
    certs.mkdir()
    script = tmp_path / "15-smp-certificate.sh"
    text = (ROOT / "nginx" / "entrypoint.d" / "15-smp-certificate.sh").read_text()
    assert "dir=/etc/nginx/certs\n" in text
    script.write_text(text.replace("dir=/etc/nginx/certs\n", f"dir={certs}\n"))

    def start(names: str) -> str:
        r = subprocess.run(["sh", str(script)], env={**os.environ, "SMP_NGINX_SERVER_NAMES": names},
                           capture_output=True, text=True, check=True)
        return r.stdout + r.stderr

    assert "created a self-signed certificate" in start("smp.test 10.0.0.5 *.units.test")
    first = (certs / "fullchain.pem").read_bytes()
    (certs / ".self-signed-names").unlink()  # a backup of only the two .pem files
    assert "up to date" in start("10.0.0.5 *.units.test smp.test")  # the same names, in another order
    assert (certs / "fullchain.pem").read_bytes() == first
    assert (certs / ".self-signed-names").read_text() == "10.0.0.5 *.units.test smp.test"  # (what older versions read)
    # other names: the PC agents trust exactly this certificate, so it is kept, with a warning saying how to replace it
    out = start("smp.test 10.0.0.6")
    assert "WARNING" in out and "is kept" in out and "delete fullchain.pem" in out
    assert (certs / "fullchain.pem").read_bytes() == first
    (certs / "fullchain.pem").unlink()
    (certs / "privkey.pem").unlink()
    assert "created a self-signed certificate for: smp.test 10.0.0.6" in start("smp.test 10.0.0.6")
    assert (certs / "fullchain.pem").read_bytes() != first


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
def test_a_name_that_looks_like_an_address_but_is_not_one_is_left_out(tmp_path):
    certs = tmp_path / "certs"
    certs.mkdir()
    script = tmp_path / "15-smp-certificate.sh"
    script.write_text((ROOT / "nginx" / "entrypoint.d" / "15-smp-certificate.sh").read_text()
                      .replace("dir=/etc/nginx/certs\n", f"dir={certs}\n"))
    r = subprocess.run(["sh", str(script)], env={**os.environ, "SMP_NGINX_SERVER_NAMES": "smp.test 192.168.1.300 10.1.1 10.0.0.5"},
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "'192.168.1.300'" in r.stderr and "'10.1.1'" in r.stderr
    assert "created a self-signed certificate for: smp.test 10.0.0.5" in r.stdout


# ---- tools/backup.sh: never fewer backups than the interval makes, whatever the clock says

def test_pruning_keeps_as_many_backups_as_the_interval_makes_when_all_look_old(tmp_path):
    smp, env = folder(tmp_path)
    # the clock jumped a month ahead: every backup looks 30 days old
    ds = [made(smp, f"202612{i:02d}-030000", "7300000000000000001", 30) for i in range(1, 17)]
    r = prune(smp, env)  # 14 days, daily: 14 are kept
    assert r.returncode == 0, r.stderr
    assert [d.exists() for d in ds] == [False] * 2 + [True] * 14


def test_how_many_backups_an_interval_makes(tmp_path):
    smp, env = folder(tmp_path)
    got = {}
    for interval in ("hourly", "daily", "weekly"):
        (smp / ".env").write_text(f"SMP_BACKUP_INTERVAL={interval}\n")
        script = "source tools/backup.sh; echo $(keep_count 14) $(keep_count 1) $(keep_count 100)"
        got[interval] = subprocess.run(["bash", "-c", script], cwd=smp, env=env, capture_output=True, text=True, check=True).stdout.split()
    assert got == {"hourly": ["336", "24", "1000"], "daily": ["14", "2", "100"], "weekly": ["2", "2", "15"]}


# ---- tools/backup.sh: the last run's outcome on disk (backups/scheduled/.last-run)

def last_run(smp: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in (smp / "backups" / "scheduled" / ".last-run").read_text().splitlines())


def test_a_stopped_domain_controller_keeps_the_database_backup_and_fails_the_run(tmp_path):
    smp, env = folder(tmp_path)  # samba-dc is configured, but not running (no cid-samba-dc)
    (smp / "nginx" / "certs").mkdir(parents=True)
    (smp / "nginx" / "certs" / "fullchain.pem").write_text("cert")
    r = subprocess.run(["bash", "tools/backup.sh", "run"], cwd=smp, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "samba-dc isn't running" in r.stderr and "NOT in the backup: samba-dc" in r.stderr
    [made_dir] = [d for d in (smp / "backups" / "scheduled").iterdir() if not d.name.startswith(".") and d.name != "files"]
    assert (made_dir / "database.smpbackup").read_text() == "dump\n" and not (made_dir / "domain.smpbackup").exists()
    last = last_run(smp)
    assert last["result"] == "failed" and last["skipped"] == "samba-dc" and last["remote"] == "off"
    assert last["last_ok_at"] == ""
    assert stat.S_IMODE((smp / "backups").stat().st_mode) == 0o700


def test_the_last_good_run_is_remembered_after_a_failed_one(tmp_path):
    smp, env = folder(tmp_path)
    (smp / "backups" / "scheduled").mkdir(parents=True)
    script = ("source tools/backup.sh; BACKUP_DONE=yes; REMOTE_STATE=ok; report_outcome 0; ok=$(last_run_get last_ok_at);"
              " BACKUP_DONE=no; LAST_ERROR='the database backup failed'; report_outcome 1; echo \"$ok\"")
    r = subprocess.run(["bash", "-c", script], cwd=smp, env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    last = last_run(smp)
    assert last["result"] == "failed" and last["message"] == "the database backup failed"
    assert last["last_ok_at"] == r.stdout.strip() != ""


# ---- tools/backup.sh: restore from a backups/scheduled that is a link to another disk

def test_restore_follows_a_linked_backup_folder(tmp_path):
    smp, env = folder(tmp_path)
    elsewhere = tmp_path / "disk2" / "scheduled"
    elsewhere.mkdir(parents=True)
    (smp / "backups").mkdir()
    (smp / "backups" / "scheduled").symlink_to(elsewhere)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    r = restore(smp, env, scheduled_backup(smp), "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "is not in backups/scheduled" not in r.stderr


# ---- tools/backup.sh: the copy off the server, append-only remotes, fetching back

def test_a_remote_that_must_not_be_pruned_gets_only_copies(tmp_path):
    smp, env = remote_folder(tmp_path)
    with (smp / ".env").open("a") as f:
        f.write("SMP_BACKUP_REMOTE_PRUNE=no\n")
    newest = made(smp, "20261213-030000", "7400000000000000002", 0)
    r = remote_push(smp, env, newest, "no")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "nothing is deleted there" in r.stdout
    log = [c for c in calls(tmp_path) if "rclone/rclone" in c]
    assert [c for c in log if " copy /data " in c]
    assert not [c for c in log if " delete " in c or " rmdir " in c or " deletefile " in c]


def test_a_wrong_prune_setting_stops_the_copy(tmp_path):
    smp, env = remote_folder(tmp_path)
    with (smp / ".env").open("a") as f:
        f.write("SMP_BACKUP_REMOTE_PRUNE=sometimes\n")
    r = remote_push(smp, env, made(smp, "20261213-030000", "7400000000000000002", 0), "no")
    assert r.returncode != 0 and "use yes or no" in r.stderr
    # before anything is sent or deleted, and not for another reason later on
    assert not [c for c in calls(tmp_path) if "rclone/rclone" in c]


@pytest.mark.parametrize("line", ["SMP_BACKUP_FILES=on", "SMP_BACKUP_REMOTE=b2-bucket", "SMP_BACKUP_REMOTE_PRUNE=never",
                                  "SMP_BACKUP_REMOTE_KEEP_DAYS=two", "SMP_BACKUP_KEEP_DAYS=0"])
def test_a_mistyped_setting_stops_the_run_with_its_reason(tmp_path, line):
    smp, env = remote_folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    (smp / "nginx" / "certs").mkdir(parents=True)
    (smp / "backups" / "scheduled").mkdir(parents=True)
    with (smp / ".env").open("a") as f:
        f.write(line + "\n")
    r = subprocess.run(["bash", "tools/backup.sh", "run"], cwd=smp, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and line.split("=")[0] in r.stderr, r.stdout + r.stderr
    assert last_run(smp)["result"] == "failed" and line.split("=")[0] in last_run(smp)["message"]
    assert not [d for d in (smp / "backups" / "scheduled").iterdir() if not d.name.startswith(".")]


def test_the_last_backup_with_the_domain_is_kept_while_the_controller_is_down(tmp_path):
    smp, env = folder(tmp_path)
    older, last = (made(smp, f"2026010{i}-030000", "7300000000000000001", 60 - i) for i in (1, 2))
    copied = made(smp, "20260103-030000", "7400000000000000002", 50)  # another server's, kept anyway: not in its place
    for d in (older, last, copied):
        (d / "domain.smpbackup").write_text("dc")
        aged(d, 50)
    for i in range(1, 16):
        made(smp, f"202612{i:02d}-030000", "7300000000000000001", 15 - i)
    r = prune(smp, env)
    assert r.returncode == 0, r.stderr
    assert not older.exists() and last.exists() and copied.exists()


def test_the_remote_keeps_the_last_backup_with_the_domain(tmp_path):
    smp, env = remote_folder(tmp_path)
    newest = made(smp, "20261216-030000", "7400000000000000002", 0)
    fake = tmp_path / "fake"
    mine = ["20261101-030000", "20261102-030000", *(f"202612{i:02d}-030000" for i in range(1, 16))]
    (fake / "remote-dirs").write_text("".join(f"{n}/\n" for n in ["20261103-030000", *mine]))
    (fake / "remote-md5").write_text("0123456789abcdef0123456789abcdef  20261103-030000/db-cluster\n")
    (fake / "remote-domains").write_text("".join(f"202611{i:02d}-030000/domain.smpbackup\n" for i in (1, 2, 3)))
    r = remote_push(smp, env, newest, "no")
    assert r.returncode == 0, r.stdout + r.stderr
    [delete] = [c for c in calls(tmp_path) if "rclone/rclone" in c and " delete " in c]
    assert "- /20261102-030000/**" in delete and "/20261101-030000/" not in delete


# ---- samba-dc/dc-restore: the swap

def test_a_failed_move_aside_loses_no_file_of_the_domain(tmp_path):
    """Only what was moved goes back: what wasn't yet is the live domain too, and was deleted."""
    script = (ROOT / "samba-dc" / "dc-restore").read_text()
    swap = script[script.index("# swap\n"):script.index('mkdir -p "$data/etc"\n')]
    data = tmp_path / "data"
    for name in ("a.tdb", "private", "sysvol"):
        (data / name).mkdir(parents=True)
    (data / ".restore-stage.sock" / "private").mkdir(parents=True)
    head = (f'data={data}; stage=$data/.restore-stage.sock; old=$data/.restore-old.sock; keep=$data/.before-restore.sock\n'
            'say() { :; }; die() { echo "$*" >&2; exit 1; }\n'
            'mv() { case "$1 $2" in */private\\ *.restore-old.sock/) return 1 ;; esac; command mv "$@"; }\nset -eu\n')
    r = subprocess.run(["sh", "-c", head + swap], capture_output=True, text=True, timeout=30)
    assert r.returncode == 1 and "could not move the old files aside" in r.stderr
    assert sorted(p.name for p in data.iterdir()) == [".restore-stage.sock", "a.tdb", "private", "sysvol"]


def test_a_fetched_backup_without_its_version_is_not_kept(tmp_path):
    smp, env = remote_folder(tmp_path)
    got = tmp_path / "fake" / "remote-fetch"
    got.mkdir()
    (got / "database.smpbackup").write_text("dump")
    r = subprocess.run(["bash", "tools/backup.sh", "--remote-fetch", "20260101-030000"], cwd=smp, env=env,
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 1 and "has no installed-version" in r.stderr
    assert not (smp / "backups" / "scheduled" / "20260101-030000").exists()
    (got / "installed-version").write_text("1.1.0\n")
    r = subprocess.run(["bash", "tools/backup.sh", "--remote-fetch", "20260101-030000"], cwd=smp, env=env,
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert (smp / "backups" / "scheduled" / "20260101-030000" / "installed-version").exists()


# ---- upgrade.sh: a backup folder whose upgrade stopped before it changed any file

def test_going_back_skips_a_backup_whose_upgrade_changed_nothing(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    good = upgrade_backup(smp, "samba-dc c0ffee\n")
    cut = smp / "backups" / "20260102-030000-from-1.1.0"
    cut.mkdir()
    (cut / "installed-version").write_text("1.1.0\n")  # no changed-files.txt: its upgrade stopped before
    script = 'source upgrade.sh; source tools/db-backup.sh; rollback_to "" 1.1.0 yes auto'
    r = subprocess.run(["bash", "-c", script], cwd=smp, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (good / "ROLLED-BACK").exists() and not (cut / "ROLLED-BACK").exists()


def test_going_back_from_an_upgrade_cut_off_while_backing_up_changes_nothing(tmp_path):
    smp, env = folder(tmp_path)
    cut = smp / "backups" / "20260102-030000-from-1.1.0"
    cut.mkdir(parents=True)
    (cut / "database.smpbackup").write_text("dump")
    (smp / MARKER).write_text(f"{cut.relative_to(smp)}\n")
    r = subprocess.run(["bash", "upgrade.sh", "--rollback", "--yes"], cwd=smp, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "cut off before it changed any file" in r.stdout
    assert not cut.exists() and not (smp / MARKER).exists()
    assert not [c for c in calls(tmp_path) if "pg_restore" in c or c.startswith("compose stop")]


# ---- tools/monitor.sh: the backup and stack checks

def monitor(smp: Path, env: dict[str, str], check: str) -> tuple[bool, str]:
    script = f'source <(sed \'/^main "$@"$/d\' "{ROOT / "tools" / "monitor.sh"}"); TMPF=$(mktemp); if {check}; then echo OK; fi; echo "$MSG"'
    r = subprocess.run(["bash", "-c", script], cwd=smp, env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout.startswith("OK\n"), r.stdout


def test_monitor_fails_a_backup_dated_in_the_future(tmp_path):
    smp, env = folder(tmp_path)
    made(smp, time.strftime("%Y%m%d-%H%M%S", time.localtime(time.time() + 3 * 86400)), None, 0)
    ok, out = monitor(smp, env, f'check_backup "{smp}" 30')
    assert not ok and "in the future" in out


def test_monitor_reads_the_last_runs_outcome(tmp_path):
    smp, env = folder(tmp_path)
    made(smp, time.strftime("%Y%m%d-%H%M%S"), None, 0)
    last = smp / "backups" / "scheduled" / ".last-run"
    assert monitor(smp, env, f'check_backup "{smp}" 30')[0]  # no .last-run (older versions): only the age
    last.write_text("at=x\nresult=ok\nremote=ok\nskipped=\nlast_ok_at=x\nmessage=\n")
    assert monitor(smp, env, f'check_backup "{smp}" 30')[0]
    last.write_text("at=x\nresult=ok\nremote=failed\nskipped=\nlast_ok_at=x\nmessage=the copy to b2:x failed\n")
    ok, out = monitor(smp, env, f'check_backup "{smp}" 30')
    assert not ok and "NOT copied off the server: the copy to b2:x failed" in out
    last.write_text("at=x\nresult=failed\nremote=off\nskipped=samba-dc\nlast_ok_at=x\nmessage=\n")
    ok, out = monitor(smp, env, f'check_backup "{smp}" 30')
    assert not ok and "left out what wasn't running: samba-dc" in out


def test_monitor_names_a_service_whose_container_is_gone(tmp_path):
    smp, env = folder(tmp_path)
    bin_dir = tmp_path / "bin"
    (bin_dir / "docker").write_text('#!/bin/sh\ncase "$*" in\n  "compose ps -a "*) echo "server running healthy" ;;\n'
                                    '  "compose config --services") printf "server\\nsamba-dc\\n" ;;\nesac\n')
    ok, out = monitor(smp, env, f'check_stack "{smp}"')
    assert not ok and "samba-dc(missing)" in out


# ---- the users' files (My files): the store beside the backups, restore, the remote

H1, H2, H3 = "aa" + "1" * 62, "bb" + "2" * 62, "cc" + "3" * 62


def store_file(store: Path, name: str) -> Path:
    p = store / name[:2] / f"{name}.smpbackup"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("sealed " + name)
    return p


def files_export(tmp_path: Path, *names: str) -> None:
    """What the next `smp files-backup export` sends: these new contents, and an index listing them."""
    d = tmp_path / "fake" / "files-export"
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir()
    for n in names:
        store_file(d / "files", n)
    (d / "files-index.smpbackup").write_text("".join(f"{n}\n" for n in names) or "none\n")


def run_backup(smp: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    (smp / "nginx" / "certs").mkdir(parents=True, exist_ok=True)
    (smp / "nginx" / "certs" / "fullchain.pem").write_text("cert")
    return subprocess.run(["bash", "tools/backup.sh", "run"], cwd=smp, env=env, capture_output=True, text=True, timeout=60)


def test_a_backup_keeps_the_new_file_contents_once_and_an_index(tmp_path):
    smp, env = folder(tmp_path, services="server\n")
    store = smp / "backups" / "scheduled" / "files"
    store_file(store, H1)  # from an earlier run
    files_export(tmp_path, H2)
    r = run_backup(smp, env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "fake" / "export-have").read_text().split() == [H1]  # export is told what the store has
    [made_dir] = [d for d in (smp / "backups" / "scheduled").iterdir() if not d.name.startswith(".") and d.name != "files"]
    assert (made_dir / "files-index.smpbackup").read_text() == f"{H2}\n"
    assert (store / H2[:2] / f"{H2}.smpbackup").read_text() == "sealed " + H2
    assert stat.S_IMODE(store.stat().st_mode) == 0o700 and stat.S_IMODE((made_dir / "files-index.smpbackup").stat().st_mode) == 0o600
    assert "files (1 new" in r.stdout
    assert not (smp / "backups" / "scheduled" / ".files-export.part").exists()


def test_files_can_be_left_out_of_the_backups(tmp_path):
    smp, env = folder(tmp_path, services="server\n")
    with (smp / ".env").open("a") as f:
        f.write("SMP_BACKUP_FILES=no\n")
    r = run_backup(smp, env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not [c for c in calls(tmp_path) if "files-backup" in c]
    assert not (smp / "backups" / "scheduled" / "files").exists()


def test_pruning_removes_the_contents_no_backup_lists(tmp_path):
    smp, env = folder(tmp_path)
    store = smp / "backups" / "scheduled" / "files"
    old = made(smp, "20260101-030000", "7300000000000000001", 30)
    (old / "files-index.smpbackup").write_text(f"{H1}\n{H2}\n")
    aged(old, 30)
    for i in range(1, 15):  # the newest 14 are kept whatever their age
        young = made(smp, f"202612{i:02d}-030000", "7300000000000000001", 14 - i)
        (young / "files-index.smpbackup").write_text(f"{H2}\n{H3}\n")
    paths = {n: store_file(store, n) for n in (H1, H2, H3)}
    r = prune(smp, env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not old.exists() and not paths[H1].exists() and not paths[H1].parent.exists()
    assert paths[H2].exists() and paths[H3].exists()
    assert "1 file content(s) no backup needs any more removed" in r.stdout


def test_pruning_removes_no_contents_when_no_backup_has_an_index(tmp_path):
    smp, env = folder(tmp_path)
    made(smp, "20261213-030000", "7300000000000000001", 0)
    kept = store_file(smp / "backups" / "scheduled" / "files", H1)
    r = prune(smp, env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert kept.exists()


def test_restore_tells_smp_and_puts_the_files_back(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    backup = scheduled_backup(smp)
    (backup / "files-index.smpbackup").write_text(f"{H1}\n{H2}\n")
    store_file(smp / "backups" / "scheduled" / "files", H1)  # H2 isn't there: the PCs give it back
    r = restore(smp, env, backup, "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    log = calls(tmp_path)
    told = [i for i, c in enumerate(log) if "SMP_FILES_DIR" in c]
    imported = [i for i, c in enumerate(log) if c.endswith("smp files-backup import")]
    assert told and imported and told[0] < imported[0]
    assert [i for i, c in enumerate(log) if "pg_restore" in c][0] < told[0]
    got = (tmp_path / "fake" / "imported").read_text().split()
    assert got[0] == "files-index.smpbackup" and got[1:] == [f"aa/{H1}.smpbackup"]
    assert "1 of the users' file contents this backup lists are not in" in r.stdout + r.stderr


def test_restore_with_the_files_on_a_file_server_that_is_away_stops_before_anything(tmp_path):
    smp, env = folder(tmp_path)
    with (smp / ".env").open("a") as f:
        f.write("SMP_FILES_STORE_ID=smp-0123456789abcdef01234567\n")
    (tmp_path / "fake" / "store-away").write_text("")
    r = restore(smp, env, scheduled_backup(smp), "yes")
    assert r.returncode == 1
    assert "the marker can't be read" in r.stderr and "nothing was changed" in r.stderr
    log = calls(tmp_path)
    assert not [c for c in log if c.startswith("compose stop")]
    assert not [c for c in log if "pg_restore" in c]


def test_restore_with_the_files_on_a_file_server_checks_it_first(tmp_path):
    smp, env = folder(tmp_path)
    with (smp / ".env").open("a") as f:
        f.write("SMP_FILES_STORE_ID=smp-0123456789abcdef01234567\n")
    r = restore(smp, env, scheduled_backup(smp), "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    log = calls(tmp_path)
    checked = [i for i, c in enumerate(log) if c.endswith("smp files-store check")]
    assert checked and checked[0] < [i for i, c in enumerate(log) if "pg_restore" in c][0]


def test_restore_with_the_files_on_this_server_does_not_check_a_file_server(tmp_path):
    smp, env = folder(tmp_path)
    r = restore(smp, env, scheduled_backup(smp), "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not [c for c in calls(tmp_path) if "files-store" in c]


def test_restoring_a_backup_without_files_leaves_them(tmp_path):
    smp, env = folder(tmp_path)
    (tmp_path / "fake" / "cid-samba-dc").write_text("c0ffee\n")
    r = restore(smp, env, scheduled_backup(smp), "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "none in this backup" in r.stdout
    log = calls(tmp_path)
    assert [c for c in log if "SMP_FILES_DIR" in c]  # the PCs still give back what they made since
    assert not [c for c in log if "files-backup import" in c]


def test_the_remote_gets_the_contents_and_loses_those_no_backup_there_lists(tmp_path):
    smp, env = remote_folder(tmp_path)
    newest = made(smp, "20261213-030000", "7400000000000000002", 0)
    (newest / "files-index.smpbackup").write_text(f"{H2}\n")
    store_file(smp / "backups" / "scheduled" / "files", H2)
    fake = tmp_path / "fake"
    (fake / "remote-dirs").write_text("20261213-030000/\n")
    (fake / "remote-md5").write_text("")
    for n in (H1, H2, H3):
        store_file(fake / "remote-files", n)
    (fake / "remote-indexes" / "20261213-030000").mkdir(parents=True)
    (fake / "remote-indexes" / "20261213-030000" / "files-index.smpbackup").write_text(f"{H2}\n")
    (fake / "remote-indexes" / "20261212-030000").mkdir(parents=True)
    (fake / "remote-indexes" / "20261212-030000" / "files-index.smpbackup").write_text(f"{H3}\n")
    r = remote_push(smp, env, newest, "no")
    assert r.returncode == 0, r.stdout + r.stderr
    log = [c for c in calls(tmp_path) if "rclone/rclone" in c]
    [copy] = [c for c in log if " copy /data/files b2:bucket/smp/files " in c]
    assert "--max-age" not in copy and "--ignore-existing" in copy
    assert (fake / "remote-deleted").read_text().split() == [f"aa/{H1}.smpbackup"]
    assert not list((smp / "backups" / "scheduled").glob(".remote-index*"))


def test_the_remote_contents_are_not_deleted_at_the_first_backup_or_when_append_only(tmp_path):
    smp, env = remote_folder(tmp_path)
    newest = made(smp, "20261213-030000", "7400000000000000002", 0)
    store_file(smp / "backups" / "scheduled" / "files", H2)
    store_file(tmp_path / "fake" / "remote-files", H1)
    r = remote_push(smp, env, newest, "yes")
    assert r.returncode == 0, r.stdout + r.stderr
    log = calls(tmp_path)
    assert [c for c in log if " copy /data/files " in c] and not [c for c in log if " delete " in c]


def test_fetching_a_backup_brings_the_contents_its_index_lists(tmp_path):
    smp, env = remote_folder(tmp_path)
    fake = tmp_path / "fake"
    got = fake / "remote-fetch"
    got.mkdir()
    (got / "database.smpbackup").write_text("dump")
    (got / "installed-version").write_text("1.1.0\n")
    (got / "files-index.smpbackup").write_text(f"{H1}\n")
    for n in (H1, H2):
        store_file(fake / "remote-files", n)
    r = subprocess.run(["bash", "tools/backup.sh", "--remote-fetch", "20260101-030000"], cwd=smp, env=env,
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
    store = smp / "backups" / "scheduled" / "files"
    assert (store / "aa" / f"{H1}.smpbackup").read_text() == "sealed " + H1
    assert not (store / "bb").exists()
    assert not (smp / "backups" / "scheduled" / "20260101-030000" / ".files-wanted").exists()


def test_a_rollback_tells_smp_about_the_restore(tmp_path):
    smp, env = folder(tmp_path, services="server\n")
    script = "source tools/db-backup.sh; smp_files_restored 30"
    r = subprocess.run(["bash", "-c", script], cwd=smp, env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert [c for c in calls(tmp_path) if "--entrypoint sh server -c" in c]
    assert "smp_files_restored" in (ROOT / "upgrade.sh").read_text()


def without_bzip2(tmp_path: Path, env: dict[str, str]) -> dict[str, str]:
    """env with a PATH that has every program it had, except bzip2 (a minimal Linux)."""
    bare = tmp_path / "no-bzip2"
    bare.mkdir()
    for folder_ in env["PATH"].split(os.pathsep):
        for program in Path(folder_).iterdir() if Path(folder_).is_dir() else ():
            link = bare / program.name
            if program.name != "bzip2" and not link.is_symlink():
                link.symlink_to(program)
    return {**env, "PATH": str(bare)}


@pytest.mark.parametrize("step", ["smp_dc_backup new.smpbackup", "smp_dc_verify dc.smpbackup"])
def test_a_server_without_bzip2_is_told_so_instead_of_blaming_the_key(tmp_path, step):
    smp, env = folder(tmp_path)
    dc_backup_file(smp / "dc.smpbackup")
    (tmp_path / "fake" / "cid-samba-dc").write_text("abc\n")
    command = ["bash", "-c", f"source tools/db-backup.sh; {step}"]

    r = subprocess.run(command, cwd=smp, env=without_bzip2(tmp_path, env), capture_output=True, text=True, timeout=30)

    assert r.returncode == 1
    assert "bzip2 is not installed" in r.stderr and "apt install bzip2" in r.stderr
    assert "SMP_BACKUP_KEY" not in r.stderr and "damaged" not in r.stderr
    assert not any("dc-backup" in c for c in calls(tmp_path))  # found before the domain is copied
    assert not list(smp.glob("new.smpbackup*"))
