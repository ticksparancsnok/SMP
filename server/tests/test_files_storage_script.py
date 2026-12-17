# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""tools/files-storage.sh (the users' files on a file server) and install.sh's question for it, against a fake
`docker`: the volume it makes for each kind, nothing changed when the share can't be used, the two copies with the
server stopped only for the second, COMPOSE_FILE keeping its other entries, and the way back."""

import fcntl
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash") or "bash"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("flock") is None, reason="needs bash and flock")

# A fake docker: every call goes to $FAKE_LOG as "COMPOSE_FILE|args". $FAKE_FAIL names the steps that fail:
# create (volume create), prepare, copy1 / copy2 (the first / second copy), check (the server's files check).
FAKE_DOCKER = r'''#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
log = os.environ["FAKE_LOG"]
with open(log, "a") as f:
    f.write(os.environ.get("COMPOSE_FILE", "") + "|" + " ".join(args) + "\n")
fail = os.environ.get("FAKE_FAIL", "").split(",")
line = " ".join(args)
if args[:2] == ["compose", "config"]:
    print("name: smp")
elif args[:2] == ["volume", "create"] and "create" in fail:
    sys.exit("error: mount failed")
elif "files-store prepare" in line and "prepare" in fail:
    sys.exit("smp files-store: can't write to /mnt/files-new: Permission denied")
elif "files-store copy" in line:
    n = sum("files-store copy" in l for l in open(log))
    if f"copy{n}" in fail:
        sys.exit("smp files-store: 1 content(s) could not be copied")
    print("files: 3 content(s) copied")
elif "files-store check" in line and "check" in fail:
    sys.exit("smp files-store: no .smp-files-store")
'''


@pytest.fixture
def smp(tmp_path):
    d = tmp_path / "smp"
    (d / "tools").mkdir(parents=True)
    shutil.copy(ROOT / "tools" / "files-storage.sh", d / "tools" / "files-storage.sh")
    shutil.copy(ROOT / "docker-compose.files-ext.yml", d / "docker-compose.files-ext.yml")
    (d / "docker-compose.yml").write_text("services: {}\n")
    (d / ".env").write_text("SMP_SECRET_KEY=x\nCOMPOSE_FILE=docker-compose.yml:docker-compose.dc-lan.yml\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(FAKE_DOCKER)
    (bin_dir / "docker").chmod(0o755)
    (tmp_path / "share").mkdir()
    return d


def run(smp: Path, *args: str, fail: str = "", env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    e = {**os.environ, "PATH": f"{smp.parent / 'bin'}:{os.environ['PATH']}", "FAKE_LOG": str(smp.parent / "log"),
         "FAKE_FAIL": fail, **(env or {})}
    e.pop("COMPOSE_FILE", None)
    return subprocess.run([BASH, str(smp / "tools" / "files-storage.sh"), *args], cwd=smp, env=e, capture_output=True,
                          text=True, timeout=60, stdin=subprocess.DEVNULL)


def calls(smp: Path) -> list[str]:
    log = smp.parent / "log"
    return log.read_text().splitlines() if log.exists() else []


def env_of(smp: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in (smp / ".env").read_text().splitlines() if "=" in line)


def steps(smp: Path) -> list[str]:
    """The calls that change something, in order, by what they do."""
    out = []
    for c in calls(smp):
        args = c.split("|", 1)[1]
        for key, name in (("volume create", "create"), ("volume rm", "rm"), ("compose stop server", "stop"),
                          ("compose start server", "start"), ("compose up -d server", "up")):
            if args.startswith(key):
                out.append(name)
        for key, name in (("files-store prepare", "prepare"), ("files-store copy", "copy")):
            if key in args:
                out.append(name)
    return out


def test_nfs_copies_twice_and_switches_keeping_the_other_compose_files(smp):
    r = run(smp, "nfs", "nas.school.lan:/export/smp", "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert steps(smp) == ["create", "prepare", "copy", "stop", "copy", "up"]
    [create] = [c for c in calls(smp) if "volume create" in c]
    assert "--opt type=nfs --opt device=:/export/smp --opt o=addr=nas.school.lan,nfsvers=4.2,hard smp_files_" in create
    env = env_of(smp)
    assert env["SMP_FILES_VOLUME"].startswith("smp_files_") and env["SMP_FILES_VOLUME"] in create
    assert (env["SMP_FILES_STORE_KIND"], env["SMP_FILES_STORE_ADDR"]) == ("nfs", "nas.school.lan:/export/smp")
    assert env["COMPOSE_FILE"] == "docker-compose.yml:docker-compose.dc-lan.yml:docker-compose.files-ext.yml"
    [prepare] = [c for c in calls(smp) if "prepare" in c]
    assert f"--store-id {env['SMP_FILES_STORE_ID']}" in prepare and f"{env['SMP_FILES_VOLUME']}:/mnt/files-new" in prepare
    assert all("--from /app/data/files --to /mnt/files-new" in c for c in calls(smp) if "files-store copy" in c)
    assert "done: the users' files are on nas.school.lan:/export/smp" in r.stdout
    assert "SMP_BACKUP_FILES=no" in r.stdout  # the hint for shares with snapshots of their own


def test_smb_keeps_the_password_out_of_env(smp):
    r = run(smp, "smb", "//nas/smp", "--user", "smp-files", "--options", "domain=SCHOOL", "--yes",
            env={"SMP_FILES_SMB_PASSWORD": "S3cret-pass"})
    assert r.returncode == 0, r.stdout + r.stderr
    [create] = [c for c in calls(smp) if "volume create" in c]
    assert "--opt type=cifs --opt device=//nas/smp" in create
    assert "o=addr=nas,username=smp-files,password=S3cret-pass,vers=3.1.1,seal,uid=10001,gid=10001,file_mode=0600," \
           "dir_mode=0700,domain=SCHOOL" in create
    assert "S3cret-pass" not in (smp / ".env").read_text() and "S3cret-pass" not in r.stdout + r.stderr
    assert env_of(smp)["SMP_FILES_STORE_KIND"] == "smb"


@pytest.mark.parametrize(("args", "env", "said"), [
    (["smb", "//nas/smp", "--user", "u", "--yes"], {"SMP_FILES_SMB_PASSWORD": "a,b"}, "comma"),
    (["smb", "//nas/smp", "--yes"], {"SMP_FILES_SMB_PASSWORD": "x"}, "--user"),
    (["nfs", "nas:export", "--yes"], {}, "not an NFS export"),
    (["nfs", "nas:/e", "--options", "rw;rm -rf", "--yes"], {}, "--options"),
    (["path", "/does/not/exist", "--yes"], {}, "not a folder on this host"),
    (["path", "/", "--yes"], {}, "not an absolute folder"),
    (["nfs", "nas:/e", "--store-id", "../x", "--yes"], {}, "--store-id"),
])
def test_bad_answers_change_nothing(smp, args, env, said):
    before = (smp / ".env").read_text()
    r = run(smp, *args, env=env)
    assert r.returncode != 0 and said in r.stderr, r.stderr
    assert steps(smp) == [] and (smp / ".env").read_text() == before


def test_a_host_folder_is_bind_mounted(smp):
    share = smp.parent / "share"
    r = run(smp, "path", str(share), "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    [create] = [c for c in calls(smp) if "volume create" in c]
    assert f"--opt type=none --opt o=bind --opt device={share}" in create


@pytest.mark.parametrize("fail", ["create", "prepare"])
def test_a_share_that_cant_be_used_changes_nothing(smp, fail):
    before = (smp / ".env").read_text()
    r = run(smp, "nfs", "nas:/export", "--yes", fail=fail)
    assert r.returncode != 0 and "nothing was changed" in r.stderr
    assert (smp / ".env").read_text() == before
    assert "stop" not in steps(smp) and "copy" not in steps(smp)
    if fail == "prepare":
        assert steps(smp) == ["create", "prepare", "rm"]  # the volume made for it goes again
        assert "uid 10001" in r.stderr


def test_a_failed_first_copy_leaves_smp_running_as_it_was(smp):
    before = (smp / ".env").read_text()
    r = run(smp, "nfs", "nas:/export", "--yes", fail="copy1")
    assert r.returncode != 0 and "--store-id smp-" in r.stderr  # to go on where it stopped
    assert steps(smp) == ["create", "prepare", "copy"] and (smp / ".env").read_text() == before


def test_a_failed_last_copy_starts_the_server_again_on_the_old_files(smp):
    before = (smp / ".env").read_text()
    r = run(smp, "nfs", "nas:/export", "--yes", fail="copy2")
    assert r.returncode != 0 and "runs again with the files where they were" in r.stderr
    assert steps(smp) == ["create", "prepare", "copy", "stop", "copy", "start"]
    assert (smp / ".env").read_text() == before


def test_without_yes_it_asks_before_stopping_the_server(smp):
    r = run(smp, "nfs", "nas:/export")  # stdin closed: no answer is a no
    assert r.returncode != 0 and "nothing was changed" in r.stderr
    assert "stop" not in steps(smp) and "SMP_FILES_VOLUME" not in env_of(smp)


def test_local_copies_back_and_removes_the_override(smp):
    (smp / ".env").write_text("SMP_SECRET_KEY=x\nCOMPOSE_FILE=docker-compose.yml:docker-compose.files-ext.yml\n"
                              "SMP_FILES_VOLUME=smp_files_1\nSMP_FILES_STORE_ID=smp-0123456789\n"
                              "SMP_FILES_STORE_KIND=nfs\nSMP_FILES_STORE_ADDR=nas:/e\n")
    r = run(smp, "local", "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert steps(smp) == ["copy", "stop", "copy", "up"]
    copies = [c for c in calls(smp) if "files-store copy" in c]
    # the server as on this host: without the override, the file server's volume read-only beside it
    assert all(c.startswith("docker-compose.yml|") and "-e SMP_FILES_STORE_ID=" in c
               and "-v smp_files_1:/mnt/files-old:ro" in c and "--from /mnt/files-old --to /app/data/files" in c
               for c in copies)
    env = env_of(smp)
    assert not {"COMPOSE_FILE", "SMP_FILES_VOLUME", "SMP_FILES_STORE_ID", "SMP_FILES_STORE_KIND"} & set(env)
    assert "docker volume rm smp_files_1" in r.stdout


def test_local_on_this_host_already_does_nothing(smp):
    r = run(smp, "local", "--yes")
    assert r.returncode == 0 and "on this host already" in r.stdout and steps(smp) == []


def test_not_on_a_replica_dc_host(smp):
    (smp / ".env").write_text("COMPOSE_FILE=docker-compose.dc-replica.yml\nSMP_DC_ROLE=replica\n")
    r = run(smp, "nfs", "nas:/export", "--yes")
    assert r.returncode != 0 and "replica" in r.stderr and steps(smp) == []


def test_not_while_a_backup_holds_the_lock(smp):
    (smp / "backups").mkdir()
    with open(smp / "backups" / ".lock", "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r = run(smp, "nfs", "nas:/export", "--yes")
    assert r.returncode != 0 and "a backup or an upgrade is running" in r.stderr and steps(smp) == []


def test_status_never_shows_more_than_the_address(smp):
    (smp / ".env").write_text("SMP_FILES_VOLUME=smp_files_1\nSMP_FILES_STORE_ID=smp-0123456789\n"
                              "SMP_FILES_STORE_KIND=smb\nSMP_FILES_STORE_ADDR=//nas/smp\n")
    r = run(smp, "status")
    assert r.returncode == 0 and "smb //nas/smp" in r.stdout and "smp_files_1" in r.stdout
    assert not [c for c in calls(smp) if "volume inspect" in c]  # its options hold the password
    r = run(smp, "status", fail="check")
    assert r.returncode != 0 and "can't use the users' files" in r.stderr


# --------------------------------------------------------------------------- install.sh: a new install


def install(smp: Path, script: str, answers: list[str] | None, fail: str = "") -> subprocess.CompletedProcess[str]:
    e = {**os.environ, "PATH": f"{smp.parent / 'bin'}:{os.environ['PATH']}", "FAKE_LOG": str(smp.parent / "log"),
         "FAKE_FAIL": fail}
    return subprocess.run([BASH, "-c", f"source {ROOT / 'install.sh'}\nproject=smp\n{script}"], cwd=smp, env=e,
                          input=None if answers is None else "".join(a + "\n" for a in answers),
                          stdin=subprocess.DEVNULL if answers is None else None,
                          capture_output=True, text=True, timeout=60)


def test_install_keeps_the_files_here_by_enter(smp):
    r = install(smp, "files_ask && files_save && files_setup", [""])
    assert r.returncode == 0, r.stderr
    assert "SMP_FILES_STORE_KIND" not in env_of(smp) and steps(smp) == []


def test_install_sets_up_an_nfs_share(smp):
    r = install(smp, "files_ask && files_save && files_setup", ["NFS", "nas:/export/smp", ""])
    assert r.returncode == 0, r.stdout + r.stderr
    assert steps(smp) == ["create", "prepare"]  # nothing to copy in a new install
    env = env_of(smp)
    assert (env["SMP_FILES_STORE_KIND"], env["SMP_FILES_STORE_ADDR"]) == ("nfs", "nas:/export/smp")
    assert env["SMP_FILES_VOLUME"].startswith("smp_files_") and env["SMP_FILES_STORE_ID"].startswith("smp-")
    assert env["COMPOSE_FILE"].endswith(":docker-compose.files-ext.yml")


def test_install_asks_again_for_a_bad_kind_and_refuses_a_bad_address(smp):
    r = install(smp, "files_ask", ["ftp", "nfs", "nas-without-export", ""])
    assert r.returncode != 0 and "type local, nfs, smb or path" in r.stdout and "not an NFS export" in r.stderr


def test_install_stops_on_a_share_it_cant_use_and_asks_again_next_time(smp):
    r = install(smp, "files_ask && files_save && files_setup", ["smb", "//nas/smp", "smp-files", "pw", ""], fail="prepare")
    assert r.returncode != 0 and "delete the SMP_FILES_STORE_KIND line" in r.stderr
    assert steps(smp) == ["create", "prepare", "rm"]
    env = env_of(smp)
    assert "SMP_FILES_VOLUME" not in env and env["SMP_FILES_STORE_KIND"] == "smb" and "pw" not in env.values()
    # the next run (.env exists: no questions) sets it up, asking only for the password again
    r = install(smp, "files_setup", ["pw"])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "username=smp-files,password=pw," in [c for c in calls(smp) if "volume create" in c][-1]
    assert env_of(smp)["SMP_FILES_VOLUME"].startswith("smp_files_")
    r = install(smp, "files_setup", None)  # set up: nothing more to do
    assert r.returncode == 0 and steps(smp).count("create") == 2
