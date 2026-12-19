# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""tools/frps-update.sh (the VPS's frps) and tools/frpc-update.sh (the school's frpc container): which release they
pick, and that a version that doesn't work never stays. GitHub is a folder of files (file:// URLs); docker, systemctl,
ss and frps itself are stand-ins that fail for the versions listed in FAKE_BAD."""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
DIGEST = "sha256:" + "ab" * 32

pytestmark = pytest.mark.skipif(
    any(shutil.which(c) is None for c in ("bash", "curl", "tar", "sha256sum", "flock")), reason="needs bash, curl, tar, flock"
)

Release = tuple[str, float]  # tag, days old


def releases_json(*releases: Release, **extra: object) -> str:
    out = []
    for tag, days in releases:
        at = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        out.append({"tag_name": tag, "draft": False, "prerelease": False, "created_at": at, "published_at": at,
                    "assets": [{"name": "frp.tar.gz", "created_at": at}],
                    "body": 'a trap: "tag_name": "v9.9.9", "draft": false, "published_at": "2001-01-01T00:00:00Z"', **extra})
    return json.dumps(out, indent=2)


def stub(folder: Path, name: str, text: str) -> None:
    folder.mkdir(exist_ok=True)
    (folder / name).write_text(text)
    (folder / name).chmod(0o755)


def frps_program(version: str, accepts_config: bool = True) -> str:
    return f'#!/bin/sh\ncase $1 in --version) echo {version} ;; verify) exit {0 if accepts_config else 1} ;; esac\n'


# ------------------------------------------------------------------ which release

def choose(tmp_path: Path, body: str, installed: str, days: int = 3, failed: str = "", wanted: str = "") -> tuple[str, str, int]:
    """frp_choose's pick, everything it said, and the exit status."""
    (tmp_path / "api.json").write_text(body)
    r = subprocess.run(
        ["bash", "-c", f'source "{TOOLS}/frps-update.sh"; frp_choose "$@"; echo "PICK=$FRP_PICK"', "-", installed, str(days), failed, wanted],
        capture_output=True, text=True, timeout=30, env={**os.environ, "SMP_FRP_API": (tmp_path / "api.json").as_uri()})
    m = re.search(r"^PICK=(.*)$", r.stdout, flags=re.M)
    return (m.group(1) if m else ""), r.stdout + r.stderr, r.returncode


@pytest.mark.parametrize(("releases", "installed", "days", "pick"), [
    ([("v0.72.1", 8), ("v0.72.0", 45)], "0.72.0", 3, "0.72.1"),
    ([("v0.72.1", 2), ("v0.72.0", 45)], "0.72.0", 3, ""),  # too fresh
    ([("v0.72.1", 2), ("v0.72.0", 45)], "0.72.0", 0, "0.72.1"),  # no wait
    ([("v0.72.1", 8), ("v0.72.0", 45)], "0.72.0", 14, ""),  # a longer one
    ([("v0.73.0", 1), ("v0.72.1", 8)], "0.72.0", 3, "0.72.1"),  # the newest that is old enough
    ([("v0.71.2", 5), ("v0.72.1", 8)], "0.71.1", 3, "0.72.1"),  # a later fix of an older line doesn't win
    ([("v0.100.0", 5), ("v0.99.9", 8)], "0.99.9", 3, "0.100.0"),  # numbers, not text
    ([("v0.72.0", 45)], "0.72.1", 3, ""),  # never back
    ([("v0.72.0", 45)], "", 3, "0.72.0"),  # nothing installed yet
])
def test_the_newest_release_that_is_old_enough(tmp_path, releases, installed, days, pick):
    got, out, rc = choose(tmp_path, releases_json(*releases), installed, days)
    assert rc == 0, out
    assert got == pick, out


def test_the_answer_may_come_on_one_line(tmp_path):
    body = json.dumps(json.loads(releases_json(("v0.72.1", 8), ("v0.72.0", 45))), separators=(",", ":"))
    assert choose(tmp_path, body, "0.72.0")[0] == "0.72.1"


@pytest.mark.parametrize("extra", [{"prerelease": True}, {"draft": True}, {"published_at": None}])
def test_no_drafts_or_pre_releases(tmp_path, extra):
    pre = json.loads(releases_json(("v0.73.0", 30), **extra))
    body = json.dumps(pre + json.loads(releases_json(("v0.72.1", 8))))
    assert choose(tmp_path, body, "0.72.0")[0] == "0.72.1"


def test_a_new_major_version_is_only_reported(tmp_path):
    body = releases_json(("v1.0.0", 30), ("v0.73.0", 40))
    pick, out, _ = choose(tmp_path, body, "0.72.0")
    assert pick == "0.73.0" and "frp 1.0.0 is out" in out
    assert choose(tmp_path, body, "0.73.0")[0] == ""
    assert choose(tmp_path, body, "0.73.0", wanted="1.0.0")[0] == "1.0.0"  # by hand


def test_a_version_that_failed_waits_for_the_next_one(tmp_path):
    body = releases_json(("v0.72.1", 8), ("v0.72.0", 45))
    pick, out, _ = choose(tmp_path, body, "0.71.0", failed="0.72.1")
    assert pick == "" and "rolled back" in out
    assert choose(tmp_path, releases_json(("v0.72.2", 4), ("v0.72.1", 8)), "0.71.0", failed="0.72.1")[0] == "0.72.2"


@pytest.mark.parametrize("body", ["", "[]", "{}", "<html>rate limited</html>", '[{"tag_name": "nightly"}]'])
def test_an_odd_answer_is_an_error_not_up_to_date(tmp_path, body):
    pick, out, rc = choose(tmp_path, body, "0.72.0")
    assert rc != 0 and pick == "" and "no frp release" in out


@pytest.mark.parametrize("wanted", ["latest", "0.72", "0.72.1;id", "0.71.0"])
def test_a_version_by_hand_must_be_a_newer_version(tmp_path, wanted):
    assert choose(tmp_path, "", "0.72.0", wanted=wanted)[2] != 0


@pytest.mark.parametrize(("value", "days"), [("", "3"), ("0", "0"), ("08", "8"), ("14", "14"), ("-1", None), ("3 days", None), ("1.5", None), ("1000", None)])
def test_the_wait_is_a_whole_number(value, days):
    r = subprocess.run(["bash", "-c", f'source "{TOOLS}/frps-update.sh"; frp_min_age "$1" THE_SETTING', "-", value],
                       capture_output=True, text=True, timeout=30)
    if days is None:
        assert r.returncode != 0 and "THE_SETTING" in r.stderr
    else:
        assert r.returncode == 0 and r.stdout == days


# ------------------------------------------------------------------ the VPS

# The service: what runs is the installed program at its last (re)start. A version in FAKE_BAD doesn't come up; one in
# FAKE_NO_PEER comes up, but its frpc doesn't connect again.
FAKE_SYSTEMCTL = r'''#!/bin/bash
echo "$*" >>"$VPS/systemctl.log"
case "$*" in
    "restart frps") "$VPS/bin/frps" --version >"$VPS/running" ;;
    "is-active --quiet frps") v=$(cat "$VPS/running"); [ -n "$v" ] && [[ " $FAKE_BAD " != *" $v "* ]] ;;
esac
'''
FAKE_SS = r'''#!/bin/bash
v=$(cat "$VPS/running")
[ -n "$v" ] || exit 0
case $1 in
    -Hltn) [[ " $FAKE_BAD " == *" $v "* ]] || echo "LISTEN 0 4096 *:7000 *:*" ;;
    -Htn)
        echo "0 0 203.0.113.1:7000 192.0.2.66:$((SRANDOM % 60000))"  # a port scanner: always a new connection
        [ -z "$FAKE_PEER" ] || [[ " $FAKE_NO_PEER " == *" $v "* ]] || echo "0 0 [::ffff:203.0.113.1]:7000 [::ffff:$FAKE_PEER]:40000" ;;
esac
'''


class Vps:
    def __init__(self, tmp: Path) -> None:
        self.dir = tmp
        for d in ("bin", "etc", "systemd", "sbin", "dl"):
            (tmp / d).mkdir()
        stub(tmp / "path", "systemctl", FAKE_SYSTEMCTL)
        stub(tmp / "path", "ss", FAKE_SS)
        stub(tmp / "bin", "frps", frps_program("0.72.0"))
        (tmp / "etc" / "frps.toml").write_text("bindPort = 7000\n")
        (tmp / "running").write_text("0.72.0\n")
        self.publish("0.72.1")
        self.releases(("v0.72.1", 8), ("v0.72.0", 45))

    def releases(self, *releases: Release) -> None:
        (self.dir / "api.json").write_text(releases_json(*releases))

    def publish(self, version: str, *, checksum: str | None = None, accepts_config: bool = True, says: str | None = None) -> None:
        folder = self.dir / "dl" / f"v{version}"
        folder.mkdir(exist_ok=True)
        sums = []
        for arch in ("amd64", "arm64"):
            name = f"frp_{version}_linux_{arch}"
            data = frps_program(says or version, accepts_config).encode()
            with tarfile.open(folder / f"{name}.tar.gz", "w:gz") as tar:
                info = tarfile.TarInfo(f"{name}/frps")
                info.size, info.mode = len(data), 0o755
                tar.addfile(info, io.BytesIO(data))
            digest = checksum or hashlib.sha256((folder / f"{name}.tar.gz").read_bytes()).hexdigest()
            sums.append(f"{digest}  {name}.tar.gz\n")
        (folder / "frp_sha256_checksums.txt").write_text("".join(sums))

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        d = self.dir
        e = {**os.environ, "PATH": f"{d / 'path'}:{os.environ['PATH']}", "VPS": str(d),
             "FAKE_BAD": "", "FAKE_NO_PEER": "", "FAKE_PEER": "198.51.100.9",
             "SMP_FRP_API": (d / "api.json").as_uri(), "SMP_FRP_DOWNLOAD": (d / "dl").as_uri(),
             "SMP_FRPS_BIN": str(d / "bin" / "frps"), "SMP_FRPS_CONF": str(d / "etc" / "frps.toml"),
             "SMP_FRPS_SETTINGS": str(d / "etc" / "update.env"), "SMP_FRPS_STATE_DIR": str(d / "state"),
             "SMP_FRPS_SBIN": str(d / "sbin" / "smp-frps-update"), "SMP_SYSTEMD_DIR": str(d / "systemd"),
             "SMP_FRP_WAIT": "5", "SMP_FRP_POLL": "0.05", **env}
        return subprocess.run(["bash", str(TOOLS / "frps-update.sh"), *args], capture_output=True, text=True, env=e, timeout=60)

    @property
    def installed(self) -> str:
        return subprocess.run([str(self.dir / "bin" / "frps"), "--version"], capture_output=True, text=True, check=True).stdout.strip()

    @property
    def running(self) -> str:
        return (self.dir / "running").read_text().strip()

    @property
    def restarts(self) -> int:
        log = self.dir / "systemctl.log"
        return log.read_text().splitlines().count("restart frps") if log.exists() else 0


@pytest.fixture
def vps(tmp_path: Path) -> Vps:
    return Vps(tmp_path)


def test_frps_is_updated_and_the_old_one_kept(vps):
    r = vps.run()
    assert r.returncode == 0, r.stderr
    assert vps.installed == vps.running == "0.72.1" and "frpc is connected again" in r.stdout
    assert "echo 0.72.0" in (vps.dir / "bin" / "frps.previous").read_text()
    assert sorted(p.name for p in (vps.dir / "bin").iterdir()) == ["frps", "frps.previous"]  # nothing left behind
    r = vps.run()  # the next night
    assert r.returncode == 0 and "up to date" in r.stdout and vps.restarts == 1


def test_check_changes_nothing(vps):
    r = vps.run("--check")
    assert r.returncode == 0 and "0.72.0 -> 0.72.1" in r.stdout
    assert vps.installed == "0.72.0" and vps.restarts == 0 and not (vps.dir / "state").exists()


def test_the_vps_setting_is_read_at_every_run(vps):
    settings = vps.dir / "etc" / "update.env"
    settings.write_text("SMP_FRPS_UPDATE_MIN_AGE_DAYS=30\n")
    assert "at least 30 days" in vps.run().stdout and vps.installed == "0.72.0"
    settings.write_text("SMP_FRPS_UPDATE_MIN_AGE_DAYS=soon\n")
    r = vps.run()
    assert r.returncode != 0 and "SMP_FRPS_UPDATE_MIN_AGE_DAYS" in r.stderr and vps.installed == "0.72.0"
    settings.write_text("SMP_FRPS_UPDATE_MIN_AGE_DAYS=7\n")
    assert vps.run().returncode == 0 and vps.installed == "0.72.1"


@pytest.mark.parametrize(("published", "message"), [
    ({"checksum": "0" * 64}, "does not match its checksum"),
    ({"checksum": "none"}, "doesn't list"),
    ({"says": "0.72.9"}, "isn't version 0.72.1"),
    ({"accepts_config": False}, "does not accept"),
])
def test_a_bad_download_or_a_refused_config_changes_nothing(vps, published, message):
    vps.publish("0.72.1", **published)
    r = vps.run()
    assert r.returncode != 0 and message in r.stderr
    assert vps.installed == vps.running == "0.72.0" and vps.restarts == 0
    assert [p.name for p in (vps.dir / "bin").iterdir()] == ["frps"]


@pytest.mark.parametrize("problem", ["FAKE_BAD", "FAKE_NO_PEER"])
def test_frps_that_does_not_work_is_rolled_back_once(vps, problem):
    r = vps.run(**{problem: "0.72.1"})
    assert r.returncode != 0 and "0.72.0 is back and works" in r.stderr
    assert vps.installed == vps.running == "0.72.0" and vps.restarts == 2
    r = vps.run()  # not again every night ...
    assert r.returncode == 0 and "rolled back" in r.stdout and vps.restarts == 2
    r = vps.run("--now")  # ... but when asked to
    assert r.returncode == 0 and vps.running == "0.72.1" and not (vps.dir / "state" / "failed").exists()


def test_without_an_frpc_before_none_is_waited_for(vps):
    r = vps.run(FAKE_PEER="")
    assert r.returncode == 0 and vps.running == "0.72.1"
    assert "no frpc was connected before" in r.stdout  # (the port scanner of FAKE_SS isn't one)


def test_a_stopped_service_is_not_started(vps):
    (vps.dir / "running").write_text("")
    r = vps.run()
    assert r.returncode == 0 and "was not started" in r.stdout
    assert vps.installed == "0.72.1" and vps.running == "" and vps.restarts == 0


def test_the_first_install_only_puts_the_program_there(vps):
    (vps.dir / "bin" / "frps").unlink()
    (vps.dir / "etc" / "frps.toml").unlink()
    r = vps.run()
    assert r.returncode == 0, r.stderr
    assert vps.installed == "0.72.1" and vps.restarts == 0


def test_frps_timer(vps):
    r = vps.run("--install-timer")
    assert r.returncode == 0, r.stderr
    service, timer = ((vps.dir / "systemd" / f"smp-frps-update.{x}").read_text() for x in ("service", "timer"))
    assert f"ExecStart={vps.dir}/sbin/smp-frps-update run\n" in service and "Type=oneshot" in service
    assert "OnCalendar=*-*-* 03:00:00\n" in timer and "Persistent=true\n" in timer and "WantedBy=timers.target" in timer
    assert (vps.dir / "sbin" / "smp-frps-update").read_bytes() == (TOOLS / "frps-update.sh").read_bytes()
    settings = vps.dir / "etc" / "update.env"
    assert "SMP_FRPS_UPDATE_MIN_AGE_DAYS=3\n" in settings.read_text()
    settings.write_text("SMP_FRPS_UPDATE_MIN_AGE_DAYS=7\n")
    assert vps.run("--install-timer").returncode == 0  # a new version of the script: the setting stays
    assert settings.read_text() == "SMP_FRPS_UPDATE_MIN_AGE_DAYS=7\n"
    assert vps.run("--remove-timer").returncode == vps.run("--remove-timer").returncode == 0
    assert not list((vps.dir / "systemd").iterdir())


# ------------------------------------------------------------------ the school

# frpc runs the image .env (or docker-compose.yml) named at its last `up`.
FAKE_DOCKER = r'''#!/bin/bash
echo "$*" >>"$SMP/docker.log"
v=$(cat "$SMP/running" 2>/dev/null)
works() { [[ " $FAKE_BAD " != *" $v "* ]]; }
case "$*" in
    "compose config --services") printf '%s\n' $FAKE_SERVICES ;;
    "compose up -d --no-deps frpc")
        image=$(sed -n 's/^SMP_FRPC_IMAGE=//p' .env)
        [ -n "$image" ] || image=$(sed -n 's/.*\(fatedier[^}]*\).*/\1/p' docker-compose.yml)
        image=${image#*:v}; echo "${image%@*}" >"$SMP/running" ;;
    "compose logs "*) if works; then echo "[smp-https-x] start proxy success"; else echo "connect to server error: boom"; fi ;;
    "compose exec -T frpc /bin/sh /smp/entrypoint.sh --health") works ;;
    "pull "*)
        case $FAKE_PULL in
            missing) echo "Error response from daemon: manifest for $2 not found: manifest unknown" >&2; exit 1 ;;
            offline) echo "dial tcp: lookup registry-1.docker.io: no such host" >&2; exit 1 ;;
        esac
        printf 'v0: Pulling\nDigest: %s\nStatus: Downloaded\n' "$FAKE_DIGEST" ;;
    *) echo "unexpected: docker $*" >&2; exit 64 ;;
esac
'''
PIN = "fatedier/frpc:v0.72.0@sha256:" + "cd" * 32


class School:
    def __init__(self, tmp: Path) -> None:
        self.dir = (tmp / "smp").resolve()
        for d in ("tools", "systemd", "cron"):
            (self.dir / d).mkdir(parents=True)
        for f in ("frpc-update.sh", "frps-update.sh", "backup.sh"):
            shutil.copy(TOOLS / f, self.dir / "tools" / f)
        stub(self.dir / "path", "docker", FAKE_DOCKER)
        self.pin(PIN)
        (self.dir / "running").write_text("0.72.0\n")
        self.env_file = self.dir / ".env"
        self.env_file.write_text("SMP_SECRET_KEY=x\nCOMPOSE_PROFILES=frp")  # (no newline at the end)
        (self.dir / "api.json").write_text(releases_json(("v0.72.1", 8), ("v0.72.0", 45)))

    def pin(self, image: str) -> None:
        (self.dir / "docker-compose.yml").write_text(f"services:\n  frpc:\n    image: ${{SMP_FRPC_IMAGE:-{image}}}\n")

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        d = self.dir
        e = {**os.environ, "PATH": f"{d / 'path'}:{os.environ['PATH']}", "SMP": str(d), "SMP_FRP_API": (d / "api.json").as_uri(),
             "FAKE_BAD": "", "FAKE_PULL": "", "FAKE_DIGEST": DIGEST, "FAKE_SERVICES": "nginx server frpc",
             "SMP_FRPC_IMAGE": "from/the:shell", "SMP_SYSTEMD_DIR": str(d / "systemd"), "SMP_CRON_DIR": str(d / "cron"),
             "SMP_BACKUP_NO_SYSTEMCTL": "1", "SMP_BACKUP_SCHEDULER": "systemd", "SMP_FRP_WAIT": "5", "SMP_FRP_POLL": "0.05", **env}
        return subprocess.run(["bash", str(d / "tools" / "frpc-update.sh"), *args], capture_output=True, text=True, env=e, timeout=60)

    def setting(self, key: str) -> list[str]:
        return [x.split("=", 1)[1] for x in self.env_file.read_text().splitlines() if x.startswith(key + "=")]

    @property
    def running(self) -> str:
        return (self.dir / "running").read_text().strip()

    @property
    def docker_log(self) -> list[str]:
        log = self.dir / "docker.log"
        return log.read_text().splitlines() if log.exists() else []

    @property
    def ups(self) -> list[str]:
        return [x for x in self.docker_log if x.startswith("compose up")]


@pytest.fixture
def school(tmp_path: Path) -> School:
    return School(tmp_path)


NEW_IMAGE = f"fatedier/frpc:v0.72.1@{DIGEST}"


def test_frpc_is_updated_alone_and_pinned_by_digest(school):
    r = school.run()
    assert r.returncode == 0, r.stderr
    assert school.running == "0.72.1" and "the route works" in r.stdout
    assert school.setting("SMP_FRPC_IMAGE") == [NEW_IMAGE]
    assert school.env_file.read_text().startswith("SMP_SECRET_KEY=x\nCOMPOSE_PROFILES=frp\n")
    assert school.ups == ["compose up -d --no-deps frpc"]  # nothing else is started again
    r = school.run()
    assert r.returncode == 0 and "up to date" in r.stdout and len(school.ups) == 1


def test_frpc_check_changes_nothing(school):
    before = school.env_file.read_text()
    r = school.run("--check")
    assert r.returncode == 0 and "0.72.0 -> 0.72.1" in r.stdout
    assert school.env_file.read_text() == before and school.docker_log == ["compose config --services"]
    assert not (school.dir / "backups").exists()


def test_the_school_setting_is_read_at_every_run(school):
    base = school.env_file.read_text()
    school.env_file.write_text(base + "\nSMP_FRPC_UPDATE_MIN_AGE_DAYS=30\n")
    assert "at least 30 days" in school.run().stdout and not school.ups
    school.env_file.write_text(base + "\nSMP_FRPC_UPDATE_MIN_AGE_DAYS=soon\n")
    r = school.run()
    assert r.returncode != 0 and "SMP_FRPC_UPDATE_MIN_AGE_DAYS" in r.stderr and not school.ups
    school.env_file.write_text(base + "\nSMP_FRPC_UPDATE_MIN_AGE_DAYS=0\n")
    (school.dir / "api.json").write_text(releases_json(("v0.72.1", 0), ("v0.72.0", 45)))
    assert school.run().returncode == 0 and school.running == "0.72.1"


@pytest.mark.parametrize("previous", ["", f"fatedier/frpc:v0.71.1@sha256:{'ef' * 32}"])
def test_frpc_that_does_not_connect_is_rolled_back_once(school, previous):
    if previous:
        school.env_file.write_text(f"COMPOSE_PROFILES=frp\nSMP_FRPC_IMAGE={previous}\n")
        (school.dir / "running").write_text("0.71.1\n")
    old = school.running
    r = school.run(FAKE_BAD="0.72.1")
    assert r.returncode != 0 and f"frpc {old} is back and works" in r.stderr and "boom" in r.stderr
    assert school.running == old and school.setting("SMP_FRPC_IMAGE") == ([previous] if previous else [])
    r = school.run()
    assert r.returncode == 0 and "rolled back" in r.stdout and len(school.ups) == 2
    assert school.run("--now").returncode == 0 and school.running == "0.72.1"


def test_a_route_that_was_down_gets_the_new_version_if_that_helps(school):
    assert school.run(FAKE_BAD="0.72.0").returncode == 0  # the VPS moved on: only the new one connects
    assert school.running == "0.72.1"


def test_a_route_that_stays_down_does_not_blame_the_version(school):
    r = school.run(FAKE_BAD="0.72.0 0.72.1")
    assert r.returncode != 0 and "down before this update" in r.stderr
    assert school.running == "0.72.0" and not (school.dir / "backups" / ".frpc-update-failed").exists()


@pytest.mark.parametrize(("pull", "fails"), [("missing", False), ("offline", True)])
def test_an_image_that_cannot_be_pulled_changes_nothing(school, pull, fails):
    r = school.run(FAKE_PULL=pull)
    assert (r.returncode != 0) == fails
    assert not school.ups and not school.setting("SMP_FRPC_IMAGE")


def test_left_alone(school):
    assert "nothing to update" in school.run(FAKE_SERVICES="nginx server").stdout
    base = school.env_file.read_text()
    school.env_file.write_text(base + "\nSMP_FRPC_IMAGE=registry.iskola.hu/frpc:mine\n")
    assert "left alone" in school.run().stdout
    school.env_file.write_text(base + "\nSMP_FRPC_UPDATE=off\n")
    assert "SMP_FRPC_UPDATE=off" in school.run().stdout
    assert not school.ups
    assert school.run("--now").returncode == 0 and school.running == "0.72.1"  # asked for by hand


def test_waits_for_backups_and_upgrades(school):
    backups = school.dir / "backups"
    backups.mkdir()
    (backups / ".upgrade-in-progress").write_text("backups/x\n")
    r = school.run()
    assert r.returncode == 0 and "did not finish" in r.stdout and not school.ups
    (backups / ".upgrade-in-progress").unlink()
    with subprocess.Popen(["flock", str(backups / ".lock"), "sh", "-c", "echo held; read _"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as holder:
        assert holder.stdout is not None and holder.stdout.readline() == "held\n"
        r = school.run()
        holder.communicate("\n")
    assert r.returncode == 0 and "no frpc update this time" in r.stdout and not school.ups


@pytest.mark.parametrize(("own", "pin", "stays"), [
    ("0.72.1", "0.72.0", True), ("0.72.1", "0.72.1", False), ("0.72.1", "0.73.0", False), ("0.100.0", "0.99.0", True),
])
def test_reconcile_keeps_the_newer_version(school, own, pin, stays):
    school.pin(f"fatedier/frpc:v{pin}@{DIGEST}")
    image = f"fatedier/frpc:v{own}@{DIGEST}"
    school.env_file.write_text(f"A=1\nSMP_FRPC_IMAGE={image}\nB=2\n")
    assert school.run("--reconcile").returncode == 0
    assert school.setting("SMP_FRPC_IMAGE") == ([image] if stays else [])
    assert school.setting("A") == ["1"] and school.setting("B") == ["2"]


def test_reconcile_leaves_an_own_image(school):
    school.env_file.write_text("SMP_FRPC_IMAGE=registry.iskola.hu/frpc:mine\n")
    assert school.run("--reconcile").returncode == 0 and school.setting("SMP_FRPC_IMAGE") == ["registry.iskola.hu/frpc:mine"]


def test_frpc_timer_systemd(school):
    r = school.run("--install-timer")
    assert r.returncode == 0, r.stderr
    [service] = (school.dir / "systemd").glob("smp-frpc-update-*.service")
    [timer] = (school.dir / "systemd").glob("smp-frpc-update-*.timer")
    assert service.stem == timer.stem
    text = service.read_text()
    assert f"ExecStart={school.dir}/tools/frpc-update.sh run\n" in text and f"ConditionPathExists={school.dir}/tools/frpc-update.sh\n" in text
    assert "OnCalendar=*-*-* 04:20:00\n" in timer.read_text() and "Persistent=true\n" in timer.read_text()
    school.env_file.write_text("SMP_FRPC_UPDATE=off\n")
    r = school.run("--install-timer")
    assert r.returncode == 0 and not list((school.dir / "systemd").iterdir())


def test_frpc_timer_cron(school):
    r = school.run("--install-timer", SMP_BACKUP_SCHEDULER="cron")
    assert r.returncode == 0, r.stderr
    [cron] = (school.dir / "cron").iterdir()
    assert re.fullmatch(r"smp-frpc-update-[A-Za-z0-9-]+", cron.name)
    assert re.search(rf"^\d+ 5 \* \* \* root .*{re.escape(str(school.dir))}/tools/frpc-update\.sh run 2>&1 \| logger -t {cron.name}$",
                     cron.read_text(), flags=re.M)
    assert school.run("--remove-timer").returncode == 0 and not list((school.dir / "cron").iterdir())


def test_without_the_frp_route_the_timer_goes_quietly(school):
    assert school.run("--install-timer").returncode == 0
    r = school.run("--install-timer", FAKE_SERVICES="nginx server")  # switched to a direct route
    assert r.returncode == 0 and "removed" in r.stdout and not list((school.dir / "systemd").iterdir())
    r = school.run("--install-timer", FAKE_SERVICES="nginx server")
    assert (r.returncode, r.stdout, r.stderr) == (0, "", "")


def test_compose_still_pins_frpc_by_tag_and_digest():
    """What Dependabot moves (it reads the default of ${VAR:-image}), and what --reconcile compares with."""
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    image = yaml.safe_load(text)["services"]["frpc"]["image"]
    assert re.fullmatch(r"\$\{SMP_FRPC_IMAGE:-fatedier/frpc:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}\}", image)
    r = subprocess.run(["bash", "-c", 'source tools/frpc-update.sh; image_version "$(pinned_image)"'],
                       capture_output=True, text=True, cwd=ROOT, timeout=30)
    assert r.returncode == 0 and f":v{r.stdout}@" in image, r.stderr
