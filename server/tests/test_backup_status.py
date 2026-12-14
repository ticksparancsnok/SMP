# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The backup card on the admins' home page: `smp backup report` (what tools/backup.sh tells the server after a
run), the card's states, who sees it, and the shell side with a stand-in for docker."""

import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from smp.core import db
from smp.core.backup_status import BACKUP_KEY, card
from smp.core.models import ModuleSetting, Organization
from tests.conftest import login_scoped

API = "/api/v1"
ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)


def smp(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "smp", *args], env=os.environ.copy(), capture_output=True, text=True, timeout=60)


def status(ok_ago: timedelta | None = None, **extra) -> dict:
    d: dict = {"interval": "daily", "configured_at": (NOW - timedelta(days=30)).isoformat()}
    if ok_ago is not None:
        d["last_ok_at"] = (NOW - ok_ago).isoformat()
        d["last_run"] = {"at": d["last_ok_at"], "result": "ok", "message": ""}
    return {**d, **extra}


async def stored(s, org) -> dict:
    row = await s.get(ModuleSetting, (org.id, BACKUP_KEY))
    assert row is not None
    return row.data


def state(d: dict) -> str | None:
    w = card(d, NOW)
    return None if w is None else str(w.data["state"])


def test_card_states():
    assert card({}, NOW) is None  # nothing was ever reported (an upgraded install before its first run)
    assert state(status()) == "never"  # configured long ago, no backup since
    assert state(status(configured_at=(NOW - timedelta(hours=5)).isoformat())) is None  # a new schedule waits for its first run
    assert state(status(timedelta(hours=3), remote="ok")) == "ok"
    assert state(status(timedelta(hours=47))) == "ok"
    assert state(status(timedelta(hours=49))) == "stale"  # older than 2 x daily
    assert state(status(timedelta(days=10), interval="weekly")) == "ok"
    assert state(status(timedelta(days=15), interval="weekly")) == "stale"
    assert state(status(timedelta(hours=3), remote="failed")) == "remote_failed"
    assert state(status(timedelta(hours=60), remote="failed")) == "stale"
    assert state(status(interval="off")) == "off"
    # switched off after earlier backups (or a hand-made one since): neutral, never "stale", whatever the last result was
    assert state(status(timedelta(days=90), interval="off")) == "off"
    assert state(status(timedelta(hours=3), interval="off", remote="failed")) == "off"
    off = card(status(timedelta(days=90), interval="off"), NOW)
    assert off is not None and off.value == "–" and "last backup" in off.hint

    failed = status(timedelta(hours=3), last_run={"at": NOW.isoformat(), "result": "failed", "message": "disk full"})
    w = card(failed, NOW)
    assert w is not None and w.data["state"] == "failed" and w.data["message"] == "disk full" and "disk full" in w.hint
    assert w.data["hours"] == 3  # the last good one is still told

    ok = card(status(timedelta(hours=3), remote="ok"), NOW)
    assert ok is not None and ok.value == "OK" and ok.hint == "last backup 3 h ago, copied off the server"
    assert all(isinstance(v, (int, float, str)) for v in ok.data.values())


async def test_report_cli_stores_the_outcome_for_every_unit(org):
    assert smp("backup", "report").returncode != 0  # needs something to say
    assert smp("backup", "report", "--interval", "monthly").returncode != 0

    r = smp("backup", "report", "--interval", "daily")
    assert r.returncode == 0, r.stderr
    async with db.sessionmaker()() as s:
        d = await stored(s, org)
    assert d["interval"] == "daily" and "configured_at" in d and "last_run" not in d
    configured = d["configured_at"]

    r = smp("backup", "report", "--interval", "daily", "--result", "ok", "--remote", "failed", "--message", "the copy to b2:x failed")
    assert r.returncode == 0, r.stderr
    async with db.sessionmaker()() as s:
        d = await stored(s, org)
    assert d["configured_at"] == configured  # the same interval again keeps it
    assert d["last_run"]["result"] == "ok" and d["remote"] == "failed" and d["last_ok_at"] == d["last_run"]["at"]

    r = smp("backup", "report", "--result", "failed", "--message", "x" * 1000)
    assert r.returncode == 0, r.stderr
    async with db.sessionmaker()() as s:
        d2 = await stored(s, org)
    assert d2["last_run"]["result"] == "failed" and len(d2["last_run"]["message"]) == 300
    assert d2["last_ok_at"] == d["last_ok_at"]  # a failure doesn't touch the last good one
    from sqlalchemy import select

    from smp.core.models import AuditLog

    async with db.sessionmaker()() as s:  # every report is in the unit's audit log, without the message
        rows = (await s.execute(select(AuditLog).where(AuditLog.action == "core.backup.report").order_by(AuditLog.id))).scalars().all()
    assert [a.details for a in rows] == [{"interval": "daily"}, {"interval": "daily", "result": "ok", "remote": "failed"},
                                         {"result": "failed"}]
    assert {a.actor_name for a in rows} == {"cli"}


async def test_with_several_units_only_the_installs_own_unit_gets_the_failure_message(org):
    async with db.sessionmaker()() as s:
        # newer units: one with a domain of its own (never the install's), one without (the install's is the oldest such)
        b = Organization(slug="b", name="School B", hostname="b.smp.tools", ad_domain="ad.b.smp.tools")
        c = Organization(slug="c", name="School C", hostname="c.smp.tools")
        s.add_all([b, c])
        await s.commit()
    msg = "these domain controllers weren't running: samba-dc-b; the copy to b2:host-backups failed"
    r = smp("backup", "report", "--interval", "daily", "--result", "failed", "--remote", "failed", "--message", msg)
    assert r.returncode == 0, r.stderr
    async with db.sessionmaker()() as s:
        own, others = await stored(s, org), [await stored(s, b), await stored(s, c)]
    assert own["last_run"]["message"] == msg
    for d in others:  # the outcome, without the install's details
        assert d["last_run"]["result"] == "failed" and d["remote"] == "failed" and d["last_run"]["message"] == ""
        w = card(d, NOW)
        assert w is not None and w.data["state"] == "failed" and "samba-dc" not in w.hint and "b2:" not in w.hint


async def test_only_admins_see_the_card(app, admin):
    async def ids(client):
        return {w["id"]: w for w in (await client.get(f"{API}/dashboard")).json()}

    assert "core.backup" not in await ids(admin)  # nothing reported yet (an upgraded install): no card until the first run
    assert smp("backup", "report", "--interval", "daily", "--result", "ok", "--remote", "off").returncode == 0
    w = (await ids(admin))["core.backup"]
    assert w["data"]["state"] == "ok" and w["value"] == "OK"
    assert smp("backup", "report", "--interval", "daily", "--result", "failed", "--message", "no space").returncode == 0
    w = (await ids(admin))["core.backup"]
    assert w["data"]["state"] == "failed" and w["data"]["message"] == "no space"

    for name, role in (("unit", "unit_manager"), ("teach", "teacher")):
        async with login_scoped(app, name, [{"role": role}]) as c:
            assert "core.backup" not in await ids(c)


# ---- tools/backup.sh: what it tells the server, with a stand-in for docker

BACKUP_SH = ROOT / "tools" / "backup.sh"


def run_report(tmp_path: Path, script: str, env_file: str = "SMP_BACKUP_INTERVAL=daily\n") -> list[str]:
    """Source backup.sh in tmp_path with a `docker` that logs its arguments; returns the logged calls."""
    (tmp_path / ".env").write_text(env_file)
    log = tmp_path / "calls"
    stub = tmp_path / "bin" / "docker"
    stub.parent.mkdir()
    stub.write_text(f'#!/bin/sh\necho "$*" >>"{log}"\n[ -z "$STUB_FAIL" ]\n')
    stub.chmod(0o755)
    env = {**os.environ, "PATH": f"{stub.parent}:{os.environ['PATH']}"}
    r = subprocess.run(["bash", "-c", f'source "{BACKUP_SH}"; {script}'], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return log.read_text().splitlines() if log.exists() else []


def test_a_finished_backup_is_reported_with_the_state_of_the_copy(tmp_path):
    calls = run_report(tmp_path, "BACKUP_DONE=yes REMOTE_STATE=ok; report_outcome 0")
    assert calls == ["compose run --rm --no-deps -T server smp backup report --interval=daily --result=ok --remote=ok --message="]
    (tmp_path / "b").mkdir()
    calls = run_report(tmp_path / "b", "BACKUP_DONE=yes REMOTE_STATE=pending LAST_ERROR='copy failed'; report_outcome 1")
    assert calls[0].endswith("--result=ok --remote=failed --message=copy failed")


def test_a_failed_run_is_reported_and_a_run_that_did_nothing_is_not(tmp_path):
    calls = run_report(tmp_path, "LAST_ERROR='the database backup failed'; report_outcome 1")
    assert calls[0].endswith("--interval=daily --result=failed --message=the database backup failed")
    (tmp_path / "b").mkdir()
    assert run_report(tmp_path / "b", "report_outcome 0") == []  # e.g. the lock was taken: nothing happened


def test_the_reason_of_a_die_inside_a_command_substitution_reaches_the_card(tmp_path):
    # (set -e inside: in a `|| true` context bash would ignore it and the run would go on past the first die)
    calls = run_report(tmp_path, "set +e; (set -e; run_backup); true", "SMP_BACKUP_INTERVAL=daily\nSMP_BACKUP_KEEP_DAYS=abc\n")
    assert calls[-1].endswith('--result=failed --message=SMP_BACKUP_KEEP_DAYS in .env is "abc": use a whole number of days, 1 or more')


@pytest.mark.parametrize("fail", ["", "1"])
def test_reporting_never_changes_the_exit_code_and_can_be_switched_off(tmp_path, fail):
    os.environ["STUB_FAIL"] = fail
    try:
        run_report(tmp_path, "BACKUP_DONE=yes REMOTE_STATE=off; report_outcome 0; echo done")  # a failing docker: warns, still 0
    finally:
        del os.environ["STUB_FAIL"]
    (tmp_path / "b").mkdir()
    assert run_report(tmp_path / "b", "SMP_BACKUP_NO_REPORT=1; report_outcome 1") == []
