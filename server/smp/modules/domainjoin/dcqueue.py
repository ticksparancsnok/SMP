# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The file queue to the domain controller's provisioning helper (docs/plans/domain-tunnel-roadmap.md, Phase 9).

A volume shared with the DC (env SMP_AD_JOBS_DIR, default /dc-jobs; the DC mounts it read-write, the server too).
With several units (schools) each unit has its own DC and its own sub-folder, <SMP_AD_JOBS_DIR>/<slug>
(core/orgs.py `unit_of(org).jobs_dir`): every function below takes that unit's folder, so a request never lands in
another school's queue. `None`: the install-wide folder (a single-unit install, the tests). The layout of a folder:

    requests/<id>.json   written by the server: {"machine_name", "ou_dn", "reuse", "owner"} and, when the PC's own account is
                         the one under that name, "expect_sid". "owner" is the device's id: the DC tags an account it makes
                         with it. An existing account is only reset for the requester when expect_sid is its SID or owner
                         its tag; anything else is refused with "code": "name_taken" (samba-dc/dc-jobs.py).
                         <id> is 32 hex characters.
                         Written to a dot-file and renamed, so the DC never sees half a file.
    (the DC makes requests/ and results/ at each start, owned by its user; without a running DC they don't exist)
    results/<id>.json    written by the DC for each request, about every 2 seconds:
                         {"ok": true, "machine_name", "dn", "sid", "savefile_b64", "warning"} or {"ok": false, "error", "code"}.
                         A warning: the join file is good, something around it was not (the account could not be moved
                         to its room, or tagged).
                         The server reads it and deletes it at once: it holds the offline-join blob, a
                         machine password, and must not stay on a disk any longer than it takes.

Everything blocking runs in a thread (asyncio.to_thread); the event loop only sleeps between polls.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smp.core.orgs import Unit

log = logging.getLogger(__name__)

JOBS_DIR_ENV = "SMP_AD_JOBS_DIR"
DEFAULT_JOBS_DIR = "/dc-jobs"
TIMEOUT_S = 60.0  # the DC answers within a few seconds when it is up
POLL_S = 0.5
ERROR_MAX = 500


NAME_TAKEN = "name_taken"  # JobFailed.code: an account under that name exists and is not this PC's


class JobFailed(Exception):
    """The DC answered, and could not do it (or its answer was unusable). `code`: the DC's reason when it gave one."""

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


class JobUnavailable(Exception):
    """The queue can't be used (the directories are not there, or not ours): the DC is not up. Nothing was asked."""


class JobTimeout(Exception):
    """No answer in time: the DC is down or busy. The account may or may not exist."""


@dataclass(frozen=True)
class JobResult:
    machine_name: str
    dn: str | None
    sid: str | None
    savefile_b64: str
    warning: str | None = None


def jobs_dir(unit: Unit | None = None) -> Path:
    """The unit's queue folder (None: the install-wide SMP_AD_JOBS_DIR)."""
    return unit.jobs_dir if unit is not None else Path(os.environ.get(JOBS_DIR_ENV) or DEFAULT_JOBS_DIR)


def dir_present(unit: Unit | None = None) -> bool:
    """False: no DC queue (no `domain` profile, or the DC has not started: it makes requests/ and results/ at
    each start, and the server can't make them): nothing is provisioned."""
    return (jobs_dir(unit) / "requests").is_dir()


def ext_info(unit: Unit | None = None) -> dict[str, str] | None:
    """<jobs>/ext-info.json, which the external-DC helper writes once it has read the domain's NetBIOS name from the AD
    ({"domain", "netbios", "computers_ou"}). None while it is missing, garbled, or has no usable "netbios"."""
    try:
        doc = json.loads((jobs_dir(unit) / "ext-info.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("netbios"), str) or not doc["netbios"].strip():
        return None
    return {k: v for k, v in doc.items() if isinstance(v, str)}


def _write_request(jobs: Path, job_id: str, machine_name: str, ou_dn: str, reuse: bool, expect_sid: str | None = None,
                   owner: str | None = None) -> None:
    d = jobs / "requests"
    tmp = d / f".{job_id}.tmp"
    doc: dict[str, Any] = {"machine_name": machine_name, "ou_dn": ou_dn, "reuse": reuse}
    if expect_sid is not None:
        doc["expect_sid"] = expect_sid
    if owner is not None:
        doc["owner"] = owner
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    os.replace(tmp, d / f"{job_id}.json")


def _remove(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        log.warning("domainjoin: cannot delete %s", path)


def _take_result(jobs: Path, job_id: str) -> dict[str, Any] | None:
    """The result if the DC has written it (and delete it at once), else None. A file that is not
    (yet) valid JSON is left for the next poll."""
    path = jobs / "results" / f"{job_id}.json"
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    _remove(path)
    return doc if isinstance(doc, dict) else {"ok": False, "error": "the domain controller's answer is not an object"}


def _sweep(jobs: Path, keep: frozenset[str], older_than_s: float) -> int:
    """Delete results nobody is waiting for any more (the server restarted, or gave up on the
    request before the DC answered). Returns how many."""
    d = jobs / "results"
    removed = 0
    try:
        files = list(d.glob("*.json"))
    except OSError:
        return 0
    now = time.time()
    for f in files:
        try:
            if f.stem in keep or now - f.stat().st_mtime < older_than_s:
                continue
        except OSError:
            continue
        _remove(f)
        removed += 1
    return removed


async def sweep_results(keep: set[str], older_than_s: float = 10.0, unit: Unit | None = None) -> int:
    """`keep`: the ids being waited for (all units' ids are fine: they are uuids). A result for one of them is taken
    within a poll (POLL_S); any other one is an answer nobody will read (it came after the time-out, or before a
    restart), with a join blob in it: deleted at the next pass once it is `older_than_s` old (a DC still writing it
    gets that long)."""
    return await asyncio.to_thread(_sweep, jobs_dir(unit), frozenset(keep), older_than_s)


def _parse(doc: dict[str, Any], machine_name: str) -> JobResult:
    if doc.get("ok") is not True:
        code = doc.get("code")
        raise JobFailed(str(doc.get("error") or "the domain controller refused the request")[:ERROR_MAX],
                        code if isinstance(code, str) and code else None)
    blob = doc.get("savefile_b64")
    try:
        if not isinstance(blob, str) or not blob or not base64.b64decode(blob, validate=True):
            raise ValueError
    except (ValueError, binascii.Error):
        raise JobFailed("the domain controller's answer has no usable join file") from None
    dn, sid, name, warning = doc.get("dn"), doc.get("sid"), doc.get("machine_name"), doc.get("warning")
    return JobResult(
        machine_name=name if isinstance(name, str) and name else machine_name,
        dn=dn if isinstance(dn, str) and dn else None,
        sid=sid if isinstance(sid, str) and sid else None,
        savefile_b64=blob,
        warning=warning[:ERROR_MAX] if isinstance(warning, str) and warning else None,
    )


async def run_job(machine_name: str, ou_dn: str, reuse: bool, inflight: set[str], unit: Unit | None = None, *,
                  expect_sid: str | None = None, owner: str | None = None) -> JobResult:
    """Queue one request in the unit's queue and wait for its result there. `inflight` holds the ids being waited for (so
    the sweep leaves their results alone). Raises JobFailed, JobTimeout or JobUnavailable."""
    job_id = uuid.uuid4().hex
    jobs = jobs_dir(unit)  # fixed now: the request and its answer are in the same folder
    inflight.add(job_id)
    try:
        try:
            await asyncio.to_thread(_write_request, jobs, job_id, machine_name, ou_dn, reuse, expect_sid, owner)
        except OSError as e:
            raise JobUnavailable(f"cannot write the request for the domain controller: {e.strerror or e}") from None
        deadline = time.monotonic() + TIMEOUT_S
        while True:
            try:
                doc = await asyncio.to_thread(_take_result, jobs, job_id)
            except OSError as e:
                raise JobUnavailable(f"cannot read the domain controller's answer: {e.strerror or e}") from None
            if doc is not None:
                return _parse(doc, machine_name)
            if time.monotonic() >= deadline:
                await asyncio.to_thread(_remove, jobs / "requests" / f"{job_id}.json")  # not picked up: don't let it run late
                raise JobTimeout("the domain controller did not answer in time")
            await asyncio.sleep(POLL_S)
    finally:
        inflight.discard(job_id)
