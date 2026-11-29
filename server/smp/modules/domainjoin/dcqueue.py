# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The file queue to the domain controller's provisioning helper (docs/plans/domain-tunnel-roadmap.md, Phase 9).

A volume shared with the DC (env SMP_AD_JOBS_DIR, default /dc-jobs; the DC mounts it read-write, the server too):

    requests/<id>.json   written by the server: {"machine_name", "ou_dn", "reuse"}. <id> is 32 hex characters.
                         Written to a dot-file and renamed, so the DC never sees half a file.
    (the DC makes requests/ and results/ at each start, owned by its user; without a running DC they don't exist)
    results/<id>.json    written by the DC for each request, about every 2 seconds:
                         {"ok": true, "machine_name", "dn", "sid", "savefile_b64"} or {"ok": false, "error"}.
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

log = logging.getLogger(__name__)

JOBS_DIR_ENV = "SMP_AD_JOBS_DIR"
DEFAULT_JOBS_DIR = "/dc-jobs"
TIMEOUT_S = 60.0  # the DC answers within a few seconds when it is up
POLL_S = 0.5
ERROR_MAX = 500


class JobFailed(Exception):
    """The DC answered, and could not do it (or its answer was unusable)."""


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


def jobs_dir() -> Path:
    return Path(os.environ.get(JOBS_DIR_ENV) or DEFAULT_JOBS_DIR)


def dir_present() -> bool:
    """False: no DC queue (no `domain` profile, or the DC has not started: it makes requests/ and results/ at
    each start, and the server can't make them): nothing is provisioned."""
    return (jobs_dir() / "requests").is_dir()


def _write_request(job_id: str, machine_name: str, ou_dn: str, reuse: bool) -> None:
    d = jobs_dir() / "requests"
    tmp = d / f".{job_id}.tmp"
    tmp.write_text(json.dumps({"machine_name": machine_name, "ou_dn": ou_dn, "reuse": reuse}), encoding="utf-8")
    os.replace(tmp, d / f"{job_id}.json")


def _remove(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        log.warning("domainjoin: cannot delete %s", path)


def _take_result(job_id: str) -> dict[str, Any] | None:
    """The result if the DC has written it (and delete it at once), else None. A file that is not
    (yet) valid JSON is left for the next poll."""
    path = jobs_dir() / "results" / f"{job_id}.json"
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


def _sweep(keep: frozenset[str], older_than_s: float) -> int:
    """Delete results nobody is waiting for any more (the server restarted, or gave up on the
    request before the DC answered). Returns how many."""
    d = jobs_dir() / "results"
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


async def sweep_results(keep: set[str], older_than_s: float = 600.0) -> int:
    return await asyncio.to_thread(_sweep, frozenset(keep), older_than_s)


def _parse(doc: dict[str, Any], machine_name: str) -> JobResult:
    if doc.get("ok") is not True:
        raise JobFailed(str(doc.get("error") or "the domain controller refused the request")[:ERROR_MAX])
    blob = doc.get("savefile_b64")
    try:
        if not isinstance(blob, str) or not blob or not base64.b64decode(blob, validate=True):
            raise ValueError
    except (ValueError, binascii.Error):
        raise JobFailed("the domain controller's answer has no usable join file") from None
    dn, sid, name = doc.get("dn"), doc.get("sid"), doc.get("machine_name")
    return JobResult(
        machine_name=name if isinstance(name, str) and name else machine_name,
        dn=dn if isinstance(dn, str) and dn else None,
        sid=sid if isinstance(sid, str) and sid else None,
        savefile_b64=blob,
    )


async def run_job(machine_name: str, ou_dn: str, reuse: bool, inflight: set[str]) -> JobResult:
    """Queue one request and wait for its result. `inflight` holds the ids being waited for (so
    the sweep leaves their results alone). Raises JobFailed, JobTimeout or JobUnavailable."""
    job_id = uuid.uuid4().hex
    inflight.add(job_id)
    try:
        try:
            await asyncio.to_thread(_write_request, job_id, machine_name, ou_dn, reuse)
        except OSError as e:
            raise JobUnavailable(f"cannot write the request for the domain controller: {e.strerror or e}") from None
        deadline = time.monotonic() + TIMEOUT_S
        while True:
            try:
                doc = await asyncio.to_thread(_take_result, job_id)
            except OSError as e:
                raise JobUnavailable(f"cannot read the domain controller's answer: {e.strerror or e}") from None
            if doc is not None:
                return _parse(doc, machine_name)
            if time.monotonic() >= deadline:
                await asyncio.to_thread(_remove, jobs_dir() / "requests" / f"{job_id}.json")  # not picked up: don't let it run late
                raise JobTimeout("the domain controller did not answer in time")
            await asyncio.sleep(POLL_S)
    finally:
        inflight.discard(job_id)
