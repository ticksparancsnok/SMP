# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The Samba domain controllers' health, for the admins' home page and the Domain controllers page.

The primary DC writes <share_dir>/dc-status.json (atomically, every 300 s): which DCs exist, who holds the FSMO roles and
how replication with each partner went. The server only reads it; a missing, garbled, oversize or wrong-typed file
means "no data", never an error."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from smp.core.config import get_settings
from smp.core.module import Widget
from smp.core.orgs import School

STATUS_FILE = "dc-status.json"
MAX_BYTES = 1024 * 1024  # a handful of DCs and links is a few KB
STALE_AFTER = timedelta(minutes=15)  # the DC refreshes every 5 minutes: three missed runs

Mode = Literal["samba", "external", "none"]
State = Literal["ok", "failing", "stale", "unknown"]


class DcOut(BaseModel):
    name: str
    dns_name: str
    site: str
    ips: list[str]  # its A records in the domain's DNS
    roles: list[str]  # the FSMO roles it holds
    published: bool  # one of its IPs is among those SMP hands the PCs (agentdns)
    failing: bool  # replication with it fails


class DcReplicationOut(BaseModel):
    direction: str
    partner: str
    naming_context: str
    last_attempt: datetime | None
    last_success: datetime | None
    consecutive_failures: int
    last_error: str
    failing: bool


class DcStatusOut(BaseModel):
    mode: Mode  # "external"/"none": no Samba DC to report on, the lists are empty
    state: State
    stale: bool  # no file, or older than STALE_AFTER
    generated_at: datetime | None
    reporter: str
    error: str  # the DC's own account of why it could not collect the data
    dcs: list[DcOut]
    fsmo: dict[str, str]
    replication: list[DcReplicationOut]
    unpublished_ips: list[str]  # configured DC IPs that no DC reports


def _str(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _time(v: Any) -> datetime | None:
    if not isinstance(v, str):
        return None
    try:
        t = datetime.fromisoformat(v)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def read_status(share_dir: Path) -> dict[str, Any] | None:
    """The file's content, or None when it is missing, too big, not JSON or not shaped like the contract."""
    try:
        with (share_dir / STATUS_FILE).open("rb") as f:
            raw = f.read(MAX_BYTES + 1)
        doc = json.loads(raw) if len(raw) <= MAX_BYTES else None
    except (OSError, ValueError):  # (UnicodeDecodeError is a ValueError)
        return None
    if not isinstance(doc, dict):
        return None
    if not (isinstance(doc.get("dcs"), list) and isinstance(doc.get("fsmo"), dict) and isinstance(doc.get("replication"), list)):
        return None
    return doc


def mode_of(school_dc_ips: list[str]) -> Mode:
    """"external": SMP only reads a foreign AD; "none": no DC configured at all (no `domain` profile)."""
    if get_settings().external_dc:
        return "external"
    return "samba" if school_dc_ips or get_settings().dc_mode == "samba" else "none"


def summarize(data: dict[str, Any] | None, school_dc_ips: list[str], now: datetime, mode: Mode = "samba") -> DcStatusOut:
    """The response for the file's content `data` (None: no data) of a school whose PCs get `school_dc_ips`."""
    if mode != "samba":
        return DcStatusOut(mode=mode, state="unknown", stale=False, generated_at=None, reporter="", error="", dcs=[],
                           fsmo={}, replication=[], unpublished_ips=[])
    if data is None:
        return DcStatusOut(mode=mode, state="unknown", stale=True, generated_at=None, reporter="", error="", dcs=[],
                           fsmo={}, replication=[], unpublished_ips=list(school_dc_ips))
    generated = _time(data.get("generated_at"))
    stale = generated is None or now - generated > STALE_AFTER
    fsmo = {k: v for k, v in data["fsmo"].items() if isinstance(k, str) and isinstance(v, str)}

    links: list[DcReplicationOut] = []
    for r in data["replication"]:
        if not isinstance(r, dict):
            continue
        failures = r.get("consecutive_failures")
        failures = failures if isinstance(failures, int) and not isinstance(failures, bool) else 0
        success = _time(r.get("last_success"))
        links.append(DcReplicationOut(
            direction=_str(r.get("direction")), partner=_str(r.get("partner")),
            naming_context=_str(r.get("naming_context")), last_attempt=_time(r.get("last_attempt")),
            last_success=success, consecutive_failures=failures, last_error=_str(r.get("last_error")),
            failing=failures > 0 or success is None,
        ))
    failing_partners = {link.partner.lower() for link in links if link.failing}

    dcs: list[DcOut] = []
    for d in data["dcs"]:
        if not isinstance(d, dict):
            continue
        name, dns_name = _str(d.get("name")), _str(d.get("dns_name"))
        raw_ips = d.get("ips")
        ips = [i for i in raw_ips if isinstance(i, str) and i] if isinstance(raw_ips, list) else []
        dcs.append(DcOut(
            name=name, dns_name=dns_name, site=_str(d.get("site")), ips=ips,
            roles=sorted(role for role, holder in fsmo.items() if holder.lower() == name.lower()),
            published=any(i in school_dc_ips for i in ips),
            failing=bool(({name.lower(), dns_name.lower()} - {""}) & failing_partners),
        ))
    error = _str(data.get("error"))
    state: State = "stale" if stale else "failing" if error or failing_partners else "ok"
    reported = {i for d in dcs for i in d.ips}
    return DcStatusOut(
        mode=mode, state=state, stale=stale, generated_at=generated, reporter=_str(data.get("reporter")), error=error,
        dcs=dcs, fsmo=fsmo, replication=links, unpublished_ips=[ip for ip in school_dc_ips if ip not in reported],
    )


def status_of(school: School, now: datetime) -> DcStatusOut:
    """Blocking (reads the file): call it from a worker thread."""
    mode = mode_of(school.dc_ips)
    return summarize(read_status(school.share_dir) if mode == "samba" else None, school.dc_ips, now, mode)


def widget(st: DcStatusOut) -> Widget | None:
    """The home-page card: only for the Samba DC, and only once there is a DC configured or reporting."""
    if st.mode != "samba" or (st.state == "unknown" and not st.unpublished_ips):
        return None
    failing = sum(link.failing for link in st.replication)
    hint = {
        "ok": f"{len(st.dcs)} domain controller(s), replication works",
        "failing": f"replication fails on {failing} link(s)" if failing else f"the DC reports: {st.error}",
        "stale": "the status is out of date: is the primary DC running?",
        "unknown": "no status from the DC yet",
    }[st.state]
    return Widget(
        id="core.domain_controllers", title="Domain controllers", value=len(st.dcs) if st.dcs else "–", hint=hint,
        data={"state": st.state, "dcs": len(st.dcs), "failing": failing},
        icon="🖥️" if st.state == "ok" else "⚠️", link="/domain-controllers", order=85,
    )
