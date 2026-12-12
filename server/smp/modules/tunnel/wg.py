# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The hand-off with the WireGuard gateway: two JSON files on a shared Docker volume.

    peers.json   written here, read by the gateway: who may connect (from the database)
    status.json  written by the gateway, read here: its public key and the handshakes

The directory is /wg-shared (env SMP_WG_SHARED_DIR). Without it (an install without the
gateway) nothing is written and nothing breaks. Public keys only: no secret is ever shared.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

PEERS_FILE = "peers.json"
STATUS_FILE = "status.json"
DEFAULT_DIR = "/wg-shared"


def shared_dir() -> Path:
    return Path(os.environ.get("SMP_WG_SHARED_DIR") or DEFAULT_DIR)


def dir_present() -> bool:
    return shared_dir().is_dir()


def normalize_public_key(value: object) -> str | None:
    """A WireGuard public key in its canonical form (standard base64, padded), or None
    unless `value` is base64 of exactly 32 bytes (and not the all-zero key)."""
    if not isinstance(value, str) or len(value) != 44:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 32 or not any(raw):
        return None
    return base64.b64encode(raw).decode("ascii")


# --------------------------------------------------------------------------- peers.json


def read_peers(directory: Path | None = None) -> dict[str, Any] | None:
    """The peers.json as last written, or None (missing or unreadable)."""
    try:
        doc = json.loads(((directory or shared_dir()) / PEERS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def write_peers(doc: dict[str, Any], directory: Path | None = None) -> None:
    """Atomically replace peers.json: write a temporary file next to it, then rename, so
    the gateway never reads half a file. Readable by everyone (the gateway runs as
    another user; the file holds public keys only)."""
    directory = directory or shared_dir()
    target = directory / PEERS_FILE
    tmp = directory / f".{PEERS_FILE}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, sort_keys=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)


# --------------------------------------------------------------------------- status.json


@dataclass(frozen=True)
class PeerStat:
    last_handshake: int = 0  # epoch seconds, 0 = never
    rx: int = 0
    tx: int = 0


@dataclass(frozen=True)
class GatewayPorts:
    """How the gateway container is published (status.json "ports"; older gateways don't write it)."""

    lan: int | None = None  # SMP_WG_PORT: the UDP port on the school network
    public_udp: int | None = None  # SMP_WG_PUBLIC_UDP_PORT: the VPS port frpc forwards to the gateway, if any
    route: str | None = None  # "frp" (public UDP goes through frpc), "direct" (the router forwards it) or "local" (no public route)


@dataclass(frozen=True)
class GatewayStatus:
    public_key: str | None = None
    updated: int = 0
    peers: dict[str, PeerStat] = field(default_factory=dict)
    ports: GatewayPorts | None = None  # None: an older gateway that does not tell


# The gateway rewrites status.json every 10 s; one that has not for this long is not running (or is stuck).
STALE_AFTER_S = 60


def is_running(status: GatewayStatus, now: float | None = None) -> bool:
    """The gateway has told its key and kept its status.json fresh."""
    return status.public_key is not None and (time.time() if now is None else now) - status.updated <= STALE_AFTER_S


_cache: tuple[tuple[int, int, int], GatewayStatus] | None = None
_warned_for: tuple[int, int, int] | None = None


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _port(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535 else None


def _parse_ports(raw: object) -> GatewayPorts | None:
    if not isinstance(raw, dict):
        return None
    route = raw.get("route")
    return GatewayPorts(_port(raw.get("lan")), _port(raw.get("public_udp")), route if isinstance(route, str) else None)


def _parse_status(doc: object) -> GatewayStatus:
    if not isinstance(doc, dict):
        raise ValueError("not an object")
    peers: dict[str, PeerStat] = {}
    raw_peers = doc.get("peers")
    if isinstance(raw_peers, dict):
        for key, stat in raw_peers.items():
            if isinstance(stat, dict) and (norm := normalize_public_key(key)) is not None:
                peers[norm] = PeerStat(_int(stat.get("last_handshake")), _int(stat.get("rx")), _int(stat.get("tx")))
    return GatewayStatus(
        normalize_public_key(doc.get("gateway_public_key")), _int(doc.get("updated")), peers, _parse_ports(doc.get("ports"))
    )


def read_status() -> GatewayStatus:
    """The gateway's status.json (empty when there is none). Parsed again only when the
    file changed; a half-written or broken file keeps the last good answer."""
    global _cache, _warned_for
    path = shared_dir() / STATUS_FILE
    try:
        st = path.stat()
    except OSError:
        return GatewayStatus()
    stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
    if _cache is not None and _cache[0] == stamp:
        return _cache[1]
    try:
        status = _parse_status(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError) as e:
        if _warned_for != stamp:
            _warned_for = stamp
            log.warning("tunnel: cannot read the gateway's %s: %s", path, e)
        return _cache[1] if _cache is not None else GatewayStatus()
    _cache = (stamp, status)
    return status


def forget_status() -> None:
    """Drop the cached status (tests, or when the shared directory changes)."""
    global _cache, _warned_for
    _cache = _warned_for = None
