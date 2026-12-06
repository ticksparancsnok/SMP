# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The connection to the domain controller (Samba AD) over LDAPS.

What the DC publishes for us, in the shared volume (env SMP_AD_SHARE_DIR, default /dc-share;
docker-compose.yml mounts it read-only in the server):

    info.json        {domain, base_dn, netbios, sync_user, smp_ou, ldap_url}
    ca.pem           the DC's own CA: the only thing we trust for its certificate
    sync-password    the password of the `smp-sync` account; it can rotate, so it is read again
                     when a bind is refused

With several units (schools) each unit has its own DC and its own folder: <SMP_AD_SHARE_DIR>/<slug>
(core/orgs.py `unit_of`). The functions below take the `Unit` whose DC is meant (readiness, require_ready,
service_connection, user_bind); `None` is the install-wide settings (SMP_AD_DOMAIN, SMP_AD_SHARE_DIR), for a
caller that has no unit and for the tests. Nothing here remembers anything per DC: every call reads the unit's
files anew.

The files appear only once the DC has started. Until then the module reports "DC not ready"
and retries later. ldap3 is synchronous: everything here is called from a thread
(asyncio.to_thread), never from the event loop; user_bind_async() is the async wrapper.

All TLS settings are in _server(): that is the one place to change how the DC's certificate is
verified (a pinned CA, hostname check included).

Plain LDAP (389) simple binds are refused by the DC: this module never uses them.

External domain controller (SMP_DC_MODE=external, core/config.py): the DC is a Windows AD (or another AD-compatible
one) that SMP only reads. There is no /dc-share: readiness() makes the DirInfo from the SMP_EXT_DC_* settings, the
bind account is the configured read-only one, and the connection is LDAPS or ldap:// with a mandatory StartTLS
(a failed StartTLS fails the bind; nothing is ever sent unencrypted). Everything else here is shared.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import ssl
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import urlsplit

from ldap3 import NONE, SIMPLE, SYNC, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException, LDAPStartTLSError

from smp.core.config import get_settings
from smp.core.orgs import Unit

log = logging.getLogger(__name__)

SHARE_DIR_ENV = "SMP_AD_SHARE_DIR"
DEFAULT_SHARE_DIR = "/dc-share"
CONNECT_TIMEOUT_S = 10  # the background sync
INTERACTIVE_CONNECT_TIMEOUT_S = 3  # a person is waiting (creating a user, a password reset, a logon check)
RECEIVE_TIMEOUT_S = 120  # one operation; a big paged search is a series of operations

# Results of user_bind().
BIND_OK = "ok"
BIND_MUST_CHANGE = "must_change"
BIND_BAD = "bad"
BIND_LOCKED = "locked"
BIND_DISABLED = "disabled"
BIND_UNAVAILABLE = "unavailable"

# LDAP result codes
RC_INVALID_CREDENTIALS = 49


class DirectoryError(Exception):
    """The directory can't be used right now. `code` is stable (the UI translates it)."""

    def __init__(self, code: str, message: str, status: int = 503) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass(frozen=True)
class DirInfo:
    domain: str  # "ad.iskola.hu"
    base_dn: str  # "DC=ad,DC=iskola,DC=hu"
    netbios: str
    sync_user: str  # "smp-sync"
    smp_ou: str  # "OU=SMP,DC=ad,DC=iskola,DC=hu"
    ldap_url: str  # "ldaps://dc.ad.iskola.hu:636"
    ca_file: str  # path of ca.pem
    password_file: str  # path of sync-password
    connect_timeout: float = CONNECT_TIMEOUT_S  # seconds to open the connection
    # External DC only (all empty/False for the Samba DC): the bind account as configured (a UPN or a DN), the name
    # the certificate must carry besides the URL's host, and the flag. ca_file "" = the system's CAs.
    bind_user: str = ""
    tls_name: str = ""
    external: bool = False

    @property
    def sync_upn(self) -> str:
        return self.bind_user or f"{self.sync_user}@{self.domain}"


@dataclass(frozen=True)
class Readiness:
    """`state` is "ok", "not_configured" (no SMP_AD_DOMAIN, or the external DC's settings are unusable: the module is off;
    `detail` says why) or "dc_not_ready" (the DC's files are not there yet)."""

    state: str
    info: DirInfo | None = None
    detail: str = ""


def share_dir() -> Path:
    return Path(os.environ.get(SHARE_DIR_ENV) or DEFAULT_SHARE_DIR)


def _where(unit: Unit | None) -> tuple[Path, str]:
    """The folder the unit's DC publishes in and the domain the unit is configured for (None: the install-wide settings)."""
    if unit is None:
        return share_dir(), get_settings().ad_domain.strip().lower()
    return unit.share_dir, unit.ad_domain.strip().lower()


def readiness(unit: Unit | None = None) -> Readiness:
    """Is a domain configured (for this unit), and has its DC published everything we need? Cheap (a few stat calls)."""
    d, configured = _where(unit)
    if not configured:
        return Readiness("not_configured", detail="SMP_AD_DOMAIN is not set" if unit is None
                         else "no AD domain is set for this school (SMP_AD_DOMAIN or the unit's ad_domain)")
    if get_settings().external_dc:
        return _external_readiness(configured)
    try:
        doc = json.loads((d / "info.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return Readiness("dc_not_ready", detail=f"{d / 'info.json'} does not exist yet")
    except (OSError, ValueError) as e:
        return Readiness("dc_not_ready", detail=f"cannot read info.json: {e}")
    try:
        info = DirInfo(
            domain=str(doc["domain"]).lower(),
            base_dn=str(doc["base_dn"]),
            netbios=str(doc.get("netbios", "")),
            sync_user=str(doc["sync_user"]),
            smp_ou=str(doc["smp_ou"]),
            ldap_url=str(doc["ldap_url"]),
            ca_file=str(d / "ca.pem"),
            password_file=str(d / "sync-password"),
        )
    except (KeyError, TypeError) as e:
        return Readiness("dc_not_ready", detail=f"info.json is missing {e}")
    if info.domain != configured:
        return Readiness("dc_not_ready", detail=f"info.json names the domain {info.domain}, the configured domain is {configured}")
    for name in ("ca.pem", "sync-password"):
        if not (d / name).is_file():
            return Readiness("dc_not_ready", detail=f"{d / name} does not exist yet")
    return Readiness("ok", info)


def _external_readiness(domain: str) -> Readiness:
    """The external DC's DirInfo, from the settings (SMP_EXT_DC_*); not_configured, with the reason, when they are unusable."""
    s = get_settings()
    if problem := s.ext_dc_problem():
        return Readiness("not_configured", detail=problem)
    bind = s.ext_dc_bind_user.strip()
    return Readiness("ok", DirInfo(
        domain=domain,
        base_dn=s.ext_dc_base_dn.strip() or ",".join(f"DC={part}" for part in domain.split(".")),
        netbios="",
        sync_user="" if "=" in bind else bind.split("@")[0],  # a UPN's logon name; a DN has none
        smp_ou="",  # SMP owns no OU there
        ldap_url=s.ext_dc_url.strip(),
        ca_file=s.ext_dc_ca_file,
        password_file=s.ext_dc_bind_password_file,
        bind_user=bind,
        tls_name=s.ext_dc_tls_name.strip(),
        external=True,
    ))


def require_ready(unit: Unit | None = None) -> DirInfo:
    """The DirInfo, or DirectoryError (directory.not_configured / directory.dc_not_ready)."""
    r = readiness(unit)
    if r.info is None:
        if r.state == "not_configured":
            raise DirectoryError("directory.not_configured", "no domain is configured (SMP_AD_DOMAIN)", 409)
        raise DirectoryError("directory.dc_not_ready", f"the domain controller is not ready: {r.detail}", 503)
    return r.info


def read_sync_password(info: DirInfo) -> str:
    try:
        return Path(info.password_file).read_text(encoding="utf-8").strip()
    except OSError as e:
        raise DirectoryError("directory.dc_not_ready", f"cannot read the sync password: {e}") from e


# --------------------------------------------------------------------------- connections


def _server(info: DirInfo) -> Server:
    """The DC, reached over LDAPS and trusted only through its own CA (ca.pem). The host name in the
    URL (dc.<domain>) is checked against the certificate: the DC's certificate has to name it."""
    u = urlsplit(info.ldap_url)
    if info.external:
        # ldaps:// = TLS from the first byte; ldap:// = StartTLS (see _StartTlsConnection). Either way the certificate must
        # chain to the CA (the system's when none is configured) and carry the URL's host or SMP_EXT_DC_TLS_NAME (ldap3
        # accepts either name: the tls name is for a URL that holds an IP).
        if not u.hostname:  # ext_dc_problem() refuses such a URL, so no DirInfo should carry one
            raise DirectoryError("directory.not_configured", "SMP_EXT_DC_URL has no host", 409)
        ssl_on = u.scheme.lower() == "ldaps"
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=info.ca_file or None, version=ssl.PROTOCOL_TLS_CLIENT,
                  valid_names=[info.tls_name] if info.tls_name else None)
        return Server(u.hostname, port=u.port or (636 if ssl_on else 389), use_ssl=ssl_on, tls=tls, get_info=NONE,
                      connect_timeout=info.connect_timeout)
    host = u.hostname or f"dc.{info.domain}"
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=info.ca_file, version=ssl.PROTOCOL_TLS_CLIENT)
    return Server(host, port=u.port or 636, use_ssl=True, tls=tls, get_info=NONE, connect_timeout=info.connect_timeout)


class _StartTlsConnection(Connection):
    """A connection to an ldap:// server that upgrades to TLS before the bind: a failed StartTLS (or a certificate that
    does not verify) raises, so the credentials are never sent unencrypted."""

    def bind(self, *args, **kwargs):
        if not self.tls_started:  # start_tls() opens the socket first
            if not self.start_tls(read_server_info=False):
                raise LDAPStartTLSError("StartTLS was refused by the domain controller")
        return super().bind(*args, **kwargs)


def _default_factory(info: DirInfo, user: str, password: str) -> Connection:
    server = _server(info)
    return (_StartTlsConnection if info.external and not server.ssl else Connection)(
        server, user=user, password=password, authentication=SIMPLE, client_strategy=SYNC,
        auto_bind=False, raise_exceptions=False, receive_timeout=RECEIVE_TIMEOUT_S,
    )


# An unbound ldap3 Connection for (info, user, password). Tests replace it to inject a MOCK_SYNC one.
ConnectionFactory = Callable[[DirInfo, str, str], Connection]
_factory: ConnectionFactory = _default_factory


def set_connection_factory(factory: ConnectionFactory | None) -> ConnectionFactory:
    """Replace how connections are made (None restores the real one); returns the previous factory."""
    global _factory
    previous = _factory
    _factory = factory or _default_factory
    return previous


def _bind(conn: Connection) -> bool:
    try:
        return bool(conn.bind())
    except LDAPException as e:  # socket, TLS (incl. a certificate that does not verify), protocol errors
        raise DirectoryError("directory.unavailable", f"cannot reach the domain controller: {e}") from e
    except OSError as e:
        raise DirectoryError("directory.unavailable", f"cannot reach the domain controller: {e}") from e


def _close(conn: Connection) -> None:
    try:
        conn.unbind()
    except Exception:  # noqa: BLE001 - closing must never hide the real problem
        log.debug("directory: unbind failed", exc_info=True)


# Pauses between the attempts of service_connection(): right after the DC (re)started its LDAPS port can refuse
# connections for a few seconds. Tests set it to ().
CONNECT_RETRY_DELAYS_S: tuple[float, ...] = (2.0, 5.0)


@contextmanager
def service_connection(unit: Unit | None = None, *, patient: bool = False) -> Iterator[Connection]:
    """A connection to the unit's DC bound as the sync account (`smp-sync@<domain>`), closed on exit. Blocking:
    call it from a thread. Raises DirectoryError.

    The default is for a caller a person is waiting for (a user created or imported, a password reset): one attempt, a
    short connect timeout (INTERACTIVE_CONNECT_TIMEOUT_S), so a DC that is down is an error within a few seconds.
    `patient=True` is for the background sync: a refused connection or bind is tried again after a pause
    (CONNECT_RETRY_DELAYS_S), because right after the DC (re)started its LDAPS port can refuse connections for a few
    seconds.

    A bind refused for its credentials is always tried once more at once: the DC may have rotated the sync password.
    Every attempt starts from scratch: info.json, sync-password and ca.pem are read again (a new Server with a new TLS
    context loads ca.pem anew), so a DC that came back with a new password or a new CA is picked up without
    restarting SMP."""
    conn: Connection | None = None
    last = DirectoryError("directory.bind_failed", "the domain controller could not be reached")
    delays = list(CONNECT_RETRY_DELAYS_S) if patient else []
    reread = False
    while True:
        info = require_ready(unit)
        if not patient:
            info = replace(info, connect_timeout=INTERACTIVE_CONNECT_TIMEOUT_S)
        candidate = _factory(info, info.sync_upn, read_sync_password(info))
        refused = False
        try:
            bound = _bind(candidate)
        except DirectoryError as e:  # unreachable, TLS failure
            last, bound = e, False
            _close(candidate)
        else:
            if bound:
                conn = candidate
                break
            message = str(candidate.result.get("message") or candidate.result.get("description") or "bind refused")
            last = DirectoryError("directory.bind_failed", f"the domain controller refused the sync account: {message}")
            refused = candidate.result.get("result") == RC_INVALID_CREDENTIALS
            _close(candidate)
        if refused and not reread:
            reread = True
            continue
        if not delays:
            break
        time.sleep(delays.pop(0))
    if conn is None:
        raise last
    try:
        yield conn
    finally:
        _close(conn)


# --------------------------------------------------------------------------- user logon check

_DATA_RE = re.compile(r"data ([0-9a-fA-F]{3,4})\b")
# The sub-codes of AD's "AcceptSecurityContext error, data <hex>" (Samba sends the same).
_BIND_DATA = {
    "52e": BIND_BAD,  # wrong password
    "525": BIND_BAD,  # no such user
    "52f": BIND_BAD,  # account restriction
    "530": BIND_BAD,  # not permitted to log on at this time
    "531": BIND_BAD,  # not permitted to log on at this computer
    "532": BIND_MUST_CHANGE,  # password expired
    "773": BIND_MUST_CHANGE,  # must reset the password
    "533": BIND_DISABLED,
    "701": BIND_DISABLED,  # account expired
    "775": BIND_LOCKED,
}


def classify_bind_failure(result: dict) -> str:
    """Map a refused bind to user_bind()'s answer."""
    if result.get("result") != RC_INVALID_CREDENTIALS:
        return BIND_UNAVAILABLE  # busy, unwilling, a protocol problem: the DC could not decide
    m = _DATA_RE.search(str(result.get("message") or ""))
    return _BIND_DATA.get(m.group(1).lower(), BIND_BAD) if m else BIND_BAD


def user_bind(upn: str, password: str, unit: Unit | None = None) -> str:
    """Check a user's password against the unit's domain (the unit the user belongs to; `upn` names that domain): "ok", "must_change" (right password, but it has to be
    changed first), "bad", "locked", "disabled" or "unavailable" (the DC can't be asked). Blocking.

    Every wrong password counts towards the domain's lockout, as a logon at a PC would."""
    if not upn or not password or "\x00" in password or "\x00" in upn:
        return BIND_BAD  # an empty password would be an anonymous bind, which "succeeds"
    r = readiness(unit)
    if r.info is None:
        return BIND_UNAVAILABLE
    try:
        conn = _factory(replace(r.info, connect_timeout=INTERACTIVE_CONNECT_TIMEOUT_S), upn, password)
    except Exception:  # noqa: BLE001
        log.warning("directory: cannot build a connection for a user bind", exc_info=True)
        return BIND_UNAVAILABLE
    try:
        ok = _bind(conn)
    except DirectoryError:
        return BIND_UNAVAILABLE
    try:
        if ok:
            return BIND_OK if conn.bound else BIND_UNAVAILABLE
        return classify_bind_failure(conn.result or {})
    finally:
        _close(conn)


async def user_bind_async(upn: str, password: str, unit: Unit | None = None) -> str:
    """user_bind() in a thread, for the event loop."""
    return await asyncio.to_thread(user_bind, upn, password, unit)


def encode_password(password: str) -> bytes:
    """The value of `unicodePwd`: the password in quotes, UTF-16-LE."""
    return f'"{password}"'.encode("utf-16-le")
