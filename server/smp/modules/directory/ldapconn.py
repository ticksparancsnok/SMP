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
and retries later. The LDAP client (ldapclient.py, python-ldap) is synchronous: everything here is called from a
thread (asyncio.to_thread), never from the event loop; user_bind_async() is the async wrapper (on threads of its own:
LOGON_THREADS).

Where to connect and which certificate to accept is decided in _endpoint(): that is the one place to change it (a
pinned CA, hostname check included); ldapclient.py does the TLS.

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
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import urlsplit

from smp.core.config import get_settings
from smp.core.orgs import Unit
from smp.modules.directory.ldapclient import SCOPE_SUBTREE, Connection, Endpoint, LdapConnection, LdapError

log = logging.getLogger(__name__)

SHARE_DIR_ENV = "SMP_AD_SHARE_DIR"
DEFAULT_SHARE_DIR = "/dc-share"
CONNECT_TIMEOUT_S = 10  # the background sync
INTERACTIVE_CONNECT_TIMEOUT_S = 3  # a person is waiting (creating a user, a password reset, a logon check)
RECEIVE_TIMEOUT_S = 120  # one operation; a big paged search is a series of operations
LOGON_RECEIVE_TIMEOUT_S = 10  # one operation of a logon check (the bind): a DC that accepts but does not answer

# Logon checks (user_bind_async) run on threads of their own, never on the event loop's default executor (which also
# hashes local passwords and runs the directory sync): a domain controller that hangs takes at most these threads, and at
# most LOGON_MAX_WAITING checks wait for one; more are answered "unavailable" at once.
LOGON_THREADS = 4
LOGON_MAX_WAITING = 16
# After LOGON_FAILURES_TO_PAUSE logon checks in a row could not reach a unit's domain controller (no connection, a
# timeout), the next ones are answered "unavailable" at once for LOGON_PAUSE_S; then one is tried again.
LOGON_FAILURES_TO_PAUSE = 3
LOGON_PAUSE_S = 30.0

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
    op_timeout: float = RECEIVE_TIMEOUT_S  # seconds one operation (the bind included) may take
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


def _endpoint(info: DirInfo) -> Endpoint:
    """The DC, reached over LDAPS and trusted only through its own CA (ca.pem). The host name in the
    URL (dc.<domain>) is checked against the certificate: the DC's certificate has to name it."""
    u = urlsplit(info.ldap_url)
    if info.external:
        # ldaps:// = TLS from the first byte; ldap:// = StartTLS before the bind. Either way the certificate must chain
        # to the CA (the system's when none is configured) and carry SMP_EXT_DC_TLS_NAME when it is set (for a URL that
        # holds an IP address), else the URL's host.
        if not u.hostname:  # ext_dc_problem() refuses such a URL, so no DirInfo should carry one
            raise DirectoryError("directory.not_configured", "SMP_EXT_DC_URL has no host", 409)
        ssl_on = u.scheme.lower() == "ldaps"
        return Endpoint(u.hostname, u.port or (636 if ssl_on else 389), starttls=not ssl_on, ca_file=info.ca_file,
                        tls_name=info.tls_name, connect_timeout=info.connect_timeout, timeout=info.op_timeout)
    return Endpoint(u.hostname or f"dc.{info.domain}", u.port or 636, starttls=False, ca_file=info.ca_file,
                    connect_timeout=info.connect_timeout, timeout=info.op_timeout)


def _default_factory(info: DirInfo, user: str, password: str) -> Connection:
    return LdapConnection(_endpoint(info), user, password)


# An unbound Connection for (info, user, password). Tests replace it to inject a fake one (tests/test_directory_support.py).
ConnectionFactory = Callable[[DirInfo, str, str], Connection]
_factory: ConnectionFactory = _default_factory


def set_connection_factory(factory: ConnectionFactory | None) -> ConnectionFactory:
    """Replace how connections are made (None restores the real one); returns the previous factory. Forgets which domain
    controllers did not answer logon checks (they are other ones now)."""
    global _factory
    previous = _factory
    _factory = factory or _default_factory
    _pause.reset()
    return previous


def _bind(conn: Connection) -> bool:
    try:
        return bool(conn.bind())
    except (LdapError, OSError) as e:  # socket, TLS (incl. a certificate that does not verify), protocol errors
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
    Every attempt starts from scratch: info.json, sync-password and ca.pem are read again (a new connection with a new TLS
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


class _Pause:
    """Per domain controller (the unit's domain): how many logon checks in a row could not reach it, and until when the
    next ones are not even tried (LOGON_FAILURES_TO_PAUSE, LOGON_PAUSE_S). Shared by the logon threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, int] = {}
        self._until: dict[str, float] = {}

    def paused(self, key: str) -> bool:
        with self._lock:
            return time.monotonic() < self._until.get(key, 0.0)

    def result(self, key: str, reached: bool) -> None:
        with self._lock:
            if reached:
                self._failures.pop(key, None)
                self._until.pop(key, None)
                return
            n = self._failures[key] = self._failures.get(key, 0) + 1
            if n >= LOGON_FAILURES_TO_PAUSE:
                self._until[key] = time.monotonic() + LOGON_PAUSE_S
                if n == LOGON_FAILURES_TO_PAUSE:
                    log.warning("directory: the domain controller of %s did not answer %d logon checks in a row; logons "
                                "of its users are refused for %d s at a time until it answers again", key or "the install",
                                n, LOGON_PAUSE_S)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()
            self._until.clear()


_pause = _Pause()
_logon_pool = ThreadPoolExecutor(max_workers=LOGON_THREADS, thread_name_prefix="smp-dc-logon")
_logon_waiting = 0  # logon checks handed to _logon_pool and not finished (event loop only)


def _dc_key(unit: Unit | None) -> str:
    return _where(unit)[1]


def user_bind(upn: str, password: str, unit: Unit | None = None) -> str:
    """Check a user's password against the unit's domain (the unit the user belongs to; `upn` names that domain): "ok", "must_change" (right password, but it has to be
    changed first), "bad", "locked", "disabled" or "unavailable" (the DC can't be asked). Blocking. `upn` may also be
    the account's DN (an external DC: account_dn).

    Every wrong password counts towards the domain's lockout, as a logon at a PC would. A short timeout
    (LOGON_RECEIVE_TIMEOUT_S): a person waits, and a DC that hangs must not hold a logon for minutes."""
    if not upn or not password or "\x00" in password or "\x00" in upn:
        return BIND_BAD  # an empty password would be an anonymous bind, which "succeeds"
    r = readiness(unit)
    if r.info is None:
        return BIND_UNAVAILABLE
    key = _dc_key(unit)
    if _pause.paused(key):
        return BIND_UNAVAILABLE
    try:
        conn = _factory(replace(r.info, connect_timeout=INTERACTIVE_CONNECT_TIMEOUT_S, op_timeout=LOGON_RECEIVE_TIMEOUT_S),
                        upn, password)
    except Exception:  # noqa: BLE001
        log.warning("directory: cannot build a connection for a user bind", exc_info=True)
        return BIND_UNAVAILABLE
    try:
        ok = _bind(conn)
    except DirectoryError:
        _pause.result(key, reached=False)
        return BIND_UNAVAILABLE
    _pause.result(key, reached=True)
    try:
        if ok:
            return BIND_OK if conn.bound else BIND_UNAVAILABLE
        return classify_bind_failure(conn.result or {})
    finally:
        _close(conn)


async def _on_logon_thread[T](fn: Callable[..., T], *args: object, busy: T) -> T:
    """fn(*args) on a logon thread (see LOGON_THREADS); `busy` when too many logon checks wait already."""
    global _logon_waiting
    if _logon_waiting >= LOGON_MAX_WAITING:
        log.warning("directory: %d logon checks are waiting for the domain controller; refusing more for now", _logon_waiting)
        return busy
    _logon_waiting += 1
    try:
        return await asyncio.get_running_loop().run_in_executor(_logon_pool, fn, *args)
    finally:
        _logon_waiting -= 1


async def user_bind_async(upn: str, password: str, unit: Unit | None = None) -> str:
    """user_bind() on a logon thread, for the event loop."""
    return await _on_logon_thread(lambda: user_bind(upn, password, unit), busy=BIND_UNAVAILABLE)


def guid_filter(guid: str) -> str:
    """An LDAP filter for the object with this objectGUID (the 16 bytes, each escaped)."""
    return "(objectGUID=" + "".join(f"\\{b:02x}" for b in uuid.UUID(guid).bytes_le) + ")"


def account_dn(guid: str, unit: Unit | None = None) -> str | None:
    """The DN of the account with this objectGUID in the unit's domain, looked up as the bind account; None when there is
    none (deleted). Raises DirectoryError when the DC can't be asked. Blocking.

    For the logon check of a user an external DC holds: the bind then names that very account. A name (`sam@domain`)
    would be resolved by the DC to whichever account has it as its userPrincipalName, or to a new account that was
    given the logon name after the one SMP knows was renamed or deleted."""
    info = require_ready(unit)
    with service_connection(unit) as conn:
        try:
            entries = conn.search(info.base_dn, guid_filter(guid), SCOPE_SUBTREE, ["objectGUID"])
        except LdapError as e:
            raise DirectoryError("directory.unavailable", f"cannot reach the domain controller: {e}") from e
        if not entries and conn.result.get("result") not in (0, None):
            raise DirectoryError("directory.unavailable", f"looking up an account failed: {conn.result.get('message') or conn.result}")
        return entries[0].dn if len(entries) == 1 else None


async def account_dn_async(guid: str, unit: Unit | None = None) -> str | None:
    """account_dn() on a logon thread (it is part of a logon check). Raises DirectoryError as account_dn() does, also when
    too many logon checks wait already."""

    def look_up() -> str | None | DirectoryError:
        try:
            return account_dn(guid, unit)
        except DirectoryError as e:
            return e

    busy: str | None | DirectoryError = DirectoryError("directory.unavailable",
                                                       "too many logon checks are waiting for the domain controller")
    found = await _on_logon_thread(look_up, busy=busy)
    if isinstance(found, DirectoryError):
        raise found
    return found


def encode_password(password: str) -> bytes:
    """The value of `unicodePwd`: the password in quotes, UTF-16-LE."""
    return f'"{password}"'.encode("utf-16-le")
