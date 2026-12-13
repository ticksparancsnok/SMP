# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The LDAP client: python-ldap (OpenLDAP's libldap), behind the few operations the directory module uses.

`Connection` is what the rest of the module (and the tests' fake domain controller, tests/test_directory_support.py)
works with; `LdapConnection` is the real one. Like the module's callers expect:

  - an operation the server refuses returns False (or no entries) and leaves the server's answer in `result`
    ({"result": <LDAP result code>, "description": ..., "message": <the server's diagnostic text>});
  - a conversation that fails (no connection, TLS, a timeout, a protocol error: no LDAP result to report) raises
    `LdapError`.

Attribute values go out as bytes (a str is sent as UTF-8, a number as its decimal text) and come back as bytes.

TLS. The certificate is always checked: it must chain to the CA file (the system's CAs when there is none) and carry
the host name. Which name, and who checks it:

  - ldaps://host and ldap://host + StartTLS: libldap, against `host` (OPT_X_TLS_REQUIRE_CERT = DEMAND);
  - with `tls_name` (an external DC reached by IP address, the name for its certificate given apart: libldap can only
    check the host it connects to):
      - StartTLS: the socket is opened here to the address, and libldap is given it with `ldap://<tls_name>`, so it
        checks that name;
      - ldaps: libldap cannot do implicit TLS on a socket it is given (it would send the bind in clear text). So
        Python's ssl first connects and checks the certificate (CA and `tls_name`), then libldap connects without a
        check of its own, and before anything but an anonymous root DSE read is sent the certificate it got must be,
        byte for byte, the one checked (the server proves in the handshake that it holds that certificate's key).

Blocking: call it from a thread (asyncio.to_thread). One connection is used by one thread at a time.
"""

from __future__ import annotations

import os
import socket
import ssl
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import ldap
import ldap.dn
import ldap.filter
from ldap.controls import LDAPControl
from ldap.controls.libldap import SimplePagedResultsControl  # encoded by libldap itself

SCOPE_BASE = ldap.SCOPE_BASE
SCOPE_SUBTREE = ldap.SCOPE_SUBTREE

MODIFY_ADD = ldap.MOD_ADD
MODIFY_DELETE = ldap.MOD_DELETE
MODIFY_REPLACE = ldap.MOD_REPLACE

RC_SUCCESS = 0
TREE_DELETE_OID = "1.2.840.113556.1.4.805"  # AD's Tree Delete control: the object and everything below it

# {attribute: [(MODIFY_*, values), ...]}: the changes of one modify, applied in this order
Changes = dict[str, list[tuple[int, Any]]]


class LdapError(Exception):
    """The conversation with the server failed: no connection, TLS (a certificate that does not verify included), a
    timeout, a protocol error. There is no LDAP result to report."""


@dataclass(frozen=True)
class Entry:
    """A search result entry: the DN and the attributes as the server sent them (names as the server spells them)."""

    dn: str
    attrs: dict[str, list[bytes]]


def escape_rdn(value: str) -> str:
    """An attribute value escaped to be the value of an RDN (RFC 4514): `Anna, K` -> `Anna\\, K`."""
    return ldap.dn.escape_dn_chars(value)


def escape_filter(value: str) -> str:
    """A value escaped for an LDAP filter (RFC 4515): `*`, `(`, `)`, `\\` and NUL."""
    return ldap.filter.escape_filter_chars(value)


def encode_value(v: Any) -> bytes:
    if isinstance(v, bytes | bytearray):
        return bytes(v)
    if isinstance(v, bool):  # a bool is an int: never meant here
        raise TypeError("an LDAP value cannot be a bool")
    return str(v).encode("utf-8")


def encode_values(v: Any) -> list[bytes]:
    """One value or a list of them, as bytes."""
    return [encode_value(x) for x in v] if isinstance(v, list | tuple | set | frozenset) else [encode_value(v)]


def success() -> dict[str, Any]:
    return {"result": RC_SUCCESS, "description": "success", "message": ""}


class Connection:
    """One connection, bound by bind(). See the module docstring for how results and failures are reported."""

    result: dict[str, Any]
    bound: bool = False

    def bind(self) -> bool:
        raise NotImplementedError

    def unbind(self) -> None:
        raise NotImplementedError

    def search(self, base: str, flt: str, scope: int, attributes: Sequence[str]) -> list[Entry]:
        """The entries found (no referrals); none, with `result` set, when the server refused."""
        raise NotImplementedError

    def paged_search(self, base: str, flt: str, attributes: Sequence[str], page_size: int) -> list[Entry]:
        """A subtree search, asked for in pages (the simple paged results control)."""
        raise NotImplementedError

    def add(self, dn: str, attributes: dict[str, Any]) -> bool:
        raise NotImplementedError

    def modify(self, dn: str, changes: Changes) -> bool:
        """`changes`: {attribute: [(MODIFY_*, values)]}. An empty list of values with MODIFY_REPLACE or MODIFY_DELETE
        removes the attribute."""
        raise NotImplementedError

    def delete(self, dn: str, *, tree: bool = False) -> bool:
        """`tree`: with what is below the object too (AD's Tree Delete control); else an object with children is
        refused."""
        raise NotImplementedError

    def modify_dn(self, dn: str, new_rdn: str, new_superior: str | None = None) -> bool:
        """Rename (`new_rdn`, the old RDN value removed) and/or move below `new_superior`."""
        raise NotImplementedError


@dataclass(frozen=True)
class Endpoint:
    """Where and how to connect. `host` may be a name or an address; `tls_name`: the name the certificate must carry
    instead of `host` (empty: `host`). `ca_file` empty: the system's CAs."""

    host: str
    port: int
    starttls: bool  # False: ldaps (TLS from the first byte)
    ca_file: str = ""
    tls_name: str = ""
    connect_timeout: float = 10.0
    timeout: float = 120.0  # one operation

    def uri(self, host: str | None = None) -> str:
        h = host or self.host
        return f"{'ldap' if self.starttls else 'ldaps'}://{f'[{h}]' if ':' in h else h}:{self.port}"

    @property
    def checks_other_name(self) -> bool:
        return bool(self.tls_name) and self.tls_name.lower() != self.host.lower()


def _diagnostic(e: ldap.LDAPError) -> dict[str, Any]:
    info = e.args[0] if e.args and isinstance(e.args[0], dict) else {}
    return {"result": int(info.get("result", -1)), "description": str(info.get("desc") or type(e).__name__),
            "message": str(info.get("info") or "")}


def _describe(e: BaseException) -> str:
    if isinstance(e, ldap.LDAPError):
        d = _diagnostic(e)
        return f"{d['description']}: {d['message']}" if d["message"] else d["description"]
    return str(e) or type(e).__name__


class LdapConnection(Connection):
    """A real connection (python-ldap). Nothing is sent before bind()."""

    def __init__(self, endpoint: Endpoint, user: str, password: str) -> None:
        self.endpoint = endpoint
        self.user = user
        self.password = password
        self.result = success()
        self.bound = False
        self._l: Any = None

    # -- opening

    def _options(self, lo: Any, *, verify: bool) -> None:
        e = self.endpoint
        lo.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
        lo.set_option(ldap.OPT_REFERRALS, 0)  # AD's referrals to other partitions are not followed (nor returned)
        lo.set_option(ldap.OPT_NETWORK_TIMEOUT, float(e.connect_timeout))
        lo.set_option(ldap.OPT_TIMEOUT, float(e.timeout))
        if e.ca_file:
            lo.set_option(ldap.OPT_X_TLS_CACERTFILE, e.ca_file)
        lo.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND if verify else ldap.OPT_X_TLS_ALLOW)
        lo.set_option(ldap.OPT_X_TLS_PROTOCOL_MIN, ldap.OPT_X_TLS_PROTOCOL_TLS1_2)
        lo.set_option(ldap.OPT_X_TLS_NEWCTX, 0)  # last: the TLS settings above take effect for this connection only

    def _checked_certificate(self) -> bytes:
        """The DC's certificate (DER), checked by Python's ssl against the CA and `tls_name`."""
        e = self.endpoint
        ctx = ssl.create_default_context(cafile=e.ca_file or None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            with socket.create_connection((e.host, e.port), timeout=e.connect_timeout) as raw, \
                    ctx.wrap_socket(raw, server_hostname=e.tls_name) as s:
                der = s.getpeercert(binary_form=True)
        except (OSError, ValueError) as ex:  # ssl.SSLError (a certificate that does not verify) is an OSError
            raise LdapError(f"TLS with {e.host}:{e.port} (certificate name {e.tls_name}) failed: {ex}") from ex
        if not der:
            raise LdapError(f"{e.host}:{e.port} sent no certificate")
        return der

    def _open(self) -> Any:
        e = self.endpoint
        if e.starttls and e.checks_other_name:
            # the socket to the address, libldap told the name: StartTLS then checks the certificate against that name
            try:
                sock = socket.create_connection((e.host, e.port), timeout=e.connect_timeout)
            except OSError as ex:
                raise LdapError(f"cannot connect to {e.host}:{e.port}: {ex}") from ex
            sock.settimeout(None)
            fd = sock.detach()
            try:
                lo = ldap.initialize(e.uri(e.tls_name), fileno=fd)
            except BaseException:
                os.close(fd)
                raise
            self._l = lo  # closed by unbind() even if what follows fails
            self._options(lo, verify=True)
        elif e.checks_other_name:  # ldaps, see the module docstring
            der = self._checked_certificate()
            lo = ldap.initialize(e.uri())
            self._l = lo
            self._options(lo, verify=False)
            try:  # opens the connection (TCP + TLS) with an anonymous root DSE read: nothing secret is sent
                lo.search_ext_s("", SCOPE_BASE, "(objectClass=*)", ["1.1"])
            except ldap.LDAPError as ex:
                if _diagnostic(ex)["result"] < 0:  # a refusal (a positive code) is fine: TLS is up
                    raise
            if lo.get_option(ldap.OPT_X_TLS_PEERCERT) != der:
                raise LdapError(f"{e.host}:{e.port} presented a certificate other than the one checked for {e.tls_name}")
            return lo
        else:
            lo = ldap.initialize(e.uri())
            self._l = lo
            self._options(lo, verify=True)
        if e.starttls:
            lo.start_tls_s()  # a refusal raises too: nothing is ever sent unencrypted
        return lo

    def bind(self) -> bool:
        """Open the connection (TLS included) and bind. A refused bind returns False (`result` says why)."""
        self.bound = False
        try:
            lo = self._open()
        except ldap.LDAPError as e:  # anything before the bind (connect, TLS, StartTLS) fails closed
            raise LdapError(_describe(e)) from e
        try:  # with ldaps, libldap connects (TLS included) here, before it sends the bind
            lo.simple_bind_s(self.user, self.password)
        except ldap.LDAPError as e:
            return self._refused(e)  # a negative code (TLS, no connection) raises: fails closed
        self.result = success()
        self.bound = True
        return True

    def unbind(self) -> None:
        lo, self._l, self.bound = self._l, None, False
        if lo is not None:
            try:
                lo.unbind_s()
            except ldap.LDAPError:
                pass  # closing: the socket is gone either way

    # -- operations

    def _conn(self) -> Any:
        if self._l is None or not self.bound:
            raise LdapError("not bound")
        return self._l

    def _refused(self, e: ldap.LDAPError) -> bool:
        """A refusal by the server: keep it in `result` and return False. Anything else raises LdapError."""
        d = _diagnostic(e)
        if d["result"] < 0:  # libldap's own codes (server down, timeout, connect/TLS error, decoding...) are negative
            raise LdapError(_describe(e)) from e
        self.result = d
        return False

    def _do(self, call: Any, *args: Any) -> bool:
        try:
            call(*args)
        except ldap.LDAPError as e:
            return self._refused(e)
        self.result = success()
        return True

    def search(self, base: str, flt: str, scope: int, attributes: Sequence[str]) -> list[Entry]:
        try:
            data = self._conn().search_ext_s(base, scope, flt, list(attributes))
        except ldap.LDAPError as e:
            self._refused(e)
            return []
        self.result = success()
        return _entries(data)

    def paged_search(self, base: str, flt: str, attributes: Sequence[str], page_size: int) -> list[Entry]:
        lo = self._conn()
        page = SimplePagedResultsControl(True, size=page_size, cookie=b"")
        classes = {SimplePagedResultsControl.controlType: SimplePagedResultsControl}
        out: list[Entry] = []
        while True:
            try:
                msgid = lo.search_ext(base, SCOPE_SUBTREE, flt, list(attributes), serverctrls=[page])
                _, data, _, controls = lo.result3(msgid, resp_ctrl_classes=classes)
            except ldap.LDAPError as e:
                self._refused(e)
                return []
            out += _entries(data)
            cookie = next((c.cookie for c in controls or [] if c.controlType == SimplePagedResultsControl.controlType), b"")
            if not cookie:
                break
            page.cookie = cookie
        self.result = success()
        return out

    def add(self, dn: str, attributes: dict[str, Any]) -> bool:
        return self._do(self._conn().add_s, dn, [(k, encode_values(v)) for k, v in attributes.items()])

    def modify(self, dn: str, changes: Changes) -> bool:
        mods = [(op, attr, encode_values(values) or None) for attr, ops in changes.items() for op, values in ops]
        return self._do(self._conn().modify_s, dn, mods)

    def delete(self, dn: str, *, tree: bool = False) -> bool:
        if tree:
            return self._do(self._conn().delete_ext_s, dn, [LDAPControl(TREE_DELETE_OID, True, None)])
        return self._do(self._conn().delete_s, dn)

    def modify_dn(self, dn: str, new_rdn: str, new_superior: str | None = None) -> bool:
        return self._do(self._conn().rename_s, dn, new_rdn, new_superior, 1)


def _entries(data: Any) -> list[Entry]:
    """Search results without the referrals (python-ldap gives those as (None, [urls]))."""
    return [Entry(dn, {k: list(v) for k, v in attrs.items()}) for dn, attrs in data or [] if dn is not None and isinstance(attrs, dict)]
