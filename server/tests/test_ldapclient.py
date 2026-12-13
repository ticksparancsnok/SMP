# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The LDAP client (smp/modules/directory/ldapclient.py) against a small LDAP server of the test's own over real TLS:
the certificate is checked (its CA and its name, also when the name is not the host connected to), and the password is
never sent before TLS is up. Then how the server's answers and failures come back (python-ldap stubbed)."""

from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
import threading
from pathlib import Path
from types import SimpleNamespace

import ldap
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from smp.modules.directory.ldapclient import (
    MODIFY_ADD,
    MODIFY_DELETE,
    MODIFY_REPLACE,
    SCOPE_BASE,
    Endpoint,
    LdapConnection,
    LdapError,
    encode_values,
    escape_filter,
    escape_rdn,
)

NAME = "dc1.school.lan"
USER = "smp-read@school.lan"
PASSWORD = "read-only-secret"
STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"

# --------------------------------------------------------------------------- certificates


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _cert(subject: str, key, issuer_name: x509.Name | None, issuer_key, *, ca: bool, names: list[str]) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name or name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                          key_encipherment=False, data_encipherment=False, key_agreement=False,
                                          encipher_only=False, decipher_only=False), critical=True)
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    else:
        sans: list[x509.GeneralName] = []
        for n in names:
            try:
                sans.append(x509.IPAddress(ipaddress.ip_address(n)))
            except ValueError:
                sans.append(x509.DNSName(n))
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        b = b.add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


class Pki:
    """A CA and server certificates it signs, written to `folder`."""

    def __init__(self, folder: Path, label: str = "Test CA") -> None:
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)
        self.key = _key()
        self.cert = _cert(label, self.key, None, self.key, ca=True, names=[])
        self.ca_file = folder / "ca.pem"
        self.ca_file.write_bytes(self.cert.public_bytes(serialization.Encoding.PEM))

    def server(self, *names: str, label: str = "server") -> tuple[Path, Path]:
        key = _key()
        cert = _cert(names[0], key, self.cert.subject, self.key, ca=False, names=list(names))
        c, k = self.folder / f"{label}.pem", self.folder / f"{label}.key"
        c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
        return c, k


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> Pki:
    return Pki(tmp_path_factory.mktemp("pki"))


# --------------------------------------------------------------------------- a small LDAP server


def _tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + content


def _int(tag: int, v: int) -> bytes:
    return _tlv(tag, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _result(msgid: int, op_tag: int, rc: int, message: str = "", extra: bytes = b"") -> bytes:
    body = _int(0x0A, rc) + _tlv(0x04, b"") + _tlv(0x04, message.encode()) + extra
    return _tlv(0x30, _int(0x02, msgid) + _tlv(op_tag, body))


def _read_exact(s, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = s.recv(n - len(out))
        if not chunk:
            raise EOFError
        out += chunk
    return out


def _read_tlv(s) -> tuple[int, bytes]:
    tag, first = _read_exact(s, 2)
    n = first
    if first & 0x80:
        n = int.from_bytes(_read_exact(s, first & 0x7F), "big")
    return tag, _read_exact(s, n)


def _items(content: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i < len(content):
        tag, n = content[i], content[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(content[i : i + k], "big")
            i += k
        out.append((tag, content[i : i + n]))
        i += n
    return out


class MiniLdap:
    """Answers StartTLS, simple binds, searches (none found) and unbind; records what it got and whether it came
    encrypted. `certs`: the certificate presented, one per connection in turn (the last one after that)."""

    def __init__(self, certs: list[tuple[Path, Path]], *, ldaps: bool, starttls: bool = True, bind_rc: int = 0) -> None:
        self.ctxs = []
        for c, k in certs:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(c, k)
            self.ctxs.append(ctx)
        self.ldaps, self.starttls, self.bind_rc = ldaps, starttls, bind_rc
        self.got: list[tuple[str, bool, str]] = []  # (what, encrypted, detail)
        self.connections = 0
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.sock.close()

    def binds(self) -> list[tuple[bool, str, str]]:
        return [(enc, *d.split("\0", 1)) for what, enc, d in self.got if what == "bind"]  # type: ignore[misc]

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            ctx = self.ctxs[min(self.connections, len(self.ctxs) - 1)]
            self.connections += 1
            threading.Thread(target=self._talk, args=(conn, ctx), daemon=True).start()

    def _talk(self, s, ctx: ssl.SSLContext) -> None:
        encrypted = False
        try:
            if self.ldaps:
                s = ctx.wrap_socket(s, server_side=True)
                encrypted = True
            while True:
                _, msg = _read_tlv(s)
                parts = _items(msg)
                msgid = int.from_bytes(parts[0][1], "big")
                op, body = parts[1]
                if op == 0x77:  # extended request
                    oid = _items(body)[0][1]
                    self.got.append(("extended", encrypted, oid.decode()))
                    if oid == STARTTLS_OID and self.starttls and not encrypted:
                        s.sendall(_result(msgid, 0x78, 0, extra=_tlv(0x8A, STARTTLS_OID)))
                        s = ctx.wrap_socket(s, server_side=True)
                        encrypted = True
                    else:
                        s.sendall(_result(msgid, 0x78, 2, "StartTLS is not offered here"))
                elif op == 0x60:  # bind
                    _, name, auth = _items(body)
                    self.got.append(("bind", encrypted, name[1].decode() + "\0" + auth[1].decode()))
                    text = "80090308: LdapErr: DSID-0C09041C, comment: AcceptSecurityContext error, data 52e, v1db1"
                    s.sendall(_result(msgid, 0x61, self.bind_rc, text if self.bind_rc else ""))
                elif op == 0x63:  # search: nothing found
                    self.got.append(("search", encrypted, _items(body)[0][1].decode()))
                    s.sendall(_result(msgid, 0x65, 0))
                elif op == 0x42:  # unbind
                    return
                else:
                    s.sendall(_result(msgid, 0x78, 2, "unexpected"))
        except (EOFError, OSError, ssl.SSLError, IndexError):
            return
        finally:
            try:
                s.close()
            except OSError:
                pass


@pytest.fixture
def servers():
    made: list[MiniLdap] = []

    def make(*a, **kw) -> MiniLdap:
        srv = MiniLdap(*a, **kw)
        made.append(srv)
        return srv

    yield make
    for s in made:
        s.close()


def connect(srv: MiniLdap, host: str, pki: Pki, *, starttls: bool, tls_name: str = "", ca_file: str | None = None) -> LdapConnection:
    ep = Endpoint(host, srv.port, starttls=starttls, ca_file=str(pki.ca_file) if ca_file is None else ca_file,
                  tls_name=tls_name, connect_timeout=5, timeout=5)
    return LdapConnection(ep, USER, PASSWORD)


def bound_over_tls(srv: MiniLdap, conn: LdapConnection) -> None:
    try:
        assert conn.bind() and conn.bound and conn.result["result"] == 0
    finally:
        conn.unbind()
    assert srv.binds() == [(True, USER, PASSWORD)]


def refused_before_the_bind(srv: MiniLdap, conn: LdapConnection) -> str:
    with pytest.raises(LdapError) as e:
        conn.bind()
    conn.unbind()
    assert not conn.bound and srv.binds() == []  # the password never left
    return str(e.value)


# --------------------------------------------------------------------------- ldaps
# (by address: libldap checks a certificate for "localhost" against the machine's own name instead)


def test_ldaps_checks_the_ca_and_the_host_name(pki, servers):
    srv = servers([pki.server("127.0.0.1")], ldaps=True)
    bound_over_tls(srv, connect(srv, "127.0.0.1", pki, starttls=False))
    other = Pki(pki.folder / "other", "Someone else's CA")
    srv = servers([other.server("127.0.0.1")], ldaps=True)
    # refused before the bind; the message is the TLS library's own (OpenSSL and GnuTLS word it differently)
    refused_before_the_bind(srv, connect(srv, "127.0.0.1", pki, starttls=False))
    srv = servers([pki.server(NAME, label="named")], ldaps=True)  # right CA, another name
    refused_before_the_bind(srv, connect(srv, "127.0.0.1", pki, starttls=False))


def test_ldaps_to_an_address_checks_the_name_given_for_the_certificate(pki, servers):
    srv = servers([pki.server(NAME, label="named")], ldaps=True)
    bound_over_tls(srv, connect(srv, "127.0.0.1", pki, starttls=False, tls_name=NAME))
    srv = servers([pki.server(NAME, label="named")], ldaps=True)
    msg = refused_before_the_bind(srv, connect(srv, "127.0.0.1", pki, starttls=False, tls_name="dc2.school.lan"))
    assert "dc2.school.lan" in msg and srv.connections == 1  # libldap never connected


def test_ldaps_to_an_address_binds_only_on_the_certificate_that_was_checked(pki, servers):
    # the first connection (Python's check) gets the right certificate, libldap's another one of the same name
    impostor = Pki(pki.folder / "impostor", "Impostor CA")
    srv = servers([pki.server(NAME, label="named"), impostor.server(NAME, label="fake")], ldaps=True)
    msg = refused_before_the_bind(srv, connect(srv, "127.0.0.1", pki, starttls=False, tls_name=NAME))
    assert "other than the one checked" in msg
    assert [w for w, _, _ in srv.got] == ["search"] and srv.got[0][1]  # only the anonymous root DSE read, encrypted


def test_tls_name_equal_to_the_host_is_the_plain_check(pki, servers):
    srv = servers([pki.server("127.0.0.1", label="local")], ldaps=True)
    bound_over_tls(srv, connect(srv, "127.0.0.1", pki, starttls=False, tls_name="127.0.0.1"))
    assert srv.connections == 1  # no separate certificate check


# --------------------------------------------------------------------------- StartTLS


def test_starttls_runs_before_the_bind(pki, servers):
    srv = servers([pki.server("127.0.0.1", label="local")], ldaps=False)
    bound_over_tls(srv, connect(srv, "127.0.0.1", pki, starttls=True))
    assert srv.got[0] == ("extended", False, STARTTLS_OID.decode())


def test_starttls_to_an_address_checks_the_name_given_for_the_certificate(pki, servers):
    srv = servers([pki.server(NAME, label="named")], ldaps=False)
    bound_over_tls(srv, connect(srv, "127.0.0.1", pki, starttls=True, tls_name=NAME))
    srv = servers([pki.server(NAME, label="named")], ldaps=False)
    refused_before_the_bind(srv, connect(srv, "127.0.0.1", pki, starttls=True, tls_name="dc2.school.lan"))
    srv = servers([pki.server(NAME, label="named")], ldaps=False)
    refused_before_the_bind(srv, connect(srv, "127.0.0.1", pki, starttls=True))  # the address is not the name


def test_a_refused_starttls_fails_closed(pki, servers):
    srv = servers([pki.server("127.0.0.1", label="local")], ldaps=False, starttls=False)
    refused_before_the_bind(srv, connect(srv, "127.0.0.1", pki, starttls=True))
    srv = servers([pki.server(NAME, label="named")], ldaps=False, starttls=False)
    refused_before_the_bind(srv, connect(srv, "127.0.0.1", pki, starttls=True, tls_name=NAME))


# --------------------------------------------------------------------------- binds and failures


def test_a_refused_bind_is_a_result_not_an_error(pki, servers):
    srv = servers([pki.server("127.0.0.1", label="local")], ldaps=True, bind_rc=49)
    conn = connect(srv, "127.0.0.1", pki, starttls=False)
    assert conn.bind() is False and not conn.bound
    assert conn.result["result"] == 49 and "data 52e" in conn.result["message"]
    conn.unbind()


def test_nothing_listening_is_an_error(pki):
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    for starttls, tls_name in ((False, ""), (True, ""), (False, NAME), (True, NAME)):
        conn = LdapConnection(Endpoint("127.0.0.1", port, starttls=starttls, ca_file=str(pki.ca_file), tls_name=tls_name,
                                       connect_timeout=2, timeout=2), USER, PASSWORD)
        with pytest.raises(LdapError):
            conn.bind()
        conn.unbind()


def test_operations_need_a_bind():
    conn = LdapConnection(Endpoint("127.0.0.1", 1, starttls=False), USER, PASSWORD)
    with pytest.raises(LdapError):
        conn.search("DC=x", "(objectClass=*)", SCOPE_BASE, ["cn"])


def test_endpoint_uri():
    assert Endpoint("10.0.0.5", 636, starttls=False).uri() == "ldaps://10.0.0.5:636"
    assert Endpoint("10.0.0.5", 389, starttls=True).uri(NAME) == f"ldap://{NAME}:389"
    assert Endpoint("2001:db8::5", 636, starttls=False).uri() == "ldaps://[2001:db8::5]:636"
    assert not Endpoint("dc.x", 636, starttls=False, tls_name="DC.X").checks_other_name
    assert Endpoint("10.0.0.5", 636, starttls=False, tls_name=NAME).checks_other_name


# --------------------------------------------------------------------------- answers (python-ldap stubbed)


class Stub:
    """A python-ldap object that answers each call with the next of `answers` (an exception is raised)."""

    def __init__(self, *answers) -> None:
        self.answers = list(answers)
        self.calls: list[tuple] = []

    def _next(self, name, *a):
        self.calls.append((name, *a))
        answer = self.answers.pop(0) if self.answers else None
        if isinstance(answer, Exception):
            raise answer
        return answer

    def __getattr__(self, name):
        return lambda *a, **kw: self._next(name, *a, *kw.values())


def stubbed(*answers) -> tuple[LdapConnection, Stub]:
    conn = LdapConnection(Endpoint("dc", 636, starttls=False), USER, PASSWORD)
    stub = Stub(*answers)
    conn._l, conn.bound = stub, True
    return conn, stub


def test_search_leaves_out_referrals():
    conn, _ = stubbed([("CN=a,DC=x", {"cn": [b"a"]}), (None, ["ldap://other/DC=x"])])
    entries = conn.search("DC=x", "(cn=a)", SCOPE_BASE, ["cn"])
    assert [(e.dn, e.attrs) for e in entries] == [("CN=a,DC=x", {"cn": [b"a"]})] and conn.result["result"] == 0


def test_paged_search_follows_the_cookie():
    from ldap.controls.libldap import SimplePagedResultsControl

    def page(cookie: bytes):
        return SimpleNamespace(controlType=SimplePagedResultsControl.controlType, cookie=cookie)

    conn, stub = stubbed(1, (101, [("CN=a,DC=x", {"cn": [b"a"]})], 1, [page(b"next")]),
                         2, (101, [("CN=b,DC=x", {"cn": [b"b"]}), (None, ["ldap://r"])], 2, [page(b"")]))
    assert [e.dn for e in conn.paged_search("DC=x", "(cn=*)", ["cn"], 500)] == ["CN=a,DC=x", "CN=b,DC=x"]
    assert [c[0] for c in stub.calls] == ["search_ext", "result3", "search_ext", "result3"]


def test_a_refusal_is_kept_in_result_and_a_lost_connection_raises():
    refused = ldap.INSUFFICIENT_ACCESS({"result": 50, "desc": "Insufficient access", "info": "00002098: SecErr"})
    conn, _ = stubbed(refused)
    assert conn.modify("CN=a,DC=x", {"description": [(MODIFY_REPLACE, ["x"])]}) is False
    assert conn.result == {"result": 50, "description": "Insufficient access", "message": "00002098: SecErr"}
    conn, _ = stubbed(ldap.NO_SUCH_OBJECT({"result": 32, "desc": "No such object"}))
    assert conn.search("CN=gone,DC=x", "(objectClass=*)", SCOPE_BASE, ["cn"]) == [] and conn.result["result"] == 32
    conn, _ = stubbed(ldap.SERVER_DOWN({"result": -1, "desc": "Can't contact LDAP server", "errno": 104}))
    with pytest.raises(LdapError) as e:
        conn.delete("CN=a,DC=x")
    assert "contact" in str(e.value)
    conn, _ = stubbed(ldap.TIMEOUT({"result": -5, "desc": "Timed out"}))
    with pytest.raises(LdapError):
        conn.paged_search("DC=x", "(cn=*)", ["cn"], 10)


def test_writes_send_bytes():
    conn, stub = stubbed(None, None, None, None)
    assert conn.add("CN=a,DC=x", {"objectClass": ["top", "user"], "userAccountControl": 512, "unicodePwd": b"\x00"})
    assert stub.calls[-1] == ("add_s", "CN=a,DC=x", [("objectClass", [b"top", b"user"]), ("userAccountControl", [b"512"]),
                                                     ("unicodePwd", [b"\x00"])])
    assert conn.modify("CN=a,DC=x", {"member": [(MODIFY_ADD, ["CN=b"]), (MODIFY_DELETE, ["CN=c"])],
                                     "description": [(MODIFY_REPLACE, [])]})
    assert stub.calls[-1] == ("modify_s", "CN=a,DC=x", [(MODIFY_ADD, "member", [b"CN=b"]), (MODIFY_DELETE, "member", [b"CN=c"]),
                                                        (MODIFY_REPLACE, "description", None)])
    assert conn.modify_dn("CN=a,DC=x", "CN=b", "OU=y,DC=x")
    assert stub.calls[-1] == ("rename_s", "CN=a,DC=x", "CN=b", "OU=y,DC=x", 1)
    assert conn.delete("CN=b,OU=y,DC=x") and stub.calls[-1] == ("delete_s", "CN=b,OU=y,DC=x")


def test_values_and_escaping():
    assert encode_values("Árvíztűrő") == ["Árvíztűrő".encode()] and encode_values([1, b"x"]) == [b"1", b"x"]
    with pytest.raises(TypeError):
        encode_values(True)
    assert escape_rdn("Kiss, Anna+1") == "Kiss\\, Anna\\+1" and escape_rdn(" a ") == "\\ a\\ "
    assert escape_filter("a*(b)\\") == "a\\2a\\28b\\29\\5c"


def test_the_server_loads_without_deprecation_warnings():
    """Issue #50: ldap3 imported names pyasn1 had deprecated, so a pyasn1 release could have stopped the server from
    starting. Whatever the directory module loads must load with deprecation warnings as errors."""
    import os
    import subprocess
    import sys

    code = "import smp.main, smp.cli, smp.modules.directory.ldapclient, ldap.controls.libldap"
    r = subprocess.run([sys.executable, "-W", "error::DeprecationWarning", "-W", "error::PendingDeprecationWarning", "-c", code],
                       capture_output=True, text=True, timeout=120, env={**os.environ, "PYTHONWARNINGS": ""})
    assert r.returncode == 0, r.stderr
