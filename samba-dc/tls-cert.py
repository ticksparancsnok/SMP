#!/usr/bin/python3
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The domain controller's LDAPS certificate (called by entrypoint.sh at every start).

The primary (name "dc", the default) and a replica (its own name, e.g. "dc2") each run this on
their own files: each makes its own CA, whose key never leaves that controller and signs only
that controller's certificate.

Samba makes its own "temporary" certificate on a first start: no subjectAltName and no
authorityKeyIdentifier, so a modern TLS client (Python's ssl, Java, Go) refuses it. This
script replaces it with a CA of our own and a server certificate it signs, in the same
files Samba reads (`tls cafile/certfile/keyfile` defaults):

    <dir>/smp-ca.key   the CA's private key (only here, never leaves the DC)
    <dir>/ca.pem       the CA certificate (public; entrypoint.sh copies it to /dc-share)
    <dir>/key.pem      the server's private key
    <dir>/cert.pem     the server certificate: CN and subjectAltName <NAME>.<domain>

Usage:
    tls-cert.py ensure DIR DOMAIN [MIN_DAYS [NAME]]   make or renew what is missing, wrong or has
                                                less than MIN_DAYS (default 180) left;
                                                prints "unchanged" or "made: <why>"
    tls-cert.py check DIR DOMAIN MIN_DAYS [NAME]      exit 0 when all is fine, 1 otherwise (no change)
(NAME is the controller's name, default "dc"; a CA of another NAME is "not ours".)

The CA is valid 15 years, the server certificate 5. Everything lives in the DC's volume and
so in its backups; a restore without the CA key just gets a new CA and certificate at the
next start (entrypoint.sh republishes ca.pem).
"""

import datetime
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_DAYS = 15 * 365
LEAF_DAYS = 5 * 365
CA_CN_PREFIX = "SMP domain controller CA"


def now():
    return datetime.datetime.now(datetime.UTC)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def write(path, data, mode):
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def pub(key_or_cert):
    return key_or_cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def key_pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def ca_prefix(name):
    """The start of the CA's common name; the primary's (name "dc") is the one it always had."""
    return CA_CN_PREFIX if name == "dc" else f"{CA_CN_PREFIX} {name}"


def ca_problem(d, name, min_days):
    """(CA key, CA certificate, None) when the CA in d is ours and good, else (None, None, why)."""
    try:
        ca_key = serialization.load_pem_private_key(read(d + "/smp-ca.key"), None)
        ca = x509.load_pem_x509_certificate(read(d + "/ca.pem"))
    except Exception as e:  # missing, empty, Samba's own files, garbage
        return None, None, f"no usable CA ({type(e).__name__})"
    cn = ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert isinstance(cn, str)  # bytes only for bit-string attributes, never a common name
    if not cn.startswith(ca_prefix(name)):
        return None, None, "the CA is not ours"
    if pub(ca_key) != pub(ca):
        return None, None, "the CA key does not match the CA certificate"
    if ca.not_valid_after_utc < now() + datetime.timedelta(days=min_days):
        return None, None, f"the CA expires on {ca.not_valid_after_utc.date()}"
    return ca_key, ca, None


def leaf_problem(d, name, domain, ca, min_days):
    """Why the server certificate in d is not what we want, or None."""
    host = f"{name}.{domain}"
    try:
        key = serialization.load_pem_private_key(read(d + "/key.pem"), None)
        cert = x509.load_pem_x509_certificate(read(d + "/cert.pem"))
    except Exception as e:  # ruff: ignore[blind-except]
        return f"no usable server certificate ({type(e).__name__})"
    try:
        cert.verify_directly_issued_by(ca)
    except Exception:  # ruff: ignore[blind-except]
        return "the server certificate is not signed by our CA"
    if pub(key) != pub(cert):
        return "the server key does not match its certificate"
    if cert.not_valid_after_utc < now() + datetime.timedelta(days=min_days):
        return f"the server certificate expires on {cert.not_valid_after_utc.date()}"
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    except x509.ExtensionNotFound:
        return "the server certificate lacks a subjectAltName or authorityKeyIdentifier"
    if host not in [n.lower() for n in san.get_values_for_type(x509.DNSName)]:
        return f"the server certificate is not for {host}"
    return None


def make_ca(d, dc_name, domain):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SMP"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{ca_prefix(dc_name)} ({domain})"),
        ]
    )
    t = now() - datetime.timedelta(minutes=5)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(t)
        .not_valid_after(t + datetime.timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    write(d + "/smp-ca.key", key_pem(key), 0o600)
    write(d + "/ca.pem", cert.public_bytes(serialization.Encoding.PEM), 0o644)
    return key, cert


def make_leaf(d, name, domain, ca_key, ca):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    host = f"{name}.{domain}"
    t = now() - datetime.timedelta(minutes=5)
    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SMP"),
                    x509.NameAttribute(NameOID.COMMON_NAME, host),
                ]
            )
        )
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(t)
        .not_valid_after(t + datetime.timedelta(days=LEAF_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    write(d + "/key.pem", key_pem(key), 0o600)
    write(d + "/cert.pem", cert.public_bytes(serialization.Encoding.PEM), 0o644)


def main(argv):
    if len(argv) < 4 or argv[1] not in ("ensure", "check"):
        print(__doc__, file=sys.stderr)
        return 2
    mode, d, domain = argv[1], argv[2], argv[3].lower()
    days = int(argv[4]) if len(argv) > 4 else 180
    name = argv[5].lower() if len(argv) > 5 else "dc"
    ca_key, ca, why = ca_problem(d, name, days)
    if ca is not None:
        why = leaf_problem(d, name, domain, ca, days)
    if mode == "check":
        if why:
            print(why)
        return 1 if why else 0
    if why is None:
        print("unchanged")
        return 0
    os.makedirs(d, mode=0o700, exist_ok=True)
    if ca is None:  # only a missing or bad CA is replaced; an old server certificate keeps its CA
        ca_key, ca = make_ca(d, name, domain)
    make_leaf(d, name, domain, ca_key, ca)
    print("made: " + why)
    return 0


sys.exit(main(sys.argv))
