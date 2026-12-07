# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The agent request signature on its own (smp.modules.agent.crypto): which public keys
and signatures are refused. The signed API end to end is in test_agent.py."""

import hashlib

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from smp.modules.agent import crypto

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
MSG = crypto.signed_message("post", "/api/agent/heartbeat?x=1", "1700000000", b'{"a":1}')


def keypair() -> tuple[ec.EllipticCurvePrivateKey, str, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    raw = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return key, crypto.b64url_encode(raw), raw


def sign_rs(key: ec.EllipticCurvePrivateKey, message: bytes) -> tuple[int, int]:
    return decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))


def raw_sig(r: int, s: int) -> str:
    return crypto.b64url_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def test_signed_message_layout():
    assert MSG == b"\n".join(
        [b"SMP-AGENT-1", b"POST", b"/api/agent/heartbeat?x=1", b"1700000000", hashlib.sha256(b'{"a":1}').hexdigest().encode()]
    )


def test_b64url_round_trip_without_padding():
    for n in range(0, 70):
        data = bytes(range(n))
        enc = crypto.b64url_encode(data)
        assert "=" not in enc and "+" not in enc and "/" not in enc
        assert crypto.b64url_decode(enc) == data


def test_parse_public_key_and_fingerprint():
    _, enc, raw = keypair()
    parsed = crypto.parse_public_key(enc)
    assert parsed is not None
    pub, got_raw = parsed
    assert got_raw == raw
    assert crypto.fingerprint(raw) == hashlib.sha256(raw).hexdigest()
    assert pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint) == raw


@pytest.mark.parametrize(
    "encoded",
    [
        "A",  # not base64 at all (impossible length)
        crypto.b64url_encode(b"\x04" + b"\x01" * 63),  # one byte short
        crypto.b64url_encode(b"\x04" + b"\x01" * 65),  # one byte long
        crypto.b64url_encode(b"\x02" + b"\x01" * 64),  # not the uncompressed form
        crypto.b64url_encode(b"\x04" + b"\x00" * 64),  # 65 bytes, but not a point on the curve
        crypto.b64url_encode(b"\x04" + b"\xff" * 64),  # coordinates beyond the field
    ],
)
def test_parse_public_key_refuses(encoded):
    assert crypto.parse_public_key(encoded) is None


def test_display_fingerprint():
    assert crypto.display_fingerprint("3f2a91c4" + "0" * 56) == "3F2A-91C4-0000-0000-0000"


def test_verify_accepts_only_the_right_key_and_message():
    key, enc, _ = keypair()
    other, _, _ = keypair()
    pub = crypto.parse_public_key(enc)[0]  # type: ignore[index]
    sig = raw_sig(*sign_rs(key, MSG))
    assert crypto.verify(pub, sig, MSG)
    assert not crypto.verify(pub, sig, MSG + b"x")  # another body/path/time
    assert not crypto.verify(pub, raw_sig(*sign_rs(other, MSG)), MSG)  # another device's key


@pytest.mark.parametrize(
    "bad",
    [
        "A",  # not base64
        "",  # empty
        crypto.b64url_encode(b"\x01" * 63),  # too short
        crypto.b64url_encode(b"\x01" * 65),  # too long
        crypto.b64url_encode(b"\x00" * 64),  # r = s = 0
    ],
)
def test_verify_refuses_malformed_signatures(bad):
    _, enc, _ = keypair()
    assert not crypto.verify(crypto.parse_public_key(enc)[0], bad, MSG)  # type: ignore[index]


B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

# One signature, one replay-guard entry: a request is not accepted twice by sending the same signature
# spelled differently. The agent's p256 crate does not normalise s, so (r, n - s) is a valid signature
# too and can't be refused: both forms share one canonical key instead.


def test_high_s_twin_verifies_and_shares_the_replay_key():
    key, enc, _ = keypair()
    r, s = sign_rs(key, MSG)
    pub = crypto.parse_public_key(enc)[0]  # type: ignore[index]
    low, high = raw_sig(r, min(s, P256_ORDER - s)), raw_sig(r, max(s, P256_ORDER - s))
    assert crypto.verify(pub, low, MSG) and crypto.verify(pub, high, MSG)  # what real agents send
    assert crypto.replay_key(low) == crypto.replay_key(high) is not None


@pytest.mark.parametrize("respell", [
    lambda sig: sig + "!!!!",  # characters outside the alphabet were skipped when decoding
    lambda sig: sig + "==",  # padding
    lambda sig: sig[:10] + "\n" + sig[10:],
    lambda sig: sig[:-1] + B64URL[B64URL.index(sig[-1]) ^ 1],  # the last character's 4 unused bits set
])
def test_another_spelling_of_a_signature_is_refused(respell):
    key, enc, _ = keypair()
    sig = raw_sig(*sign_rs(key, MSG))
    assert crypto.verify(crypto.parse_public_key(enc)[0], sig, MSG)  # type: ignore[index]
    assert not crypto.verify(crypto.parse_public_key(enc)[0], respell(sig), MSG)  # type: ignore[index]
    assert crypto.replay_key(respell(sig)) is None
