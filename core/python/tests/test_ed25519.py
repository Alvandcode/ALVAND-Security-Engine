"""Ed25519 tests: RFC 8032 known vector + roundtrip + tamper + edge cases."""

from __future__ import annotations

import pytest

from alvand_engine.updater import ed25519

# RFC 8032 section 7.1 TEST 1 (empty message) — the derived public key is a
# published constant; this pins our implementation to the standard.
RFC_SK = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
RFC_PK = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"


def test_rfc8032_known_public_key():
    assert ed25519.public_key(bytes.fromhex(RFC_SK)).hex() == RFC_PK


def test_sign_verify_roundtrip():
    sk = bytes(range(32))
    pk = ed25519.public_key(sk)
    sig = ed25519.sign(b"alvand manifest", sk)
    assert ed25519.verify(b"alvand manifest", sig, pk)


def test_tampered_message_rejected():
    sk = bytes(range(32))
    pk = ed25519.public_key(sk)
    sig = ed25519.sign(b"alvand manifest", sk)
    assert not ed25519.verify(b"alvand manifest!", sig, pk)


def test_wrong_key_rejected():
    sk = bytes(range(32))
    other = ed25519.public_key(bytes(range(32, 64)))
    sig = ed25519.sign(b"msg", sk)
    assert not ed25519.verify(b"msg", sig, other)


def test_malformed_signature_rejected_not_crash():
    sk = bytes(range(32))
    pk = ed25519.public_key(sk)
    assert not ed25519.verify(b"msg", b"", pk)
    assert not ed25519.verify(b"msg", b"\x00" * 64, pk)
    assert not ed25519.verify(b"msg", b"\xff" * 64, pk)
    assert not ed25519.verify(b"msg", b"zz" * 64, pk)


def test_malformed_public_key_rejected_not_crash():
    sk = bytes(range(32))
    sig = ed25519.sign(b"msg", sk)
    assert not ed25519.verify(b"msg", sig, b"")
    assert not ed25519.verify(b"msg", sig, b"\xff" * 32)


def test_s_above_l_rejected():
    # S must be < L (canonical); a non-canonical S is a hard reject.
    sk = bytes(range(32))
    pk = ed25519.public_key(sk)
    sig = bytearray(ed25519.sign(b"msg", sk))
    sig[63] |= 0x80  # force S >= 2^255 > L
    assert not ed25519.verify(b"msg", bytes(sig), pk)


def test_keypair_generation_roundtrip():
    sk, pk = ed25519.generate_keypair()
    assert len(sk) == 32 and len(pk) == 32
    assert ed25519.verify(b"x", ed25519.sign(b"x", sk), pk)


def test_secret_key_length_enforced():
    with pytest.raises(ed25519.Ed25519Error):
        ed25519.public_key(b"short")
    with pytest.raises(ed25519.Ed25519Error):
        ed25519.sign(b"msg", b"short")
