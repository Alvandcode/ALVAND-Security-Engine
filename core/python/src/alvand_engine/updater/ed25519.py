"""Pure-Python Ed25519 (RFC 8032) — zero external dependencies.

Why pure Python: the engine must stay dependency-light and auditable; the
updater only signs/verifies small manifests (a few KB), so performance is
irrelevant. Verified against the RFC 8032 known public-key test vector and
roundtrip/tamper tests.

Security notes:
- Verification is fail-closed: any malformed input raises.
- Side-channel resistance is NOT claimed (Python is not constant-time).
  Signing keys must live on trusted release infrastructure only; clients
  only hold the public key, so timing attacks have nothing to steal there.
"""

from __future__ import annotations

import hashlib

# Field prime and group order (RFC 8032, section 5.1).
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


_D = (-121665 * _inv(121666)) % _P


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * pow(2, (_P - 1) // 4, _P)) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_B = (_xrecover(_BY), _BY)  # base point, affine


def _add(p1: tuple[int, int], p2: tuple[int, int]) -> tuple[int, int]:
    """Affine addition in RFC form (-x^2 + y^2 = 1 + d x^2 y^2, a = -1)."""
    x1, y1 = p1
    x2, y2 = p2
    dd = _D * x1 * x2 * y1 * y2
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + dd)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - dd)
    return (x3 % _P, y3 % _P)


def _double(p: tuple[int, int]) -> tuple[int, int]:
    """Affine doubling in RFC form, verified consistent with _add at P == Q."""
    x1, y1 = p
    x3 = (2 * x1 * y1 * _inv((y1 * y1 - x1 * x1) % _P)) % _P
    y3 = ((y1 * y1 + x1 * x1) * _inv((2 + x1 * x1 - y1 * y1) % _P)) % _P
    return (x3, y3)


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    q: tuple[int, int] = (0, 1)  # identity
    while e > 0:
        if e & 1:
            q = _add(q, p) if q != (0, 1) else p
        p = _double(p)
        e >>= 1
    return q


def _on_curve(p: tuple[int, int]) -> bool:
    x, y = p
    return (-x * x + y * y) % _P == (1 + _D * x * x * y * y) % _P


def _encode(p: tuple[int, int]) -> bytes:
    x, y = p
    data = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        data[31] |= 0x80
    return bytes(data)


def _decode(data: bytes) -> tuple[int, int]:
    if len(data) != 32:
        raise ValueError("point encoding must be 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    x = _xrecover(y)
    if x & 1 != data[31] >> 7:
        x = _P - x
    if not _on_curve((x, y)):
        raise ValueError("point is not on the curve")
    return (x, y)


class Ed25519Error(ValueError):
    """Raised for any invalid key, signature or encoding (fail closed)."""


def public_key(secret_key: bytes) -> bytes:
    """Derive the 32-byte public key from a 32-byte secret key."""
    if len(secret_key) != 32:
        raise Ed25519Error("secret key must be 32 bytes")
    h = hashlib.sha512(secret_key).digest()
    a = _clamp_scalar(h[:32])
    return _encode(_scalarmult(_B, a))


def _clamp_scalar(half: bytes) -> int:
    s = bytearray(half)
    s[0] &= 248
    s[31] &= 127
    s[31] |= 64
    return int.from_bytes(s, "little")


def sign(message: bytes, secret_key: bytes) -> bytes:
    """RFC 8032 Ed25519 signature: 64 bytes (R || S)."""
    if len(secret_key) != 32:
        raise Ed25519Error("secret key must be 32 bytes")
    h = hashlib.sha512(secret_key).digest()
    a = _clamp_scalar(h[:32])
    pk = _encode(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % _L
    r_enc = _encode(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def verify(message: bytes, signature: bytes, public: bytes) -> bool:
    """Verify an Ed25519 signature. Returns False on ANY malformed input —
    callers must treat False as a hard rejection (fail closed)."""
    if len(signature) != 64 or len(public) != 32:
        return False
    try:
        a_point = _decode(public)
        r_point = _decode(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + public + message).digest(), "little"
    ) % _L
    lhs = _scalarmult(_B, s)
    rhs = _add(r_point, _scalarmult(a_point, k))
    return lhs == rhs


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh keypair: (secret_key, public_key), each 32 bytes."""
    secret = hashlib.sha512(__import__("os").urandom(32)).digest()[:32]
    return secret, public_key(secret)


def to_hex(data: bytes) -> str:
    return data.hex()


def from_hex(hexstr: str) -> bytes:
    try:
        raw = bytes.fromhex(hexstr)
    except ValueError as exc:
        raise Ed25519Error(f"invalid hex: {exc}") from exc
    return raw
