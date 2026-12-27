"""Pure-Python RFC 8032 Ed25519 with strict canonical and torsion checks."""

from __future__ import annotations

import hashlib
import hmac
import os

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2 = (2 * _D) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_INV_BASE_EXP = (_P + 3) // 8

_Point = tuple[int, int, int, int]
_IDENTITY: _Point = (0, 1, 1, 0)


def _modp_inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _point_add(p: _Point, q: _Point) -> _Point:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _D2 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(s: int, p: _Point) -> _Point:
    result = _IDENTITY
    addend = p
    k = s
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _point_equal(p: _Point, q: _Point) -> bool:
    if (p[0] * q[2] - q[0] * p[2]) % _P != 0:
        return False
    return (p[1] * q[2] - q[1] * p[2]) % _P == 0


def _recover_x(y: int, sign_bit: int) -> int | None:
    if y >= _P:
        return None
    x2 = ((y * y - 1) * _modp_inv((_D * y * y + 1) % _P)) % _P
    if x2 == 0:
        return 0 if sign_bit == 0 else None
    x = pow(x2, _INV_BASE_EXP, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _SQRT_M1) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign_bit:
        x = _P - x
    return x


def _make_base() -> _Point:
    gy = (4 * _modp_inv(5)) % _P
    gx = _recover_x(gy, 0)
    if gx is None:
        raise ValueError("Invalid Ed25519 base point")
    return (gx, gy, 1, (gx * gy) % _P)


_BASE: _Point = _make_base()


def _encode_point(p: _Point) -> bytes:
    zinv = _modp_inv(p[2])
    x = (p[0] * zinv) % _P
    y = (p[1] * zinv) % _P
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decode_point(data: bytes) -> _Point | None:
    if len(data) != 32:
        return None
    raw = int.from_bytes(data, "little")
    y = raw & ((1 << 255) - 1)
    if y >= _P:
        return None
    sign_bit = raw >> 255
    x = _recover_x(y, sign_bit)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _is_small_order(p: _Point) -> bool:
    return _point_equal(_point_mul(8, p), _IDENTITY)


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = bytearray(hashlib.sha512(seed).digest())
    digest[0] &= 248
    digest[31] &= 127
    digest[31] |= 64
    scalar = int.from_bytes(digest[:32], "little")
    return scalar, bytes(digest[32:])


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key from a 32-byte secret seed."""
    scalar, _ = _expand_seed(seed)
    return _encode_point(_point_mul(scalar, _BASE))


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a random (seed_32, public_key_32) Ed25519 keypair."""
    seed = os.urandom(32)
    return seed, public_key_from_seed(seed)


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign a message with a 32-byte Ed25519 seed (RFC 8032)."""
    scalar, prefix = _expand_seed(seed)
    pub = _encode_point(_point_mul(scalar, _BASE))
    r_hash = hashlib.sha512(prefix + message).digest()
    r = int.from_bytes(r_hash, "little") % _L
    r_enc = _encode_point(_point_mul(r, _BASE))
    k_hash = hashlib.sha512(r_enc + pub + message).digest()
    k = int.from_bytes(k_hash, "little") % _L
    s = (r + k * scalar) % _L
    return r_enc + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature strictly rejecting S>=L and torsion keys."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _decode_point(public_key)
    if a_pt is None or _is_small_order(a_pt):
        return False
    r_enc = signature[:32]
    r_pt = _decode_point(r_enc)
    if r_pt is None or _is_small_order(r_pt):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k_hash = hashlib.sha512(r_enc + public_key + message).digest()
    k = int.from_bytes(k_hash, "little") % _L
    lhs = _encode_point(_point_mul(s, _BASE))
    rhs = _encode_point(_point_add(r_pt, _point_mul(k, a_pt)))
    return hmac.compare_digest(lhs, rhs)
