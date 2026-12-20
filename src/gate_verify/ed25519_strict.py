"""Strict Ed25519 public-key and signature checks (Delegation v0.1, section 4).

Point decoding follows RFC 8032 section 5.1.3. Group membership is decided by
arithmetic, not by a blocklist. A process-local memo is safe because the
result is a function of the 32 input bytes only. The arithmetic handles
public data and is not constant time.

This module is stateless aside from that memo. It does not read a clock,
the filesystem, or the network.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# RFC 8032 section 5.1.
_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_L = 2**252 + 27742317777372353535851937790883648493
_I = pow(2, (_P - 1) // 4, _P)
_TWO_255_MASK = (1 << 255) - 1

_IDENTITY = (0, 1, 1, 0)  # extended coordinates (X, Y, Z, T)

_MEMO: dict[bytes, "KeyOutcome"] = {}
_MEMO_LOCK = threading.Lock()


@dataclass(frozen=True)
class KeyOutcome:
    """Result of ``validate_ed25519_public_key``.

    ``ok`` is true only when every check in section 4.2 passed.
    ``code`` is the internal ``DLG_KEY_*`` code of the first failing check.
    ``canonical_bytes`` is ``b`` itself when ``ok`` is true.
    """

    ok: bool
    code: str | None = None
    canonical_bytes: bytes | None = None


def _fail(code: str) -> KeyOutcome:
    return KeyOutcome(False, code, None)


def _ok(raw: bytes) -> KeyOutcome:
    return KeyOutcome(True, None, raw)


def _add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Complete twisted Edwards addition, RFC 8032 section 5.1.4. a = -1."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _is_identity(point: tuple[int, int, int, int]) -> bool:
    x, y, z, _t = point
    return x % _P == 0 and y % _P == z % _P


def _scalarmult(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    k = scalar
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def _encode_point(x: int, y: int) -> bytes:
    n = (y % _P) | ((x & 1) << 255)
    return n.to_bytes(32, "little")


def _decode_point(raw: bytes, *, check_order: bool) -> KeyOutcome | tuple[int, int, int, int]:
    """Run section 4.2. Return a point in extended coordinates, or a KeyOutcome."""
    if len(raw) != 32:
        return _fail("DLG_KEY_LENGTH")
    n = int.from_bytes(raw, "little")
    y = n & _TWO_255_MASK
    x_0 = n >> 255
    if y >= _P:
        return _fail("DLG_KEY_NONCANONICAL_Y")
    y2 = y * y % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    x = u * pow(v, 3, _P) % _P * pow(u * pow(v, 7, _P) % _P, (_P - 5) // 8, _P) % _P
    vx2 = v * x * x % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = x * _I % _P
    else:
        return _fail("DLG_KEY_NOT_ON_CURVE")
    if x == 0 and x_0 == 1:
        return _fail("DLG_KEY_NONCANONICAL_SIGN")
    if (x & 1) != x_0:
        x = _P - x
    if _encode_point(x, y) != raw:
        return _fail("DLG_KEY_NONCANONICAL")
    point = (x, y, 1, x * y % _P)
    if not check_order:
        return point
    if _is_identity(_scalarmult(8, point)):
        return _fail("DLG_KEY_SMALL_ORDER")
    if not _is_identity(_scalarmult(_L, point)):
        return _fail("DLG_KEY_NOT_PRIME_ORDER")
    return point


def validate_ed25519_public_key(raw: bytes) -> KeyOutcome:
    """Validate a 32-byte Ed25519 public key from first principles (section 4.2)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        return _fail("DLG_KEY_LENGTH")
    key = bytes(raw)
    with _MEMO_LOCK:
        cached = _MEMO.get(key)
    if cached is not None:
        return cached
    decoded = _decode_point(key, check_order=True)
    outcome = decoded if isinstance(decoded, KeyOutcome) else _ok(key)
    with _MEMO_LOCK:
        _MEMO[key] = outcome
    return outcome


def _r_is_canonical(r_bytes: bytes) -> bool:
    decoded = _decode_point(r_bytes, check_order=False)
    return not isinstance(decoded, KeyOutcome)


def strict_ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify one Ed25519 signature under the section 4.3 rules.

    Returns false at the first failing step. The cofactorless equation is
    evaluated by ``cryptography`` (OpenSSL) after the key, ``S < L``, and
    canonical ``R`` checks have passed.
    """
    try:
        if not isinstance(public_key, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        # One copy. A shared bytearray must not change between the point check
        # and the library verify.
        key = bytes(public_key)
        sig = bytes(signature)
        msg = bytes(message)
        if not validate_ed25519_public_key(key).ok:
            return False
        if len(sig) != 64:
            return False
        r_bytes = sig[:32]
        s_int = int.from_bytes(sig[32:], "little")
        if s_int >= _L:
            return False
        if not _r_is_canonical(r_bytes):
            return False
        Ed25519PublicKey.from_public_bytes(key).verify(sig, msg)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def clear_validation_memo() -> None:
    """Drop the process-local memo. Tests use this to observe a cold validation."""
    with _MEMO_LOCK:
        _MEMO.clear()
