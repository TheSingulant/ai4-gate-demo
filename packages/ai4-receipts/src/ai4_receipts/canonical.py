"""Canonical bytes for AI4 Signed Record v1.

Profile: RFC 8785 (JSON Canonicalization Scheme) restricted to a small value
space, so that two independent implementations cannot disagree:

- objects with ASCII string keys
- arrays
- strings that are valid Unicode (no lone surrogates)
- booleans and null
- integers within +/-(2**53 - 1)

Floats are rejected, never rounded. Inside this profile, compact JSON with
keys sorted by code point is byte-identical to RFC 8785 output, because ASCII
keys sort the same by code point and by UTF-16 code unit and Python escapes
control characters the way RFC 8785 requires. The tests check this against the
pinned ``rfc8785`` library.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1
MAX_DEPTH = 64


class CanonicalError(ValueError):
    """The value is outside the canonical profile."""


def _check(value: Any, path: str, depth: int, limit: int) -> None:
    if depth > limit:
        raise CanonicalError(f"{path}: nesting deeper than {limit}")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalError(f"{path}: string is not valid Unicode") from exc
        return
    if isinstance(value, int):
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise CanonicalError(f"{path}: integer outside the safe range")
        return
    if isinstance(value, float):
        raise CanonicalError(f"{path}: floats are not allowed")
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check(item, f"{path}[{index}]", depth + 1, limit)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise CanonicalError(f"{path}: object keys must be ASCII strings")
            _check(item, f"{path}.{key}", depth + 1, limit)
        return
    raise CanonicalError(f"{path}: unsupported type {type(value).__name__}")


def canonical_bytes(value: Any, *, max_depth: int = MAX_DEPTH) -> bytes:
    """Return the canonical UTF-8 bytes of ``value`` or raise CanonicalError.

    ``max_depth`` is the deepest allowed nesting below ``value`` itself. A
    record body uses the default. A whole envelope wraps a body one level
    down, so envelope-level callers pass ``MAX_DEPTH + 1``; that way a body is
    accepted or refused identically however it is reached.
    """
    _check(value, "$", 0, max_depth)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_float(text: str) -> Any:
    raise CanonicalError(f"floats are not allowed: {text}")


def _reject_constant(text: str) -> Any:
    raise CanonicalError(f"non-finite numbers are not allowed: {text}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise CanonicalError(f"duplicate object key: {key!r}")
        out[key] = value
    return out


def loads_strict(text: str | bytes, *, max_depth: int = MAX_DEPTH) -> Any:
    """Parse JSON text, refusing what the canonical profile cannot represent.

    Rejects duplicate keys, floats, NaN and Infinity at parse time, then
    applies the profile checks (key charset, integer range, depth).
    """
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanonicalError("input is not valid UTF-8") from exc
    try:
        value = json.loads(
            text,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_no_duplicate_keys,
        )
    except CanonicalError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CanonicalError(f"invalid JSON: {exc}") from exc
    _check(value, "$", 0, max_depth)
    return value
