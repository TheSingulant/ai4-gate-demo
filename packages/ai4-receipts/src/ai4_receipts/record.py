"""AI4 Signed Record v1: build, sign and verify.

Envelope::

    {"ai4_record": "1",
     "type": "ai4.authority.assessment",
     "body": {...},
     "body_sha256": "<64 lowercase hex>",
     "signer_key_id": "<64 lowercase hex>",
     "signature_b64": "<strict padded Base64 of 64 bytes>"}

Signed bytes::

    b"AI4-SIGNED-RECORD-v1\\n" + type + b"\\n" + canonical_bytes(body)

The label and the type line are domain separation: a signature made for one
record type cannot be presented as another type, or as anything that is not
an AI4 signed record.

A valid signature means the body is intact and was signed by the holder of
the pinned key for that record type. It says nothing about whether the body's
claims are true, and nothing about time unless the body's own rules do.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ai4_receipts.canonical import (
    MAX_DEPTH,
    CanonicalError,
    canonical_bytes,
    loads_strict,
    sha256_hex,
)

RECORD_VERSION = "1"
DOMAIN_LABEL = b"AI4-SIGNED-RECORD-v1"
ENVELOPE_FIELDS = frozenset(
    {"ai4_record", "type", "body", "body_sha256", "signer_key_id", "signature_b64"}
)

# Lowercase dotted names, two to six segments, at most 96 characters.
# Always applied with fullmatch: "$" would also accept a trailing newline.
_TYPE_RE = re.compile(r"[a-z][a-z0-9]*(\.[a-z0-9][a-z0-9_-]*){1,5}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
# An envelope holds a body one level down, so it may nest one level deeper.
_ENVELOPE_DEPTH = MAX_DEPTH + 1
_SIGNATURE_LEN = 64


class RecordError(ValueError):
    """A record is malformed or failed verification. ``code`` is stable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _raw_public(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(public_key: Ed25519PublicKey) -> str:
    """Signer id: lowercase hex SHA-256 of the raw 32-byte Ed25519 public key."""
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("an Ed25519 public key is required")
    return sha256_hex(_raw_public(public_key))


def check_type(record_type: Any) -> str:
    if not isinstance(record_type, str) or len(record_type) > 96 or not _TYPE_RE.fullmatch(record_type):
        raise RecordError("MALFORMED", "type must be a lowercase dotted name")
    return record_type


def signing_input(record_type: str, body: Any) -> bytes:
    """The exact bytes that are signed for ``body`` under ``record_type``."""
    check_type(record_type)
    if not isinstance(body, dict):
        raise RecordError("MALFORMED", "body must be an object")
    try:
        canonical = canonical_bytes(body)
    except CanonicalError as exc:
        raise RecordError("MALFORMED", f"body is not canonical: {exc}") from exc
    return DOMAIN_LABEL + b"\n" + record_type.encode("ascii") + b"\n" + canonical


def sign_record(record_type: str, body: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    """Return a signed record envelope for ``body``."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("an Ed25519 private key is required")
    message = signing_input(record_type, body)
    signature = private_key.sign(message)
    return {
        "ai4_record": RECORD_VERSION,
        "type": record_type,
        "body": body,
        "body_sha256": sha256_hex(canonical_bytes(body)),
        "signer_key_id": key_id(private_key.public_key()),
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }


def _decode_signature(value: Any) -> bytes:
    if not isinstance(value, str) or len(value) % 4 != 0 or not _B64_RE.fullmatch(value):
        raise RecordError("MALFORMED", "signature_b64 is not strict padded Base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RecordError("MALFORMED", "signature_b64 is not strict padded Base64") from exc
    if len(raw) != _SIGNATURE_LEN:
        raise RecordError("MALFORMED", "signature must be 64 bytes")
    # Reject non-canonical encodings (stray bits in the final quantum).
    if base64.b64encode(raw).decode("ascii") != value:
        raise RecordError("MALFORMED", "signature_b64 is not canonical Base64")
    return raw


def _trusted_map(trusted_keys: Any) -> dict[str, Ed25519PublicKey]:
    if isinstance(trusted_keys, Ed25519PublicKey):
        return {key_id(trusted_keys): trusted_keys}
    if isinstance(trusted_keys, Mapping):
        keys: Iterable[Any] = trusted_keys.values()
    else:
        keys = trusted_keys
    out: dict[str, Ed25519PublicKey] = {}
    for key in keys:
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError("trusted keys must be Ed25519 public keys")
        out[key_id(key)] = key  # ids are always recomputed, never taken on trust
    if not out:
        raise TypeError("at least one trusted key is required")
    return out


def verify_record(record: Any, *, trusted_keys: Any, expected_type: str | Iterable[str]) -> dict[str, Any]:
    """Verify ``record`` and return its body.

    ``trusted_keys`` is one Ed25519 public key or a collection of them. The
    record's own ``signer_key_id`` only selects among keys the caller already
    trusts. ``expected_type`` is required: the caller states which record
    type, or types, it is prepared to accept.

    Raises RecordError with one of: MALFORMED, UNSUPPORTED_VERSION,
    TYPE_MISMATCH, BODY_DIGEST_MISMATCH, UNTRUSTED_SIGNER, SIGNATURE_INVALID.
    """
    trusted = _trusted_map(trusted_keys)
    allowed = {expected_type} if isinstance(expected_type, str) else set(expected_type)
    if not allowed:
        raise TypeError("expected_type must name at least one record type")
    for name in allowed:
        check_type(name)

    if not isinstance(record, dict):
        raise RecordError("MALFORMED", "record must be an object")
    if "ai4_record" in record and record["ai4_record"] != RECORD_VERSION:
        raise RecordError("UNSUPPORTED_VERSION", "only ai4_record \"1\" is supported")
    if set(record) != ENVELOPE_FIELDS:
        raise RecordError("MALFORMED", "envelope fields are not exactly the v1 set")

    record_type = check_type(record["type"])
    if record_type not in allowed:
        raise RecordError("TYPE_MISMATCH", "record type is not one the caller accepts")

    body = record["body"]
    message = signing_input(record_type, body)  # validates body and canonical profile

    digest = record["body_sha256"]
    if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
        raise RecordError("MALFORMED", "body_sha256 must be 64 lowercase hex")
    if digest != sha256_hex(canonical_bytes(body)):
        raise RecordError("BODY_DIGEST_MISMATCH", "body_sha256 does not match the body")

    signer = record["signer_key_id"]
    if not isinstance(signer, str) or not _HEX64_RE.fullmatch(signer):
        raise RecordError("MALFORMED", "signer_key_id must be 64 lowercase hex")
    signature = _decode_signature(record["signature_b64"])

    public_key = trusted.get(signer)
    if public_key is None:
        raise RecordError("UNTRUSTED_SIGNER", "signer is not a key the caller trusts")
    try:
        public_key.verify(signature, message)
    except InvalidSignature as exc:
        raise RecordError("SIGNATURE_INVALID", "signature does not verify") from exc
    return body


def verify_record_json(text: str | bytes, *, trusted_keys: Any, expected_type: str | Iterable[str]) -> dict[str, Any]:
    """Parse JSON text strictly (no duplicate keys, no floats) and verify it."""
    try:
        record = loads_strict(text, max_depth=_ENVELOPE_DEPTH)
    except CanonicalError as exc:
        raise RecordError("MALFORMED", str(exc)) from exc
    return verify_record(record, trusted_keys=trusted_keys, expected_type=expected_type)


def record_id(record: dict[str, Any]) -> str:
    """Stable identifier for a signed record: SHA-256 of its canonical envelope."""
    try:
        return sha256_hex(canonical_bytes(record, max_depth=_ENVELOPE_DEPTH))
    except CanonicalError as exc:
        raise RecordError("MALFORMED", f"record is not canonical: {exc}") from exc
