"""Independent verifier for AI4 Signed Record v1.

Deliberately shares no code with the signing side: it does not import
``ai4_receipts`` or ``gate_demo``. It uses this package's own canonical
encoder. Agreement with the signer is established by the published test
vectors (``packages/ai4-receipts/vectors/v1.json``), which this module must
pass, not by sharing an implementation.

Envelope and signed bytes are specified in
``docs/shared-receipt-format-proposal.md``::

    signed bytes = b"AI4-SIGNED-RECORD-v1\\n" + type + b"\\n" + canonical(body)

A valid record means the body is intact and was signed by the pinned key for
that record type. It grants nothing.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from gate_verify.verify import _Encode, canonical

_LABEL = b"AI4-SIGNED-RECORD-v1"
_FIELDS = frozenset({"ai4_record", "type", "body", "body_sha256", "signer_key_id", "signature_b64"})
_TYPE = re.compile(r"[a-z][a-z0-9]*(\.[a-z0-9][a-z0-9_-]*){1,5}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")


@dataclass(frozen=True)
class RecordVerification:
    valid: bool
    code: str  # "OK" or the refusal code
    body: dict[str, Any] | None = None


def _no(code: str) -> RecordVerification:
    return RecordVerification(False, code, None)


def _type_ok(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= 96 and _TYPE.fullmatch(value) is not None


def verify_signed_record(record: Any, trusted_key_hex: str, expected_type: str) -> RecordVerification:
    """Verify one signed record against one pinned key and one expected type.

    Never raises for a bad record: every failure is a refusal with a code
    from MALFORMED, UNSUPPORTED_VERSION, TYPE_MISMATCH, BODY_DIGEST_MISMATCH,
    UNTRUSTED_SIGNER, SIGNATURE_INVALID. A bad pinned key or expected type is
    the caller's error and raises ValueError.
    """
    if not _type_ok(expected_type):
        raise ValueError("expected_type must be a lowercase dotted name")
    try:
        key_bytes = bytes.fromhex(trusted_key_hex)
    except (ValueError, TypeError) as exc:
        raise ValueError("trusted key must be hex") from exc
    if len(key_bytes) != 32:
        raise ValueError("trusted key must be 32 bytes")
    key = Ed25519PublicKey.from_public_bytes(key_bytes)

    try:
        if not isinstance(record, dict):
            return _no("MALFORMED")
        if "ai4_record" in record and record["ai4_record"] != "1":
            return _no("UNSUPPORTED_VERSION")
        if set(record) != _FIELDS:
            return _no("MALFORMED")
        record_type = record["type"]
        if not _type_ok(record_type):
            return _no("MALFORMED")
        if record_type != expected_type:
            return _no("TYPE_MISMATCH")
        body = record["body"]
        if not isinstance(body, dict):
            return _no("MALFORMED")
        try:
            body_bytes = canonical(body)
        except (_Encode, RecursionError):
            return _no("MALFORMED")
        digest, signer, sig_text = record["body_sha256"], record["signer_key_id"], record["signature_b64"]
        if not isinstance(digest, str) or _HEX64.fullmatch(digest) is None:
            return _no("MALFORMED")
        if digest != hashlib.sha256(body_bytes).hexdigest():
            return _no("BODY_DIGEST_MISMATCH")
        if not isinstance(signer, str) or _HEX64.fullmatch(signer) is None:
            return _no("MALFORMED")
        if not isinstance(sig_text, str) or len(sig_text) % 4 != 0 or _B64.fullmatch(sig_text) is None:
            return _no("MALFORMED")
        try:
            signature = base64.b64decode(sig_text, validate=True)
        except (binascii.Error, ValueError):
            return _no("MALFORMED")
        if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != sig_text:
            return _no("MALFORMED")
        if signer != hashlib.sha256(key_bytes).hexdigest():
            return _no("UNTRUSTED_SIGNER")
        message = _LABEL + b"\n" + record_type.encode("ascii") + b"\n" + body_bytes
        try:
            key.verify(signature, message)
        except InvalidSignature:
            return _no("SIGNATURE_INVALID")
        return RecordVerification(True, "OK", body)
    except (TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return _no("MALFORMED")


def _reject_number(text: str) -> Any:
    raise ValueError("floats and non-finite numbers are not allowed")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, value in pairs:
        if name in out:
            raise ValueError("duplicate object key")
        out[name] = value
    return out


def verify_signed_record_json(text: str | bytes, trusted_key_hex: str, expected_type: str) -> RecordVerification:
    """Parse JSON strictly (no duplicate keys, no floats), then verify."""
    try:
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text).decode("utf-8")
        record = json.loads(
            text, parse_float=_reject_number, parse_constant=_reject_number,
            object_pairs_hook=_unique,
        )
    except (ValueError, RecursionError, UnicodeDecodeError, TypeError):
        # Still validate the caller's own arguments.
        verify_signed_record(None, trusted_key_hex, expected_type)
        return _no("MALFORMED")
    return verify_signed_record(record, trusted_key_hex, expected_type)
