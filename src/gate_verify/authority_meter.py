"""Independent cross-signer verification of an AI4 assessment and usage receipt.

No imports from singulant_proof or from the authority server. This module
verifies the constrained Proof M1 receipt schema used by our pilot against a
separately pinned Ed25519 public key, and binds the metered record to the
*complete* signed assessment.

Signature verification proves integrity and signer identity only. It does
NOT prove a service was delivered, that an action was executed, or that an
ALLOW grants execution authority.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from gate_verify.authority import verify_assessment
from gate_verify.verify import canonical

RECEIPT_FIELDS = frozenset({
    "record", "record_sha256", "submitted_sha256", "signature_b64",
    "signer_fingerprint", "receipt_id",
})
RECORD_FIELDS = frozenset({
    "event_id", "subject", "amount", "details", "issued_at", "expires_at",
})
DETAIL_FIELDS = frozenset({
    "tenant", "assessment_sha256", "action_sha256", "decision",
})
_HEX = re.compile(r"^[0-9a-f]{64}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


@dataclass(frozen=True)
class MeterVerification:
    valid: bool
    reason: str
    execution_authorized: bool = False


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _key(key_hex: str) -> tuple[Ed25519PublicKey, bytes]:
    if not isinstance(key_hex, str) or _HEX.fullmatch(key_hex) is None:
        raise ValueError("missing or invalid trusted meter public key")
    raw = bytes.fromhex(key_hex)
    return Ed25519PublicKey.from_public_bytes(raw), raw


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or _TIMESTAMP.fullmatch(value) is None:
        raise ValueError("invalid UTC timestamp")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
        raise ValueError("invalid UTC timestamp")
    return parsed


def verify_metered_assessment(
    assessment: Any,
    receipt: Any,
    *,
    trusted_assessment_key_hex: str,
    trusted_meter_key_hex: str,
    expected_meter_receipt_id: str,
) -> MeterVerification:
    """Validate two independently signed objects and their exact binding.

    This checks the *subset* of the Proof receipt schema emitted by our
    zero-cost pilot, with safe ASCII object keys and canonical integer/string
    values. Wider Proof M1 receipts require their own independent verifier.
    """
    try:
        assessed = verify_assessment(assessment, trusted_assessment_key_hex)
        if not assessed.valid or not isinstance(assessment, dict):
            raise ValueError("invalid or executable authority assessment")
        body = assessment["body"]  # verified above
        if body.get("execution_authorized") is not False:
            raise ValueError("invalid or executable authority assessment")
        if not isinstance(receipt, dict) or set(receipt) != RECEIPT_FIELDS:
            raise ValueError("meter receipt schema mismatch")
        if not isinstance(expected_meter_receipt_id, str) or (
            _HEX.fullmatch(expected_meter_receipt_id) is None
        ) or receipt["receipt_id"] != expected_meter_receipt_id:
            raise ValueError("meter receipt id mismatch")
        record = receipt["record"]
        if not isinstance(record, dict) or set(record) != RECORD_FIELDS:
            raise ValueError("meter record schema mismatch")
        details = record["details"]
        if not isinstance(details, dict) or set(details) != DETAIL_FIELDS:
            raise ValueError("meter record detail schema mismatch")
        if record["subject"] != "authority.check.pilot" or record["amount"] != "0":
            raise ValueError("unexpected metering subject or nonzero charge")
        started, expires = _timestamp(record["issued_at"]), _timestamp(record["expires_at"])
        if expires <= started:
            raise ValueError("invalid metering window")
        expected_event = _sha(canonical({
            "tenant": body["tenant"], "principal": body["principal"],
            "request_id": body["request_id"],
        }))
        if record["event_id"] != expected_event:
            raise ValueError("meter event does not bind to the request")
        expected_details = {
            "tenant": body["tenant"],
            # Over the whole signed record, so the meter binds the signature too.
            "assessment_sha256": _sha(canonical(assessment)),
            "action_sha256": body["action_hash"],
            "decision": body["decision"],
        }
        if details != expected_details:
            raise ValueError("meter details do not bind the signed assessment")
        record_bytes = canonical(record)
        unsigned = {k: v for k, v in record.items() if k not in {"issued_at", "expires_at"}}
        if receipt["record_sha256"] != _sha(record_bytes) or (
            receipt["submitted_sha256"] != _sha(canonical(unsigned))
        ):
            raise ValueError("meter record digest mismatch")
        if not isinstance(receipt["signer_fingerprint"], str):
            raise ValueError("invalid signer fingerprint")
        meter_key, meter_key_bytes = _key(trusted_meter_key_hex)
        if receipt["signer_fingerprint"] != _sha(meter_key_bytes):
            raise ValueError("meter signer differs from pinned public key")
        if receipt["receipt_id"] != _sha(canonical({
            k: v for k, v in receipt.items() if k != "receipt_id"
        })):
            raise ValueError("meter receipt digest mismatch")
        sig = receipt["signature_b64"]
        if not isinstance(sig, str):
            raise ValueError("missing meter signature")
        sig_raw = base64.b64decode(sig, validate=True)
        if len(sig_raw) != 64 or base64.b64encode(sig_raw).decode("ascii") != sig:
            raise ValueError("noncanonical meter signature")
        meter_key.verify(sig_raw, record_bytes)
        return MeterVerification(True, "ASSESSMENT_AND_METER_SIGNATURES_VERIFIED")
    except (ValueError, TypeError, KeyError, OverflowError, UnicodeError, InvalidSignature,
            binascii.Error, AttributeError, RecursionError):
        return MeterVerification(False, "METER_EVIDENCE_INVALID")
