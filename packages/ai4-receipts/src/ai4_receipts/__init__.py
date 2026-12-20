"""AI4 Signed Record v1."""

from ai4_receipts.canonical import CanonicalError, canonical_bytes, loads_strict, sha256_hex
from ai4_receipts.record import (
    DOMAIN_LABEL,
    RECORD_VERSION,
    RecordError,
    key_id,
    record_id,
    sign_record,
    signing_input,
    verify_record,
    verify_record_json,
)

__version__ = "0.1.0"

__all__ = [
    "CanonicalError",
    "DOMAIN_LABEL",
    "RECORD_VERSION",
    "RecordError",
    "canonical_bytes",
    "key_id",
    "loads_strict",
    "record_id",
    "sha256_hex",
    "sign_record",
    "signing_input",
    "verify_record",
    "verify_record_json",
]
