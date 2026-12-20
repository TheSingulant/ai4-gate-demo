#!/usr/bin/env python3
"""Regenerate vectors/v1.json. Deterministic: fixed TEST-ONLY keys.

The seeds below are published test values. They protect nothing and must
never be used to sign real records.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ai4_receipts import canonical_bytes, key_id, sign_record, signing_input  # noqa: E402


def test_key(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"ai4-receipts TEST-ONLY vector key: {label}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def pub_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def build() -> dict:
    k1, k2 = test_key("one"), test_key("two")
    valid = []
    for name, rtype, body in [
        ("minimal", "ai4.test.note", {}),
        ("authority_assessment", "ai4.authority.assessment", {
            "assessment_id": "a" * 32, "decision": "DENY", "execution_authorized": False,
            "action": {"tool": "run_tests", "args": {}}, "issued_at": "2026-11-10T12:00:00Z",
        }),
        ("meter_usage", "ai4.meter.usage", {
            "event_id": "e" * 64, "units": 1, "amount_minor": "25", "currency": "USD",
            "issued_at": "2026-11-10T12:00:00Z", "expires_at": "2026-11-17T12:00:00Z",
        }),
        ("unicode_and_escapes", "ai4.test.note", {
            "text": "café 中文 \U0001F600 \"quote\" back\\slash /slash\n\ttab \u0001 \u007f",
            "nested": [1, -1, 0, True, False, None, {"z": 1, "a": [[]], "A": {}}],
            "big": 2**53 - 1, "small": -(2**53 - 1),
        }),
    ]:
        record = sign_record(rtype, body, k1)
        valid.append({
            "name": name, "type": rtype, "record": record,
            "canonical_body_utf8": canonical_bytes(body).decode("utf-8"),
            "signing_input_b64": base64.b64encode(signing_input(rtype, body)).decode("ascii"),
        })

    base = sign_record("ai4.authority.assessment", {"decision": "ALLOW", "n": 1}, k1)

    def mutated(fn) -> dict:
        r = copy.deepcopy(base)
        fn(r)
        return r

    other_type = sign_record("ai4.meter.usage", {"decision": "ALLOW", "n": 1}, k1)
    cross = copy.deepcopy(base)
    cross["signature_b64"] = other_type["signature_b64"]  # same body, same key, other type

    invalid = [
        {"name": "body_changed", "expect": "BODY_DIGEST_MISMATCH",
         "record": mutated(lambda r: r["body"].__setitem__("decision", "DENY"))},
        {"name": "body_and_digest_changed", "expect": "SIGNATURE_INVALID",
         "record": mutated(lambda r: (r["body"].__setitem__("n", 2), r.__setitem__(
             "body_sha256", hashlib.sha256(canonical_bytes(r["body"])).hexdigest())))},
        {"name": "signature_from_other_type", "expect": "SIGNATURE_INVALID", "record": cross},
        {"name": "type_relabelled", "expect": "TYPE_MISMATCH",
         "record": mutated(lambda r: r.__setitem__("type", "ai4.meter.usage"))},
        {"name": "signed_by_untrusted_key", "expect": "UNTRUSTED_SIGNER",
         "record": sign_record("ai4.authority.assessment", {"decision": "ALLOW", "n": 1}, k2)},
        {"name": "signer_id_swapped_to_trusted", "expect": "SIGNATURE_INVALID",
         "record": (lambda r: (r.__setitem__("signer_key_id", key_id(k1.public_key())), r)[1])(
             sign_record("ai4.authority.assessment", {"decision": "ALLOW", "n": 1}, k2))},
        {"name": "extra_field", "expect": "MALFORMED",
         "record": mutated(lambda r: r.__setitem__("public_key", pub_hex(k1)))},
        {"name": "missing_field", "expect": "MALFORMED",
         "record": mutated(lambda r: r.pop("body_sha256"))},
        {"name": "version_2", "expect": "UNSUPPORTED_VERSION",
         "record": mutated(lambda r: r.__setitem__("ai4_record", "2"))},
        {"name": "version_as_number", "expect": "UNSUPPORTED_VERSION",
         "record": mutated(lambda r: r.__setitem__("ai4_record", 1))},
        {"name": "signature_base64url", "expect": "MALFORMED",
         "record": mutated(lambda r: r.__setitem__(
             "signature_b64", r["signature_b64"].replace("+", "-").replace("/", "_").rstrip("=")))},
        {"name": "signature_hex", "expect": "MALFORMED",
         "record": mutated(lambda r: r.__setitem__(
             "signature_b64", base64.b64decode(r["signature_b64"]).hex()))},
        {"name": "signature_truncated", "expect": "MALFORMED",
         "record": mutated(lambda r: r.__setitem__(
             "signature_b64", base64.b64encode(base64.b64decode(r["signature_b64"])[:63]).decode()))},
        {"name": "signer_id_uppercase", "expect": "MALFORMED",
         "record": mutated(lambda r: r.__setitem__("signer_key_id", r["signer_key_id"].upper()))},
        {"name": "body_not_object", "expect": "MALFORMED",
         "record": mutated(lambda r: r.__setitem__("body", ["decision", "ALLOW"]))},
        {"name": "non_ascii_key_in_body", "expect": "MALFORMED",
         "record": mutated(lambda r: r["body"].__setitem__("clé", 1))},
        {"name": "integer_out_of_range", "expect": "MALFORMED",
         "record": mutated(lambda r: r["body"].__setitem__("n", 2**53))},
        {"name": "bad_type_name", "expect": "MALFORMED",
         "record": mutated(lambda r: r.__setitem__("type", "AI4.Authority"))},
    ]

    ok_text = json.dumps(base, separators=(",", ":"), sort_keys=True)
    invalid_json = [
        {"name": "duplicate_key", "expect": "MALFORMED",
         "text": ok_text[:-1] + ',"type":"ai4.authority.assessment"}'},
        {"name": "float_in_body", "expect": "MALFORMED",
         "text": ok_text.replace('"n":1', '"n":1.0')},
        {"name": "exponent_number", "expect": "MALFORMED",
         "text": ok_text.replace('"n":1', '"n":1e0')},
        {"name": "nan", "expect": "MALFORMED", "text": ok_text.replace('"n":1', '"n":NaN')},
        {"name": "not_json", "expect": "MALFORMED", "text": "{"},
    ]

    return {
        "format": "AI4 Signed Record v1 test vectors",
        "warning": "TEST-ONLY keys. Seeds are public. Never sign real records with them.",
        "domain_label": "AI4-SIGNED-RECORD-v1",
        "keys": {
            "trusted": {"public_key_hex": pub_hex(k1), "key_id": key_id(k1.public_key())},
            "untrusted": {"public_key_hex": pub_hex(k2), "key_id": key_id(k2.public_key())},
        },
        "accepted_types_for_invalid_cases": ["ai4.authority.assessment"],
        "valid": valid,
        "invalid": invalid,
        "invalid_json_text": invalid_json,
    }


def render() -> str:
    return json.dumps(build(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[1] / "vectors" / "v1.json"
    out.write_text(render(), encoding="utf-8")
    print(f"wrote {out}")
