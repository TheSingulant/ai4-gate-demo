"""Characterization: the two independent v1 verifiers on inputs with TWO faults.

gate_verify.signed_record (the Gate's independent verifier) and ai4_receipts
(the signing package's own verifier) share no code. On every input both must
refuse. When an input has two faults at once, they may name different ones,
because they check in a different order:

- ai4_receipts.verify_record_json applies the whole canonical profile (safe
  integers, ASCII keys, depth, valid Unicode) at parse time, so any such body
  fault is reported as MALFORMED before the envelope is looked at.
- gate_verify.verify_signed_record_json parses strictly (duplicate keys and
  floats refused) and applies the rest of the profile when it canonicalizes the
  body, after the version and type checks. It can therefore report
  UNSUPPORTED_VERSION or TYPE_MISMATCH first.

That is acceptable: the codes are diagnostics, the accept/refuse result is
identical, the published vectors (one fault each) match exactly, and aligning
the order would mean changing verification code in one of two deliberately
independent implementations. This file records the difference so any change in
it is noticed. See docs/signed-record-error-precedence.md.
"""
from __future__ import annotations

import base64
import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import ai4_receipts
from gate_verify.signed_record import verify_signed_record_json

CASES = json.loads((Path(__file__).resolve().parent / "vectors" / "dual-fault-json-cases.json").read_text())
# The only code pairs (ai4_receipts, gate_verify) allowed to differ.
KNOWN_PAIRS = {("MALFORMED", "UNSUPPORTED_VERSION"), ("MALFORMED", "TYPE_MISMATCH")}
TYPE = "ai4.authority.assessment"
KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"ai4-gate-demo TEST-ONLY dual-fault matrix key").digest())
KEY_HEX = KEY.public_key().public_bytes_raw().hex()


def _codes(text, key_hex, expected_type):
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex))
    try:
        ai4_receipts.verify_record_json(text, trusted_keys=pub, expected_type=expected_type)
        a = "OK"
    except ai4_receipts.RecordError as exc:
        a = exc.code
    g = verify_signed_record_json(text, key_hex, expected_type)
    return a, (g.code if not g.valid else "OK")


GOOD = ai4_receipts.sign_record(TYPE, {"decision": "DENY", "n": 1}, KEY)
ENVELOPE_FAULTS = {
    "none": {},
    "version_2": {"ai4_record": "2"},
    "version_int": {"ai4_record": 1},
    "version_true": {"ai4_record": True},
    "type_other": {"type": "ai4.meter.usage"},
    "type_invalid": {"type": "AI4.Bad"},
    "missing_field": {"body_sha256": None},
    "extra_field": {"extra": 1},
    "digest_wrong": {"body_sha256": "0" * 64},
    "signer_upper": {"signer_key_id": GOOD["signer_key_id"].upper()},
    "signature_short": {"signature_b64": base64.b64encode(b"\0" * 63).decode()},
}
BODY_FAULTS = {
    "none": '{"decision":"DENY","n":1}',
    "float": '{"decision":"DENY","n":1.5}',
    "exponent": '{"decision":"DENY","n":1e3}',
    "nan": '{"decision":"DENY","n":NaN}',
    "int_2_53": '{"decision":"DENY","n":9007199254740992}',
    "int_neg_2_53": '{"decision":"DENY","n":-9007199254740992}',
    "non_ascii_key": '{"decision":"DENY","n":1,"cl\\u00e9":1}',
    "duplicate_key": '{"decision":"DENY","n":1,"n":2}',
    "lone_surrogate": '{"decision":"DENY","n":"\\ud800"}',
    "depth_65": '{"decision":"DENY","n":' + '{"d":' * 65 + "1" + "}" * 65 + "}",
    "body_array": '["decision","DENY"]',
}


def _text(envelope_fault, body_fault):
    record = dict(GOOD)
    for k, v in ENVELOPE_FAULTS[envelope_fault].items():
        if v is None:
            record.pop(k)
        else:
            record[k] = v
    record["body"] = "@@BODY@@"
    return json.dumps(record, separators=(",", ":")).replace('"@@BODY@@"', BODY_FAULTS[body_fault])


MATRIX = [(e, b) for e in ENVELOPE_FAULTS for b in BODY_FAULTS if (e, b) != ("none", "none")]


def test_the_matrix_control_record_verifies_in_both():
    assert _codes(_text("none", "none"), KEY_HEX, TYPE) == ("OK", "OK")


@pytest.mark.parametrize("fault", [(e, "none") for e in ENVELOPE_FAULTS if e != "none"]
                         + [("none", b) for b in BODY_FAULTS if b != "none"], ids=lambda f: f"{f[0]}+{f[1]}")
def test_single_faults_get_the_same_code_from_both(fault):
    a, g = _codes(_text(*fault), KEY_HEX, TYPE)
    assert a != "OK" and a == g


def test_dual_fault_matrix_is_rejected_by_both_and_differs_only_in_known_pairs():
    pairs = Counter()
    for e, b in MATRIX:
        a, g = _codes(_text(e, b), KEY_HEX, TYPE)
        assert a != "OK" and g != "OK", (e, b, a, g)
        if a != g:
            pairs[(a, g)] += 1
            assert (a, g) in KNOWN_PAIRS, (e, b, a, g)
    assert set(pairs) == KNOWN_PAIRS


def test_recorded_fuzz_dual_faults_are_rejected_by_both():
    assert len(CASES["cases"]) >= 200
    pairs = Counter()
    for case in CASES["cases"]:
        a, g = _codes(case["text"], CASES["public_key_hex"], case["expected_type"])
        assert a != "OK" and g != "OK", case["text"][:120]
        assert (a, g) == (case["ai4_receipts"], case["gate_verify"]), case["text"][:120]
        pairs[(a, g)] += 1
    assert set(pairs) <= KNOWN_PAIRS
