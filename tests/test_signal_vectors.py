"""The independent verifier and the signer both accept the signal vectors.

gate_verify does not import the signer. The producer check at the bottom
re-signs the published bodies with the TEST-ONLY derivation and compares.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_verify.signal_chain import verify_decision_chain
from gate_verify.signed_record import verify_signed_record
from gate_verify.verify import canonical

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "packages" / "ai4-receipts" / "vectors" / "signal-v1.json").read_text())
REPORT = VECTORS["keys"]["report"]["public_key_hex"]
CONSENT = VECTORS["keys"]["consent"]["public_key_hex"]


def _key(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(label.encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def test_verifier_module_does_not_import_the_signer():
    source = (ROOT / "src" / "gate_verify" / "signal_chain.py").read_text(encoding="utf-8")
    imports = [line for line in source.splitlines() if line.startswith(("import ", "from "))]
    assert not any("ai4_receipts" in line or "gate_demo" in line for line in imports)


@pytest.mark.parametrize("case", VECTORS["records"], ids=lambda case: case["name"])
def test_signed_record_verifier_matches_vector_expectations(case):
    record_type = case["record"]["type"]
    key = CONSENT if record_type == "ai4.signal.authorization" else REPORT
    result = verify_signed_record(case["record"], key, record_type)
    if case["expect_signature"] == "OK":
        assert result.valid and result.body == case["record"]["body"]
        assert canonical(case["record"]["body"]).decode("utf-8") == case["canonical_body_utf8"]
    else:
        assert not result.valid and result.code == case["expect_signature"]


@pytest.mark.parametrize("case", VECTORS["chains"], ids=lambda case: case["name"])
def test_chain_verifier_matches_vector_expectations(case):
    verdict = verify_decision_chain(case["records"], REPORT, expected_tip=case["tip"])
    if case["expect"] == "ok":
        assert verdict.valid and verdict.fault is None
    else:
        assert not verdict.valid and verdict.fault == case["expect"]


def test_execution_flag_true_is_a_valid_envelope_and_a_refused_chain():
    case = next(item for item in VECTORS["records"] if item["name"] == "decision_execution_authorized")
    signed = verify_signed_record(case["record"], REPORT, case["type"])
    assert signed.valid
    verdict = verify_decision_chain([case["record"]], REPORT)
    assert verdict.fault == "malformed" and verdict.detail == "EXECUTION_AUTHORIZED"


def test_producer_resigns_the_published_bodies():
    from ai4_receipts import sign_record

    for case in VECTORS["records"]:
        if case["expect_signature"] != "OK":
            continue
        record_type = case["record"]["type"]
        which = "consent" if record_type == "ai4.signal.authorization" else "report"
        private = _key(VECTORS["keys"][which]["derivation"])
        again = sign_record(record_type, case["record"]["body"], private)
        assert again["signature_b64"] == case["record"]["signature_b64"]
        assert again["signer_key_id"] == case["record"]["signer_key_id"]
        assert again["body_sha256"] == case["record"]["body_sha256"]


def test_gate_user_hash_matches_the_published_vector():
    from gate_demo.signal_gate import hash_user_id

    salt = bytes.fromhex(VECTORS["test_salt_hex"])
    assert hash_user_id(salt, "user-7f3a") == VECTORS["user_id_hash"]
    assert "user-7f3a" not in (ROOT / "packages" / "ai4-receipts" / "vectors" / "signal-v1.json").read_text()
