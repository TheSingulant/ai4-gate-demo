"""Shared signal-gate vectors for the signer and the independent verifier.

simulated beacon, demonstration only. The keys in the vector file are
TEST-ONLY and protect nothing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ai4_receipts import RecordError, canonical_bytes, key_id, verify_record

VECTORS = json.loads((Path(__file__).resolve().parents[1] / "vectors" / "signal-v1.json").read_text())
CONSENT = Ed25519PublicKey.from_public_bytes(bytes.fromhex(VECTORS["keys"]["consent"]["public_key_hex"]))
REPORT = Ed25519PublicKey.from_public_bytes(bytes.fromhex(VECTORS["keys"]["report"]["public_key_hex"]))


def test_signal_vector_file_is_reproducible():
    import make_signal_vectors

    on_disk = (Path(__file__).resolve().parents[1] / "vectors" / "signal-v1.json").read_text()
    assert make_signal_vectors.render() == on_disk
    assert make_signal_vectors.TEST_USER_ID not in on_disk


def test_published_signal_key_ids_match():
    for name, key in (("consent", CONSENT), ("report", REPORT)):
        assert key_id(key) == VECTORS["keys"][name]["key_id"]


@pytest.mark.parametrize("case", VECTORS["records"], ids=lambda case: case["name"])
def test_signal_record_signatures(case):
    record_type = case["record"]["type"]
    trusted = CONSENT if record_type == "ai4.signal.authorization" else REPORT
    if case["expect_signature"] == "OK":
        body = verify_record(case["record"], trusted_keys=trusted, expected_type=record_type)
        assert body == case["record"]["body"]
        assert canonical_bytes(body).decode("utf-8") == case["canonical_body_utf8"]
    else:
        with pytest.raises(RecordError) as exc:
            verify_record(case["record"], trusted_keys=trusted, expected_type=record_type)
        assert exc.value.code == case["expect_signature"]


@pytest.mark.parametrize("case", VECTORS["chains"], ids=lambda case: case["name"])
def test_chain_records_have_the_stated_signatures(case):
    for index, record in enumerate(case["records"]):
        if case["expect"] == "edit" and index == case["fault_index"]:
            with pytest.raises(RecordError) as exc:
                verify_record(record, trusted_keys=REPORT, expected_type="ai4.signal.decision")
            assert exc.value.code == "BODY_DIGEST_MISMATCH"
        else:
            assert verify_record(record, trusted_keys=REPORT, expected_type="ai4.signal.decision") == record["body"]


def test_gate_verify_agrees_on_signal_chains():
    from conftest import require_for_crosscheck

    chain = require_for_crosscheck("gate_verify.signal_chain")
    key = VECTORS["keys"]["report"]["public_key_hex"]
    for case in VECTORS["chains"]:
        verdict = chain.verify_decision_chain(case["records"], key, expected_tip=case["tip"])
        if case["expect"] == "ok":
            assert verdict.valid and verdict.fault is None
        else:
            assert not verdict.valid and verdict.fault == case["expect"]
    executing = next(item for item in VECTORS["records"] if item["name"] == "decision_execution_authorized")
    verdict = chain.verify_decision_chain([executing["record"]], key)
    assert verdict.fault == executing["expect_chain"]
