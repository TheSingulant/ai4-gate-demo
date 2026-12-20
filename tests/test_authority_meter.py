"""Two-key verification of the pilot assessment and its signed usage record.

The receipt fixture below is generated from the *actual specified* Proof M1
schema and independently signed in this test, without importing Proof's
private runtime. Same-run integration with the real Ledger is a separate
explicitly gated test (test_authority_real_integration.py).
"""
from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy
from gate_verify.authority_meter import verify_metered_assessment
from gate_verify.verify import canonical


def sha(data):
    return hashlib.sha256(data).hexdigest()


class MeterDouble:
    def __init__(self):
        self.event = None

    def submit(self, event):
        self.event = event
        return SimpleNamespace(status="RECORDED", receipt_id="unused-by-fixture")


def signed_pair(tmp_path):
    authorizer_key = Ed25519PrivateKey.generate()
    meter_key = Ed25519PrivateKey.generate()
    meter = MeterDouble()
    cfg = AssessmentConfig(
        tenant="pilot", principal="agent-1", api_key="X"*48,
        db_path=str(tmp_path/"decisions.sqlite"), signing_key=authorizer_key,
        policy=default_policy(), meter=meter, evaluator=lambda _: SimpleNamespace(
            outcome_kind="constraint", mode="evaluate_only", decision="accept",
            schema_version="0.1.0", versions=SimpleNamespace(
                evaluator_id="tested-engine", runtime_version="test",
            ),
        ),
    )
    response = AssessmentStore(cfg).assess("verified-meter-0001", "run_tests", {})
    assessment = response["assessment"]
    assert meter.event is not None
    issued = datetime.now(timezone.utc).replace(microsecond=0)
    record = {
        **meter.event,
        "issued_at": issued.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (issued + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    raw_pub = bytes.fromhex(public_hex(meter_key.public_key()))
    receipt = {
        "record": record,
        "record_sha256": sha(canonical(record)),
        "submitted_sha256": sha(canonical(meter.event)),
        "signature_b64": base64.b64encode(meter_key.sign(canonical(record))).decode("ascii"),
        "signer_fingerprint": sha(raw_pub),
    }
    receipt["receipt_id"] = sha(canonical(receipt))
    return assessment, receipt, public_hex(authorizer_key.public_key()), public_hex(meter_key.public_key())


def inspect(a, m, signer, meter_key, receipt_id=None):
    return verify_metered_assessment(
        a, m, trusted_assessment_key_hex=signer,
        trusted_meter_key_hex=meter_key,
        expected_meter_receipt_id=receipt_id or m["receipt_id"],
    )


def test_exact_pair_verifies_with_two_distinct_pinned_signers(tmp_path):
    a, m, signer, meter_key = signed_pair(tmp_path)
    result = inspect(a, m, signer, meter_key)
    assert result.valid is True
    assert result.execution_authorized is False
    assert result.reason == "ASSESSMENT_AND_METER_SIGNATURES_VERIFIED"


def test_wrong_key_or_missing_key_fails(tmp_path):
    a, m, signer, meter_key = signed_pair(tmp_path)
    other = public_hex(Ed25519PrivateKey.generate().public_key())
    assert not inspect(a, m, signer, other).valid
    assert not inspect(a, m, other, meter_key).valid
    assert not inspect(a, m, signer, "not a key").valid


@pytest.mark.parametrize("field,replacement", [
    ("receipt_id", "0"*64),
    ("record_sha256", "f"*64),
    ("submitted_sha256", "f"*64),
    ("signer_fingerprint", "0"*64),
    ("signature_b64", "not base64"),
])
def test_tamper_proof_wrapper_fails(tmp_path, field, replacement):
    a, m, signer, meter_key = signed_pair(tmp_path)
    m[field] = replacement
    assert not inspect(a, m, signer, meter_key).valid


@pytest.mark.parametrize("field,replacement", [
    ("subject", "other"),
    ("amount", "999"),
    ("event_id", "f"*64),
    ("issued_at", "2040-01-01T00:00:00Z"),
    ("expires_at", "2001-01-01T00:00:00Z"),
])
def test_signed_meter_record_mutation_fails(tmp_path, field, replacement):
    a, m, signer, meter_key = signed_pair(tmp_path)
    m["record"][field] = replacement
    assert not inspect(a, m, signer, meter_key).valid


@pytest.mark.parametrize("field,replacement", [
    ("assessment_sha256", "0"*64),
    ("action_sha256", "0"*64),
    ("tenant", "someone-else"),
    ("decision", "DENY"),
])
def test_meter_details_cannot_be_rebound(tmp_path, field, replacement):
    a, m, signer, meter_key = signed_pair(tmp_path)
    m["record"]["details"][field] = replacement
    assert not inspect(a, m, signer, meter_key).valid


@pytest.mark.parametrize("field,replacement", [
    ("principal", "another-agent"),
    ("tenant", "other-org"),
    ("request_id", "another-request-123"),
    ("action_hash", "0"*64),
    ("decision", "DENY"),
    ("execution_authorized", True),
])
def test_signed_assessment_tamper_fails(tmp_path, field, replacement):
    a, m, signer, meter_key = signed_pair(tmp_path)
    a[field] = replacement
    assert not inspect(a, m, signer, meter_key).valid


def test_swapped_but_individually_valid_meter_receipt_fails(tmp_path):
    a1, m1, signer1, key1 = signed_pair(tmp_path/"a")
    a2, m2, signer2, key2 = signed_pair(tmp_path/"b")
    assert inspect(a1, m1, signer1, key1).valid
    # Distinct metering keys, so the swap is rejected even before digest check.
    assert not inspect(a1, m2, signer1, key1).valid


def test_receipt_id_is_pinned_separately_from_verifier_input(tmp_path):
    a, m, signer, meter_key = signed_pair(tmp_path)
    assert not inspect(a, m, signer, meter_key, receipt_id="0"*64).valid


def test_extra_fields_cannot_smuggle_authority(tmp_path):
    a, m, signer, meter_key = signed_pair(tmp_path)
    m["execution_authorized"] = True
    assert not inspect(a, m, signer, meter_key).valid


def test_meter_receipt_is_not_execution_proof(tmp_path):
    a, m, signer, meter_key = signed_pair(tmp_path)
    assert inspect(a, m, signer, meter_key).valid
    assert a["body"]["execution_authorized"] is False
