"""Opt-in same-run test against REAL private sibling packages (no mocks).

Run locally with reviewed, pinned ai4-constrain and singulant-proof installed:
AI4_AUTHORITY_REAL_INTEGRATION=1 python -m pytest -q tests/test_authority_real_integration.py

The default CI intentionally skips this until private checkout permission
and a verified dependency pin exist. It must never silently use fixtures when
the environment flag requests the real test.
"""
from __future__ import annotations

import os
import json

import httpx
from datetime import timedelta
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore, real_constrain
from gate_demo.policy import default_policy
from gate_verify.authority import verify_assessment
from gate_verify.context import verify_bound_assessment
from gate_demo.authority_client import AuthorityClient, AuthorityClientError
from gate_demo.keys import public_hex
from gate_demo.authority_server import create_authority_app
from gate_verify.authority_meter import verify_metered_assessment

pytestmark = pytest.mark.skipif(
    os.getenv("AI4_AUTHORITY_REAL_INTEGRATION") != "1",
    reason="requires reviewed private Constrain + metering source (opt-in only)",
)


def test_real_constrain_and_real_signed_meter_work_together(tmp_path):
    # Deliberately import inside the flagged test: missing dependencies are
    # a hard error when real integration is requested, not a silent fallback.
    from ai4.constrain import evaluate as evaluate_real
    from singulant_proof.metering.ledger import Ledger

    assessment_key = Ed25519PrivateKey.generate()
    meter_key = Ed25519PrivateKey.generate()
    ledger = Ledger(tmp_path/"meter", meter_key, timedelta(days=7),
                    acknowledge=lambda _bytes: None)
    cfg = AssessmentConfig(
        "real-test", "real-test-agent", "R"*48,
        str(tmp_path/"checks.sqlite"), assessment_key, default_policy(),
        ledger, evaluator=real_constrain,
    )
    store = AssessmentStore(cfg)
    output = store.assess("real-mcp-pilot-0001", "run_tests", {})
    evidence = output["assessment"]
    signed_body = evidence["body"]
    assert signed_body["decision"] in ("ALLOW", "DENY", "REVISE")
    assert signed_body["constrain_decision"] in ("accept", "revise", "refuse")
    assert signed_body["constrain_schema"] == "0.1.0"
    assert signed_body["evaluator_id"]
    assert signed_body["execution_authorized"] is False
    assert verify_assessment(evidence, public_hex(assessment_key.public_key())).valid
    assert verify_bound_assessment(
        evidence, public_hex(assessment_key.public_key()),
        expected_tenant="real-test", expected_principal="real-test-agent",
    ).usable
    assert not verify_bound_assessment(
        evidence, public_hex(assessment_key.public_key()),
        expected_tenant="real-test", expected_principal="wrong-agent",
    ).usable
    assert output["metering_receipt_id"]
    assert len(ledger.entries()) == 1
    # Genuine Proof M1 receipt, independently checked by the Gate verifier,
    # using separately trusted signer keys and the full signed assessment.
    event_id = ledger.entries()[0].event_id
    raw_meter_receipt = ledger.receipt_bytes(event_id)
    assert raw_meter_receipt is not None
    signed_meter_receipt = json.loads(raw_meter_receipt)
    cross = verify_metered_assessment(
        evidence, signed_meter_receipt,
        trusted_assessment_key_hex=public_hex(assessment_key.public_key()),
        trusted_meter_key_hex=public_hex(meter_key.public_key()),
        expected_meter_receipt_id=output["metering_receipt_id"],
    )
    assert cross.valid, cross.reason
    # Verify the *real* signed receipt fails independently on changed record
    # content or a second, untrusted meter signing key.
    altered_receipt = json.loads(raw_meter_receipt)
    altered_receipt["record"]["details"]["decision"] = "DENY"
    assert not verify_metered_assessment(
        evidence, altered_receipt,
        trusted_assessment_key_hex=public_hex(assessment_key.public_key()),
        trusted_meter_key_hex=public_hex(meter_key.public_key()),
        expected_meter_receipt_id=output["metering_receipt_id"],
    ).valid
    assert not verify_metered_assessment(
        evidence, signed_meter_receipt,
        trusted_assessment_key_hex=public_hex(assessment_key.public_key()),
        trusted_meter_key_hex=public_hex(Ed25519PrivateKey.generate().public_key()),
        expected_meter_receipt_id=output["metering_receipt_id"],
    ).valid
    # Read-only HTTP proof endpoint returns only the scoped authenticated
    # record, which the independent two-key verifier then checks.
    service = TestClient(create_authority_app(cfg))
    scoped = service.get(
        "/v1/decisions/real-mcp-pilot-0001/metering",
        headers={"Authorization": "Bearer " + "R"*48},
    )
    assert scoped.status_code == 200, scoped.text
    assert scoped.json()["metering_receipt"] == signed_meter_receipt
    assert scoped.json()["execution_authorized"] is False
    assert service.get("/v1/decisions/real-mcp-pilot-0001/metering").status_code == 401

    # Exercise real Proof through the context-bound SDK and two-signer check,
    # not merely the lower-level ledger or separate signed test doubles.
    def respond(request):
        output_http = service.get(request.url.path, headers=dict(request.headers))
        return httpx.Response(output_http.status_code, json=output_http.json())

    transport = httpx.MockTransport(respond)
    with AuthorityClient(
        api_key="R" * 48,
        trusted_signer_hex=public_hex(assessment_key.public_key()),
        expected_tenant="real-test", expected_principal="real-test-agent",
        transport=transport,
    ) as client:
        combined = client.get_verified_meter_evidence(
            request_id="real-mcp-pilot-0001",
            trusted_meter_signer_hex=public_hex(meter_key.public_key()),
        )
        assert combined["signatures_verified"] is True
        assert combined["metering_receipt"] == signed_meter_receipt
        assert combined["execution_authorized"] is False
    with AuthorityClient(
        api_key="R" * 48,
        trusted_signer_hex=public_hex(assessment_key.public_key()),
        expected_tenant="real-test", expected_principal="wrong-agent",
        transport=transport,
    ) as wrong_client:
        with pytest.raises(AuthorityClientError):
            wrong_client.get_verified_meter_evidence(
                request_id="real-mcp-pilot-0001",
                trusted_meter_signer_hex=public_hex(meter_key.public_key()),
            )

    assert cross.execution_authorized is False
    assert store.assess("real-mcp-pilot-0001", "run_tests", {}) == output
    assert len(ledger.entries()) == 1

    # Integrity and crash recovery use the real ledger, not the test stub.
    reopened = Ledger(tmp_path/"meter", meter_key, timedelta(days=7),
                      acknowledge=lambda _bytes: None)
    assert len(reopened.entries()) == 1
    assert AssessmentStore(cfg).get("real-mcp-pilot-0001") == output

@pytest.mark.parametrize(
    ("checkpoint", "committed_before_restart"),
    [
        ("C1_before_write", False),
        ("C2_mid_write", False),
        ("C3_after_write_before_ack", True),
        ("C4_after_ack_before_persist", True),
        ("C5_after_persist", True),
    ],
)
def test_real_proof_crash_checkpoints_recover_exactly_once(
    tmp_path, checkpoint, committed_before_restart,
):
    """Same-run REAL Constrain + REAL Proof recovery at all five crash edges.

    Hook exceptions simulate a process dying at the precise Proof ledger
    checkpoint. A fresh Ledger object recovers on-disk state; a fresh
    AssessmentStore replays the *identical pending signed assessment*.
    This test has NO mocks for Constrain or the Proof metering implementation.
    """
    from singulant_proof.metering.ledger import Ledger

    authority_key = Ed25519PrivateKey.generate()
    meter_key = Ed25519PrivateKey.generate()
    acked = []

    def interrupt():
        raise RuntimeError("simulated crash at " + checkpoint)

    meter_dir = tmp_path / "meter"
    initial_meter = Ledger(
        meter_dir, meter_key, timedelta(days=7),
        acknowledge=acked.append, hooks={checkpoint: interrupt},
    )
    config = AssessmentConfig(
        "recovery-test", "recovery-agent", "S" * 48,
        str(tmp_path / "assessments.sqlite"), authority_key,
        default_policy(), initial_meter, evaluator=real_constrain,
    )
    original_store = AssessmentStore(config)
    rid = "real-crash-recovery-0001"
    # A meter failure prevents an assessment from being returned as recorded.
    from gate_demo.authority_pilot import MeteringUnavailable
    with pytest.raises(MeteringUnavailable):
        original_store.assess(rid, "run_tests", {})
    assert original_store.get(rid) is None
    pending_row = original_store.db.execute(
        "SELECT response_json, metering_receipt_id FROM assessments "
        "WHERE tenant=? AND principal=? AND request_id=?",
        (config.tenant, config.principal, rid),
    ).fetchone()
    assert pending_row is not None and pending_row[1] is None
    originally_signed = json.loads(pending_row[0])
    assert verify_assessment(
        originally_signed, public_hex(authority_key.public_key())
    ).valid
    assert originally_signed["body"]["execution_authorized"] is False

    # A NEW real Proof Ledger replays the fsynced event or discards only a
    # torn tail; no fixture, test stub or synthetic metering receipt is used.
    resumed_meter = Ledger(
        meter_dir, meter_key, timedelta(days=7), acknowledge=acked.append,
    )
    assert len(resumed_meter.entries()) == int(committed_before_restart)
    resumed_config = replace(config, meter=resumed_meter)
    resumed_store = AssessmentStore(resumed_config)
    result = resumed_store.assess(rid, "run_tests", {})
    assert result["assessment"] == originally_signed
    assert result["metering_status"] == "recorded"
    assert result["execution_authorized"] is False
    assert len(resumed_meter.entries()) == 1
    event_id = resumed_meter.entries()[0].event_id
    raw_receipt = resumed_meter.receipt_bytes(event_id)
    assert raw_receipt is not None
    receipt = json.loads(raw_receipt)
    assert receipt["receipt_id"] == result["metering_receipt_id"]
    check = verify_metered_assessment(
        result["assessment"], receipt,
        trusted_assessment_key_hex=public_hex(authority_key.public_key()),
        trusted_meter_key_hex=public_hex(meter_key.public_key()),
        expected_meter_receipt_id=result["metering_receipt_id"],
    )
    assert check.valid, check.reason
    assert check.execution_authorized is False
    assert resumed_store.assess(rid, "run_tests", {}) == result
    assert len(resumed_meter.entries()) == 1

    # At C3 the event was fsynced but acknowledge() never ran; recovery must
    # NOT call it retrospectively. At C4/C5 acknowledge already ran once.
    # An uncommitted event (C1/C2) is submitted once after recovery.
    expected_acks = 0 if checkpoint == "C3_after_write_before_ack" else 1
    assert len(acked) == expected_acks

    verified_app = TestClient(create_authority_app(resumed_config))
    proof = verified_app.get(
        "/v1/decisions/" + rid + "/metering",
        headers={"Authorization": "Bearer " + "S" * 48},
    )
    assert proof.status_code == 200, proof.text
    assert proof.json()["metering_receipt"] == receipt
    assert proof.json()["execution_authorized"] is False
