"""Regression tests for independent context binding and temporal validity."""
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy
from gate_verify.context import verify_bound_assessment


class Meter:
    def submit(self, event):
        return type("Receipt", (), {"status": "RECORDED", "receipt_id": "test-receipt"})()


def assessment(tmp_path, issued):
    key = Ed25519PrivateKey.generate()
    cfg = AssessmentConfig(
        tenant="tenant-a", principal="principal-b", api_key="k" * 48,
        db_path=str(tmp_path / "assessments.sqlite"), signing_key=key,
        policy=default_policy(), meter=Meter(), now=lambda: issued,
        evaluator=lambda _: type("Report", (), {
            "outcome_kind": "constraint", "mode": "evaluate_only",
            "decision": "accept", "schema_version": "0.1.0",
            "versions": type("V", (), {
                "evaluator_id": "test-evaluator", "runtime_version": "test",
            })(),
        })(),
    )
    store = AssessmentStore(cfg)
    return store.assess("context-check-0001", "run_tests", {})["assessment"], public_hex(key.public_key())


def check(a, signer, **kwargs):
    return verify_bound_assessment(
        a, signer, expected_tenant="tenant-a",
        expected_principal="principal-b", **kwargs,
    )


def test_correct_principal_and_current_assessment(tmp_path):
    instant = datetime(2026, 10, 26, 20, 0, tzinfo=timezone.utc)
    a, signer = assessment(tmp_path, instant)
    result = check(a, signer, now=instant + timedelta(seconds=1))
    assert result.signature_valid and result.principal_bound
    assert result.assessment_current and result.usable
    assert result.execution_authorized is False


def test_shared_signer_does_not_make_foreign_principal_valid(tmp_path):
    instant = datetime(2026, 10, 26, 20, 0, tzinfo=timezone.utc)
    a, signer = assessment(tmp_path, instant)
    foreign = verify_bound_assessment(
        a, signer, expected_tenant="tenant-a",
        expected_principal="principal-a", now=instant,
    )
    assert foreign.signature_valid is True
    assert foreign.principal_bound is False
    assert foreign.usable is False
    assert verify_bound_assessment(
        a, signer, expected_tenant="tenant-z",
        expected_principal="principal-b", now=instant,
    ).usable is False


def test_expired_and_not_yet_issued_are_unusable(tmp_path):
    instant = datetime(2026, 10, 26, 20, 0, tzinfo=timezone.utc)
    a, signer = assessment(tmp_path, instant)
    for observed in [instant - timedelta(seconds=1), instant + timedelta(minutes=5)]:
        result = check(a, signer, now=observed)
        assert result.signature_valid is True
        assert result.principal_bound is True
        assert result.assessment_current is False
        assert result.usable is False


def test_modified_principal_breaks_signature(tmp_path):
    instant = datetime(2026, 10, 26, 20, 0, tzinfo=timezone.utc)
    a, signer = assessment(tmp_path, instant)
    result = check(dict(a, body=dict(a["body"], principal="principal-a")), signer, now=instant)
    assert result.signature_valid is False
    assert result.usable is False
