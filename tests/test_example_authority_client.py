"""examples/authority_pilot_client.py works on real v1 store output and verifies first."""
from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "authority_pilot_client.py"


def _load():
    spec = importlib.util.spec_from_file_location("authority_pilot_client_example", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Meter:
    def submit(self, record):
        return SimpleNamespace(status="RECORDED", receipt_id="receipt-" + record["event_id"])


@pytest.fixture
def store_result(tmp_path):
    key = Ed25519PrivateKey.generate()
    cfg = AssessmentConfig(
        tenant="pilot", principal="agent-1", api_key="E" * 48,
        db_path=str(tmp_path / "checks.sqlite"), signing_key=key, policy=default_policy(), meter=Meter(),
        evaluator=lambda _t: SimpleNamespace(
            mode="evaluate_only", outcome_kind="constraint", decision="accept", schema_version="0.1.0",
            versions=SimpleNamespace(evaluator_id="test-engine", runtime_version="t")),
    )
    result = AssessmentStore(cfg).assess("example-request-0001", "run_tests", {})
    return result, public_hex(key.public_key())


def test_example_reads_fields_from_the_verified_body(store_result):
    example = _load()
    result, signer = store_result
    summary = example.verified_summary(result, trusted_signer_hex=signer,
                                       expected_tenant="pilot", expected_principal="agent-1")
    body = result["assessment"]["body"]
    assert summary["decision"] == body["decision"] == "ALLOW"
    assert summary["action_hash"] == body["action_hash"]
    assert summary["assessment_id"] == body["assessment_id"]
    assert summary["execution_authorized"] is False


@pytest.mark.parametrize("label", ["tampered_body", "wrong_signer", "wrong_tenant", "legacy_top_level", "bare_body"])
def test_example_refuses_unverified_records(store_result, label):
    example = _load()
    result, signer = store_result
    bad = copy.deepcopy(result)
    tenant = "pilot"
    if label == "tampered_body":
        bad["assessment"]["body"]["decision"] = "DENY"
    elif label == "wrong_signer":
        signer = public_hex(Ed25519PrivateKey.generate().public_key())
    elif label == "wrong_tenant":
        tenant = "other"
    elif label == "legacy_top_level":
        bad["assessment"] = dict(result["assessment"]["body"], signature="AAAA", signer_key_id="0" * 64)
    elif label == "bare_body":
        bad["assessment"] = result["assessment"]["body"]
    with pytest.raises(example.UnverifiedAssessment):
        example.verified_summary(bad, trusted_signer_hex=signer,
                                 expected_tenant=tenant, expected_principal="agent-1")


class _ExplodingBody(dict):
    def __getitem__(self, key):
        raise AssertionError("body read before verification: " + str(key))

    def get(self, key, default=None):
        raise AssertionError("body read before verification: " + str(key))


def test_example_verifies_before_any_body_access(store_result, monkeypatch):
    example = _load()
    result, signer = store_result
    calls = []

    def refusing(assessment, *args, **kwargs):
        calls.append(assessment)
        return SimpleNamespace(usable=False)

    monkeypatch.setattr(example, "verify_bound_assessment", refusing)
    bad = dict(result, assessment=dict(result["assessment"], body=_ExplodingBody(result["assessment"]["body"])))
    with pytest.raises(example.UnverifiedAssessment):
        example.verified_summary(bad, trusted_signer_hex=signer,
                                 expected_tenant="pilot", expected_principal="agent-1")
    assert len(calls) == 1  # verifier ran; the body was never indexed


def test_example_main_pins_tenant_and_principal(store_result, monkeypatch, capsys):
    example = _load()
    result, signer = store_result
    seen = {}

    class FakeClient:
        def __init__(self, **kwargs):
            seen.update(kwargs)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def evaluate(self, **kwargs):
            return result

    monkeypatch.setattr(example, "AuthorityClient", FakeClient)
    monkeypatch.setenv("AI4_AUTHORITY_API_KEY", "K" * 48)
    monkeypatch.setenv("AI4_AUTHORITY_TRUSTED_SIGNER_HEX", signer)
    monkeypatch.setenv("AI4_AUTHORITY_EXPECTED_TENANT", "pilot")
    monkeypatch.setenv("AI4_AUTHORITY_EXPECTED_PRINCIPAL", "agent-1")
    example.main()
    assert seen["expected_tenant"] == "pilot" and seen["expected_principal"] == "agent-1"
    out = capsys.readouterr().out
    assert "pilot decision: ALLOW" in out and result["assessment"]["body"]["assessment_id"] in out
    assert "tool executed? NO" in out
