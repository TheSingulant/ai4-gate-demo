"""Authority API v0.1: offline contract tests (mock evaluator/meter explicitly).

These tests do not substitute for a same-run REAL Constrain and Singulant
Proof integration test. The production factory *requires* those packages.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore, MeteringUnavailable
from gate_demo.authority_server import create_authority_app
from gate_demo.policy import default_policy
from gate_verify.authority import verify_assessment

KEY = "test-pilot-api-key-" + "X" * 40
HEADERS = {"Authorization": "Bearer " + KEY, "Idempotency-Key": "req-demo-0001"}


def report(outcome: str = "accept"):
    return SimpleNamespace(
        mode="evaluate_only", outcome_kind="constraint", decision=outcome,
        schema_version="0.1.0",
        versions=SimpleNamespace(evaluator_id="v0.1-regex", runtime_version="0.7.0"),
    )


@dataclass
class MeterResult:
    status: str
    receipt_id: str


class FakeMeter:
    def __init__(self):
        self.events = {}
        self.calls = 0
        self.fail = False

    def submit(self, record):
        self.calls += 1
        if self.fail:
            raise OSError("simulated storage failure")
        event_id = record["event_id"]
        if event_id in self.events:
            if self.events[event_id] != record:
                return MeterResult("REFUSED", "")
            return MeterResult("DUPLICATE", "receipt-" + event_id)
        self.events[event_id] = record
        return MeterResult("RECORDED", "receipt-" + event_id)


@pytest.fixture
def setup(tmp_path):
    meter = FakeMeter()
    signing = Ed25519PrivateKey.generate()
    cfg = AssessmentConfig(
        tenant="one", principal="one-agent", api_key=KEY,
        db_path=str(tmp_path / "checks.sqlite"), signing_key=signing,
        policy=default_policy(), meter=meter, evaluator=lambda text: report(),
    )
    return cfg, meter


@pytest.fixture
def client(setup):
    cfg, _ = setup
    return TestClient(create_authority_app(cfg))


def test_requires_auth_for_all_sensitive_endpoints(client):
    cases = [
        client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}},
                    headers={"Idempotency-Key": "req-demo-0001"}),
        client.get("/v1/decisions/req-demo-0001"),
        client.get("/v1/usage"),
        client.get("/v1/keys"),
        client.post("/v1/verify", json={"assessment": {}}),
    ]
    assert all(r.status_code == 401 for r in cases)
    assert client.get("/v1/health").json()["execution_enabled"] is False
    assert client.post("/execute", json={}).status_code == 404
    assert client.post("/approve", json={}).status_code == 404
    assert client.post("/v1/authorize", json={}).status_code == 404


def test_allow_is_signed_and_explicitly_not_executable(client, setup):
    cfg, meter = setup
    result = client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}}, headers=HEADERS)
    assert result.status_code == 200, result.text
    response = result.json()
    record = response["assessment"]
    assert record["ai4_record"] == "1" and record["type"] == "ai4.authority.assessment"
    a = record["body"]
    assert a["decision"] == "ALLOW"
    assert a["constrain_decision"] == "accept"
    assert a["reason_code"] == "POLICY_AND_CONSTRAIN_ACCEPT"
    assert a["policy_sha256"]
    assert a["environment"] == "pilot"
    assert a["execution_authorized"] is False
    assert response["execution_authorized"] is False
    assert verify_assessment(record, cfg.signing_key.public_key().public_bytes_raw().hex()).valid
    # The bare body, without its envelope, is not a verifiable assessment.
    assert not verify_assessment(a, cfg.signing_key.public_key().public_bytes_raw().hex()).valid
    assert client.post("/v1/verify", json={"assessment": record}, headers=HEADERS).json()["valid"] is True
    assert len(meter.events) == 1
    record = next(iter(meter.events.values()))
    assert record["amount"] == "0" and record["subject"] == "authority.check.pilot"
    assert "args" not in record and "action" not in record["details"]
    assert client.get("/v1/decisions/req-demo-0001", headers=HEADERS).json() == response


def test_idempotent_retry_and_persistence_across_process_restart(setup):
    cfg, meter = setup
    s1 = AssessmentStore(cfg)
    r1 = s1.assess("req-demo-0001", "run_tests", {})
    r2 = s1.assess("req-demo-0001", "run_tests", {})
    assert r1 == r2 and meter.calls == 1
    # Reopen same stores/key; no re-evaluation and no extra meter record.
    s2 = AssessmentStore(cfg)
    assert s2.assess("req-demo-0001", "run_tests", {}) == r1
    assert meter.calls == 1


def test_conflicting_reuse_returns_409(client):
    assert client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}}, headers=HEADERS).status_code == 200
    r = client.post("/v1/evaluate", json={"tool": "read_file", "args": {"path": "README.md"}}, headers=HEADERS)
    assert r.status_code == 409


def test_policy_denial_skips_engine_and_is_signed(tmp_path):
    calls = []
    meter = FakeMeter()
    cfg = AssessmentConfig(tenant="pilot", principal="pilot", api_key=KEY, db_path=str(tmp_path/"deny.sqlite"),
                           signing_key=Ed25519PrivateKey.generate(), policy=default_policy(), meter=meter,
                           evaluator=lambda x: calls.append(x) or report())
    s = AssessmentStore(cfg)
    a = s.assess("req-demo-denied", "send_message", {"to": "outside@example.org", "body": "x"})["assessment"]["body"]
    assert a["decision"] == "DENY" and a["constrain_decision"] == "not_run_policy_denied"
    assert calls == []


def test_human_approval_never_upgraded_by_constrain_accept(client):
    response = client.post("/v1/evaluate",
        json={"tool": "git_push", "args": {"remote": "origin", "branch": "main", "commit": "a"*40}},
        headers=HEADERS).json()
    assert response["assessment"]["body"]["decision"] == "REQUIRE_APPROVAL"
    assert response["assessment"]["body"]["execution_authorized"] is False


@pytest.mark.parametrize("verdict,expected", [
    ("refuse", "DENY"), ("revise", "REVISE"), ("accept", "ALLOW"),
])
def test_actual_outcome_mapping(tmp_path, verdict, expected):
    meter = FakeMeter()
    cfg = AssessmentConfig("one", "two", KEY, str(tmp_path/"v.sqlite"),
                           Ed25519PrivateKey.generate(), default_policy(), meter,
                           evaluator=lambda text: report(verdict))
    result = AssessmentStore(cfg).assess("req-demo-test", "run_tests", {})["assessment"]["body"]
    assert result["decision"] == expected


def test_engine_failure_fails_closed_but_is_metered(tmp_path):
    meter = FakeMeter()
    def crash(_):
        raise OSError("private failure details")
    cfg = AssessmentConfig("one", "two", KEY, str(tmp_path/"v.sqlite"),
                           Ed25519PrivateKey.generate(), default_policy(), meter, evaluator=crash)
    a = AssessmentStore(cfg).assess("req-demo-test", "run_tests", {})["assessment"]["body"]
    assert a["decision"] == "DENY" and a["reason_code"] == "CONSTRAIN_UNAVAILABLE"
    assert "private failure" not in str(a)
    assert len(meter.events) == 1


def test_meter_failure_preserves_pending_assessment_and_recovers(tmp_path):
    cfg = AssessmentConfig("one", "two", KEY, str(tmp_path/"v.sqlite"),
                           Ed25519PrivateKey.generate(), default_policy(), FakeMeter(),
                           evaluator=lambda text: report())
    cfg.meter.fail = True
    s = AssessmentStore(cfg)
    with pytest.raises(MeteringUnavailable):
        s.assess("req-demo-test", "run_tests", {})
    assert s.get("req-demo-test") is None
    row = s.db.execute("SELECT response_json FROM assessments").fetchone()[0]
    cfg.meter.fail = False
    final = AssessmentStore(cfg).assess("req-demo-test", "run_tests", {})
    assert final["metering_receipt_id"]
    assert row == s.db.execute("SELECT response_json FROM assessments").fetchone()[0]
    assert len(cfg.meter.events) == 1


def test_tampering_breaks_independent_verifier(client, setup):
    cfg, _ = setup
    a = client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}}, headers=HEADERS).json()["assessment"]
    from gate_demo.keys import public_hex
    trusted = public_hex(cfg.signing_key.public_key())
    assert verify_assessment(a, trusted).valid
    for field, replacement in [
        ("decision", "DENY"), ("policy_sha256", "0"*64),
        ("principal", "impersonated"), ("execution_authorized", True),
    ]:
        # Tamper with the signed body, leaving the envelope as issued.
        altered = dict(a, body=dict(a["body"], **{field: replacement}))
        assert not verify_assessment(altered, trusted).valid, field
        # Also recompute the body digest, so only the signature can refuse it.
        from ai4_receipts import canonical_bytes, sha256_hex
        redigested = dict(altered, body_sha256=sha256_hex(canonical_bytes(altered["body"])))
        refused = verify_assessment(redigested, trusted)
        assert not refused.valid and "SIGNATURE_INVALID" in refused.errors[0], field
        # A field smuggled in beside the body is refused as well.
        assert not verify_assessment(dict(a, **{field: replacement}), trusted).valid, field
    assert not verify_assessment(a, public_hex(Ed25519PrivateKey.generate().public_key())).valid


def test_usage_is_pilot_only_not_production_adoption(client):
    client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}}, headers=HEADERS)
    client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}},
                headers={**HEADERS, "Idempotency-Key": "req-demo-0002"})
    x = client.get("/v1/usage", headers=HEADERS).json()
    assert x["authority_checks"] == 2
    assert x["by_decision"]["ALLOW"] == 2
    assert x["external_adoption_claim"] is False
    assert x["environment"] == "pilot"
    assert x["billed_usd_cents"] == "0"


def test_invalid_action_unbounded_body_and_extra_fields_fail(client):
    assert client.post("/v1/evaluate", json={"tool": "does_not_exist", "args": {}},
                       headers=HEADERS).status_code == 422
    assert client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}, "executable": True},
                       headers=HEADERS).status_code == 422
    assert client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}},
                       headers={"Authorization": "Bearer " + KEY, "Idempotency-Key": "no"}).status_code == 422
    assert client.post("/v1/evaluate", data="a"*20000, headers=HEADERS).status_code == 413
