"""Independent-developer client checks: request, verify, refuse tampering."""
import json

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo.authority_client import AuthorityClient, AuthorityClientError
from gate_demo.authority_pilot import AssessmentConfig
from gate_demo.authority_server import create_authority_app
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy


class FakeMeter:
    def __init__(self):
        self.count = 0

    def submit(self, event):
        self.count += 1
        return type("R", (), {"status": "RECORDED", "receipt_id": "signed-test-meter-receipt"})()


def test_pilot_client_verifies_signed_evaluation_before_return(tmp_path):
    key = Ed25519PrivateKey.generate()
    api_key = "Q" * 48
    meter = FakeMeter()
    cfg = AssessmentConfig(
        "pilot", "client-agent", api_key, str(tmp_path/"decisions.sqlite"),
        key, default_policy(), meter, evaluator=lambda _: type("R", (), {
            "outcome_kind": "constraint", "mode": "evaluate_only", "decision": "accept",
            "schema_version": "0.1.0", "versions": type("V", (), {
                "evaluator_id": "v0.1-regex", "runtime_version": "0.7.0"
            })(),
        })(),
    )
    server = TestClient(create_authority_app(cfg))
    def responder(request):
        response = server.post(request.url.path,
                               headers=dict(request.headers),
                               json=json.loads(request.content))
        return httpx.Response(response.status_code, json=response.json())

    trusted = public_hex(key.public_key())
    with AuthorityClient(api_key=api_key, trusted_signer_hex=trusted,
                         transport=httpx.MockTransport(responder), expected_tenant="pilot", expected_principal="client-agent") as client:
        result = client.evaluate(request_id="external-demo-001", tool="run_tests", args={})
        assert result["assessment"]["body"]["decision"] == "ALLOW"
        assert result["execution_authorized"] is False
        result2 = client.evaluate(request_id="external-demo-001", tool="run_tests", args={})
        assert result2 == result and meter.count == 1


def test_pilot_client_rejects_tamper_wrong_key_and_network(tmp_path):
    key = Ed25519PrivateKey.generate()
    trusted = public_hex(key.public_key())
    payload = {"assessment": {"action": {"tool": "run_tests", "args": {}, "target": "tests"}},
               "execution_authorized": False,
               "metering_status": "recorded", "metering_receipt_id": "receipt"}
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json=payload))
    with AuthorityClient(api_key="Q"*48, trusted_signer_hex=trusted, transport=transport, expected_tenant="pilot", expected_principal="client-agent") as c:
        with pytest.raises(AuthorityClientError):
            c.evaluate(request_id="external-demo-002", tool="run_tests", args={})
    with pytest.raises(ValueError):
        AuthorityClient(api_key="Q"*48, trusted_signer_hex=trusted,
                        base_url="https://api.example.com", expected_tenant="pilot", expected_principal="client-agent")
    with pytest.raises(ValueError):
        AuthorityClient(api_key="Q"*48, trusted_signer_hex="not a public key", expected_tenant="pilot", expected_principal="client-agent")

def test_client_rejects_foreign_principal_even_with_valid_signer(tmp_path):
    key = Ed25519PrivateKey.generate()
    api_key = "K" * 48
    cfg = AssessmentConfig(
        "tenant-a", "principal-b", api_key, str(tmp_path / "foreign.sqlite"),
        key, default_policy(), FakeMeter(),
        evaluator=lambda _: type("R", (), {
            "outcome_kind": "constraint", "mode": "evaluate_only",
            "decision": "accept", "schema_version": "0.1.0",
            "versions": type("V", (), {
                "evaluator_id": "test", "runtime_version": "test",
            })(),
        })(),
    )
    server = TestClient(create_authority_app(cfg))

    def respond(request):
        if request.method == "POST":
            response = server.post(request.url.path, headers=dict(request.headers),
                                   json=json.loads(request.content))
        else:
            response = server.get(request.url.path, headers=dict(request.headers))
        return httpx.Response(response.status_code, json=response.json())

    with AuthorityClient(
        api_key=api_key, trusted_signer_hex=public_hex(key.public_key()),
        expected_tenant="tenant-a", expected_principal="principal-a",
        transport=httpx.MockTransport(respond),
    ) as client:
        with pytest.raises(AuthorityClientError):
            client.evaluate(request_id="foreign-principal-0001", tool="run_tests", args={})
        with pytest.raises(AuthorityClientError):
            client.get_decision(request_id="foreign-principal-0001")


def test_client_requires_out_of_band_principal_configuration():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError):
        AuthorityClient(api_key="K" * 48, trusted_signer_hex=public_hex(key.public_key()))

def test_client_rejects_expired_signed_assessment_on_evaluate_and_get(tmp_path):
    from datetime import datetime, timedelta, timezone

    key = Ed25519PrivateKey.generate()
    api_key = "E" * 48
    stale = datetime.now(timezone.utc) - timedelta(minutes=10)
    cfg = AssessmentConfig(
        "tenant-a", "principal-a", api_key, str(tmp_path / "expired.sqlite"),
        key, default_policy(), FakeMeter(), now=lambda: stale,
        evaluator=lambda _: type("R", (), {
            "outcome_kind": "constraint", "mode": "evaluate_only",
            "decision": "accept", "schema_version": "0.1.0",
            "versions": type("V", (), {
                "evaluator_id": "test", "runtime_version": "test",
            })(),
        })(),
    )
    server = TestClient(create_authority_app(cfg))

    def respond(request):
        if request.method == "POST":
            response = server.post(request.url.path, headers=dict(request.headers),
                                   json=json.loads(request.content))
        else:
            response = server.get(request.url.path, headers=dict(request.headers))
        return httpx.Response(response.status_code, json=response.json())

    with AuthorityClient(
        api_key=api_key, trusted_signer_hex=public_hex(key.public_key()),
        expected_tenant="tenant-a", expected_principal="principal-a",
        transport=httpx.MockTransport(respond),
    ) as client:
        with pytest.raises(AuthorityClientError):
            client.evaluate(request_id="expired-assessment-0001", tool="run_tests", args={})
        with pytest.raises(AuthorityClientError):
            client.get_decision(request_id="expired-assessment-0001")
