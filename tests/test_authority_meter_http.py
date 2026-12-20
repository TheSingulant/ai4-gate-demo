"""Authenticated read-only meter receipt retrieval and two-signer client checks.

Uses explicit test-double meter that signs the real Proof M1-shaped schema.
The opt-in private integration exercises the actual Proof implementation.
"""
import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo.authority_client import AuthorityClient, AuthorityClientError
from gate_demo.authority_pilot import AssessmentConfig
from gate_demo.authority_server import create_authority_app
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy
from gate_verify.verify import canonical


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


class SignedMeterDouble:
    def __init__(self, key):
        self.key, self.receipts, self.calls = key, {}, 0

    def submit(self, event):
        self.calls += 1
        eid = event["event_id"]
        if eid in self.receipts:
            return SimpleNamespace(status="DUPLICATE", receipt_id=self.receipts[eid]["receipt_id"])
        now = datetime.now(timezone.utc).replace(microsecond=0)
        record = dict(event, issued_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                      expires_at=(now+timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        key_bytes = bytes.fromhex(public_hex(self.key.public_key()))
        receipt = {
            "record": record, "record_sha256": digest(record),
            "submitted_sha256": digest(event),
            "signer_fingerprint": hashlib.sha256(key_bytes).hexdigest(),
            "signature_b64": base64.b64encode(self.key.sign(canonical(record))).decode("ascii"),
        }
        receipt["receipt_id"] = digest(receipt)
        self.receipts[eid] = receipt
        return SimpleNamespace(status="RECORDED", receipt_id=receipt["receipt_id"])

    def receipt_bytes(self, event_id):
        value = self.receipts.get(event_id)
        return canonical(value) if value is not None else None


@pytest.fixture
def env(tmp_path):
    authority, meter_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    meter = SignedMeterDouble(meter_key)
    token = "P"*48
    cfg = AssessmentConfig(
        "test-tenant", "test-principal", token,
        str(tmp_path/"decisions.sqlite"), authority, default_policy(), meter,
        evaluator=lambda _: SimpleNamespace(
            outcome_kind="constraint", mode="evaluate_only", decision="accept",
            schema_version="0.1.0", versions=SimpleNamespace(
                evaluator_id="test-evaluator", runtime_version="test",
            ),
        ),
    )
    server = TestClient(create_authority_app(cfg))
    def respond(request):
        headers = dict(request.headers)
        if request.method == "POST":
            response = server.post(request.url.path, headers=headers, json=json.loads(request.content))
        else:
            response = server.get(request.url.path, headers=headers)
        return httpx.Response(response.status_code, json=response.json())
    with AuthorityClient(api_key=token, trusted_signer_hex=public_hex(authority.public_key()),
                         expected_tenant="test-tenant", expected_principal="test-principal",
                         transport=httpx.MockTransport(respond)) as client:
        yield server, client, meter, public_hex(meter_key.public_key()), token


def test_authenticated_two_key_verification_and_no_double_count(env):
    server, client, meter, pin, token = env
    assessment = client.evaluate(request_id="proof-http-0001", tool="run_tests", args={})
    result = client.get_verified_meter_evidence(request_id="proof-http-0001", trusted_meter_signer_hex=pin)
    assert result["signatures_verified"] is True
    assert result["execution_authorized"] is False
    assert result["assessment"] == assessment["assessment"]
    assert result["metering_receipt_id"] == assessment["metering_receipt_id"]
    assert len(meter.receipts) == 1 and meter.calls == 1
    assert server.get("/v1/decisions/proof-http-0001/metering").status_code == 401
    assert server.get("/v1/decisions/unknown-0001/metering",
                      headers={"Authorization": "Bearer "+token}).status_code == 404


def test_wrong_meter_key_fails_and_record_tampering_fails(env):
    _, client, meter, pin, _ = env
    client.evaluate(request_id="proof-http-0002", tool="run_tests", args={})
    wrong = public_hex(Ed25519PrivateKey.generate().public_key())
    with pytest.raises(AuthorityClientError):
        client.get_verified_meter_evidence(request_id="proof-http-0002", trusted_meter_signer_hex=wrong)
    event_id = next(iter(meter.receipts))
    meter.receipts[event_id]["record"]["details"]["assessment_sha256"] = "0"*64
    with pytest.raises(AuthorityClientError):
        client.get_verified_meter_evidence(request_id="proof-http-0002", trusted_meter_signer_hex=pin)
    del meter.receipts[event_id]
    with pytest.raises(AuthorityClientError):
        client.get_verified_meter_evidence(request_id="proof-http-0002", trusted_meter_signer_hex=pin)
