"""Adversarial PR5 findings regression, on combined authority + Proof branch.

All signatures are temporary local test keys. No actual tools run, no funds
transfer, and no private packages are required for this isolated security test.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import anyio
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo.authority_client import AuthorityClient
from gate_demo.authority_mcp import create_mcp_server
from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.authority_server import create_authority_app
from ai4_receipts import sign_record
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy
from gate_verify.authority import verify_assessment
from gate_verify.context import verify_bound_assessment

mcp = pytest.importorskip("mcp", reason="requires optional MCP SDK")
from mcp import Client

NOW = datetime(2026, 10, 27, 12, 0, 0, tzinfo=timezone.utc)


class MeterDouble:
    def submit(self, event):
        return type("R", (), {"status": "RECORDED", "receipt_id": "test-receipt"})()


def make_case(tmp_path):
    key = Ed25519PrivateKey.generate()
    cfg = AssessmentConfig(
        "tenant-a", "principal-a", "Z" * 48,
        str(tmp_path / "assessments.sqlite"), key,
        default_policy(), MeterDouble(), now=lambda: NOW,
        evaluator=lambda _: type("Report", (), {
            "outcome_kind": "constraint", "mode": "evaluate_only",
            "decision": "accept", "schema_version": "0.1.0",
            "versions": type("Version", (), {
                "evaluator_id": "test-evaluator", "runtime_version": "test",
            })(),
        })(),
    )
    a = AssessmentStore(cfg).assess("security-check-0001", "run_tests", {})["assessment"]
    return cfg, key, a


def resign(original, key, **changes):
    """A genuinely signed record whose body differs from ``original``'s."""
    return sign_record(original["type"], dict(original["body"], **changes), key)


@pytest.mark.parametrize(("field", "value"), [
    ("issued_at", 0), ("issued_at", None), ("issued_at", []),
    ("expires_at", 0), ("expires_at", None), ("expires_at", []),
    ("issued_at", {}), ("expires_at", {"x": 1}),
])
def test_adversarial_timestamps_reject_cleanly_in_verifiers_and_http(tmp_path, field, value):
    cfg, key, genuine = make_case(tmp_path)
    malicious = dict(genuine, body=dict(genuine["body"], **{field: value}))  # Unsigned attacker forgery.
    sig = verify_assessment(malicious, public_hex(key.public_key()))
    assert sig.valid is False
    bound = verify_bound_assessment(
        malicious, public_hex(key.public_key()),
        expected_tenant=cfg.tenant, expected_principal=cfg.principal, now=NOW,
    )
    assert bound.usable is False
    assert bound.execution_authorized is False
    app = TestClient(create_authority_app(cfg))
    response = app.post(
        "/v1/verify", headers={"Authorization": "Bearer " + cfg.api_key},
        json={"assessment": malicious},
    )
    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert response.json()["usable"] is False
    assert response.json()["execution_authorized"] is False


def test_mcp_malformed_timestamp_never_returns_raw_tool_error(tmp_path):
    cfg, key, genuine = make_case(tmp_path)
    client = AuthorityClient(
        api_key=cfg.api_key, trusted_signer_hex=public_hex(key.public_key()),
        expected_tenant=cfg.tenant, expected_principal=cfg.principal,
    )
    server = create_mcp_server(client)
    async def check():
        async with Client(server) as connected:
            for field, value in (("issued_at", 0), ("expires_at", None), ("expires_at", [])):
                result = await connected.call_tool(
                    "verify_decision", {"assessment": dict(genuine, body=dict(genuine["body"], **{field: value}))},
                )
                assert result.is_error is False
                value = result.structured_content
                data = value.get("result", value) if set(value) == {"result"} else value
                assert data["usable"] is False
                assert data["execution_authorized"] is False
                assert data["signature_valid"] is False
    try:
        anyio.run(check)
    finally:
        client.close()


def test_expired_future_foreign_and_five_minute_ttl_are_consistent(tmp_path):
    cfg, key, original = make_case(tmp_path)
    signer = public_hex(key.public_key())
    app = TestClient(create_authority_app(cfg))
    headers = {"Authorization": "Bearer " + cfg.api_key}
    cases = [
        resign(original, key,
               issued_at=(NOW - timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
               expires_at=(NOW - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")),
        resign(original, key,
               issued_at=(NOW + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
               expires_at=(NOW + timedelta(minutes=15)).isoformat().replace("+00:00", "Z")),
        resign(original, key, principal="principal-b"),
    ]
    for item in cases:
        # Assessed against the fixed test clock.
        result = verify_bound_assessment(
            item, signer, expected_tenant=cfg.tenant,
            expected_principal=cfg.principal, now=NOW,
        )
        assert result.usable is False
        assert result.execution_authorized is False
    assert cases[0]["signature_b64"] != original["signature_b64"]
    expired = verify_bound_assessment(
        cases[0], signer, expected_tenant=cfg.tenant,
        expected_principal=cfg.principal, now=NOW,
    )
    assert expired.signature_valid is True and expired.expired is True
    future = verify_bound_assessment(
        cases[1], signer, expected_tenant=cfg.tenant,
        expected_principal=cfg.principal, now=NOW,
    )
    assert future.signature_valid is True
    assert future.not_yet_valid is True and future.expired is False

    foreign = app.post("/v1/verify", headers=headers, json={"assessment": cases[2]})
    assert foreign.status_code == 200
    assert foreign.json()["signature_valid"] is True
    assert foreign.json()["principal_bound"] is False
    assert foreign.json()["valid"] is False

    expired_http = app.post("/v1/verify", headers=headers, json={"assessment": cases[0]})
    assert expired_http.status_code == 200
    assert expired_http.json()["valid"] is False
    assert expired_http.json()["expired"] is True

    overlong = resign(original, key,
                      expires_at=(NOW + timedelta(minutes=6)).isoformat().replace("+00:00", "Z"))
    assert verify_assessment(overlong, signer).valid is False
    assert not verify_bound_assessment(overlong, signer,
                                      expected_tenant=cfg.tenant,
                                      expected_principal=cfg.principal, now=NOW).usable


def test_strict_clock_window_and_context_misconfiguration(tmp_path):
    cfg, key, genuine = make_case(tmp_path)
    signer = public_hex(key.public_key())
    def at(moment):
        return verify_bound_assessment(
            genuine, signer, expected_tenant=cfg.tenant,
            expected_principal=cfg.principal, now=moment,
        )
    assert at(NOW).usable is True
    assert at(NOW - timedelta(microseconds=1)).usable is False
    assert at(NOW + timedelta(minutes=5) - timedelta(microseconds=1)).usable is True
    assert at(NOW + timedelta(minutes=5)).usable is False
    assert at(NOW + timedelta(minutes=5)).expired is True
    for invalid in (" ", "", 1, None, [], "..", "bad space"):
        with pytest.raises(ValueError):
            AuthorityClient(
                api_key=cfg.api_key, trusted_signer_hex=signer,
                expected_tenant=invalid, expected_principal=cfg.principal,
            )
        with pytest.raises(ValueError):
            AuthorityClient(
                api_key=cfg.api_key, trusted_signer_hex=signer,
                expected_tenant=cfg.tenant, expected_principal=invalid,
            )
