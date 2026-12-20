"""Independent regression for N1 nested action.args and bounded canonical JSON.

No private packages, production signing keys, tool execution or external calls.
Tests verify fail-closed behavior across direct signer checks, the SDK, MCP,
and the authenticated HTTP verification endpoint.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import anyio
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo.authority_client import AuthorityClient, AuthorityClientError
from gate_demo.authority_mcp import create_mcp_server
from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.authority_server import create_authority_app
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy
from gate_verify.authority import verify_assessment
from gate_verify.authority_meter import verify_metered_assessment
from gate_verify.context import verify_bound_assessment
from gate_verify.verify import canonical


class MeterDouble:
    def __init__(self):
        self.calls = 0

    def submit(self, _event):
        self.calls += 1
        return SimpleNamespace(status="RECORDED", receipt_id="test-receipt")


def make_fixture(tmp_path):
    key = Ed25519PrivateKey.generate()
    meter = MeterDouble()
    cfg = AssessmentConfig(
        "depth-tenant", "depth-principal", "X" * 48,
        str(tmp_path / "assessments.sqlite"), key,
        default_policy(), meter,
        evaluator=lambda _: SimpleNamespace(
            outcome_kind="constraint", mode="evaluate_only",
            decision="accept", schema_version="0.1.0",
            versions=SimpleNamespace(
                evaluator_id="test-evaluator", runtime_version="test",
            ),
        ),
    )
    assessment = AssessmentStore(cfg).assess("depth-check-0001", "run_tests", {})["assessment"]
    return cfg, key, meter, assessment


def nested_list(levels):
    node = 0
    for _ in range(levels):
        node = [node]
    return node


def nested_wire(outer, levels=600):
    # Encode only shallow trusted data, then splice a literal JSON deep list.
    # JSON encoders can themselves run out of recursion when encoding a deep
    # Python value, masking the actual verification vulnerability.
    encoded = json.dumps(outer, separators=(",", ":"))
    token = '"args":{}'
    assert encoded.count(token) == 1
    result = encoded.replace(token, '"args":' + "[" * levels + "0" + "]" * levels)
    assert len(result) < 16384
    return result.encode("ascii")


@pytest.mark.parametrize("levels", [64, 65, 600, 2000])
def test_independent_canonicalizer_has_explicit_depth_limit(levels):
    value = nested_list(levels)
    if levels <= 64:
        assert canonical(value) == ("[" * levels + "0" + "]" * levels).encode("ascii")
    else:
        with pytest.raises(ValueError, match="nesting exceeds 64"):
            canonical(value)


@pytest.mark.parametrize("levels", [65, 600])
def test_n1_direct_verifiers_reject_without_recursion(tmp_path, levels):
    cfg, key, _, genuine = make_fixture(tmp_path)
    attacker = dict(genuine, body=dict(
        genuine["body"], action=dict(genuine["body"]["action"], args=nested_list(levels))))
    pubkey = public_hex(key.public_key())
    signature = verify_assessment(attacker, pubkey)
    assert signature.valid is False
    assert signature.execution_authorized is False
    scoped = verify_bound_assessment(
        attacker, pubkey,
        expected_tenant=cfg.tenant, expected_principal=cfg.principal,
    )
    assert scoped.signature_valid is False
    assert scoped.usable is False
    assert scoped.execution_authorized is False
    metered = verify_metered_assessment(
        attacker, {}, trusted_assessment_key_hex=pubkey,
        trusted_meter_key_hex=pubkey, expected_meter_receipt_id="0" * 64,
    )
    assert metered.valid is False
    assert metered.execution_authorized is False


def test_n1_authenticated_http_verify_is_not_500_or_usable(tmp_path):
    cfg, _, meter, genuine = make_fixture(tmp_path)
    app = TestClient(create_authority_app(cfg), raise_server_exceptions=True)
    before = meter.calls
    response = app.post(
        "/v1/verify", content=nested_wire({"assessment": genuine}),
        headers={"Authorization": "Bearer " + cfg.api_key,
                 "Content-Type": "application/json"},
    )
    assert response.status_code == 200
    assert response.json()["valid"] is False
    assert response.json()["usable"] is False
    assert response.json()["execution_authorized"] is False
    assert meter.calls == before


@pytest.mark.parametrize("method", ["evaluate", "get_decision", "get_verified_meter_evidence"])
def test_n1_sdk_invalid_nested_assessment_rejected_as_client_error(tmp_path, method):
    cfg, key, _, genuine = make_fixture(tmp_path)
    pub = public_hex(key.public_key())
    if method == "get_verified_meter_evidence":
        body = {"assessment": genuine, "metering_receipt": {},
                "metering_receipt_id": "0" * 64, "execution_authorized": False}
    else:
        body = {"assessment": genuine, "metering_receipt_id": "test-receipt",
                "metering_status": "recorded", "execution_authorized": False}
    raw = nested_wire(body)
    transport = httpx.MockTransport(
        lambda _request: httpx.Response(
            200, content=raw, headers={"Content-Type": "application/json"},
        ),
    )
    with AuthorityClient(
        api_key=cfg.api_key, trusted_signer_hex=pub,
        expected_tenant=cfg.tenant, expected_principal=cfg.principal,
        transport=transport,
    ) as client:
        if method == "get_verified_meter_evidence":
            client.get_decision = lambda **_kwargs: {
                "assessment": genuine, "metering_receipt_id": "0" * 64,
            }
            call = lambda: client.get_verified_meter_evidence(
                request_id="depth-check-0001", trusted_meter_signer_hex=pub,
            )
        elif method == "get_decision":
            call = lambda: client.get_decision(request_id="depth-check-0001")
        else:
            call = lambda: client.evaluate(
                request_id="depth-check-0001", tool="run_tests", args={},
            )
        with pytest.raises(AuthorityClientError):
            call()


def test_n1_mcp_evaluate_get_always_structured_unavailable(tmp_path):
    mcp = pytest.importorskip("mcp", reason="optional MCP SDK")
    cfg, key, _, genuine = make_fixture(tmp_path)
    body = {"assessment": genuine, "metering_receipt_id": "test-receipt",
            "metering_status": "recorded", "execution_authorized": False}
    raw = nested_wire(body)
    transport = httpx.MockTransport(
        lambda _request: httpx.Response(
            200, content=raw, headers={"Content-Type": "application/json"},
        )
    )
    with AuthorityClient(
        api_key=cfg.api_key, trusted_signer_hex=public_hex(key.public_key()),
        expected_tenant=cfg.tenant, expected_principal=cfg.principal,
        transport=transport,
    ) as client:
        async def run():
            async with mcp.Client(create_mcp_server(client)) as connected:
                for method, arguments in (
                    ("get_decision", {"request_id": "depth-check-0001"}),
                    ("evaluate_action", {
                        "request_id": "depth-check-0001",
                        "tool": "run_tests", "args": {},
                    }),
                ):
                    result = await connected.call_tool(method, arguments)
                    assert result.is_error is False
                    data = result.structured_content
                    assert isinstance(data, dict)
                    if set(data) == {"result"}:
                        data = data["result"]
                    assert data["status"] == "unavailable"
                    assert data["decision"] == "DENY"
                    assert data["usable"] is False
                    assert data["execution_authorized"] is False
        anyio.run(run)
