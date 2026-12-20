"""Regression tests for independently reported L1/L2 nested-JSON failures.

Transport and evaluator are explicit local test doubles. These tests exercise
SDK, MCP, and FastAPI boundaries without private repos, tools, money or keys.
"""
from __future__ import annotations

import json
import sqlite3
from types import SimpleNamespace

import anyio
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo.authority_client import AuthorityClient, AuthorityClientError
from gate_demo.authority_pilot import AssessmentConfig
from gate_demo.authority_server import create_authority_app
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy


class MeterStub:
    def __init__(self):
        self.calls = 0

    def submit(self, _event):
        self.calls += 1
        return SimpleNamespace(status="RECORDED", receipt_id="dummy-receipt")


def config(tmp_path):
    signer = Ed25519PrivateKey.generate()
    meter = MeterStub()
    cfg = AssessmentConfig(
        "test-tenant", "test-principal", "K" * 48,
        str(tmp_path/"authority.sqlite"), signer, default_policy(), meter,
        evaluator=lambda _: SimpleNamespace(
            outcome_kind="constraint", mode="evaluate_only", decision="accept",
            schema_version="0.1.0",
            versions=SimpleNamespace(evaluator_id="test-evaluator", runtime_version="test"),
        ),
    )
    return cfg, meter


def bad_nested_json(levels=5000):
    # Construct the wire representation directly; never build a 5,000-level
    # Python object in the test process or during failure reporting.
    return ("[" * levels + "0" + "]" * levels).encode("ascii")


def deep_response(_request):
    return httpx.Response(200, content=bad_nested_json(), headers={"Content-Type": "application/json"})


@pytest.mark.parametrize("method", ["evaluate", "get_decision", "get_verified_meter_evidence"])
def test_client_nested_server_json_returns_typed_fail_closed_error(tmp_path, method):
    cfg, _ = config(tmp_path)
    with AuthorityClient(
        api_key=cfg.api_key,
        trusted_signer_hex=public_hex(cfg.signing_key.public_key()),
        expected_tenant=cfg.tenant,
        expected_principal=cfg.principal,
        transport=httpx.MockTransport(deep_response),
    ) as client:
        if method == "get_verified_meter_evidence":
            # Simulate successful first decision retrieval so the independent
            # Proof-receipt GET decoder is tested, not short-circuited.
            client.get_decision = lambda **_kwargs: {"metering_receipt_id": "dummy-receipt"}
            call = lambda: client.get_verified_meter_evidence(
                request_id="deep-meter-0001",
                trusted_meter_signer_hex=public_hex(cfg.signing_key.public_key()),
            )
        elif method == "get_decision":
            call = lambda: client.get_decision(request_id="deep-decision-0001")
        else:
            call = lambda: client.evaluate(
                request_id="deep-evaluate-0001", tool="run_tests", args={},
            )
        with pytest.raises(AuthorityClientError):
            call()


def test_mcp_nested_server_json_is_structured_unavailable_not_tool_error(tmp_path):
    mcp = pytest.importorskip("mcp", reason="optional MCP SDK")
    from gate_demo.authority_mcp import create_mcp_server

    cfg, _ = config(tmp_path)
    with AuthorityClient(
        api_key=cfg.api_key,
        trusted_signer_hex=public_hex(cfg.signing_key.public_key()),
        expected_tenant=cfg.tenant, expected_principal=cfg.principal,
        transport=httpx.MockTransport(deep_response),
    ) as authority:
        async def check():
            async with mcp.Client(create_mcp_server(authority)) as connection:
                for name, args in (
                    ("get_decision", {"request_id": "deep-get-0001"}),
                    ("evaluate_action", {
                        "request_id": "deep-evaluate-0001",
                        "tool": "run_tests", "args": {},
                    }),
                ):
                    result = await connection.call_tool(name, args)
                    assert not result.is_error, result
                    payload = result.structured_content
                    assert isinstance(payload, dict)
                    data = payload.get("result", payload) if set(payload) == {"result"} else payload
                    assert data["status"] == "unavailable"
                    assert data["decision"] == "DENY"
                    assert data["usable"] is False
                    assert data["execution_authorized"] is False
        anyio.run(check)


@pytest.mark.parametrize("levels", [50, 600, 1000, 1200, 1500])
def test_server_deep_invalid_args_never_http_500_or_persist(tmp_path, levels):
    cfg, meter = config(tmp_path)
    app = TestClient(create_authority_app(cfg), raise_server_exceptions=True)
    # Large but < 16 KiB. The nested value violates EvaluateIn.args[str].
    data = b'{"tool":"run_tests","args":{"bad":' + bad_nested_json(levels) + b'}}'
    assert len(data) < 16_384
    result = app.post(
        "/v1/evaluate",
        content=data,
        headers={
            "Authorization": "Bearer " + cfg.api_key,
            "Idempotency-Key": "nested-request-0001",
            "Content-Type": "application/json",
        },
    )
    assert result.status_code in (400, 422), (levels, result.status_code)
    assert b'"bad":' not in result.content
    if result.status_code == 422:
        assert result.json() == {
            "detail": "invalid request body",
            "usable": False,
            "execution_authorized": False,
        }
    with sqlite3.connect(cfg.db_path) as db:
        count = db.execute("SELECT COUNT(*) FROM assessments").fetchone()[0]
    assert count == 0
    assert meter.calls == 0


def test_server_valid_request_still_succeeds_after_deep_invalid_request(tmp_path):
    cfg, meter = config(tmp_path)
    app = TestClient(create_authority_app(cfg))
    auth = {"Authorization": "Bearer " + cfg.api_key,
            "Content-Type": "application/json"}
    bad = b'{"tool":"run_tests","args":{"bad":' + bad_nested_json(1000) + b'}}'
    response = app.post(
        "/v1/evaluate", content=bad,
        headers={**auth, "Idempotency-Key": "invalid-deep-0001"},
    )
    assert response.status_code in (400, 422)
    valid = app.post(
        "/v1/evaluate", json={"tool": "run_tests", "args": {}},
        headers={**auth, "Idempotency-Key": "valid-after-deep-0001"},
    )
    assert valid.status_code == 200
    assert valid.json()["execution_authorized"] is False
    assert valid.json()["assessment"]["body"]["execution_authorized"] is False
    assert meter.calls == 1
    with sqlite3.connect(cfg.db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM assessments").fetchone()[0] == 1
