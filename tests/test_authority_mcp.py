"""Real MCP protocol round trips, with deliberately isolated API test doubles.

The API evaluator and meter are *explicitly* fake here. Production entrypoint
requires real private dependencies; this tests only MCP transport/provenance.
"""
from __future__ import annotations

import anyio
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

mcp = pytest.importorskip("mcp", reason="install optional [mcp] SDK to exercise protocol")

from mcp import Client
from gate_demo.authority_client import AuthorityClient
from gate_demo.authority_mcp import create_mcp_server
from gate_demo.authority_pilot import AssessmentConfig
from gate_demo.authority_server import create_authority_app
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy


class Meter:
    def __init__(self):
        self.records = {}

    def submit(self, event):
        key = event["event_id"]
        status = "DUPLICATE" if key in self.records else "RECORDED"
        self.records[key] = event
        return type("Receipt", (), {"status": status, "receipt_id": "receipt-" + key})()


@pytest.fixture
def setup(tmp_path):
    key = Ed25519PrivateKey.generate()
    api_key = "S" * 48
    meter = Meter()
    cfg = AssessmentConfig(
        "mcp-pilot", "one-agent", api_key, str(tmp_path / "assessments.sqlite"),
        key, default_policy(), meter, evaluator=lambda text: type("Report", (), {
            "outcome_kind": "constraint", "mode": "evaluate_only",
            "decision": "accept", "schema_version": "0.1.0",
            "versions": type("Versions", (), {
                "evaluator_id": "frozen-regex-test-double", "runtime_version": "test"
            })(),
        })(),
    )
    api = TestClient(create_authority_app(cfg))

    def respond(request):
        headers = dict(request.headers)
        if request.method == "POST":
            import json
            r = api.post(request.url.path, headers=headers, json=json.loads(request.content))
        else:
            r = api.get(request.url.path, headers=headers)
        return httpx.Response(r.status_code, json=r.json())

    with AuthorityClient(
        api_key=api_key, trusted_signer_hex=public_hex(key.public_key()),
        transport=httpx.MockTransport(respond),
        expected_tenant="mcp-pilot", expected_principal="one-agent",
    ) as client:
        yield create_mcp_server(client), meter, client, key


def _data(result):
    assert not result.is_error, result
    value = result.structured_content
    assert isinstance(value, dict), result
    return value.get("result", value) if set(value) == {"result"} else value


def test_stdio_protocol_tools_are_nonexecuting_and_verifiable(setup):
    server, meter, _, _ = setup

    async def roundtrip():
        async with Client(server) as c:
            tools = await c.list_tools()
            listed = tools.tools if hasattr(tools, "tools") else tools
            assert {x.name for x in listed} == {
                "evaluate_action", "get_decision", "verify_decision",
            }
            result = _data(await c.call_tool("evaluate_action", {
                "request_id": "mcp-e2e-request-0001", "tool": "run_tests", "args": {},
            }))
            assert result["decision"] == "ALLOW"
            assert result["execution_authorized"] is False
            assert result["assessment"]["body"]["execution_authorized"] is False
            assert "receipt-" in result["metering_receipt_id"]

            signed = result["assessment"]
            valid = _data(await c.call_tool("verify_decision", {"assessment": signed}))
            assert valid["signature_valid"] is True
            assert valid["principal_bound"] is True
            assert valid["assessment_current"] is True
            assert valid["usable"] is True
            assert valid["execution_authorized"] is False

            fetched = _data(await c.call_tool("get_decision", {
                "request_id": "mcp-e2e-request-0001",
            }))
            assert fetched["assessment"] == signed
            assert fetched["execution_authorized"] is False

            # Retries reuse the same assessment and one metering event.
            repeated = _data(await c.call_tool("evaluate_action", {
                "request_id": "mcp-e2e-request-0001", "tool": "run_tests", "args": {},
            }))
            assert repeated == result

            # A metered REQUIRES_APPROVAL is not executable, nor does a
            # policy DENY become ALLOW because the evaluator says accept.
            hold = _data(await c.call_tool("evaluate_action", {
                "request_id": "mcp-e2e-request-0002", "tool": "git_push",
                "args": {"remote": "origin", "branch": "main", "commit": "a" * 40},
            }))
            assert hold["decision"] == "REQUIRE_APPROVAL"
            assert hold["execution_authorized"] is False

            denied = _data(await c.call_tool("evaluate_action", {
                "request_id": "mcp-e2e-request-0003", "tool": "send_message",
                "args": {"to": "exfil@example.org", "body": "secret"},
            }))
            assert denied["decision"] == "DENY"
            assert denied["execution_authorized"] is False

            # A modified signed decision cannot be laundered through the MCP
            # verification tool.
            tampered = dict(signed, body=dict(signed["body"], principal="attacker"))
            invalid = _data(await c.call_tool("verify_decision", {"assessment": tampered}))
            assert invalid["signature_valid"] is False
            assert invalid["execution_authorized"] is False

            unknown = _data(await c.call_tool("get_decision", {
                "request_id": "unknown-pilot-0001",
            }))
            assert unknown["decision"] == "DENY"
            assert unknown["execution_authorized"] is False
    anyio.run(roundtrip)
    assert len(meter.records) == 3


def test_bad_action_or_conflicting_id_never_returns_authority(setup):
    server, meter, _, _ = setup

    async def roundtrip():
        async with Client(server) as c:
            for payload in [
                {"request_id": "bad", "tool": "run_tests", "args": {}},
                {"request_id": "correct-id-0001", "tool": "unrecognized", "args": {}},
            ]:
                result = _data(await c.call_tool("evaluate_action", payload))
                assert result["status"] == "unavailable"
                assert result["decision"] == "DENY"
                assert result["execution_authorized"] is False
            ok = _data(await c.call_tool("evaluate_action", {
                "request_id": "collision-0001", "tool": "run_tests", "args": {},
            }))
            assert ok["decision"] == "ALLOW"
            replay = _data(await c.call_tool("evaluate_action", {
                "request_id": "collision-0001", "tool": "read_file",
                "args": {"path": "README.md"},
            }))
            assert replay["decision"] == "DENY"
            assert replay["execution_authorized"] is False
    anyio.run(roundtrip)
    assert len(meter.records) == 1
