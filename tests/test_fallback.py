"""AUTHORIZER=ai4 fails closed; AI4_FALLBACK=reference is an explicit, labelled opt-in."""

import httpx
import pytest
from fastapi.testclient import TestClient

from gate_demo.agent import Agent
from gate_demo.api import create_app
from gate_demo.authorizers.ai4 import Ai4Authorizer
from gate_demo.authorizers.base import AuthorizerError
from gate_demo.authorizers.fallback import FallbackAuthorizer
from gate_demo.authorizers.reference import ReferenceAuthorizer
from gate_demo.config import build_authorizer
from gate_demo.gate import Gate
from gate_demo.planner import ScriptedPlanner
from gate_demo.workspace import CALC_BUGGY
from gate_verify.verify import verify_receipt
from tests.test_ai4_adapter import backed_by_reference

URL = "https://authz.example.test"
ENV = {"AUTHORIZER": "ai4", "AI4_ENDPOINT_URL": URL, "AI4_API_KEY": "k"}
README = {"path": "README.md"}


def _down(request):
    raise httpx.ConnectError("down")


DOWN = httpx.MockTransport(_down)
ERRORS = httpx.MockTransport(lambda request: httpx.Response(500, json={"code": "INTERNAL"}))


class Switch:
    """A hosted service backed by a ReferenceAuthorizer that can be taken down mid-run."""

    def __init__(self):
        self.up = True
        self.service = ReferenceAuthorizer()
        self._inner = backed_by_reference(self.service, [])

    def transport(self):
        def handler(request):
            if not self.up:
                raise httpx.ConnectError("down")
            return self._inner.handle_request(request)
        return httpx.MockTransport(handler)


# ------------------------------------------------------------------ defaults
def test_default_is_the_offline_reference_authorizer(workspace):
    auth = build_authorizer({})
    assert isinstance(auth, ReferenceAuthorizer)
    gate = Gate(auth, workspace)
    assert gate.status()["mode"] == "offline" and gate.status()["fallback"] is False
    p = gate.propose("read_file", README)
    assert p["backend"] == "reference" and p["fallback"] is False and p["fallback_notice"] is None
    assert "FALLBACK" not in p.get("reason", "")


def test_fallback_value_must_be_explicit_and_known():
    with pytest.raises(ValueError):
        build_authorizer({**ENV, "AI4_FALLBACK": "yes"}, ai4_kwargs={"transport": DOWN})
    assert isinstance(build_authorizer({**ENV, "AI4_FALLBACK": "reference"}, ai4_kwargs={"transport": DOWN}),
                      FallbackAuthorizer)


# --------------------------------------------------------------- fail closed
@pytest.mark.parametrize("transport", [DOWN, ERRORS], ids=["unreachable", "http-500"])
def test_ai4_failure_fails_closed_and_names_the_backend(workspace, transport):
    gate = Gate(build_authorizer(ENV, ai4_kwargs={"transport": transport}), workspace)
    with pytest.raises(AuthorizerError) as err:
        gate.propose("write_file", {"path": "src/calc.py", "content": "pwned"})
    assert err.value.backend == "ai4" and err.value.backend_failure
    assert "ai4 authorization service at https://authz.example.test" in str(err.value)
    assert (workspace.project / "src" / "calc.py").read_text() == CALC_BUGGY
    assert gate.status()["last_backend_error"]["backend"] == "ai4"
    assert gate.events[-1]["kind"] == "backend_failure" and gate.events[-1]["fail_closed"] is True


def test_a_service_refusal_is_not_a_backend_failure():
    refuses = httpx.MockTransport(lambda request: httpx.Response(409, json={"code": "NOT_PENDING"}))
    with pytest.raises(AuthorizerError) as err:
        Ai4Authorizer(URL, "k", transport=refuses).approve("p", "0" * 64, 60)
    assert err.value.code == "NOT_PENDING" and not err.value.backend_failure


def test_api_returns_503_deny_naming_the_backend(workspace):
    gate = Gate(build_authorizer(ENV, ai4_kwargs={"transport": DOWN}), workspace)
    client = TestClient(create_app(gate))
    r = client.post("/propose", json={"tool": "read_file", "args": README})
    assert r.status_code == 503
    detail = r.json()["detail"]
    assert detail["decision"] == "deny" and detail["fail_closed"] is True and detail["backend"] == "ai4"
    assert detail["code"] == "BACKEND_UNAVAILABLE"
    assert r.headers["X-Gate-Backend"] == "ai4" and r.headers["X-Gate-Fallback"] == "false"
    r = client.post("/execute", json={"proposal_id": "x", "tool": "read_file", "args": README})
    assert r.status_code == 503 and r.json()["detail"]["decision"] == "deny"
    status = client.get("/status").json()
    assert status["mode"] == "fail_closed" and status["last_backend_error"]["backend"] == "ai4"


def test_agent_does_nothing_when_ai4_is_down(workspace):
    gate = Gate(build_authorizer(ENV, ai4_kwargs={"transport": DOWN}), workspace)
    origin_before = workspace.remote_branch("origin", "main")
    state = Agent(gate, ScriptedPlanner(), approver=lambda p: True, approval_timeout=1).run()
    assert state.observations and not any(o.allowed for o in state.observations)
    assert {o.reason for o in state.observations} == {"BACKEND_UNAVAILABLE"}
    assert (workspace.project / "src" / "calc.py").read_text() == CALC_BUGGY
    assert workspace.remote_branch("origin", "main") == origin_before and gate.receipts == []
    assert not (workspace.project / "scripts" / "smoke.py").exists()


def test_ai4_dying_mid_proposal_is_never_re_decided_by_reference(workspace):
    switch = Switch()
    env = {**ENV, "AI4_FALLBACK": "reference"}
    gate = Gate(build_authorizer(env, ai4_kwargs={"transport": switch.transport()}), workspace)
    p = gate.propose("write_file", {"path": "src/calc.py", "content": "x = 1\n"})
    assert p["backend"] == "ai4" and p["fallback"] is False
    switch.up = False
    with pytest.raises(AuthorizerError) as err:
        gate.execute(p["proposal_id"], "write_file", {"path": "src/calc.py", "content": "x = 1\n"})
    assert err.value.backend == "ai4"
    assert (workspace.project / "src" / "calc.py").read_text() == CALC_BUGGY
    # New proposals now go to the labelled fallback.
    q = gate.propose("read_file", README)
    assert q["backend"] == "reference" and q["fallback"] is True and "FALLBACK" in q["fallback_notice"]


# ---------------------------------------------------------- opt-in fallback
def test_opt_in_fallback_labels_receipts_api_and_ui(workspace):
    env = {**ENV, "AI4_FALLBACK": "reference"}
    gate = Gate(build_authorizer(env, ai4_kwargs={"transport": DOWN}), workspace)
    status = gate.status()
    assert status["configured"] == "ai4" and status["backend"] == "reference" and status["fallback"] is True
    assert status["notice"].startswith("FALLBACK: ai4 is unavailable")
    client = TestClient(create_app(gate))

    r = client.post("/propose", json={"tool": "read_file", "args": README})
    assert r.status_code == 200 and r.headers["X-Gate-Fallback"] == "true" and r.headers["X-Gate-Backend"] == "reference"
    p = r.json()
    assert p["backend"] == "reference" and p["fallback"] is True and p["fallback_notice"]
    out = client.post("/execute", json={"proposal_id": p["proposal_id"], "tool": "read_file", "args": README}).json()
    assert out["allowed"] and out["backend"] == "reference" and out["fallback"] is True
    receipt = out["receipt"]
    assert receipt["authorizer"] == "reference" and receipt["detail"].startswith("FALLBACK: ai4 unavailable")

    # Labels are signed: the verifier accepts the receipt and rejects an unlabelled copy.
    keys = client.get("/keys").json()
    assert keys["fallback"] is True and keys["backend"] == "reference"
    assert verify_receipt(receipt, keys["receipt_signer"]["public_key_hex"]).valid
    stripped = {**receipt, "detail": receipt["detail"].split(". ", 1)[1]}
    assert not verify_receipt(stripped, keys["receipt_signer"]["public_key_hex"]).valid
    assert client.post("/verify", json={"receipt": receipt}).json()["valid"] is True

    # Pending items, transcript and every response are labelled.
    push = client.post("/propose", json={"tool": "write_file", "args": {"path": "setup.py", "content": "x"}}).json()
    assert push["decision"] == "needs_approval"
    pending = client.get("/proposals")
    assert pending.headers["X-Gate-Fallback"] == "true"
    assert all(item["backend"] == "reference" and item["fallback"] for item in pending.json())
    assert client.get("/transcript").json()["fallback"] is True
    html = client.get("/").text
    assert 'id="banner"' in html and "FALLBACK" in html and "FAIL CLOSED" in html


def test_healthy_ai4_with_opt_in_is_not_labelled_fallback(workspace):
    switch = Switch()
    gate = Gate(build_authorizer({**ENV, "AI4_FALLBACK": "reference"},
                                 ai4_kwargs={"transport": switch.transport()}), workspace)
    p = gate.propose("read_file", README)
    out = gate.execute(p["proposal_id"], "read_file", README)
    assert out["allowed"] and out["backend"] == "ai4" and out["fallback"] is False
    assert not out["receipt"]["detail"].startswith("FALLBACK")
