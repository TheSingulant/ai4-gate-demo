"""AUTHORIZER=ai4: env-only configuration, no default URL, strict response checks, fail closed."""

import json

import httpx
import pytest

from gate_demo.authorizers.ai4 import Ai4Authorizer, Ai4ConfigError
from gate_demo.authorizers.base import AuthorizerError
from gate_demo.authorizers.reference import ReferenceAuthorizer
from gate_demo.canonical import action_hash
from gate_demo.config import build_authorizer
from gate_demo.gate import Gate
from gate_demo.tools import build_action

URL = "https://authz.example.test"
ACTION = build_action("read_file", {"path": "README.md"})


def test_requires_explicit_https_endpoint_and_key():
    with pytest.raises(Ai4ConfigError):
        Ai4Authorizer.from_env({})
    with pytest.raises(Ai4ConfigError):
        Ai4Authorizer.from_env({"AI4_ENDPOINT_URL": "http://authz.example.test", "AI4_API_KEY": "k"})
    with pytest.raises(Ai4ConfigError):
        Ai4Authorizer.from_env({"AI4_ENDPOINT_URL": URL})


def backed_by_reference(reference, seen):
    """A MockTransport that serves the wire protocol from a ReferenceAuthorizer."""

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = json.loads(request.content or b"{}")
        path = request.url.path
        if path == "/v1/health":
            return httpx.Response(200, json={"ok": True})
        if path == "/v1/keys":
            return httpx.Response(200, json=reference.public_keys())
        if path == "/v1/propose":
            p = reference.propose(body["action"])
            return httpx.Response(200, json={"proposal_id": p.proposal_id, "action_hash": p.action_hash,
                                             "decision": p.decision, "reason": p.reason,
                                             "expires_at": p.expires_at, "receipt": p.receipt})
        if path == "/v1/approve":
            return httpx.Response(200, json=reference.approve(body["proposal_id"], body["action_hash"],
                                                              body["ttl_seconds"]).as_dict())
        if path == "/v1/authorize":
            d = reference.authorize_execution(body["proposal_id"], body["action"])
            return httpx.Response(200, json={"allowed": d.allowed, "reason": d.reason, "receipt": d.receipt})
        return httpx.Response(404, json={"code": "NOT_FOUND"})

    return httpx.MockTransport(handler)


def test_round_trip_through_adapter_and_gate(workspace):
    seen = []
    adapter = Ai4Authorizer(URL, "demo-key-for-tests", transport=backed_by_reference(ReferenceAuthorizer(), seen))
    assert "demo-key" not in repr(adapter)
    gate = Gate(adapter, workspace)
    p = gate.propose("read_file", {"path": "README.md"})
    out = gate.execute(p["proposal_id"], "read_file", {"path": "README.md"})
    assert out["allowed"] and "calc" in out["result"]["content"]
    assert gate.execute(p["proposal_id"], "read_file", {"path": "README.md"})["reason"] == "ALREADY_CONSUMED"
    assert all(r.url.host == "authz.example.test" and r.url.scheme == "https" for r in seen)
    assert all(r.headers["authorization"] == "Bearer demo-key-for-tests" for r in seen)


def test_adapter_rejects_a_service_that_hashes_a_different_action():
    def handler(request):
        return httpx.Response(200, json={"proposal_id": "p", "action_hash": "0" * 64, "decision": "auto_allow"})

    adapter = Ai4Authorizer(URL, "k", transport=httpx.MockTransport(handler))
    with pytest.raises(AuthorizerError):
        adapter.propose(ACTION)


def test_gate_refuses_to_run_on_an_unverifiable_receipt(workspace):
    reference = ReferenceAuthorizer()
    impostor = ReferenceAuthorizer()  # signs with a key the service does not publish

    def handler(request):
        body = json.loads(request.content or b"{}")
        if request.url.path == "/v1/keys":
            return httpx.Response(200, json=reference.public_keys())
        if request.url.path == "/v1/propose":
            p = impostor.propose(body["action"])
            return httpx.Response(200, json={"proposal_id": p.proposal_id, "action_hash": p.action_hash,
                                             "decision": p.decision, "reason": p.reason, "expires_at": p.expires_at})
        d = impostor.authorize_execution(body["proposal_id"], body["action"])
        return httpx.Response(200, json={"allowed": d.allowed, "reason": d.reason, "receipt": d.receipt})

    gate = Gate(Ai4Authorizer(URL, "k", transport=httpx.MockTransport(handler)), workspace)
    p = gate.propose("read_file", {"path": "README.md"})
    out = gate.execute(p["proposal_id"], "read_file", {"path": "README.md"})
    assert not out["allowed"] and out["reason"] == "RECEIPT_UNVERIFIED" and out["result"] is None


def test_unreachable_service_fails_closed_by_default():
    down = httpx.MockTransport(lambda request: (_ for _ in ()).throw(httpx.ConnectError("down")))
    env = {"AUTHORIZER": "ai4", "AI4_ENDPOINT_URL": URL, "AI4_API_KEY": "k"}
    for extra in ({}, {"AI4_FALLBACK": "off"}, {"AI4_FALLBACK": ""}):
        auth = build_authorizer({**env, **extra}, ai4_kwargs={"transport": down})
        assert isinstance(auth, Ai4Authorizer)  # no silent swap to the reference authorizer
        with pytest.raises(AuthorizerError) as err:
            auth.propose(ACTION)
        assert err.value.backend == "ai4" and err.value.backend_failure and err.value.code == "BACKEND_UNAVAILABLE"


def test_default_is_reference():
    assert isinstance(build_authorizer({}), ReferenceAuthorizer)
    with pytest.raises(ValueError):
        build_authorizer({"AUTHORIZER": "other"})
