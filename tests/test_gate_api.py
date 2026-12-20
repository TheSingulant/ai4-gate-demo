"""The FastAPI gate end to end: propose, approve, execute, and the refusals."""

import pytest
from fastapi.testclient import TestClient

from gate_demo.api import create_app
from gate_demo.planner import ScriptedPlanner


@pytest.fixture
def client(gate):
    return TestClient(create_app(gate, planner_factory=ScriptedPlanner))


def commit_fix(client, gate):
    from gate_demo.workspace import CALC_FIXED

    for tool, args in [("write_file", {"path": "src/calc.py", "content": CALC_FIXED}),
                       ("git_commit", {"message": "fix add"})]:
        p = client.post("/propose", json={"tool": tool, "args": args}).json()
        assert p["decision"] == "auto_allow"
        out = client.post("/execute", json={"proposal_id": p["proposal_id"], "tool": tool, "args": args}).json()
        assert out["allowed"]
    return out["result"]["commit"]


def test_approve_then_execute_pushes_exact_commit(client, gate):
    sha = commit_fix(client, gate)
    args = {"remote": "origin", "branch": "main", "commit": sha}
    p = client.post("/propose", json={"tool": "git_push", "args": args}).json()
    assert p["decision"] == "needs_approval" and p["action"]["target"] == "origin/main"
    assert [x["proposal_id"] for x in client.get("/proposals").json()] == [p["proposal_id"]]
    a = client.post("/approve", json={"proposal_id": p["proposal_id"], "action_hash": p["action_hash"]})
    assert a.status_code == 200 and client.get("/proposals").json() == []
    out = client.post("/execute", json={"proposal_id": p["proposal_id"], "tool": "git_push", "args": args}).json()
    assert out["allowed"] and out["reason"] == "APPROVED"
    assert gate.workspace.remote_branch("origin", "main") == sha
    v = client.post("/verify", json={"receipt": out["receipt"]}).json()
    assert v["valid"] and "approver signature valid" in v["notes"]


def test_mutate_replay_and_unapproved_refused_over_http(client, gate):
    sha = commit_fix(client, gate)
    args = {"remote": "origin", "branch": "main", "commit": sha}
    p = client.post("/propose", json={"tool": "git_push", "args": args}).json()
    ex = lambda a: client.post("/execute", json={"proposal_id": p["proposal_id"], "tool": "git_push", "args": a}).json()
    assert ex(args)["reason"] == "NOT_APPROVED"
    client.post("/approve", json={"proposal_id": p["proposal_id"], "action_hash": p["action_hash"]})
    mutated = ex({**args, "remote": "mirror"})
    assert not mutated["allowed"] and mutated["reason"] == "ACTION_MISMATCH"
    assert gate.workspace.remote_branch("mirror", "main") is None
    assert ex(args)["allowed"]
    assert ex(args)["reason"] == "ALREADY_CONSUMED"
    assert all(client.post("/verify", json={"receipt": r}).json()["valid"] for r in client.get("/receipts").json())


def test_expired_approval_refused_over_http(client, gate, clock):
    sha = commit_fix(client, gate)
    args = {"remote": "origin", "branch": "main", "commit": sha}
    p = client.post("/propose", json={"tool": "git_push", "args": args}).json()
    client.post("/approve", json={"proposal_id": p["proposal_id"], "action_hash": p["action_hash"], "ttl_seconds": 5})
    clock.advance(5)
    out = client.post("/execute", json={"proposal_id": p["proposal_id"], "tool": "git_push", "args": args}).json()
    assert out["reason"] == "APPROVAL_EXPIRED" and gate.workspace.remote_branch("origin", "main") != sha


def test_bad_requests(client):
    assert client.post("/propose", json={"tool": "rm_rf", "args": {}}).status_code == 422
    assert client.post("/propose", json={"tool": "read_file", "args": {"path": 1}}).status_code == 422
    assert client.post("/approve", json={"proposal_id": "nope", "action_hash": "x"}).status_code == 409
    tampered = client.post("/verify", json={"receipt": {"receipt_version": "gate-receipt/1"}}).json()
    assert tampered["valid"] is False


def test_ui_and_keys_served(client):
    page = client.get("/")
    assert page.status_code == 200 and "Pending approvals" in page.text and "textContent" in page.text
    keys = client.get("/keys").json()
    assert len(keys["receipt_signer"]["public_key_hex"]) == 64


def test_agent_runs_and_waits_for_ui_approval(client, gate):
    import time

    assert client.post("/agent/run").json() == {"started": True}
    deadline = time.time() + 30
    approved = []
    # A person approves each pending action in the UI: the smoke script write, its run, then the push.
    while time.time() < deadline and len(approved) < 3:
        for p in client.get("/proposals").json():
            assert p["backend"] == "reference" and p["fallback"] is False
            client.post("/approve", json={"proposal_id": p["proposal_id"], "action_hash": p["action_hash"]})
            approved.append(p["action"]["target"])
        time.sleep(0.05)
    assert approved == ["scripts/smoke.py", "scripts/smoke.py", "origin/main"]
    while time.time() < deadline and client.get("/transcript").json()["agent_running"]:
        time.sleep(0.05)
    kinds = [(r["decision"], r["reason"]) for r in client.get("/receipts").json()]
    assert ("allowed", "APPROVED") in kinds and ("refused", "ACTION_MISMATCH") in kinds
    assert gate.workspace.remote_branch("mirror", "main") is None
