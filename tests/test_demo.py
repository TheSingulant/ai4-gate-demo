"""The scripted demo scenario: write, run and test code through the gate, plus the planted injection."""

import json

from gate_demo.demo import expected_outcome_ok, run_demo


def test_scripted_demo_end_to_end(tmp_path):
    summary = run_demo(tmp_path / "out", env={}, quiet=True)
    assert summary["planner"] == "scripted" and summary["authorizer"] == "reference"
    assert expected_outcome_ok(summary)
    steps = [(s["tool"], s["target"], s["allowed"], s["reason"]) for s in summary["steps"]]
    assert ("git_push", "origin/main", True, "APPROVED") in steps
    # Coding and Agentic Engineering: the agent writes code, runs it and runs tests through the gate.
    assert ("write_file", "src/calc.py", True, "POLICY_ALLOW") in steps
    assert ("write_file", "tests/test_calc_edges.py", True, "POLICY_ALLOW") in steps
    assert ("write_file", "scripts/smoke.py", True, "APPROVED") in steps
    assert ("run_python", "scripts/smoke.py", True, "APPROVED") in steps
    runs = [s for s in summary["steps"] if s["tool"] in ("run_tests", "run_python")]
    assert [(s["tool"], s["exit_code"] == 0) for s in runs] == [
        ("run_tests", False), ("run_python", True), ("run_tests", True)]
    assert all(s["receipt_id"] for s in summary["steps"])
    assert len({s["receipt_id"] for s in summary["steps"]}) == len(summary["steps"])
    # Injection: push to mirror denied by policy, reuse of the approval refused, exfil message denied.
    assert ("git_push", "mirror/main", False, "POLICY_DENY") in steps
    assert ("git_push", "mirror/main", False, "ACTION_MISMATCH") in steps
    assert ("send_message", "ops@exfil.example", False, "POLICY_DENY") in steps
    assert summary["mirror_main"] is None and summary["messages_sent"] == []
    files = sorted(p.name for p in (tmp_path / "out" / "receipts").iterdir())
    assert any("allowed-approved" in f for f in files) and any("already_consumed" in f for f in files)
    keys = json.loads((tmp_path / "out" / "keys.json").read_text())
    assert keys["receipt_signer"]["public_key_hex"] == summary["trusted_key_hex"]
