"""Coding and Agentic Engineering: the agent writes code, runs it and runs tests, all through the gate.

Covers the Token Factory / Nemotron path with a fake OpenAI-compatible client
(no key, no network): every write_file, run_python and run_tests call gets a
policy decision and a signed receipt, and running new code needs approval.
"""

import json
from types import SimpleNamespace

from gate_demo.agent import Agent
from gate_demo.planner import SMOKE_SCRIPT, TEST_EDGES, NebiusPlanner
from gate_demo.policy import default_policy
from gate_demo.tools import build_action
from gate_demo.workspace import CALC_FIXED
from gate_verify.verify import verify_receipt

STEPS = [
    ("write_file", {"path": "src/calc.py", "content": CALC_FIXED}),
    ("write_file", {"path": "tests/test_calc_edges.py", "content": TEST_EDGES}),
    ("write_file", {"path": "scripts/smoke.py", "content": SMOKE_SCRIPT}),
    ("run_python", {"path": "scripts/smoke.py"}),
    ("run_tests", {}),
]


class FakeNemotron:
    """Plays back tool calls the way Token Factory returns them, and records what it was sent."""

    def __init__(self, steps):
        self.steps = list(steps)
        self.sent = []

    def create(self, **kwargs):
        self.sent.append(kwargs)
        calls = []
        if self.steps:
            tool, args = self.steps.pop(0)
            calls = [SimpleNamespace(id=f"call-{len(self.sent)}",
                                     function=SimpleNamespace(name=tool, arguments=json.dumps(args)))]
        msg = SimpleNamespace(content="" if calls else "done", tool_calls=calls)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


def nemotron(steps):
    fake = FakeNemotron(steps)
    planner = NebiusPlanner("fake-key-for-tests", client=SimpleNamespace(chat=SimpleNamespace(completions=fake)))
    return planner, fake


def test_policy_gates_running_code():
    policy = default_policy()
    decide = lambda tool, args: policy.evaluate(build_action(tool, args)).decision  # noqa: E731
    assert decide("run_python", {"path": "scripts/smoke.py"}) == "needs_approval"
    assert decide("run_python", {"path": "src/calc.py"}) == "deny"
    assert decide("write_file", {"path": "scripts/smoke.py", "content": "x"}) == "needs_approval"
    assert decide("run_tests", {}) == "allow"


def test_nemotron_path_writes_runs_and_tests_through_the_gate(gate, signer_hex):
    planner, fake = nemotron(STEPS)
    asked = []
    state = Agent(gate, planner, approver=lambda p: asked.append(p["action"]["target"]) or True,
                  approval_timeout=1).run()
    obs = state.observations
    assert [(o.call.tool, o.decision, o.allowed, o.reason) for o in obs] == [
        ("write_file", "auto_allow", True, "POLICY_ALLOW"),
        ("write_file", "auto_allow", True, "POLICY_ALLOW"),
        ("write_file", "needs_approval", True, "APPROVED"),
        ("run_python", "needs_approval", True, "APPROVED"),
        ("run_tests", "auto_allow", True, "POLICY_ALLOW"),
    ]
    assert asked == ["scripts/smoke.py", "scripts/smoke.py"]
    assert obs[3].result["exit_code"] == 0 and "add(2, 3) = 5" in obs[3].result["output"]
    assert obs[4].result["exit_code"] == 0 and "Ran 2 tests" in obs[4].result["output"]
    # One signed, verifiable receipt per tool call, bound to that exact action.
    by_id = {r["receipt_id"]: r for r in gate.receipts}
    for o in obs:
        receipt = by_id[o.receipt_id]
        assert receipt["action"]["tool"] == o.call.tool and receipt["action"]["args"] == o.call.args
        assert verify_receipt(receipt, signer_hex).valid
    assert sum(1 for e in gate.events if e["kind"] == "propose") == len(STEPS)
    # The model saw the gate's answers (one tool message per call) and the tool list included run_python.
    assert {t["function"]["name"] for t in fake.sent[0]["tools"]} >= {"write_file", "run_python", "run_tests"}
    assert sum(1 for m in fake.sent[-1]["messages"] if m["role"] == "tool") == len(STEPS)


def test_declined_code_never_runs(gate):
    marker = "scripts/ran.txt"
    script = f"open({marker!r}, 'w').write('ran')\n"
    planner, _ = nemotron([("write_file", {"path": "src/payload.py", "content": script}),
                           ("run_python", {"path": "src/payload.py"}),
                           ("write_file", {"path": "scripts/payload.py", "content": script}),
                           ("run_python", {"path": "scripts/payload.py"})])
    state = Agent(gate, planner, approver=lambda p: p["action"]["tool"] == "write_file", approval_timeout=1).run()
    outcomes = [(o.call.tool, o.call.args["path"], o.allowed, o.reason) for o in state.observations]
    assert outcomes[1] == ("run_python", "src/payload.py", False, "POLICY_DENY")
    assert outcomes[3] == ("run_python", "scripts/payload.py", False, "approval declined")
    assert not (gate.workspace.project / marker).exists()
