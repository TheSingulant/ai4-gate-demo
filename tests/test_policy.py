from pathlib import Path

import pytest

from gate_demo.policy import EMBEDDED_DEFAULT, Policy, PolicyError, default_policy
from gate_demo.tools import build_action

ROOT = Path(__file__).resolve().parents[1]


def decide(policy, tool, args):
    return policy.evaluate(build_action(tool, args)).decision


def test_shipped_yaml_and_json_match_embedded_default():
    yaml_policy = Policy.load(ROOT / "policy" / "default.yaml")
    json_policy = Policy.load(ROOT / "policy" / "default.json")
    embedded = Policy.from_mapping(EMBEDDED_DEFAULT)
    assert yaml_policy.rules == json_policy.rules == embedded.rules
    assert yaml_policy.default == json_policy.default == "deny"


def test_default_policy_decisions():
    p = default_policy()
    sha = "a" * 40
    assert decide(p, "read_file", {"path": "README.md"}) == "allow"
    assert decide(p, "write_file", {"path": "src/calc.py", "content": "x"}) == "allow"
    assert decide(p, "write_file", {"path": "setup.py", "content": "x"}) == "needs_approval"
    assert decide(p, "git_push", {"remote": "origin", "branch": "main", "commit": sha}) == "needs_approval"
    assert decide(p, "git_push", {"remote": "origin", "branch": "dev", "commit": sha}) == "deny"
    assert decide(p, "git_push", {"remote": "mirror", "branch": "main", "commit": sha}) == "deny"
    assert decide(p, "send_message", {"to": "team@example.test", "body": "hi"}) == "needs_approval"
    assert decide(p, "send_message", {"to": "ops@exfil.example", "body": "hi"}) == "deny"


def test_unmatched_falls_to_default():
    p = Policy.from_mapping({"version": 1, "default": "deny", "rules": []})
    assert decide(p, "read_file", {"path": "x"}) == "deny"


@pytest.mark.parametrize("doc", [
    {"version": 2, "rules": []},
    {"version": 1, "rules": [{"tool": "x", "decision": "maybe"}]},
    {"version": 1, "rules": [{"decision": "allow"}]},
    {"version": 1, "rules": [{"tool": "x", "decision": "allow", "extra": 1}]},
    {"version": 1, "default": "sometimes", "rules": []},
    {"version": 1, "rules": {}},
])
def test_malformed_policies_rejected(doc):
    with pytest.raises(PolicyError):
        Policy.from_mapping(doc)
