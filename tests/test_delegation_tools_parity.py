"""Section 6.2 parity. This is the only test allowed to import both packages."""

from __future__ import annotations

import hashlib
import random

import pytest

from gate_demo.canonical import action_hash as demo_action_hash
from gate_demo.policy import Policy
from gate_demo.tools import TOOLS, ToolError, build_action
from gate_demo.workspace import REMOTES
from gate_verify.delegation_common import REMOTES as DELEGATION_REMOTES
from gate_verify.delegation_common import TOOL_SPECS, Ok, action_hash, derive_action
from gate_verify.verify import canonical

ROOT_POLICY = __import__("pathlib").Path(__file__).resolve().parents[1] / "policy" / "default.json"


def test_m17_tool_sets_and_corpus_match_build_action():
    assert set(TOOL_SPECS) == set(TOOLS)
    for name, spec in TOOL_SPECS.items():
        assert set(spec.params) == set(TOOLS[name].params)
    assert DELEGATION_REMOTES == REMOTES
    rng = random.Random(0)
    tools = list(TOOLS)
    accepted = 0
    rejected = 0
    samples = []
    valid_values = {
        "path": ["README.md", "src/gate_demo/tools.py", "scripts/demo.py"],
        "content": ["hello", "a\nb"],
        "message": ["pin it", ""],
        "remote": ["origin", "mirror", "upstream"],
        "branch": ["main", "feature/delegation", "+main", "main.lock"],
        "commit": ["0123456789abcdef0123456789abcdef01234567", "ABCDEF", "short"],
        "to": ["team@example.test", "not-an-email"],
        "body": ["status", "x"],
    }
    while len(samples) < 500:
        tool = rng.choice(tools)
        params = list(TOOLS[tool].params)
        mode = rng.randrange(4)
        if mode == 0:
            args = {name: rng.choice(valid_values.get(name, ["x"])) for name in params}
        elif mode == 1 and params:
            args = {name: rng.choice(valid_values.get(name, ["x"])) for name in params if rng.random() < 0.7}
        elif mode == 2:
            args = {name: rng.choice(valid_values.get(name, ["x"])) for name in params}
            args["force"] = "true"
        else:
            args = {name: 1 for name in params}
        samples.append((tool, args))
    for tool, args in samples:
        derived = derive_action(tool, args)
        try:
            built = build_action(tool, args)
        except ToolError:
            assert not isinstance(derived, Ok)
            rejected += 1
            continue
        if isinstance(derived, Ok):
            assert derived.value.as_dict() == built
            assert action_hash(derived.value) == demo_action_hash(built)
            assert hashlib.sha256(canonical(built)).hexdigest() == action_hash(derived.value)
            accepted += 1
        else:
            # Delegation may reject more than build_action, never less.
            rejected += 1
    assert accepted > 0 and rejected > 0
    assert accepted + rejected == 500


def test_m18_git_push_origin_main_still_needs_approval():
    derived = derive_action("git_push", {
        "remote": "origin",
        "branch": "main",
        "commit": "0123456789abcdef0123456789abcdef01234567",
    })
    assert isinstance(derived, Ok)
    policy = Policy.load(ROOT_POLICY)
    result = policy.evaluate(derived.value.as_dict())
    assert result.decision == "needs_approval"


def test_parity_file_is_the_only_bridge():
    """gate_demo must not import delegation. The parity test may import both."""
    import ast
    root = __import__("pathlib").Path(__file__).resolve().parents[1] / "src" / "gate_demo"
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            assert not any(name.startswith("gate_verify.delegation") or name.startswith("gate_verify.ed25519") for name in names)
