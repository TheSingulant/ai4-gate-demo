"""Independent verifier: accepts real receipts, rejects tampering, stays independent."""

import ast
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from gate_demo.tools import build_action
from gate_verify.verify import canonical, verify_receipt
from gate_demo.canonical import canonical_bytes

ROOT = Path(__file__).resolve().parents[1]
PUSH = build_action("git_push", {"remote": "origin", "branch": "main", "commit": "d" * 40})


@pytest.fixture
def receipt(authorizer):
    proposal = authorizer.propose(PUSH)
    authorizer.approve(proposal.proposal_id, proposal.action_hash)
    return authorizer.authorize_execution(proposal.proposal_id, PUSH).receipt


def test_valid_receipt(receipt, signer_hex, approver_hex):
    result = verify_receipt(receipt, signer_hex, approver_hex)
    assert result.valid, result.errors
    assert result.summary["decision"] == "allowed" and result.summary["target"] == "origin/main"


@pytest.mark.parametrize("mutate", [
    lambda r: r["action"]["args"].__setitem__("commit", "e" * 40),
    lambda r: r.__setitem__("decision", "refused"),
    lambda r: r.__setitem__("reason", "POLICY_ALLOW"),
    lambda r: r.__setitem__("issued_at", "2030-01-01T00:00:00Z"),
    lambda r: r.__setitem__("signature", r["signature"][:-4] + "AAA="),
    lambda r: r["approval"].__setitem__("expires_at", "2099-01-01T00:00:00Z"),
    lambda r: r.__setitem__("extra", "x"),
    lambda r: r.pop("nonce"),
])
def test_tampered_receipt_rejected(receipt, signer_hex, approver_hex, mutate):
    forged = copy.deepcopy(receipt)
    mutate(forged)
    assert not verify_receipt(forged, signer_hex, approver_hex).valid


def test_wrong_trusted_key_rejected(receipt):
    other = "11" * 32
    result = verify_receipt(receipt, other)
    assert not result.valid and any("SIGNER_MISMATCH" in e for e in result.errors)


def test_verifier_canonical_matches_gate_canonical(receipt):
    assert canonical(receipt) == canonical_bytes(receipt)
    sample = {"z": [1, -2, "a\tb\u2028", None, False], "a": {"k": "\u00e9\x7f\x1f"}}
    assert canonical(sample) == canonical_bytes(sample)


def test_cli_exit_codes(receipt, signer_hex, tmp_path):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(receipt))
    forged = copy.deepcopy(receipt)
    forged["action"]["target"] = "mirror/main"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(forged))
    run = lambda *a: subprocess.run([sys.executable, str(ROOT / "verify.py"), *a], capture_output=True, text=True)
    ok = run(str(good), "--trusted-key", signer_hex)
    assert ok.returncode == 0 and ok.stdout.startswith("VALID")
    assert "does not prove the tool ran" in ok.stdout
    assert run(str(bad), "--trusted-key", signer_hex).returncode == 1
    assert run(str(good), "--trusted-key", "zz").returncode == 2
    parsed = json.loads(run(str(good), "--trusted-key", signer_hex, "--json").stdout)
    assert parsed["valid"] is True


def test_verifier_imports_nothing_from_the_gate():
    allowed_roots = {"__future__", "argparse", "base64", "binascii", "hashlib", "json", "sys", "dataclasses",
                     "typing", "cryptography"}
    for path in [ROOT / "src" / "gate_verify" / "verify.py", ROOT / "src" / "gate_verify" / "__init__.py"]:
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                roots = {(node.module or "").split(".")[0]}
            else:
                continue
            assert roots <= allowed_roots, f"{path.name} imports {roots - allowed_roots}"
