"""Groups F, I, J, M, O, and T through the orchestrator, plus the fail-closed demo."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from gate_verify.delegation_common import REQUEST_EXTERNAL, external_code_for
from gate_verify.delegation_gate import DelegationGate, external_body
from gate_verify.delegation_state import MemoryDelegationState
from gate_verify.verify import canonical
from tests.delegation_fail_closed_demo import run_cases
from tests.delegation_fixtures import (
    NOW,
    assert_permitted,
    assert_rejected,
    build_world,
    credential_bytes,
    credential_document,
    fresh_proof,
    proof_bytes,
    public_key,
    snapshot_bytes,
    snapshot_document,
    format_timestamp,
    epoch,
)

ROOT = Path(__file__).resolve().parents[1]


def _check(world, raw, proof, now=NOW, request_id="request-baseline-0001", tool="read_file", args=None, action=None):
    if args is None:
        args = {"path": "README.md"}
    return world.gate.check(
        raw, proof, tool=tool, args=args, request_id=request_id, now=now, action=action,
    )


def test_fail_closed_demo_cases():
    lines = run_cases()
    assert any("malformed_credential" in line and "DLG_CRED_MALFORMED" in line for line in lines)
    assert any("expired_credential" in line and "DLG_CRED_EXPIRED" in line for line in lines)
    assert any("replayed_credential_id" in line and "DLG_CREDENTIAL_ID_CONFLICT" in line for line in lines)
    assert any("revoked_credential" in line and "DLG_REVOKED" in line for line in lines)
    assert any("invalid_signature" in line and "DLG_CRED_BAD_SIGNATURE" in line for line in lines)
    assert any("registry_digest_mismatch" in line and "DLG_REGISTRY_CHANGED" in line for line in lines)
    assert any("clock_rollback" in line and "DLG_CLOCK_ROLLBACK" in line for line in lines)
    assert any("equivocation_latched" in line and "DLG_STATE_LATCHED" in line for line in lines)
    assert all("execution_authorized=false" in line for line in lines)


def test_f03_missing_snapshot(tmp_path):
    world = build_world(tmp_path, ingest=False)
    decision = _check(world, credential_bytes(world.credential), proof_bytes(world.proof))
    assert_rejected(world.gate, decision, "DLG_REVOCATION_MISSING")


def test_f15_revoked_consumes_no_nonce(tmp_path):
    world = build_world(tmp_path)
    snap = snapshot_document(sequence=6, revoked=[world.credential["credential_id"]])
    assert world.gate.ingest_revocation(snapshot_bytes(snap), NOW).ok
    decision = _check(
        world, credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="99" * 16, request_id="request-revoked-0009", now=NOW),
        request_id="request-revoked-0009",
    )
    assert_rejected(world.gate, decision, "DLG_REVOKED")
    count = world.state._conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0]
    ids = world.state._conn.execute("SELECT COUNT(*) FROM credential_ids").fetchone()[0]
    assert count == 0 and ids == 0


def test_i01_missing_proof_and_replay(tmp_path):
    world = build_world(tmp_path)
    raw = credential_bytes(world.credential)
    missing = _check(world, raw, b"")
    assert_rejected(world.gate, missing, "DLG_PROOF_MISSING")
    proof = fresh_proof(world.credential, nonce="12" * 16, request_id="request-replay-000001", now=NOW)
    assert_permitted(world.gate, _check(world, raw, proof, request_id="request-replay-000001"))
    assert_rejected(world.gate, _check(world, raw, proof, request_id="request-replay-000001"), "DLG_REPLAYED")


def test_i04_replay_after_expiry_is_stale(tmp_path):
    world = build_world(tmp_path)
    raw = credential_bytes(world.credential)
    proof = fresh_proof(world.credential, nonce="13" * 16, request_id="request-stale-0000001", now=NOW)
    assert_permitted(world.gate, _check(world, raw, proof, request_id="request-stale-0000001"))
    later = NOW + 61
    snap = snapshot_document(sequence=6, issued_at=format_timestamp(later), next_update=format_timestamp(later + 3500))
    assert world.gate.ingest_revocation(snapshot_bytes(snap), later).ok
    assert_rejected(
        world.gate,
        _check(world, raw, proof, now=later, request_id="request-stale-0000001"),
        "DLG_PROOF_STALE",
    )


def test_h14_target_mismatch_and_extra_arg(tmp_path):
    world = build_world(tmp_path)
    raw = credential_bytes(world.credential)
    extra = _check(
        world, raw,
        fresh_proof(world.credential, nonce="14" * 16, request_id="request-extra-0000001", now=NOW),
        request_id="request-extra-0000001",
        args={"path": "README.md", "approved": "yes"},
    )
    assert_rejected(world.gate, extra, "DLG_ACTION_ARGS_INVALID")
    proof = fresh_proof(world.credential, nonce="15" * 16, request_id="request-target-000001", now=NOW)
    bad_action = {"tool": "read_file", "args": {"path": "README.md"}, "target": "elsewhere"}
    mismatch = _check(world, raw, proof, request_id="request-target-000001", action=bad_action)
    assert_rejected(world.gate, mismatch, "DLG_ACTION_TARGET_MISMATCH")


def test_m_git_push_and_message_constraints(tmp_path):
    from tests.delegation_fixtures import credential_document as cred
    scopes = [{"tool": "git_push", "args": {"remote": {"eq": "origin"}, "branch": {"eq": "main"}, "commit": {"eq": "0123456789abcdef0123456789abcdef01234567"}}}]
    document = cred(credential_id="c" * 32, scopes=scopes)
    world = build_world(tmp_path)
    args = {"remote": "origin", "branch": "main", "commit": "0123456789abcdef0123456789abcdef01234567"}
    raw = credential_bytes(document)
    proof = fresh_proof(document, nonce="16" * 16, request_id="request-push-00000001", now=NOW, tool="git_push", args=args)
    assert_permitted(world.gate, _check(world, raw, proof, request_id="request-push-00000001", tool="git_push", args=args))
    other = dict(args)
    other["commit"] = "ffffffffffffffffffffffffffffffffffffffff"
    denied = _check(
        world, raw,
        fresh_proof(document, nonce="17" * 16, request_id="request-push-00000002", now=NOW, tool="git_push", args=other),
        request_id="request-push-00000002", tool="git_push", args=other,
    )
    assert_rejected(world.gate, denied, "DLG_SCOPE_NOT_PERMITTED")


def test_o01_mapping_is_total_and_unique():
    assert len(REQUEST_EXTERNAL) == len(set(REQUEST_EXTERNAL))
    for code, external in REQUEST_EXTERNAL.items():
        assert external_code_for(code) == external
        assert external in {"DELEGATION_REQUIRED", "DELEGATION_REJECTED", "DELEGATION_UNAVAILABLE"}


def test_o03_o05_same_external_body_and_evidence_hygiene(tmp_path):
    world = build_world(tmp_path)
    raw = credential_bytes(world.credential)
    cases = []
    expired = credential_document(
        credential_id="d" * 32,
        expires_at=format_timestamp(epoch("2026-10-28T20:00:00Z") + 90),
    )
    cases.append(_check(
        world, credential_bytes(expired),
        fresh_proof(expired, nonce="18" * 16, request_id="request-o03-expired01", now=NOW + 90),
        request_id="request-o03-expired01", now=NOW + 90,
    ))
    assert_permitted(world.gate, _check(
        world, raw, fresh_proof(world.credential, nonce="19" * 16, request_id="request-o03-ok000001", now=NOW + 90),
        request_id="request-o03-ok000001", now=NOW + 90,
    ))
    cases.append(_check(
        world, raw, fresh_proof(world.credential, nonce="19" * 16, request_id="request-o03-ok000001", now=NOW + 90),
        request_id="request-o03-ok000001", now=NOW + 90,
    ))
    over = _check(
        world, raw, fresh_proof(world.credential, nonce="1a" * 16, request_id="request-o03-over0001", now=NOW + 90, tool="run_tests", args={}),
        request_id="request-o03-over0001", now=NOW + 90, tool="run_tests", args={},
    )
    cases.append(over)
    bodies = [canonical(external_body(item)) for item in cases]
    assert len(set(len(body) for body in bodies)) == 1
    for item in cases:
        body = external_body(item)
        assert set(body) == {"error", "evidence_id", "execution_authorized"}
        assert body["execution_authorized"] is False
        assert "DLG_" not in canonical(body).decode()
    row = world.gate.state.read_evidence(over.evidence_id)
    assert row["credential_id"] == world.credential["credential_id"]
    assert "README" not in canonical(row).decode()
    assert row["execution_authorized"] is False


def test_o06_evidence_write_failure_keeps_the_rejection(tmp_path):
    world = build_world(tmp_path)
    world.state.failpoint = "rejection_evidence"
    decision = _check(world, b"{", proof_bytes(world.proof))
    assert decision.permitted is False
    assert decision.external_code == "DELEGATION_REJECTED"
    assert decision.execution_authorized is False
    assert world.gate.state.read_evidence(decision.evidence_id) is None


def test_o08_evidence_ids_are_random(tmp_path):
    world = build_world(tmp_path)
    seen = set()
    for index in range(50):
        decision = _check(world, b"", b"", request_id=f"request-o08-{index:05d}")
        assert len(decision.evidence_id) == 32
        assert decision.evidence_id not in seen
        seen.add(decision.evidence_id)
        assert decision.evidence_id not in (b"".hex())


def test_t01_t03_downstream_failure_keeps_the_nonce(tmp_path):
    world = build_world(tmp_path)
    raw = credential_bytes(world.credential)
    proof = fresh_proof(world.credential, nonce="1b" * 16, request_id="request-down-0000001", now=NOW)
    decision = _check(world, raw, proof, request_id="request-down-0000001")
    assert_permitted(world.gate, decision)
    evidence_id = world.gate._new_evidence_id()
    linked = world.state.record_downstream_failure(
        accepted_evidence_id=decision.evidence_id,
        stage="assessment_build",
        error_class="AssessmentStoreError",
        now=NOW,
        evidence_id=evidence_id,
    )
    assert linked == evidence_id
    row = world.state.read_evidence(evidence_id)
    assert row["outcome"] == "downstream_failed"
    assert row["nonce_consumed"] is True
    assert row["stage"] == "assessment_build"
    assert "traceback" not in canonical(row).decode().lower()
    assert world.state._conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0] == 1
    assert_rejected(world.gate, _check(world, raw, proof, request_id="request-down-0000001"), "DLG_REPLAYED")
    proof2 = fresh_proof(world.credential, nonce="1c" * 16, request_id="request-down-0000001", now=NOW)
    assert_permitted(world.gate, _check(world, raw, proof2, request_id="request-down-0000001"))


def test_t04_t05_downstream_best_effort(tmp_path):
    world = build_world(tmp_path)
    assert world.state.record_downstream_failure(
        accepted_evidence_id="ab" * 16, stage="nope", error_class="bad class", now=NOW, evidence_id="cd" * 16,
    ) is None
    raw = credential_bytes(world.credential)
    decision = _check(
        world, raw, fresh_proof(world.credential, nonce="1d" * 16, request_id="request-down-0000002", now=NOW),
        request_id="request-down-0000002",
    )
    nonce_count = world.state._conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0]
    world.state.close()
    import sqlite3
    world.state._conn = sqlite3.connect(f"file:{world.path}?mode=ro", uri=True, isolation_level=None)
    assert world.state.record_downstream_failure(
        accepted_evidence_id=decision.evidence_id, stage="sign", error_class="OSError",
        now=NOW, evidence_id="ee" * 16,
    ) is None
    world.state.close()
    world.state._conn = sqlite3.connect(world.path, isolation_level=None)
    world.state._conn.row_factory = sqlite3.Row
    assert world.state._conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0] == nonce_count
    weird = world.state.record_downstream_failure(
        accepted_evidence_id=decision.evidence_id, stage="not-a-stage", error_class="has spaces",
        now=NOW, evidence_id="ff" * 16,
    )
    assert weird == "ff" * 16
    row = world.state.read_evidence(weird)
    assert row["stage"] == "other" and row["error_class"] == "other"


def test_t06_no_statement_against_nonce_or_ids(tmp_path):
    world = build_world(tmp_path)
    decision = _check(
        world, credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="1e" * 16, request_id="request-down-0000003", now=NOW),
        request_id="request-down-0000003",
    )
    traced = []
    world.state.set_trace(traced.append)
    world.state.record_downstream_failure(
        accepted_evidence_id=decision.evidence_id, stage="meter", error_class="MeteringUnavailable",
        now=NOW, evidence_id="a1" * 16,
    )
    world.state.set_trace(None)
    blob = "\n".join(traced).lower()
    assert "replay_nonces" not in blob and "credential_ids" not in blob


def test_j06_docstrings_and_admin_isolation():
    gate = (ROOT / "src" / "gate_verify" / "delegation_gate.py").read_text().lower()
    state = (ROOT / "src" / "gate_verify" / "delegation_state.py").read_text().lower()
    assert "offline" in gate and "stateful" in gate
    assert "offline" in state and "stateful" in state
    for relative in ("delegation_gate.py", "delegation_state.py"):
        tree = ast.parse((ROOT / "src" / "gate_verify" / relative).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert "delegation_admin" not in (node.module or "")
    demo = ROOT / "src" / "gate_demo"
    for path in demo.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert "delegation_admin" not in (node.module or "")
                assert not any(alias.name in {"apply_registry_change", "clear_latch"} for alias in node.names)


def test_memory_state_is_refused(tmp_path):
    world = build_world(tmp_path, ingest=False)
    with pytest.raises(Exception):
        DelegationGate(world.registry, world.ctx, MemoryDelegationState(), require_durable=True)
    with pytest.raises(TypeError):
        DelegationGate(world.registry, world.ctx, world.state, t_back=30)


def test_execution_authorized_constant(tmp_path):
    world = build_world(tmp_path)
    decision = _check(
        world, credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="1f" * 16, request_id="request-exec-00000001", now=NOW),
        request_id="request-exec-00000001",
    )
    assert decision.execution_authorized is False
    for row in world.state.list_evidence():
        assert row["execution_authorized"] is False
