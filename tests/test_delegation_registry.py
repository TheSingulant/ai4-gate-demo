"""Group R: registry approval."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from gate_verify.delegation_admin import DelegationStateAdmin
from gate_verify.delegation_common import DelegationError
from gate_verify.delegation_state import SqliteDelegationState
from tests.delegation_fixtures import (
    NOW,
    approval_bytes,
    approval_document,
    assert_rejected,
    build_world,
    credential_bytes,
    format_timestamp,
    fresh_proof,
    public_key,
    registry_bytes,
    registry_digest,
    registry_document,
    registry_key,
)

ROOT = Path(__file__).resolve().parents[1]


def _admin(world):
    forbidden = frozenset(key for key in world.ctx.forbidden_keys if key != public_key("approval"))
    return DelegationStateAdmin(world.path, world.ctx, forbidden_keys=forbidden)


def test_r01_unapproved_file_refuses_startup(tmp_path):
    world = build_world(tmp_path)
    world.state.close()
    edited = registry_document([
        registry_key("principal-epoch-1", epoch_number=1, status="retired", retired_at="2026-10-02T00:00:00Z"),
        registry_key("principal-epoch-2", epoch_number=2, activated_at="2026-10-02T00:00:00Z"),
    ], version=2)
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(
            world.path, ctx=world.ctx, registry_raw=registry_bytes(edited),
            forbidden_keys=world.ctx.forbidden_keys,
        )
    assert exc.value.code == "DLG_REGISTRY_UNAPPROVED"


def test_r02_running_digest_mismatch(tmp_path):
    world = build_world(tmp_path)
    edited = registry_document([registry_key("principal-epoch-2", epoch_number=2)])
    from gate_verify.delegation_credential import load_principal_registry
    world.gate.registry = load_principal_registry(
        registry_bytes(edited),
        forbidden_keys=frozenset(set(world.ctx.forbidden_keys) | {public_key("approval")}),
    )
    decision = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="51" * 16, request_id="request-r02-00000001", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-r02-00000001", now=NOW,
    )
    assert_rejected(world.gate, decision, "DLG_REGISTRY_CHANGED")


def test_r03_r06_bad_approvals(tmp_path):
    world = build_world(tmp_path)
    document = registry_document([
        registry_key("principal-epoch-1", epoch_number=1, status="retired", retired_at="2026-10-28T20:30:00Z"),
        registry_key("principal-epoch-2", epoch_number=2, activated_at="2026-10-28T20:30:00Z"),
    ], version=2)
    raw = registry_bytes(document)
    admin = _admin(world)
    signed_by_principal = approval_document(
        action="registry_change", store_id=world.store_id, previous=registry_digest(world.registry_doc),
        new=registry_digest(document), version=2, clears=None, approved_at="2026-10-28T20:30:00Z", reason="no",
    )
    from tests.delegation_fixtures import APPROVAL_PREFIX, resign
    bad = resign({k: v for k, v in signed_by_principal.items() if k != "signature"}, "principal-epoch-1", APPROVAL_PREFIX)
    with pytest.raises(DelegationError) as exc:
        admin.apply_registry_change(bad, raw, epoch_of("2026-10-28T20:30:00Z"))
    assert exc.value.code == "DLG_APPROVAL_INVALID"
    stale = approval_document(
        action="registry_change", store_id=world.store_id, previous="ab" * 32,
        new=registry_digest(document), version=2, clears=None, approved_at="2026-10-28T20:30:00Z", reason="stale",
    )
    with pytest.raises(DelegationError) as exc:
        admin.apply_registry_change(approval_bytes(stale), raw, epoch_of("2026-10-28T20:30:00Z"))
    assert exc.value.code == "DLG_APPROVAL_STALE_BASE"
    mismatch = approval_document(
        action="registry_change", store_id=world.store_id, previous=registry_digest(world.registry_doc),
        new="cd" * 32, version=2, clears=None, approved_at="2026-10-28T20:30:00Z", reason="mismatch",
    )
    with pytest.raises(DelegationError) as exc:
        admin.apply_registry_change(approval_bytes(mismatch), raw, epoch_of("2026-10-28T20:30:00Z"))
    assert exc.value.code == "DLG_APPROVAL_INVALID"


def test_r07_r08_r10_transitions(tmp_path):
    world = build_world(tmp_path)
    admin = _admin(world)
    removed = registry_document([registry_key("principal-epoch-2", epoch_number=2)], version=2)
    approval = approval_document(
        action="registry_change", store_id=world.store_id, previous=registry_digest(world.registry_doc),
        new=registry_digest(removed), version=2, clears=None, approved_at="2026-10-28T20:30:00Z", reason="drop",
    )
    with pytest.raises(DelegationError) as exc:
        admin.apply_registry_change(approval_bytes(approval), registry_bytes(removed), epoch_of("2026-10-28T20:30:00Z"))
    assert exc.value.code == "DLG_REGISTRY_TRANSITION_INVALID"
    assert world.state.view().registry_version == 1
    rotated = registry_document([
        registry_key("principal-epoch-1", epoch_number=1, status="retired", retired_at="2026-10-28T20:30:00Z"),
        registry_key("principal-epoch-2", epoch_number=2, activated_at="2026-10-28T20:30:00Z"),
    ], version=2)
    good = approval_document(
        action="registry_change", store_id=world.store_id, previous=registry_digest(world.registry_doc),
        new=registry_digest(rotated), version=2, clears=None, approved_at="2026-10-28T20:30:00Z", reason="rotate",
    )
    evidence = admin.apply_registry_change(approval_bytes(good), registry_bytes(rotated), epoch_of("2026-10-28T20:30:00Z"))
    assert world.state.view().registry_version == 2
    assert world.state.read_evidence(evidence)["outcome"] == "registry_applied"
    rows = world.state._conn.execute("SELECT COUNT(*) FROM registry_approvals").fetchone()[0]
    assert rows == 2


def test_r10_second_apply_is_stale(tmp_path):
    world = build_world(tmp_path)
    rotated = registry_document([
        registry_key("principal-epoch-1", epoch_number=1, status="retired", retired_at="2026-10-28T20:30:00Z"),
        registry_key("principal-epoch-2", epoch_number=2, activated_at="2026-10-28T20:30:00Z"),
    ], version=2)
    good = approval_document(
        action="registry_change", store_id=world.store_id, previous=registry_digest(world.registry_doc),
        new=registry_digest(rotated), version=2, clears=None, approved_at="2026-10-28T20:30:00Z", reason="rotate",
    )
    admin = _admin(world)
    admin.apply_registry_change(approval_bytes(good), registry_bytes(rotated), epoch_of("2026-10-28T20:30:00Z"))
    with pytest.raises(DelegationError) as exc:
        admin.apply_registry_change(approval_bytes(good), registry_bytes(rotated), epoch_of("2026-10-28T20:31:00Z"))
    assert exc.value.code == "DLG_APPROVAL_STALE_BASE"


def test_r12_gate_cannot_write_registry_or_clear_latch():
    gate_src = (ROOT / "src" / "gate_verify" / "delegation_gate.py").read_text()
    state_src = (ROOT / "src" / "gate_verify" / "delegation_state.py").read_text()
    assert "SET registry_sha256" not in state_src
    assert "SET latch = NULL" not in state_src
    assert "delegation_admin" not in gate_src
    for name in ("delegation_gate.py", "delegation_state.py"):
        tree = ast.parse((ROOT / "src" / "gate_verify" / name).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr not in {"apply_registry_change", "clear_latch"}


def test_r13_initialize_without_genesis_leaves_no_file(tmp_path):
    path = tmp_path / "no-genesis.sqlite3"
    from tests.delegation_fixtures import context, public_key as pub
    with pytest.raises(DelegationError):
        DelegationStateAdmin.initialize(
            path,
            store_id="ab" * 16,
            genesis_approval_raw=b"{}",
            tenant="acme",
            principal="alice",
            audience="ai4-authority-pilot/acme/alice",
            approval_public_key=pub("approval"),
            registry_raw=b"{}",
            min_revocation_sequence=0,
            min_principal_epoch=0,
            now=NOW,
            forbidden_keys=frozenset({pub("authority"), pub("meter")}),
        )
    assert not path.exists()
    del context


def epoch_of(text: str) -> int:
    from tests.delegation_fixtures import epoch
    return epoch(text)
