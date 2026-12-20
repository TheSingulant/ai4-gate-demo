"""Group Q: key rotation and snapshot authority."""

from __future__ import annotations

import pytest

from gate_verify.delegation_admin import DelegationStateAdmin
from gate_verify.delegation_common import DelegationError
from gate_verify.delegation_credential import load_principal_registry
from tests.delegation_fixtures import (
    ACTIVATED,
    NOW,
    approval_bytes,
    approval_document,
    assert_permitted,
    assert_rejected,
    build_world,
    credential_bytes,
    credential_document,
    epoch,
    format_timestamp,
    fresh_proof,
    key_id,
    public_key,
    registry_bytes,
    registry_digest,
    registry_document,
    registry_key,
    reload_gate,
    snapshot_bytes,
    snapshot_document,
)


def _forbidden(ctx):
    return frozenset(key for key in ctx.forbidden_keys if key != public_key("approval"))


def _apply(world, document, when):
    raw = registry_bytes(document)
    approval = approval_document(
        action="registry_change",
        store_id=world.store_id,
        previous=world.state.view().registry_sha256,
        new=registry_digest(document),
        version=document["registry_version"],
        clears=None,
        approved_at=format_timestamp(when),
        reason="rotation",
    )
    admin = DelegationStateAdmin(world.path, world.ctx, forbidden_keys=_forbidden(world.ctx))
    admin.apply_registry_change(approval_bytes(approval), raw, when)
    world.registry_doc = document
    world.registry_raw = raw
    world.registry = load_principal_registry(raw, forbidden_keys=frozenset(set(world.ctx.forbidden_keys) | {public_key("approval")}))
    return raw


def _retire(world, when_text, new_role, new_epoch, revoke=False):
    when = epoch(when_text)
    keys = []
    for item in world.registry_doc["keys"]:
        updated = dict(item)
        if updated["status"] == "active":
            if revoke:
                updated["status"] = "revoked"
                updated["revoked_at"] = when_text
            else:
                updated["status"] = "retired"
                updated["retired_at"] = when_text
        keys.append(updated)
    keys.append(registry_key(new_role, epoch_number=new_epoch, status="active", activated_at=when_text))
    document = registry_document(keys, version=world.registry_doc["registry_version"] + 1)
    _apply(world, document, when)
    return when


def test_q01_registry_shape_refused():
    from gate_verify.delegation_common import DelegationError
    one = registry_key("principal-epoch-1", epoch_number=1)
    two = registry_key("principal-epoch-2", epoch_number=2)
    both_active = registry_document([one, dict(two, status="active")])
    with pytest.raises(DelegationError) as exc:
        load_principal_registry(registry_bytes(both_active))
    assert exc.value.code == "DLG_REGISTRY_INVALID"
    low_active = registry_document([
        dict(one, status="active"),
        dict(two, status="retired", retired_at="2026-10-02T00:00:00Z", epoch=0),
    ])
    with pytest.raises(DelegationError):
        load_principal_registry(registry_bytes(low_active))


def test_q02_q06_planned_rotation_accepts_outstanding_credential(tmp_path):
    world = build_world(tmp_path)
    retired_at = "2026-10-28T20:30:00Z"
    when = _retire(world, retired_at, "principal-epoch-2", 2)
    reload_gate(world, registry_raw=world.registry_raw)
    snap = snapshot_document(
        sequence=6, role="principal-epoch-2", epoch_number=2,
        issued_at=retired_at, next_update="2026-10-28T21:30:00Z",
    )
    assert world.gate.ingest_revocation(snapshot_bytes(snap), when).ok
    decision = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="41" * 16, request_id="request-q02-00000001", now=when),
        tool="read_file", args={"path": "README.md"}, request_id="request-q02-00000001", now=when,
    )
    assert_permitted(world.gate, decision)
    old_snap = snapshot_document(sequence=7, role="principal-epoch-1", epoch_number=1)
    refused = world.gate.ingest_revocation(snapshot_bytes(old_snap), when)
    assert refused.code == "DLG_REVOCATION_SIGNER_NOT_ACTIVE"
    assert world.gate.state.view().revocation_sequence == 6


def test_q03_q04_q05_retirement_and_epoch_rules(tmp_path):
    world = build_world(tmp_path)
    retired_at = "2026-10-28T20:30:00Z"
    when = _retire(world, retired_at, "principal-epoch-2", 2)
    reload_gate(world, registry_raw=world.registry_raw)
    snap = snapshot_document(
        sequence=6, role="principal-epoch-2", epoch_number=2,
        issued_at=retired_at, next_update="2026-10-28T21:30:00Z",
    )
    assert world.gate.ingest_revocation(snapshot_bytes(snap), when).ok
    late = credential_document(issued_at=retired_at, not_before=retired_at, expires_at="2026-10-28T21:20:00Z")
    decision = world.gate.check(
        credential_bytes(late),
        fresh_proof(late, nonce="42" * 16, request_id="request-q03-00000001", now=when + 10),
        tool="read_file", args={"path": "README.md"}, request_id="request-q03-00000001", now=when + 10,
    )
    assert_rejected(world.gate, decision, "DLG_CRED_PRINCIPAL_KEY_RETIRED")
    mismatched = credential_document()
    mismatched["issuer"] = dict(mismatched["issuer"])
    mismatched["issuer"]["principal_epoch"] = 2
    from tests.delegation_fixtures import resign, CREDENTIAL_PREFIX
    raw = resign(mismatched, "principal-epoch-1", CREDENTIAL_PREFIX)
    assert_rejected(
        world.gate,
        world.gate.check(raw, fresh_proof(world.credential, nonce="43" * 16, request_id="request-q04-00000001", now=when + 10),
                         tool="read_file", args={"path": "README.md"}, request_id="request-q04-00000001", now=when + 10),
        "DLG_CRED_EPOCH_MISMATCH",
    )
    early = credential_document(
        role="principal-epoch-2", epoch_number=2,
        issued_at="2026-10-28T20:00:00Z", not_before="2026-10-28T20:00:00Z", expires_at="2026-10-28T21:00:00Z",
    )
    assert_rejected(
        world.gate,
        world.gate.check(
            credential_bytes(early),
            fresh_proof(early, nonce="44" * 16, request_id="request-q05-00000001", now=when + 10),
            tool="read_file", args={"path": "README.md"}, request_id="request-q05-00000001", now=when + 10,
        ),
        "DLG_CRED_EPOCH_MISMATCH",
    )


def test_q08_q09_q10_equivocation_and_latch_clear(tmp_path):
    world = build_world(tmp_path)
    reset = snapshot_document(sequence=1, role="principal-epoch-1", epoch_number=1)
    assert world.gate.ingest_revocation(snapshot_bytes(reset), NOW).code == "DLG_REVOCATION_ROLLBACK"
    first = snapshot_document(sequence=6, revoked=["ab" * 16])
    assert world.gate.ingest_revocation(snapshot_bytes(first), NOW).ok
    second = snapshot_document(sequence=6, revoked=["cd" * 16])
    equiv = world.gate.ingest_revocation(snapshot_bytes(second), NOW)
    assert equiv.code == "DLG_REVOCATION_EQUIVOCATION"
    assert world.gate.state.view().latch == "revocation_equivocation"
    admin = DelegationStateAdmin(world.path, world.ctx, forbidden_keys=_forbidden(world.ctx))
    evidence_id = world.gate.state.view().latch_evidence_id
    premature = approval_document(
        action="latch_clear", store_id=world.store_id,
        previous=world.state.view().registry_sha256, new=world.state.view().registry_sha256,
        version=world.state.view().registry_version, clears=evidence_id,
        approved_at=format_timestamp(NOW), reason="too soon",
    )
    with pytest.raises(DelegationError) as exc:
        admin.clear_latch(approval_bytes(premature), NOW)
    assert exc.value.code == "DLG_LATCH_CLEAR_REFUSED"
    when = _retire(world, "2026-10-28T20:40:00Z", "principal-epoch-2", 2, revoke=True)
    cleared = approval_document(
        action="latch_clear", store_id=world.store_id,
        previous=world.state.view().registry_sha256, new=world.state.view().registry_sha256,
        version=world.state.view().registry_version, clears=evidence_id,
        approved_at=format_timestamp(when), reason="key revoked",
    )
    admin.clear_latch(approval_bytes(cleared), when)
    assert world.gate.state.view().latch is None
    reload_gate(world, registry_raw=world.registry_raw)
    nxt = snapshot_document(
        sequence=7, role="principal-epoch-2", epoch_number=2, min_epoch=2,
        issued_at="2026-10-28T20:40:00Z", next_update="2026-10-28T21:40:00Z",
    )
    assert world.gate.ingest_revocation(snapshot_bytes(nxt), when).ok


def test_q16_q17_q18_compromise(tmp_path):
    world = build_world(tmp_path)
    when = _retire(world, "2026-10-28T20:40:00Z", "principal-epoch-2", 2, revoke=True)
    assert world.gate.state.view().min_epoch_hwm == 2
    changed = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="45" * 16, request_id="request-q17-00000001", now=when),
        tool="read_file", args={"path": "README.md"}, request_id="request-q17-00000001", now=when,
    )
    assert_rejected(world.gate, changed, "DLG_REGISTRY_CHANGED")
    reload_gate(world, registry_raw=world.registry_raw)
    missing = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="46" * 16, request_id="request-q18-00000001", now=when),
        tool="read_file", args={"path": "README.md"}, request_id="request-q18-00000001", now=when,
    )
    assert_rejected(world.gate, missing, "DLG_REVOCATION_MISSING")
    fresh_snap = snapshot_document(
        sequence=6, role="principal-epoch-2", epoch_number=2, min_epoch=2,
        issued_at="2026-10-28T20:40:00Z", next_update="2026-10-28T21:40:00Z",
    )
    assert world.gate.ingest_revocation(snapshot_bytes(fresh_snap), when).ok
    revoked = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="47" * 16, request_id="request-q16-00000001", now=when),
        tool="read_file", args={"path": "README.md"}, request_id="request-q16-00000001", now=when,
    )
    assert_rejected(world.gate, revoked, "DLG_CRED_PRINCIPAL_KEY_REVOKED")


def test_q19_q20_superseded_and_step_bound(tmp_path):
    world = build_world(tmp_path)
    world.state._conn.execute("UPDATE meta SET signer_epoch_hwm = 2 WHERE singleton = 1")
    old = snapshot_document(sequence=6)
    assert world.gate.ingest_revocation(snapshot_bytes(old), NOW).code == "DLG_REVOCATION_SIGNER_SUPERSEDED"
    world.state._conn.execute("UPDATE meta SET signer_epoch_hwm = 1 WHERE singleton = 1")
    huge = snapshot_document(sequence=world.gate.state.view().revocation_sequence + 1_000_001)
    assert world.gate.ingest_revocation(snapshot_bytes(huge), NOW).code == "DLG_REVOCATION_INVALID"


def test_q21_sequence_continuity_across_rotations(tmp_path):
    world = build_world(tmp_path)
    sequence = 6
    now = NOW
    for index in range(19):
        snap = snapshot_document(sequence=sequence, issued_at=format_timestamp(now), next_update=format_timestamp(now + 3599))
        assert world.gate.ingest_revocation(snapshot_bytes(snap), now).ok, index
        now += 60
        sequence += 1
    when = _retire(world, format_timestamp(now + 60), "principal-epoch-2", 2)
    reload_gate(world, registry_raw=world.registry_raw)
    now = max(now, when)
    for index in range(20):
        snap = snapshot_document(
            sequence=sequence, role="principal-epoch-2", epoch_number=2,
            issued_at=format_timestamp(now), next_update=format_timestamp(now + 3599),
        )
        assert world.gate.ingest_revocation(snapshot_bytes(snap), now).ok, index
        now += 60
        sequence += 1
    when = _retire(world, format_timestamp(now + 60), "principal-epoch-3", 3)
    reload_gate(world, registry_raw=world.registry_raw)
    now = max(now, when)
    for index in range(10):
        snap = snapshot_document(
            sequence=sequence, role="principal-epoch-3", epoch_number=3,
            issued_at=format_timestamp(now), next_update=format_timestamp(now + 3599),
        )
        assert world.gate.ingest_revocation(snapshot_bytes(snap), now).ok, index
        now += 60
        sequence += 1
    count = world.gate.state._conn.execute("SELECT COUNT(*) FROM revocation_history").fetchone()[0]
    assert count == 50
