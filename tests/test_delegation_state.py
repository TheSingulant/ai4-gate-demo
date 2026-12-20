"""Groups K, L, and Z: persistence, durable ids, and SQLite discipline."""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path

import pytest

from gate_verify.delegation_admin import DelegationStateAdmin, ImportedCredential, ImportedRevocation
from gate_verify.delegation_common import DelegationError
from gate_verify.delegation_gate import DelegationGate
from gate_verify.delegation_state import SqliteDelegationState, _read_journal_mode, verify_security_log
from tests.delegation_fixtures import (
    NOW,
    assert_permitted,
    assert_rejected,
    build_world,
    credential_bytes,
    credential_document,
    credential_sha256,
    epoch,
    format_timestamp,
    fresh_proof,
    key_id,
    public_key,
    snapshot_bytes,
    snapshot_document,
)

ROOT = Path(__file__).resolve().parents[1]


def _accept(world, nonce, request_id, now=NOW, document=None, tool="read_file", args=None):
    document = document or world.credential
    if args is None:
        args = {"path": "README.md"}
    return world.gate.check(
        credential_bytes(document),
        fresh_proof(document, nonce=nonce, request_id=request_id, now=now, tool=tool, args=args),
        tool=tool, args=args, request_id=request_id, now=now,
    )


def test_k01_missing_store_is_not_created(tmp_path):
    missing = tmp_path / "absent.sqlite3"
    with pytest.raises(DelegationError) as exc:
        DelegationGate.open(missing, registry_raw=b"{}", ctx=build_world(tmp_path / "other").ctx)
    assert exc.value.code == "DLG_STATE_MISSING"
    assert not missing.exists()


def test_k02_replay_survives_restart(tmp_path):
    world = build_world(tmp_path)
    proof_nonce = "21" * 16
    decision = _accept(world, proof_nonce, "request-k02-00000001")
    assert_permitted(world.gate, decision)
    from tests.delegation_fixtures import reload_gate
    reload_gate(world)
    again = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce=proof_nonce, request_id="request-k02-00000001", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-k02-00000001", now=NOW,
    )
    assert_rejected(world.gate, again, "DLG_REPLAYED")


def test_k03_k04_k05_revocation_is_durable(tmp_path):
    world = build_world(tmp_path)
    cred_id = world.credential["credential_id"]
    snap6 = snapshot_document(sequence=6, revoked=[cred_id])
    assert world.gate.ingest_revocation(snapshot_bytes(snap6), NOW).ok
    from tests.delegation_fixtures import reload_gate
    reload_gate(world)
    old = snapshot_document(sequence=5)
    rolled = world.gate.ingest_revocation(snapshot_bytes(old), NOW)
    assert rolled.code == "DLG_REVOCATION_ROLLBACK"
    denied = _accept(world, "23" * 16, "request-k03-00000001")
    assert_rejected(world.gate, denied, "DLG_REVOKED")
    snap7 = snapshot_document(sequence=7, revoked=[])
    assert world.gate.ingest_revocation(snapshot_bytes(snap7), NOW).ok
    assert_rejected(world.gate, _accept(world, "24" * 16, "request-k04-00000001"), "DLG_REVOKED")
    regress = snapshot_document(sequence=8, min_epoch=1)
    # min epoch 1 equals the floor after seq 6/7 which set it to at least 1, so use a lower floor by
    # constructing a snapshot whose min is below the stored floor. Baseline floor becomes 1.
    # Raise the floor first, then regress.
    raised = snapshot_document(sequence=8, min_epoch=1)
    assert world.gate.ingest_revocation(snapshot_bytes(raised), NOW).ok
    # Cannot lower below 1 because the field minimum is 1. Raise via a direct floor of 1 is not a regression.
    # Set min_epoch_hwm by a snapshot of 1, then a snapshot with min 1 is not a regression.
    # Use SQL to observe the code path with a stored floor of 2 and a snapshot of 1, after making K1 still active.
    world.state._conn.execute("UPDATE meta SET min_epoch_hwm = 2 WHERE singleton = 1")
    low = snapshot_document(sequence=9, min_epoch=1)
    result = world.gate.ingest_revocation(snapshot_bytes(low), NOW)
    assert result.code == "DLG_REVOCATION_EPOCH_REGRESSION"


def test_k06_clock_and_t_back(tmp_path):
    world = build_world(tmp_path)
    assert_permitted(world.gate, _accept(world, "25" * 16, "request-k06-00000001", now=NOW))
    assert_rejected(world.gate, _accept(world, "26" * 16, "request-k06-00000002", now=NOW - 1), "DLG_CLOCK_ROLLBACK")
    assert_permitted(world.gate, _accept(world, "27" * 16, "request-k06-00000003", now=NOW))
    with pytest.raises(TypeError):
        DelegationGate(world.registry, world.ctx, world.state, t_back=30)


def test_k07_forward_jump_does_not_collect_ids(tmp_path):
    world = build_world(tmp_path)
    assert_permitted(world.gate, _accept(world, "28" * 16, "request-k07-00000001"))
    before_ids = list(world.state._conn.execute("SELECT credential_id FROM credential_ids"))
    later = NOW + 86400
    snap = snapshot_document(sequence=6, issued_at=format_timestamp(later), next_update=format_timestamp(later + 3500))
    assert world.gate.ingest_revocation(snapshot_bytes(snap), later).ok
    fresh = credential_document(
        credential_id="e" * 32,
        issued_at=format_timestamp(later),
        not_before=format_timestamp(later),
        expires_at=format_timestamp(later + 3600),
    )
    assert_permitted(world.gate, _accept(world, "29" * 16, "request-k07-00000002", now=later + 10, document=fresh))
    assert_rejected(world.gate, _accept(world, "2a" * 16, "request-k07-00000003", now=NOW + 10), "DLG_CLOCK_ROLLBACK")
    after_ids = list(world.state._conn.execute("SELECT credential_id FROM credential_ids"))
    assert before_ids[0][0] in {row[0] for row in after_ids}


def test_k10_k11_k13_open_refusals(tmp_path):
    world = build_world(tmp_path)
    path = world.path
    ctx = world.ctx
    raw = world.registry_raw
    world.state.close()
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(path, ctx=ctx, registry_raw=raw)
    assert exc.value.code == "DLG_STATE_CORRUPT"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 1")
    conn.execute("DROP TRIGGER credential_ids_no_delete")
    conn.commit()
    conn.close()
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(path, ctx=ctx, registry_raw=raw)
    assert exc.value.code == "DLG_STATE_CORRUPT"


def test_k11_context_mismatch(tmp_path):
    world = build_world(tmp_path)
    world.state.close()
    from tests.delegation_fixtures import context
    other = context(principal="bob")
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(world.path, ctx=other, registry_raw=world.registry_raw, forbidden_keys=other.forbidden_keys)
    assert exc.value.code == "DLG_STATE_MISMATCH"


def test_k13_floor(tmp_path):
    world = build_world(tmp_path)
    world.state.close()
    from tests.delegation_fixtures import context
    high = context(min_revocation_sequence=6)
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(world.path, ctx=high, registry_raw=world.registry_raw, forbidden_keys=high.forbidden_keys)
    assert exc.value.code == "DLG_STATE_BEHIND"


def test_k15_memory_refused(tmp_path):
    from gate_verify.delegation_state import MemoryDelegationState
    world = build_world(tmp_path, ingest=False)
    with pytest.raises(DelegationError) as exc:
        DelegationGate(world.registry, world.ctx, MemoryDelegationState())
    assert exc.value.code == "DLG_STATE_UNAVAILABLE"


def test_k16_tampered_snapshot_raw(tmp_path):
    world = build_world(tmp_path)
    world.state.close()
    conn = sqlite3.connect(world.path)
    raw = bytearray(conn.execute("SELECT revocation_raw FROM meta").fetchone()[0])
    raw[20] ^= 0x01
    conn.execute("UPDATE meta SET revocation_raw = ?", (bytes(raw),))
    conn.commit()
    conn.close()
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(world.path, ctx=world.ctx, registry_raw=world.registry_raw, forbidden_keys=world.forbidden_keys if hasattr(world, "forbidden") else world.ctx.forbidden_keys)
    assert exc.value.code == "DLG_STATE_CORRUPT"


def test_k17_failpoints(tmp_path):
    world = build_world(tmp_path)
    world.state.failpoint = "before_commit"
    denied = _accept(world, "2b" * 16, "request-k17-00000001")
    assert_rejected(world.gate, denied, "DLG_STATE_UNAVAILABLE")
    assert world.state._conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0] == 0
    assert world.state._conn.execute("SELECT COUNT(*) FROM credential_ids").fetchone()[0] == 0
    world.state.failpoint = "commit_after"
    ambiguous = _accept(world, "2c" * 16, "request-k17-00000002")
    assert ambiguous.permitted is False
    assert ambiguous.external_code == "DELEGATION_UNAVAILABLE"


def test_k18_idempotent_reingest(tmp_path):
    world = build_world(tmp_path)
    before = world.state.view()
    result = world.gate.ingest_revocation(snapshot_bytes(world.snapshot), NOW)
    assert result.ok and result.code is None
    after = world.state.view()
    assert after.revocation_sequence == before.revocation_sequence
    assert after.latch is None
    assert after.commit_counter == before.commit_counter
    rows = [row for row in world.state.list_evidence() if row.get("idempotent") is True]
    assert rows and rows[-1]["outcome"] == "revocation_ingested"


def _reject_append_only(conn, sql, params=()):
    if conn.in_transaction:
        conn.execute("ROLLBACK")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute(sql, params)


def _row_tuple(conn, table, pk, value):
    row = conn.execute(f"SELECT * FROM {table} WHERE {pk} = ?", (value,)).fetchone()
    assert row is not None
    return tuple(row)


def test_l07_l11_append_only(tmp_path):
    """UPDATE, DELETE, REPLACE, and UPSERT cannot rewrite append-only rows."""
    world = build_world(tmp_path)
    assert_permitted(world.gate, _accept(world, "2d" * 16, "request-l07-00000001"))
    snap = snapshot_document(sequence=6, revoked=["ab" * 16])
    assert world.gate.ingest_revocation(snapshot_bytes(snap), NOW).ok
    conn = world.state._conn
    assert int(conn.execute("PRAGMA recursive_triggers").fetchone()[0]) == 1
    cred = conn.execute("SELECT * FROM credential_ids").fetchone()
    revoked = conn.execute("SELECT * FROM revoked_ids").fetchone()
    hist = conn.execute("SELECT * FROM revocation_history WHERE sequence = 5").fetchone()
    approval = conn.execute("SELECT * FROM registry_approvals WHERE seq = 0").fetchone()
    genesis = conn.execute("SELECT * FROM security_log WHERE commit_counter = 0").fetchone()
    cases = (
        (
            "credential_ids", "credential_id", cred["credential_id"],
            "UPDATE credential_ids SET source = 'imported' WHERE credential_id = ?",
            (cred["credential_id"],),
            "DELETE FROM credential_ids WHERE credential_id = ?",
            (cred["credential_id"],),
            "INSERT OR REPLACE INTO credential_ids (credential_id, credential_sha256, principal_key_id, "
            "principal_epoch, not_before, expires_at, first_accepted_at, first_commit_counter, source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'accepted')",
            (cred["credential_id"], "ab" * 32, cred["principal_key_id"], cred["principal_epoch"],
             cred["not_before"], cred["expires_at"], cred["first_accepted_at"], cred["first_commit_counter"]),
            "REPLACE INTO credential_ids (credential_id, credential_sha256, principal_key_id, principal_epoch, "
            "not_before, expires_at, first_accepted_at, first_commit_counter, source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'accepted')",
            (cred["credential_id"], "cd" * 32, cred["principal_key_id"], cred["principal_epoch"],
             cred["not_before"], cred["expires_at"], cred["first_accepted_at"], cred["first_commit_counter"]),
            "INSERT INTO credential_ids (credential_id, credential_sha256, principal_key_id, principal_epoch, "
            "not_before, expires_at, first_accepted_at, first_commit_counter, source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'accepted') "
            "ON CONFLICT(credential_id) DO UPDATE SET credential_sha256 = excluded.credential_sha256",
            (cred["credential_id"], "ef" * 32, cred["principal_key_id"], cred["principal_epoch"],
             cred["not_before"], cred["expires_at"], cred["first_accepted_at"], cred["first_commit_counter"]),
            "INSERT INTO credential_ids (credential_id, credential_sha256, principal_key_id, principal_epoch, "
            "not_before, expires_at, first_accepted_at, first_commit_counter, source) "
            "VALUES ('12121212121212121212121212121212', ?, ?, 1, 1, 2, 1, 0, 'accepted')",
            ("11" * 32, cred["principal_key_id"]),
        ),
        (
            "revoked_ids", "credential_id", revoked["credential_id"],
            "UPDATE revoked_ids SET signer_epoch = 9 WHERE credential_id = ?",
            (revoked["credential_id"],),
            "DELETE FROM revoked_ids WHERE credential_id = ?",
            (revoked["credential_id"],),
            "INSERT OR REPLACE INTO revoked_ids (credential_id, first_sequence, revoked_at, signer_epoch) "
            "VALUES (?, 9, 9, 9)",
            (revoked["credential_id"],),
            "REPLACE INTO revoked_ids (credential_id, first_sequence, revoked_at, signer_epoch) "
            "VALUES (?, 8, 8, 8)",
            (revoked["credential_id"],),
            "INSERT INTO revoked_ids (credential_id, first_sequence, revoked_at, signer_epoch) "
            "VALUES (?, 7, 7, 7) ON CONFLICT(credential_id) DO UPDATE SET signer_epoch = 7",
            (revoked["credential_id"],),
            "INSERT INTO revoked_ids (credential_id, first_sequence, revoked_at, signer_epoch) "
            "VALUES ('34343434343434343434343434343434', 1, 1, 1)",
            (),
        ),
        (
            "revocation_history", "sequence", hist["sequence"],
            "UPDATE revocation_history SET accepted_at = 1 WHERE sequence = ?",
            (hist["sequence"],),
            "DELETE FROM revocation_history WHERE sequence = ?",
            (hist["sequence"],),
            "INSERT OR REPLACE INTO revocation_history (sequence, snapshot_sha256, snapshot_body_sha256, "
            "principal_key_id, principal_epoch, accepted_at) VALUES (?, ?, ?, ?, ?, ?)",
            (hist["sequence"], "ab" * 32, "cd" * 32, hist["principal_key_id"], hist["principal_epoch"], 1),
            "REPLACE INTO revocation_history (sequence, snapshot_sha256, snapshot_body_sha256, "
            "principal_key_id, principal_epoch, accepted_at) VALUES (?, ?, ?, ?, ?, ?)",
            (hist["sequence"], "ef" * 32, "12" * 32, hist["principal_key_id"], hist["principal_epoch"], 2),
            "INSERT INTO revocation_history (sequence, snapshot_sha256, snapshot_body_sha256, "
            "principal_key_id, principal_epoch, accepted_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(sequence) DO UPDATE SET accepted_at = 3",
            (hist["sequence"], "34" * 32, "56" * 32, hist["principal_key_id"], hist["principal_epoch"], 3),
            "INSERT INTO revocation_history (sequence, snapshot_sha256, snapshot_body_sha256, "
            "principal_key_id, principal_epoch, accepted_at) VALUES (99, ?, ?, ?, ?, 4)",
            ("78" * 32, "90" * 32, hist["principal_key_id"], hist["principal_epoch"]),
        ),
        (
            "registry_approvals", "seq", approval["seq"],
            "UPDATE registry_approvals SET applied_at = 1 WHERE seq = ?",
            (approval["seq"],),
            "DELETE FROM registry_approvals WHERE seq = ?",
            (approval["seq"],),
            "INSERT OR REPLACE INTO registry_approvals (seq, action, approval_sha256, approval_raw, "
            "previous_registry_sha256, new_registry_sha256, new_registry_version, registry_raw, applied_at) "
            "VALUES (?, 'registry_change', ?, ?, ?, ?, ?, ?, 1)",
            (approval["seq"], "ab" * 32, approval["approval_raw"], approval["previous_registry_sha256"],
             approval["new_registry_sha256"], approval["new_registry_version"], approval["registry_raw"]),
            "REPLACE INTO registry_approvals (seq, action, approval_sha256, approval_raw, "
            "previous_registry_sha256, new_registry_sha256, new_registry_version, registry_raw, applied_at) "
            "VALUES (?, 'registry_change', ?, ?, ?, ?, ?, ?, 2)",
            (approval["seq"], "cd" * 32, approval["approval_raw"], approval["previous_registry_sha256"],
             approval["new_registry_sha256"], approval["new_registry_version"], approval["registry_raw"]),
            "INSERT INTO registry_approvals (seq, action, approval_sha256, approval_raw, "
            "previous_registry_sha256, new_registry_sha256, new_registry_version, registry_raw, applied_at) "
            "VALUES (?, 'registry_change', ?, ?, ?, ?, ?, ?, 3) "
            "ON CONFLICT(seq) DO UPDATE SET applied_at = 3",
            (approval["seq"], "ef" * 32, approval["approval_raw"], approval["previous_registry_sha256"],
             approval["new_registry_sha256"], approval["new_registry_version"], approval["registry_raw"]),
            "INSERT INTO registry_approvals (seq, action, approval_sha256, approval_raw, "
            "previous_registry_sha256, new_registry_sha256, new_registry_version, registry_raw, applied_at) "
            "VALUES (99, 'registry_change', ?, ?, ?, ?, ?, ?, 4)",
            ("11" * 32, approval["approval_raw"], approval["previous_registry_sha256"],
             approval["new_registry_sha256"], approval["new_registry_version"], approval["registry_raw"]),
        ),
        (
            "security_log", "commit_counter", genesis["commit_counter"],
            "UPDATE security_log SET kind = 'tamper' WHERE commit_counter = ?",
            (genesis["commit_counter"],),
            "DELETE FROM security_log WHERE commit_counter = ?",
            (genesis["commit_counter"],),
            "INSERT OR REPLACE INTO security_log (commit_counter, kind, change_json, history_head) "
            "VALUES (?, 'tamper', '{}', ?)",
            (genesis["commit_counter"], "ab" * 32),
            "REPLACE INTO security_log (commit_counter, kind, change_json, history_head) "
            "VALUES (?, 'tamper', '{}', ?)",
            (genesis["commit_counter"], "cd" * 32),
            "INSERT INTO security_log (commit_counter, kind, change_json, history_head) "
            "VALUES (?, 'tamper', '{}', ?) ON CONFLICT(commit_counter) DO UPDATE SET kind = 'tamper'",
            (genesis["commit_counter"], "ef" * 32),
            "INSERT INTO security_log (commit_counter, kind, change_json, history_head) "
            "VALUES (99, 'note', '{}', ?)",
            ("12" * 32,),
        ),
    )
    for item in cases:
        (table, pk, pk_value, update, update_params, delete, delete_params,
         replace, replace_params, into, into_params, upsert, upsert_params, insert, insert_params) = item
        before = _row_tuple(conn, table, pk, pk_value)
        for sql, params in (
            (update, update_params), (delete, delete_params), (replace, replace_params),
            (into, into_params), (upsert, upsert_params),
        ):
            _reject_append_only(conn, sql, params)
            assert _row_tuple(conn, table, pk, pk_value) == before
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        before_count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(insert, insert_params)
        assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == before_count + 1
        conn.execute("ROLLBACK")
        assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == before_count
        assert _row_tuple(conn, table, pk, pk_value) == before
    world.state.close()
    reopened = SqliteDelegationState.open(
        world.path, ctx=world.ctx, registry_raw=world.registry_raw, forbidden_keys=world.ctx.forbidden_keys,
    )
    try:
        assert int(reopened._conn.execute("PRAGMA recursive_triggers").fetchone()[0]) == 1
        verify_security_log(reopened._conn, reopened._conn.execute("SELECT * FROM meta").fetchone())
        assert reopened._conn.execute(
            "SELECT credential_sha256 FROM credential_ids WHERE credential_id = ?",
            (cred["credential_id"],),
        ).fetchone()[0] == cred["credential_sha256"]
    finally:
        reopened.close()
    for name in ("delegation_state.py", "delegation_admin.py"):
        text = (ROOT / "src" / "gate_verify" / name).read_text()
        for table in ("credential_ids", "revoked_ids", "revocation_history", "registry_approvals", "security_log"):
            assert f"DELETE FROM {table}" not in text
        assert "recursive_triggers=OFF" not in text.replace(" ", "")


def test_l01_l08_conflict_and_rejected_writes_no_id(tmp_path):
    world = build_world(tmp_path)
    assert_permitted(world.gate, _accept(world, "2e" * 16, "request-l01-00000001"))
    other = credential_document(
        credential_id=world.credential["credential_id"],
        scopes=[{"tool": "read_file", "args": {"path": {"eq": "OTHER.md"}}}],
    )
    conflict = world.gate.check(
        credential_bytes(other),
        fresh_proof(other, nonce="2f" * 16, request_id="request-l01-00000002", now=NOW, args={"path": "OTHER.md"}),
        tool="read_file", args={"path": "OTHER.md"}, request_id="request-l01-00000002", now=NOW,
    )
    assert_rejected(world.gate, conflict, "DLG_CREDENTIAL_ID_CONFLICT")
    over = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="30" * 16, request_id="request-l08-00000001", now=NOW, tool="run_tests", args={}),
        tool="run_tests", args={}, request_id="request-l08-00000001", now=NOW,
    )
    assert_rejected(world.gate, over, "DLG_SCOPE_NOT_PERMITTED")
    assert world.state._conn.execute("SELECT COUNT(*) FROM credential_ids").fetchone()[0] == 1


def test_l09_capacity_keeps_recorded_ids(tmp_path):
    from tests.delegation_fixtures import context
    ctx = context(max_credential_ids=1)
    world = build_world(tmp_path, ctx=ctx)
    assert_permitted(world.gate, _accept(world, "31" * 16, "request-l09-00000001"))
    fresh = credential_document(credential_id="f" * 32)
    blocked = _accept(world, "32" * 16, "request-l09-00000002", document=fresh)
    assert_rejected(world.gate, blocked, "DLG_STATE_CAPACITY")
    assert world.state._conn.execute("SELECT COUNT(*) FROM credential_ids").fetchone()[0] == 1
    assert_permitted(world.gate, _accept(world, "33" * 16, "request-l09-00000003"))


def test_d_i05_live_nonce_cap_fails_closed(tmp_path):
    """100,000 live nonces refuse the next consume and roll it back."""
    world = build_world(tmp_path)
    before = world.state.view()
    agent = key_id(public_key("agent"))
    conn = world.state._conn
    conn.executemany(
        "INSERT INTO replay_nonces (agent_key_id, nonce, credential_id, retain_until) VALUES (?, ?, ?, ?)",
        [(agent, f"{index:032x}", "ab" * 16, NOW + 10_000) for index in range(100_000)],
    )
    blocked = _accept(world, "dd" * 16, "request-di05-0000001")
    assert_rejected(world.gate, blocked, "DLG_STATE_CAPACITY")
    assert world.state.view().commit_counter == before.commit_counter
    assert conn.execute(
        "SELECT COUNT(*) FROM replay_nonces WHERE nonce = ?", ("dd" * 16,)
    ).fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM replay_nonces WHERE retain_until >= ?", (NOW,)
    ).fetchone()[0] == 100_000
    conn.execute(
        "UPDATE replay_nonces SET retain_until = ? WHERE nonce = ?",
        (NOW - 1, f"{0:032x}"),
    )
    assert_permitted(world.gate, _accept(world, "de" * 16, "request-di05-0000002"))
    assert conn.execute(
        "SELECT COUNT(*) FROM replay_nonces WHERE retain_until >= ?", (NOW,)
    ).fetchone()[0] == 100_000
    verify_security_log(conn, conn.execute("SELECT * FROM meta").fetchone())


def test_l10_imported_ids(tmp_path):
    issued = ImportedCredential(
        credential_id="ab" * 16,
        credential_sha256="cd" * 32,
        principal_key_id=key_id(public_key("principal-epoch-1")),
        principal_epoch=1,
        not_before=NOW,
        expires_at=NOW + 3600,
    )
    revoked = ImportedRevocation(credential_id="ef" * 16, signer_epoch=1)
    world = build_world(tmp_path, issued_ids=[issued], revoked_ids=[revoked])
    other = credential_document(credential_id=issued.credential_id, scopes=[{"tool": "read_file", "args": {"path": {"eq": "OTHER.md"}}}])
    conflict = world.gate.check(
        credential_bytes(other),
        fresh_proof(other, nonce="34" * 16, request_id="request-l10-00000001", now=NOW, args={"path": "OTHER.md"}),
        tool="read_file", args={"path": "OTHER.md"}, request_id="request-l10-00000001", now=NOW,
    )
    assert_rejected(world.gate, conflict, "DLG_CREDENTIAL_ID_CONFLICT")
    revived = credential_document(credential_id=revoked.credential_id)
    denied = _accept(world, "35" * 16, "request-l10-00000002", document=revived)
    assert_rejected(world.gate, denied, "DLG_REVOKED")


def test_l03_l05_ids_survive_a_ten_year_walk(tmp_path):
    world = build_world(tmp_path)
    assert_permitted(world.gate, _accept(world, "36" * 16, "request-l03-00000001"))
    original = world.state._conn.execute(
        "SELECT credential_sha256, first_accepted_at FROM credential_ids"
    ).fetchone()
    unseen = "9" * 32
    snap = snapshot_document(sequence=6, revoked=[unseen])
    assert world.gate.ingest_revocation(snapshot_bytes(snap), NOW).ok
    now = NOW
    end = NOW + 10 * 365 * 24 * 3600
    sequence = 7
    steps = 0
    while now < end:
        snap = snapshot_document(
            sequence=sequence,
            revoked=[],
            issued_at=format_timestamp(now),
            next_update=format_timestamp(now + 3599),
        )
        result = world.gate.ingest_revocation(snapshot_bytes(snap), now)
        assert result.ok, (steps, result.code)
        now += 3599
        sequence += 1
        steps += 1
    final = now - 3599
    other = credential_document(
        credential_id=world.credential["credential_id"],
        scopes=[{"tool": "read_file", "args": {"path": {"eq": "OTHER.md"}}}],
        issued_at=format_timestamp(final),
        not_before=format_timestamp(final),
        expires_at=format_timestamp(final + 3600),
    )
    conflict = world.gate.check(
        credential_bytes(other),
        fresh_proof(other, nonce="37" * 16, request_id="request-l03-00000002", now=final, args={"path": "OTHER.md"}),
        tool="read_file", args={"path": "OTHER.md"}, request_id="request-l03-00000002", now=final,
    )
    assert_rejected(world.gate, conflict, "DLG_CREDENTIAL_ID_CONFLICT")
    row = world.state._conn.execute(
        "SELECT credential_sha256, first_accepted_at FROM credential_ids WHERE credential_id = ?",
        (world.credential["credential_id"],),
    ).fetchone()
    assert (row[0], row[1]) == (original[0], original[1])
    revived = credential_document(
        credential_id=unseen,
        issued_at=format_timestamp(final),
        not_before=format_timestamp(final),
        expires_at=format_timestamp(final + 3600),
    )
    assert_rejected(
        world.gate,
        _accept(world, "38" * 16, "request-l05-00000001", now=final, document=revived),
        "DLG_REVOKED",
    )


def test_z01_pragmas(tmp_path):
    world = build_world(tmp_path)
    conn = world.state._conn
    assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"
    assert int(conn.execute("PRAGMA synchronous").fetchone()[0]) == 2
    assert int(conn.execute("PRAGMA busy_timeout").fetchone()[0]) == 5000
    assert int(conn.execute("PRAGMA foreign_keys").fetchone()[0]) == 1
    assert int(conn.execute("PRAGMA trusted_schema").fetchone()[0]) == 0
    assert int(conn.execute("PRAGMA recursive_triggers").fetchone()[0]) == 1
    assert conn.isolation_level is None


def test_z02_z03_acceptance_trace(tmp_path):
    world = build_world(tmp_path)
    traced = []
    world.state.set_trace(traced.append)
    assert_permitted(world.gate, _accept(world, "39" * 16, "request-z02-00000001"))
    world.state.set_trace(None)
    sql = [line.strip() for line in traced if line.strip()]
    begin = next(i for i, line in enumerate(sql) if line.upper().startswith("BEGIN IMMEDIATE"))
    sql = sql[begin:]
    assert sql[0].upper().startswith("BEGIN IMMEDIATE")
    assert any(line.upper().startswith("COMMIT") for line in sql)
    insert_at = next(i for i, line in enumerate(sql) if line.upper().startswith("INSERT INTO REPLAY_NONCES"))
    earlier = "\n".join(sql[:insert_at]).upper()
    assert "SELECT" not in earlier or "REPLAY_NONCES" not in earlier
    blob = "\n".join(sql).upper()
    assert "INSERT OR IGNORE INTO REPLAY_NONCES" not in blob
    assert "INSERT OR REPLACE INTO REPLAY_NONCES" not in blob
    assert "INSERT OR IGNORE INTO CREDENTIAL_IDS" not in blob
    assert "BEGIN DEFERRED" not in blob
    assert "BEGIN\n" not in blob + "\n"


def test_z04_wal_refusal(tmp_path, monkeypatch):
    world = build_world(tmp_path)
    world.state.close()
    monkeypatch.setattr("gate_verify.delegation_state._read_journal_mode", lambda conn: "delete")
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(world.path, ctx=world.ctx, registry_raw=world.registry_raw, forbidden_keys=world.ctx.forbidden_keys)
    assert exc.value.code == "DLG_STATE_CORRUPT"


def test_z05_connection_is_thread_confined(tmp_path):
    world = build_world(tmp_path)
    errors = []

    def run():
        try:
            world.state._conn.execute("SELECT 1")
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    thread.join()
    assert errors and isinstance(errors[0], sqlite3.ProgrammingError)


def test_z06_rejection_evidence_is_its_own_transaction(tmp_path):
    world = build_world(tmp_path)
    snap = snapshot_document(sequence=6, revoked=[world.credential["credential_id"]])
    assert world.gate.ingest_revocation(snapshot_bytes(snap), NOW).ok
    traced = []
    world.state.set_trace(traced.append)
    assert_rejected(world.gate, _accept(world, "3a" * 16, "request-z06-00000001"), "DLG_REVOKED")
    world.state.set_trace(None)
    begins = [line for line in traced if line.strip().upper().startswith("BEGIN")]
    assert len(begins) >= 2


def test_k09_corrupt_page(tmp_path):
    world = build_world(tmp_path)
    path = world.path
    world.state.close()
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    blob = bytearray(path.read_bytes())
    blob[:16] = b"NOTASQLITEFILE!!"
    path.write_bytes(blob)
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(path, ctx=world.ctx, registry_raw=world.registry_raw, forbidden_keys=world.ctx.forbidden_keys)
    assert exc.value.code in {"DLG_STATE_CORRUPT", "DLG_STATE_MISSING"}


def test_k12_readonly_or_locked(tmp_path):
    world = build_world(tmp_path)
    holder = sqlite3.connect(world.path, isolation_level=None, timeout=5)
    holder.execute("PRAGMA busy_timeout=5000")
    holder.execute("BEGIN IMMEDIATE")
    decision = _accept(world, "3b" * 16, "request-k12-00000001")
    holder.execute("ROLLBACK")
    holder.close()
    assert decision.permitted is False
    assert decision.external_code == "DELEGATION_UNAVAILABLE"
