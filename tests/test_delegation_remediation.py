"""Remediation proofs for evidence lockout, history atomicity, and content pins."""

from __future__ import annotations

import json
import multiprocessing
import os
import signal
import sqlite3
import subprocess
import time
import unicodedata
from pathlib import Path

import pytest

from gate_verify.delegation_common import CREDENTIAL_PREFIX, DelegationError, sha256_hex
from gate_verify.delegation_gate import DelegationGate
from gate_verify.delegation_state import SqliteDelegationState, verify_security_log
from tests.delegation_fixtures import (
    NOW,
    assert_permitted,
    assert_rejected,
    build_world,
    approval_bytes,
    approval_document,
    credential_bytes,
    credential_document,
    credential_sha256,
    format_timestamp,
    fresh_proof,
    key_id,
    public_key,
    resign,
    snapshot_bytes,
    snapshot_document,
)


def _fill_evidence(path, outcome: str, target: int = 100_000, *, only: bool = False) -> None:
    conn = sqlite3.connect(path)
    if only:
        conn.execute("UPDATE delegation_evidence SET outcome = ?", (outcome,))
    have = conn.execute("SELECT COUNT(*) FROM delegation_evidence").fetchone()[0]
    rows = [
        (f"{index:032x}", 1, outcome, '{"schema":"pad","execution_authorized":false}')
        for index in range(have, target)
    ]
    conn.executemany(
        "INSERT INTO delegation_evidence (evidence_id, recorded_at, outcome, record_json) VALUES (?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM delegation_evidence").fetchone()[0] == target
    if only:
        other = conn.execute(
            "SELECT COUNT(*) FROM delegation_evidence WHERE outcome != ?",
            (outcome,),
        ).fetchone()[0]
        assert other == 0
    conn.close()


def _fingerprint(conn):
    meta = conn.execute(
        "SELECT commit_counter, history_head, time_hwm, latch FROM meta"
    ).fetchone()
    log = conn.execute("SELECT COUNT(*), MAX(history_head) FROM security_log").fetchone()
    nonces = conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0]
    ids = conn.execute("SELECT COUNT(*) FROM credential_ids").fetchone()[0]
    return (tuple(meta), tuple(log), nonces, ids)


def test_m1_full_evidence_still_latches_and_survives_restart(tmp_path):
    world = build_world(tmp_path)
    world.state.close()
    _fill_evidence(world.path, "accepted", only=True)
    snap = snapshot_document(sequence=5, revoked=["ab" * 16])
    gate = DelegationGate.open(
        world.path, registry_raw=world.registry_raw, ctx=world.ctx, forbidden_keys=world.ctx.forbidden_keys,
    )
    try:
        result = gate.ingest_revocation(snapshot_bytes(snap), NOW)
        assert result.code == "DLG_REVOCATION_EQUIVOCATION"
        assert gate.state.view().latch == "revocation_equivocation"
        denied = gate.check(
            b"", b"", tool="read_file", args={"path": "README.md"},
            request_id="request-m1-live-00001", now=NOW,
        )
        assert denied.permitted is False
        assert denied.external_code == "DELEGATION_UNAVAILABLE"
    finally:
        gate.state.close()
    reopened = DelegationGate.open(
        world.path, registry_raw=world.registry_raw, ctx=world.ctx, forbidden_keys=world.ctx.forbidden_keys,
    )
    try:
        assert reopened.state.view().latch == "revocation_equivocation"
        denied = reopened.check(
            credential_bytes(world.credential),
            fresh_proof(world.credential, nonce="81" * 16, request_id="request-m1-restart001", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id="request-m1-restart001", now=NOW,
        )
        assert denied.permitted is False
        assert denied.external_code == "DELEGATION_UNAVAILABLE"
    finally:
        reopened.state.close()


def test_m2_chain_recomputes_and_downstream_does_not_tick(tmp_path):
    world = build_world(tmp_path)
    before = world.state.view()
    decision = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="82" * 16, request_id="request-m2-accept0001", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-m2-accept0001", now=NOW,
    )
    assert_permitted(world.gate, decision)
    after = world.state.view()
    assert after.commit_counter == before.commit_counter + 1
    verify_security_log(world.state._conn, world.state._conn.execute("SELECT * FROM meta").fetchone())
    counter = after.commit_counter
    head = after.history_head
    linked = world.state.record_downstream_failure(
        accepted_evidence_id=decision.evidence_id, stage="meter", error_class="MeteringUnavailable",
        now=NOW, evidence_id="83" * 16,
    )
    assert linked == "83" * 16
    stayed = world.state.view()
    assert stayed.commit_counter == counter
    assert stayed.history_head == head
    assert world.state._conn.execute("SELECT COUNT(*) FROM replay_nonces").fetchone()[0] == 1
    verify_security_log(world.state._conn, world.state._conn.execute("SELECT * FROM meta").fetchone())


def test_m2_fault_injection_is_atomic(tmp_path):
    world = build_world(tmp_path)
    points = ("after_id", "after_nonce", "before_commit", "after_security")
    for point in points:
        before = _fingerprint(world.state._conn)
        world.state.failpoint = point
        denied = world.gate.check(
            credential_bytes(world.credential),
            fresh_proof(world.credential, nonce="84" * 16, request_id=f"request-m2-{point[:8]}", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id=f"request-m2-{point[:8]}", now=NOW,
        )
        assert denied.permitted is False
        assert denied.external_code == "DELEGATION_UNAVAILABLE"
        assert _fingerprint(world.state._conn) == before
        verify_security_log(world.state._conn, world.state._conn.execute("SELECT * FROM meta").fetchone())
    ok = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="85" * 16, request_id="request-m2-ok0000001", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-m2-ok0000001", now=NOW,
    )
    assert_permitted(world.gate, ok)


_WRITE_WORDS = {"INSERT", "UPDATE", "DELETE", "REPLACE", "COMMIT"}


def _security_snapshot(path):
    """Committed security state, read from a second connection."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        meta = conn.execute(
            "SELECT commit_counter, history_head, time_hwm, latch, registry_version, "
            "revocation_sequence, min_epoch_hwm FROM meta"
        ).fetchone()
        log = conn.execute(
            "SELECT COUNT(*), COALESCE(MAX(history_head), '') FROM security_log"
        ).fetchone()
        counts = tuple(
            conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in (
                "replay_nonces", "credential_ids", "revoked_ids",
                "revocation_history", "registry_approvals",
            )
        )
        verify_security_log(conn, conn.execute("SELECT * FROM meta").fetchone())
        return (tuple(meta), tuple(log), counts)
    finally:
        conn.close()


class _ConnProxy:
    """sqlite3.Connection.execute is read-only, so injection wraps the connection."""

    def __init__(self, conn: sqlite3.Connection, ordinal: int, fired: dict[str, bool]) -> None:
        self._conn = conn
        self._ordinal = ordinal
        self._fired = fired
        self._n = 0

    def execute(self, sql, params=()):
        word = sql.lstrip().split(None, 1)[0].upper()
        if word in _WRITE_WORDS:
            self._n += 1
            if self._n >= self._ordinal:
                self._fired["v"] = True
                raise sqlite3.OperationalError("injected write")
        return self._conn.execute(sql, params)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _sweep_state(path, state, attempt, committed) -> None:
    before = _security_snapshot(path)
    real = state._conn
    saw_fault = False
    try:
        for ordinal in range(1, 48):
            fired = {"v": False}
            state._conn = _ConnProxy(real, ordinal, fired)
            try:
                result = attempt()
                error = None
            except sqlite3.OperationalError as exc:
                result = None
                error = exc
            after = _security_snapshot(path)
            if fired["v"]:
                saw_fault = True
                assert after == before, ordinal
                continue
            assert saw_fault, "no write was injected before the commit"
            assert error is None, ordinal
            assert committed(result, before, after), (ordinal, before, after)
            return
        raise AssertionError("transition never committed")
    finally:
        state._conn = real


def _sweep_admin(path, attempt, committed) -> None:
    import gate_verify.delegation_admin as admin_mod

    real_connect = admin_mod.connect_database
    before = _security_snapshot(path)
    saw_fault = False
    try:
        for ordinal in range(1, 48):
            fired = {"v": False}

            def connect(store_path, _ordinal=ordinal, _fired=fired):
                return _ConnProxy(real_connect(store_path), _ordinal, _fired)

            admin_mod.connect_database = connect
            try:
                try:
                    result = attempt()
                    error = None
                except sqlite3.OperationalError as exc:
                    result = None
                    error = exc
            finally:
                admin_mod.connect_database = real_connect
            after = _security_snapshot(path)
            if fired["v"]:
                saw_fault = True
                assert error is not None
                assert after == before, ordinal
                continue
            assert saw_fault, "no write was injected before the commit"
            assert error is None
            assert committed(result, before, after), (ordinal, before, after)
            return
        raise AssertionError("admin transition never committed")
    finally:
        admin_mod.connect_database = real_connect


def _counter(snapshot) -> int:
    return snapshot[0][0]


def test_m2_each_transition_rolls_back_or_commits(tmp_path):
    """Fail after each write of each security transition. No partial chain."""
    from gate_verify.delegation_admin import DelegationStateAdmin
    from tests.delegation_fixtures import (
        approval_bytes,
        approval_document,
        epoch,
        format_timestamp,
        public_key,
        registry_bytes,
        registry_digest,
        registry_document,
        registry_key,
    )

    accept = build_world(tmp_path / "accept")

    def accept_once():
        return accept.gate.check(
            credential_bytes(accept.credential),
            fresh_proof(accept.credential, nonce="a1" * 16, request_id="request-m2-sweep-acc", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id="request-m2-sweep-acc", now=NOW,
        )

    def accept_committed(result, before, after):
        return (
            result is not None
            and result.permitted is True
            and result.execution_authorized is False
            and _counter(after) == _counter(before) + 1
            and after[0][1] != before[0][1]
            and after[2][0] == before[2][0] + 1
            and after[2][1] == before[2][1] + 1
        )

    _sweep_state(accept.path, accept.state, accept_once, accept_committed)

    revoke = build_world(tmp_path / "revoke")
    snap = snapshot_bytes(snapshot_document(sequence=6, revoked=["ab" * 16]))

    def revoke_once():
        return revoke.gate.ingest_revocation(snap, NOW)

    def revoke_committed(result, before, after):
        return (
            result is not None
            and result.ok is True
            and result.execution_authorized is False
            and _counter(after) == _counter(before) + 1
            and after[2][2] == before[2][2] + 1
            and after[2][3] == before[2][3] + 1
            and after[0][5] == 6
        )

    _sweep_state(revoke.path, revoke.state, revoke_once, revoke_committed)

    latch = build_world(tmp_path / "latch")
    assert latch.gate.ingest_revocation(snap, NOW).ok
    conflict = snapshot_bytes(snapshot_document(sequence=6, revoked=["cd" * 16]))

    def latch_once():
        return latch.gate.ingest_revocation(conflict, NOW)

    def latch_committed(result, before, after):
        return (
            result is not None
            and result.ok is False
            and result.code == "DLG_REVOCATION_EQUIVOCATION"
            and _counter(after) == _counter(before) + 1
            and after[0][3] == "revocation_equivocation"
            and after[2][3] == before[2][3]
        )

    _sweep_state(latch.path, latch.state, latch_once, latch_committed)

    registry_world = build_world(tmp_path / "registry")
    when_text = "2026-10-28T20:30:00Z"
    when = epoch(when_text)
    keys = []
    for item in registry_world.registry_doc["keys"]:
        updated = dict(item)
        if updated["status"] == "active":
            updated["status"] = "retired"
            updated["retired_at"] = when_text
        keys.append(updated)
    keys.append(registry_key("principal-epoch-2", epoch_number=2, status="active", activated_at=when_text))
    document = registry_document(keys, version=registry_world.registry_doc["registry_version"] + 1)
    raw = registry_bytes(document)
    approval = approval_document(
        action="registry_change",
        store_id=registry_world.store_id,
        previous=registry_world.state.view().registry_sha256,
        new=registry_digest(document),
        version=document["registry_version"],
        clears=None,
        approved_at=format_timestamp(when),
        reason="rotation",
    )
    admin = DelegationStateAdmin(
        registry_world.path, registry_world.ctx,
        forbidden_keys=frozenset(key for key in registry_world.ctx.forbidden_keys if key != public_key("approval")),
    )

    def apply_once():
        return admin.apply_registry_change(approval_bytes(approval), raw, when)

    def apply_committed(result, before, after):
        return (
            isinstance(result, str)
            and _counter(after) == _counter(before) + 1
            and after[0][4] == before[0][4] + 1
            and after[2][4] == before[2][4] + 1
        )

    _sweep_admin(registry_world.path, apply_once, apply_committed)

    clear_world = build_world(tmp_path / "clear")
    assert clear_world.gate.ingest_revocation(snap, NOW).ok
    equiv = clear_world.gate.ingest_revocation(conflict, NOW)
    assert equiv.code == "DLG_REVOCATION_EQUIVOCATION"
    evidence_id = clear_world.state.view().latch_evidence_id
    revoked_keys = []
    for item in clear_world.registry_doc["keys"]:
        updated = dict(item)
        if updated["status"] == "active":
            updated["status"] = "revoked"
            updated["revoked_at"] = when_text
        revoked_keys.append(updated)
    revoked_keys.append(registry_key("principal-epoch-2", epoch_number=2, status="active", activated_at=when_text))
    revoked_doc = registry_document(revoked_keys, version=clear_world.registry_doc["registry_version"] + 1)
    revoked_raw = registry_bytes(revoked_doc)
    clear_admin = DelegationStateAdmin(
        clear_world.path, clear_world.ctx,
        forbidden_keys=frozenset(key for key in clear_world.ctx.forbidden_keys if key != public_key("approval")),
    )
    retire = approval_document(
        action="registry_change",
        store_id=clear_world.store_id,
        previous=clear_world.state.view().registry_sha256,
        new=registry_digest(revoked_doc),
        version=revoked_doc["registry_version"],
        clears=None,
        approved_at=format_timestamp(when),
        reason="revoke",
    )
    clear_admin.apply_registry_change(approval_bytes(retire), revoked_raw, when)
    clearing = approval_document(
        action="latch_clear",
        store_id=clear_world.store_id,
        previous=clear_world.state.view().registry_sha256,
        new=clear_world.state.view().registry_sha256,
        version=clear_world.state.view().registry_version,
        clears=evidence_id,
        approved_at=format_timestamp(when),
        reason="key revoked",
    )

    def clear_once():
        return clear_admin.clear_latch(approval_bytes(clearing), when)

    def clear_committed(result, before, after):
        return isinstance(result, str) and _counter(after) == _counter(before) + 1 and after[0][3] is None

    _sweep_admin(clear_world.path, clear_once, clear_committed)

    clock = build_world(tmp_path / "clock")
    later = NOW + 120
    same = snapshot_bytes(clock.snapshot)

    def clock_once():
        return clock.gate.ingest_revocation(same, later)

    def clock_committed(result, before, after):
        return result is not None and result.ok is True and _counter(after) == _counter(before) + 1 and after[0][2] == later

    _sweep_state(clock.path, clock.state, clock_once, clock_committed)

    down = build_world(tmp_path / "down")
    decision = down.gate.check(
        credential_bytes(down.credential),
        fresh_proof(down.credential, nonce="a2" * 16, request_id="request-m2-sweep-down", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-m2-sweep-down", now=NOW,
    )
    assert_permitted(down.gate, decision)
    linked = "a3" * 16

    def down_once():
        return down.state.record_downstream_failure(
            accepted_evidence_id=decision.evidence_id, stage="meter", error_class="MeteringUnavailable",
            now=later, evidence_id=linked,
        )

    def down_committed(result, before, after):
        return result == linked and _counter(after) == _counter(before) + 1 and after[0][2] == later

    _sweep_state(down.path, down.state, down_once, down_committed)

    still = build_world(tmp_path / "still")
    first = still.gate.check(
        credential_bytes(still.credential),
        fresh_proof(still.credential, nonce="a4" * 16, request_id="request-m2-sweep-same", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-m2-sweep-same", now=NOW,
    )
    assert_permitted(still.gate, first)
    same_id = "a5" * 16

    def still_once():
        return still.state.record_downstream_failure(
            accepted_evidence_id=first.evidence_id, stage="meter", error_class="MeteringUnavailable",
            now=NOW, evidence_id=same_id,
        )

    def still_committed(result, before, after):
        return result == same_id and _counter(after) == _counter(before) and after[0][1] == before[0][1]

    _sweep_state(still.path, still.state, still_once, still_committed)

    init_root = tmp_path / "init"
    init_root.mkdir()
    ctx = accept.ctx
    genesis = approval_document(
        action="registry_change",
        store_id="b" * 32,
        previous="0" * 64,
        new=registry_digest(accept.registry_doc),
        version=1,
        clears=None,
        approved_at="2026-10-28T19:00:00Z",
        reason="genesis",
    )
    init_path = init_root / "delegation_state.sqlite3"
    import gate_verify.delegation_admin as admin_mod
    real_connect = admin_mod.connect_database
    saw_fault = False
    try:
        for ordinal in range(1, 48):
            fired = {"v": False}

            def connect(store_path, _ordinal=ordinal, _fired=fired):
                return _ConnProxy(real_connect(store_path), _ordinal, _fired)

            admin_mod.connect_database = connect
            try:
                try:
                    DelegationStateAdmin.initialize(
                        init_path,
                        store_id="b" * 32,
                        genesis_approval_raw=approval_bytes(genesis),
                        tenant=ctx.tenant,
                        principal=ctx.principal,
                        audience=ctx.audience,
                        approval_public_key=public_key("approval"),
                        registry_raw=accept.registry_raw,
                        min_revocation_sequence=0,
                        min_principal_epoch=0,
                        issued_ids=[],
                        revoked_ids=[],
                        now=NOW,
                        forbidden_keys=frozenset(key for key in ctx.forbidden_keys if key != public_key("approval")),
                    )
                    error = None
                except sqlite3.OperationalError as exc:
                    error = exc
            finally:
                admin_mod.connect_database = real_connect
            if fired["v"]:
                saw_fault = True
                assert error is not None
                assert not init_path.exists()
                assert not Path(str(init_path) + "-wal").exists()
                continue
            assert saw_fault, "no write was injected before initialize committed"
            assert error is None and init_path.exists()
            snap_init = _security_snapshot(init_path)
            assert _counter(snap_init) == 0
            assert snap_init[1][0] == 1
            return
        raise AssertionError("initialize never committed")
    finally:
        admin_mod.connect_database = real_connect


def test_m2_tampered_chain_refuses_startup(tmp_path):
    world = build_world(tmp_path)
    world.state.close()
    conn = sqlite3.connect(world.path)
    conn.execute("UPDATE meta SET history_head = ?", ("ab" * 32,))
    conn.commit()
    conn.close()
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(world.path, ctx=world.ctx, registry_raw=world.registry_raw, forbidden_keys=world.ctx.forbidden_keys)
    assert exc.value.code == "DLG_STATE_CORRUPT"
    conn = sqlite3.connect(world.path)
    conn.execute("UPDATE meta SET history_head = (SELECT history_head FROM security_log ORDER BY commit_counter DESC LIMIT 1)")
    conn.execute("DROP TRIGGER security_log_no_update")
    conn.execute("UPDATE security_log SET change_json = '{\"kind\":\"init\"}' WHERE commit_counter = 0")
    conn.commit()
    conn.close()
    with pytest.raises(DelegationError) as exc:
        SqliteDelegationState.open(world.path, ctx=world.ctx, registry_raw=world.registry_raw, forbidden_keys=world.ctx.forbidden_keys)
    assert exc.value.code == "DLG_STATE_CORRUPT"


def test_h2_unbound_or_wrong_content_is_rejected(tmp_path):
    world = build_world(tmp_path)
    unbound = credential_document(scopes=[{"tool": "write_file", "args": {"path": {"eq": "src/gate_demo/tools.py"}}}])
    raw = resign(unbound, "principal-epoch-1", CREDENTIAL_PREFIX)
    denied = world.gate.check(
        raw, fresh_proof(world.credential, nonce="86" * 16, request_id="request-h2-unbound001", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-h2-unbound001", now=NOW,
    )
    assert_rejected(world.gate, denied, "DLG_CRED_SCOPE_MALFORMED")
    for tool, args in (
        ("send_message", {"to": {"eq": "team@example.test"}}),
        ("git_commit", {"message": {"eq": "hello"}}),
    ):
        document = credential_document(credential_id="91" * 16, scopes=[{"tool": tool, "args": args}])
        result = world.gate.check(
            resign(document, "principal-epoch-1", CREDENTIAL_PREFIX),
            fresh_proof(world.credential, nonce="87" * 16, request_id="request-h2-other00001", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id="request-h2-other00001", now=NOW,
        )
        assert_rejected(world.gate, result, "DLG_CRED_SCOPE_MALFORMED")
    body = "exact bytes"
    digest = sha256_hex(body.encode("utf-8"))
    pinned = credential_document(
        credential_id="92" * 16,
        scopes=[{"tool": "write_file", "args": {"path": {"eq": "src/out.txt"}, "content": {"sha256": digest}}}],
    )
    good = world.gate.check(
        credential_bytes(pinned),
        fresh_proof(
            pinned, nonce="88" * 16, request_id="request-h2-good000001", now=NOW,
            tool="write_file", args={"path": "src/out.txt", "content": body},
        ),
        tool="write_file", args={"path": "src/out.txt", "content": body},
        request_id="request-h2-good000001", now=NOW,
    )
    assert_permitted(world.gate, good)
    wrong = world.gate.check(
        credential_bytes(pinned),
        fresh_proof(
            pinned, nonce="89" * 16, request_id="request-h2-wrong00001", now=NOW,
            tool="write_file", args={"path": "src/out.txt", "content": body + "x"},
        ),
        tool="write_file", args={"path": "src/out.txt", "content": body + "x"},
        request_id="request-h2-wrong00001", now=NOW,
    )
    assert_rejected(world.gate, wrong, "DLG_SCOPE_NOT_PERMITTED")


def _protected_counts(conn):
    names = (
        "credential_ids", "revoked_ids", "revocation_history",
        "registry_approvals", "security_log", "replay_nonces",
    )
    return tuple(conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0] for name in names)


def test_n1_configured_connection_cannot_rebind_credential(tmp_path):
    """A connection from connect_database cannot REPLACE a used credential id."""
    world = build_world(tmp_path)
    assert_permitted(
        world.gate,
        world.gate.check(
            credential_bytes(world.credential),
            fresh_proof(world.credential, nonce="b4" * 16, request_id="request-n1-bound00001", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id="request-n1-bound00001", now=NOW,
        ),
    )
    other = credential_document(
        credential_id=world.credential["credential_id"],
        scopes=[{"tool": "read_file", "args": {"path": {"eq": "OTHER.md"}}}],
    )
    new_hash = credential_sha256(other)
    conn = world.state._conn
    assert int(conn.execute("PRAGMA recursive_triggers").fetchone()[0]) == 1
    old_hash = conn.execute("SELECT credential_sha256 FROM credential_ids").fetchone()[0]
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute(
            "INSERT OR REPLACE INTO credential_ids (credential_id, credential_sha256, principal_key_id, "
            "principal_epoch, not_before, expires_at, first_accepted_at, first_commit_counter, source) "
            "SELECT credential_id, ?, principal_key_id, principal_epoch, not_before, expires_at, "
            "first_accepted_at, first_commit_counter, source FROM credential_ids",
            (new_hash,),
        )
    assert conn.execute("SELECT credential_sha256 FROM credential_ids").fetchone()[0] == old_hash
    world.state.close()
    reopened = DelegationGate.open(
        world.path, registry_raw=world.registry_raw, ctx=world.ctx, forbidden_keys=world.ctx.forbidden_keys,
    )
    try:
        rebound = reopened.check(
            credential_bytes(other),
            fresh_proof(other, nonce="b5" * 16, request_id="request-n1-bound00002", now=NOW, args={"path": "OTHER.md"}),
            tool="read_file", args={"path": "OTHER.md"}, request_id="request-n1-bound00002", now=NOW,
        )
        assert_rejected(reopened, rebound, "DLG_CREDENTIAL_ID_CONFLICT")
        again = reopened.check(
            credential_bytes(world.credential),
            fresh_proof(world.credential, nonce="b6" * 16, request_id="request-n1-bound00003", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id="request-n1-bound00003", now=NOW,
        )
        assert_permitted(reopened, again)
    finally:
        reopened.state.close()


def test_n1_raw_connection_without_pragma_can_replace(tmp_path):
    """recursive_triggers is not stored in the file. A raw connection can still REPLACE.

    This is the limit of connection-level protection. It is the same class of
    local SQL writer as a whole-file restore. open() still succeeds because
    the triggers were not dropped.
    """
    world = build_world(tmp_path)
    assert_permitted(
        world.gate,
        world.gate.check(
            credential_bytes(world.credential),
            fresh_proof(world.credential, nonce="b7" * 16, request_id="request-n1-raw000001", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id="request-n1-raw000001", now=NOW,
        ),
    )
    other = credential_document(
        credential_id=world.credential["credential_id"],
        scopes=[{"tool": "read_file", "args": {"path": {"eq": "OTHER.md"}}}],
    )
    new_hash = credential_sha256(other)
    world.state.close()
    raw = sqlite3.connect(world.path)
    raw.execute("PRAGMA recursive_triggers=OFF")
    assert int(raw.execute("PRAGMA recursive_triggers").fetchone()[0]) == 0
    raw.execute(
        "INSERT OR REPLACE INTO credential_ids (credential_id, credential_sha256, principal_key_id, "
        "principal_epoch, not_before, expires_at, first_accepted_at, first_commit_counter, source) "
        "SELECT credential_id, ?, principal_key_id, principal_epoch, not_before, expires_at, "
        "first_accepted_at, first_commit_counter, source FROM credential_ids",
        (new_hash,),
    )
    raw.commit()
    assert raw.execute("SELECT credential_sha256 FROM credential_ids").fetchone()[0] == new_hash
    triggers = [row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")]
    raw.close()
    assert "credential_ids_no_delete" in triggers
    reopened = DelegationGate.open(
        world.path, registry_raw=world.registry_raw, ctx=world.ctx, forbidden_keys=world.ctx.forbidden_keys,
    )
    try:
        rebound = reopened.check(
            credential_bytes(other),
            fresh_proof(other, nonce="b8" * 16, request_id="request-n1-raw0000002", now=NOW, args={"path": "OTHER.md"}),
            tool="read_file", args={"path": "OTHER.md"}, request_id="request-n1-raw0000002", now=NOW,
        )
        assert rebound.permitted is True
        assert rebound.execution_authorized is False
    finally:
        reopened.state.close()


def test_o07_droppable_saturation_evicts_and_keeps_protected_rows(tmp_path):
    world = build_world(tmp_path)
    world.state.close()
    _fill_evidence(world.path, "rejected")
    gate = DelegationGate.open(
        world.path, registry_raw=world.registry_raw, ctx=world.ctx, forbidden_keys=world.ctx.forbidden_keys,
    )
    try:
        before = _protected_counts(gate.state._conn)
        decision = gate.check(
            credential_bytes(world.credential),
            fresh_proof(world.credential, nonce="c1" * 16, request_id="request-o07-accept001", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id="request-o07-accept001", now=NOW,
        )
        assert_permitted(gate, decision)
        after = _protected_counts(gate.state._conn)
        assert after[0] == before[0] + 1
        assert after[4] == before[4] + 1
        assert after[1:4] == before[1:4]
        assert gate.state._conn.execute(
            "SELECT COUNT(*) FROM delegation_evidence WHERE outcome = 'accepted'"
        ).fetchone()[0] == 1
        conflict = snapshot_bytes(snapshot_document(sequence=5, revoked=["cd" * 16]))
        result = gate.ingest_revocation(conflict, NOW)
        assert result.code == "DLG_REVOCATION_EQUIVOCATION"
        assert gate.state.view().latch == "revocation_equivocation"
        evidence = gate.state.read_evidence(result.evidence_id)
        assert evidence is not None and evidence["outcome"] == "revocation_equivocation"
        assert gate.state.read_evidence(decision.evidence_id)["outcome"] == "accepted"
        assert gate.state._conn.execute(
            "SELECT COUNT(*) FROM delegation_evidence WHERE outcome = 'revocation_ingested'"
        ).fetchone()[0] == 1
        assert gate.state._conn.execute(
            "SELECT COUNT(*) FROM revocation_history"
        ).fetchone()[0] == before[2]
    finally:
        gate.state.close()
    reopened = DelegationGate.open(
        world.path, registry_raw=world.registry_raw, ctx=world.ctx, forbidden_keys=world.ctx.forbidden_keys,
    )
    try:
        denied = reopened.check(
            credential_bytes(world.credential),
            fresh_proof(world.credential, nonce="c2" * 16, request_id="request-o07-restart01", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id="request-o07-restart01", now=NOW,
        )
        assert denied.permitted is False
        assert denied.external_code == "DELEGATION_UNAVAILABLE"
        assert denied.execution_authorized is False
    finally:
        reopened.state.close()


def _revoked_registry(world, when_text: str):
    from tests.delegation_fixtures import registry_document, registry_key
    keys = []
    for item in world.registry_doc["keys"]:
        updated = dict(item)
        if updated["status"] == "active":
            updated["status"] = "revoked"
            updated["revoked_at"] = when_text
        keys.append(updated)
    keys.append(registry_key("principal-epoch-2", epoch_number=2, status="active", activated_at=when_text))
    return registry_document(keys, version=world.registry_doc["registry_version"] + 1)


def _operator(world):
    from gate_verify.delegation_admin import DelegationStateAdmin
    return DelegationStateAdmin(
        world.path, world.ctx,
        forbidden_keys=frozenset(key for key in world.ctx.forbidden_keys if key != public_key("approval")),
    )


def _rotation_approval(world, document, when, *, previous, version):
    from tests.delegation_fixtures import registry_digest
    return approval_document(
        action="registry_change",
        store_id=world.store_id,
        previous=previous,
        new=registry_digest(document),
        version=version,
        clears=None,
        approved_at=format_timestamp(when),
        reason="rotation",
    )


def _confirm_head(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        meta = conn.execute("SELECT * FROM meta WHERE singleton = 1").fetchone()
        verify_security_log(conn, meta)
        last = conn.execute(
            "SELECT kind, commit_counter, history_head FROM security_log ORDER BY commit_counter DESC LIMIT 1"
        ).fetchone()
        assert meta["commit_counter"] == last["commit_counter"]
        assert meta["history_head"] == last["history_head"]
        return meta["commit_counter"], meta["history_head"], last["kind"], meta["registry_version"], meta["latch"]
    finally:
        conn.close()


def test_r2_apply_and_clear_commit_when_evidence_is_full(tmp_path):
    """Missing evidence capacity does not block registry rotation or latch clear."""
    from tests.delegation_fixtures import epoch, registry_bytes
    when_text = "2026-10-28T20:30:00Z"
    when = epoch(when_text)
    apply_world = build_world(tmp_path / "apply")
    apply_world.state.close()
    _fill_evidence(apply_world.path, "accepted", only=True)
    document = _revoked_registry(apply_world, when_text)
    from tests.delegation_fixtures import registry_digest
    approval = _rotation_approval(
        apply_world, document, when,
        previous=registry_digest(apply_world.registry_doc),
        version=document["registry_version"],
    )
    evidence_id = _operator(apply_world).apply_registry_change(approval_bytes(approval), registry_bytes(document), when)
    applied = _confirm_head(apply_world.path)
    assert applied[2] == "registry_applied"
    assert applied[3] == 2
    conn = sqlite3.connect(apply_world.path)
    assert conn.execute(
        "SELECT COUNT(*) FROM delegation_evidence WHERE evidence_id = ?", (evidence_id,)
    ).fetchone()[0] == 0
    conn.close()
    reopened = DelegationGate.open(
        apply_world.path, registry_raw=registry_bytes(document), ctx=apply_world.ctx,
        forbidden_keys=apply_world.ctx.forbidden_keys,
    )
    try:
        again = _confirm_head(apply_world.path)
        assert again[:4] == applied[:4]
        assert reopened.state.view().registry_version == 2
        assert reopened.state.view().history_head == applied[1]
    finally:
        reopened.state.close()

    clear_world = build_world(tmp_path / "clear")
    conflict = snapshot_bytes(snapshot_document(sequence=5, revoked=["cd" * 16]))
    assert clear_world.gate.ingest_revocation(conflict, NOW).code == "DLG_REVOCATION_EQUIVOCATION"
    latch_evidence = clear_world.state.view().latch_evidence_id
    clear_world.state.close()
    _fill_evidence(clear_world.path, "accepted", only=True)
    revoked = _revoked_registry(clear_world, when_text)
    rotate = _rotation_approval(
        clear_world, revoked, when,
        previous=registry_digest(clear_world.registry_doc),
        version=revoked["registry_version"],
    )
    _operator(clear_world).apply_registry_change(approval_bytes(rotate), registry_bytes(revoked), when)
    view_conn = sqlite3.connect(clear_world.path)
    view_conn.row_factory = sqlite3.Row
    meta = view_conn.execute("SELECT registry_sha256, registry_version, latch FROM meta").fetchone()
    view_conn.close()
    assert meta["latch"] == "revocation_equivocation"
    clearing = approval_document(
        action="latch_clear",
        store_id=clear_world.store_id,
        previous=meta["registry_sha256"],
        new=meta["registry_sha256"],
        version=meta["registry_version"],
        clears=latch_evidence,
        approved_at=format_timestamp(when),
        reason="key revoked",
    )
    clear_id = _operator(clear_world).clear_latch(approval_bytes(clearing), when)
    cleared = _confirm_head(clear_world.path)
    assert cleared[2] == "latch_cleared"
    assert cleared[4] is None
    conn = sqlite3.connect(clear_world.path)
    assert conn.execute(
        "SELECT COUNT(*) FROM delegation_evidence WHERE evidence_id = ?", (clear_id,)
    ).fetchone()[0] == 0
    conn.close()
    reopened = DelegationGate.open(
        clear_world.path, registry_raw=registry_bytes(revoked), ctx=clear_world.ctx,
        forbidden_keys=clear_world.ctx.forbidden_keys,
    )
    try:
        assert reopened.state.view().latch is None
        assert _confirm_head(clear_world.path) == cleared
    finally:
        reopened.state.close()


def test_r2_recovery_failures_are_atomic(tmp_path):
    """A failed apply or clear leaves counter, head, and state unchanged. After COMMIT they stay."""
    from tests.delegation_fixtures import epoch, registry_bytes, registry_digest
    when_text = "2026-10-28T20:30:00Z"
    when = epoch(when_text)
    world = build_world(tmp_path / "apply-fail")
    world.state.close()
    _fill_evidence(world.path, "accepted", only=True)
    document = _revoked_registry(world, when_text)
    approval = _rotation_approval(
        world, document, when, previous=registry_digest(world.registry_doc), version=document["registry_version"],
    )
    raw = registry_bytes(document)
    admin = _operator(world)
    before = _confirm_head(world.path)
    admin.failpoint = "before_commit"
    with pytest.raises(sqlite3.OperationalError):
        admin.apply_registry_change(approval_bytes(approval), raw, when)
    assert _confirm_head(world.path) == before

    def apply_once():
        return _operator(world).apply_registry_change(approval_bytes(approval), raw, when)

    def apply_committed(result, earlier, later):
        return (
            isinstance(result, str)
            and _counter(later) == _counter(earlier) + 1
            and later[0][4] == earlier[0][4] + 1
            and later[0][1] != earlier[0][1]
        )

    _sweep_admin(world.path, apply_once, apply_committed)
    assert _confirm_head(world.path)[2] == "registry_applied"

    after = build_world(tmp_path / "apply-after")
    after.state.close()
    _fill_evidence(after.path, "accepted", only=True)
    after_doc = _revoked_registry(after, when_text)
    after_approval = _rotation_approval(
        after, after_doc, when, previous=registry_digest(after.registry_doc), version=after_doc["registry_version"],
    )
    after_admin = _operator(after)
    after_admin.failpoint = "commit_after"
    with pytest.raises(sqlite3.OperationalError):
        after_admin.apply_registry_change(approval_bytes(after_approval), registry_bytes(after_doc), when)
    committed = _confirm_head(after.path)
    assert committed[2] == "registry_applied" and committed[3] == 2
    reopened = DelegationGate.open(
        after.path, registry_raw=registry_bytes(after_doc), ctx=after.ctx, forbidden_keys=after.ctx.forbidden_keys,
    )
    try:
        assert _confirm_head(after.path) == committed
    finally:
        reopened.state.close()

    clear_world = build_world(tmp_path / "clear-fail")
    assert clear_world.gate.ingest_revocation(
        snapshot_bytes(snapshot_document(sequence=5, revoked=["cd" * 16])), NOW,
    ).code == "DLG_REVOCATION_EQUIVOCATION"
    latch_evidence = clear_world.state.view().latch_evidence_id
    clear_world.state.close()
    _fill_evidence(clear_world.path, "accepted", only=True)
    revoked = _revoked_registry(clear_world, when_text)
    _operator(clear_world).apply_registry_change(
        approval_bytes(_rotation_approval(
            clear_world, revoked, when, previous=registry_digest(clear_world.registry_doc),
            version=revoked["registry_version"],
        )),
        registry_bytes(revoked),
        when,
    )
    meta_conn = sqlite3.connect(clear_world.path)
    meta_conn.row_factory = sqlite3.Row
    meta = meta_conn.execute("SELECT registry_sha256, registry_version FROM meta").fetchone()
    meta_conn.close()
    clearing = approval_document(
        action="latch_clear", store_id=clear_world.store_id,
        previous=meta["registry_sha256"], new=meta["registry_sha256"],
        version=meta["registry_version"], clears=latch_evidence,
        approved_at=format_timestamp(when), reason="key revoked",
    )
    clear_admin = _operator(clear_world)
    latched = _confirm_head(clear_world.path)
    assert latched[4] == "revocation_equivocation"
    clear_admin.failpoint = "before_commit"
    with pytest.raises(sqlite3.OperationalError):
        clear_admin.clear_latch(approval_bytes(clearing), when)
    assert _confirm_head(clear_world.path) == latched

    def clear_once():
        return _operator(clear_world).clear_latch(approval_bytes(clearing), when)

    def clear_committed(result, earlier, later):
        return isinstance(result, str) and _counter(later) == _counter(earlier) + 1 and later[0][3] is None

    _sweep_admin(clear_world.path, clear_once, clear_committed)
    assert _confirm_head(clear_world.path)[2] == "latch_cleared"
    assert _confirm_head(clear_world.path)[4] is None

    late = build_world(tmp_path / "clear-after")
    assert late.gate.ingest_revocation(
        snapshot_bytes(snapshot_document(sequence=5, revoked=["ef" * 16])), NOW,
    ).code == "DLG_REVOCATION_EQUIVOCATION"
    late_evidence = late.state.view().latch_evidence_id
    late.state.close()
    _fill_evidence(late.path, "accepted", only=True)
    late_doc = _revoked_registry(late, when_text)
    _operator(late).apply_registry_change(
        approval_bytes(_rotation_approval(
            late, late_doc, when, previous=registry_digest(late.registry_doc), version=late_doc["registry_version"],
        )),
        registry_bytes(late_doc),
        when,
    )
    late_conn = sqlite3.connect(late.path)
    late_conn.row_factory = sqlite3.Row
    late_meta = late_conn.execute("SELECT registry_sha256, registry_version FROM meta").fetchone()
    late_conn.close()
    late_clear = approval_document(
        action="latch_clear", store_id=late.store_id,
        previous=late_meta["registry_sha256"], new=late_meta["registry_sha256"],
        version=late_meta["registry_version"], clears=late_evidence,
        approved_at=format_timestamp(when), reason="key revoked",
    )
    late_admin = _operator(late)
    late_admin.failpoint = "commit_after"
    with pytest.raises(sqlite3.OperationalError):
        late_admin.clear_latch(approval_bytes(late_clear), when)
    done = _confirm_head(late.path)
    assert done[2] == "latch_cleared" and done[4] is None
    reopened = DelegationGate.open(
        late.path, registry_raw=registry_bytes(late_doc), ctx=late.ctx, forbidden_keys=late.ctx.forbidden_keys,
    )
    try:
        assert _confirm_head(late.path) == done
    finally:
        reopened.state.close()


def test_r3_protected_audit_rows_are_not_evicted(tmp_path):
    """Eviction may delete only rejected and downstream_failed rows."""
    world = build_world(tmp_path)
    protected = (
        "revocation_rejected", "revocation_equivocation", "registry_applied",
        "latch_set", "latch_cleared", "accepted",
    )
    for index, outcome in enumerate(protected, start=1):
        world.state._conn.execute(
            "INSERT INTO delegation_evidence (evidence_id, recorded_at, outcome, record_json) "
            "VALUES (?, 1, ?, ?)",
            (f"{index:032x}", outcome, '{"schema":"pad","execution_authorized":false}'),
        )
    world.state.close()
    _fill_evidence(world.path, "accepted")
    gate = DelegationGate.open(
        world.path, registry_raw=world.registry_raw, ctx=world.ctx, forbidden_keys=world.ctx.forbidden_keys,
    )
    try:
        def counts():
            rows = gate.state._conn.execute(
                "SELECT outcome, COUNT(*) FROM delegation_evidence GROUP BY outcome"
            ).fetchall()
            return {row[0]: row[1] for row in rows}
        before = counts()
        assert before.get("revocation_ingested") == 1
        for outcome in protected:
            assert before.get(outcome, 0) >= 1
        counter = gate.state.view().commit_counter
        fresh = credential_document(credential_id="f" * 32)
        denied = gate.check(
            credential_bytes(fresh),
            fresh_proof(fresh, nonce="d4" * 16, request_id="request-r3-accept0001", now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id="request-r3-accept0001", now=NOW,
        )
        assert denied.permitted is False
        assert denied.external_code == "DELEGATION_UNAVAILABLE"
        assert denied.execution_authorized is False
        assert counts() == before
        assert gate.state.view().commit_counter == counter
        conflict = snapshot_bytes(snapshot_document(sequence=5, revoked=["cd" * 16]))
        result = gate.ingest_revocation(conflict, NOW)
        assert result.code == "DLG_REVOCATION_EQUIVOCATION"
        assert gate.state.view().latch == "revocation_equivocation"
        assert gate.state.read_evidence(result.evidence_id) is None
        after = counts()
        assert after.get("revocation_ingested") == 1
        for outcome in protected:
            assert after.get(outcome) == before.get(outcome)
        verify_security_log(gate.state._conn, gate.state._conn.execute("SELECT * FROM meta").fetchone())
        kind = gate.state._conn.execute(
            "SELECT kind FROM security_log ORDER BY commit_counter DESC LIMIT 1"
        ).fetchone()[0]
        assert kind == "latch_set"
    finally:
        gate.state.close()


def test_r4_lone_surrogate_is_scope_rejection(tmp_path):
    from gate_verify.delegation_common import CanonicalAction
    from gate_verify.delegation_credential import match_scope, verify_credential
    world = build_world(tmp_path)
    body = "print(1)\n"
    digest = sha256_hex(body.encode("utf-8"))
    document = credential_document(
        credential_id="b0" * 16,
        scopes=[{"tool": "write_file", "args": {"path": {"eq": "src/out.txt"}, "content": {"sha256": digest}}}],
    )
    checked = verify_credential(credential_bytes(document), registry=world.registry, ctx=world.ctx, now=NOW)
    assert hasattr(checked, "value")
    action = CanonicalAction(
        "write_file", (("path", "src/out.txt"), ("content", "\ud800")), "src/out.txt",
    )
    matched = match_scope(checked.value, action)
    assert matched.code == "DLG_SCOPE_NOT_PERMITTED"
    decision = world.gate.check(
        credential_bytes(document),
        b"{}",
        tool="write_file",
        args={"path": "src/out.txt", "content": "\ud800"},
        request_id="request-r4-surrogate1",
        now=NOW,
    )
    assert_rejected(world.gate, decision, "DLG_SCOPE_NOT_PERMITTED")
    assert decision.external_code == "DELEGATION_REJECTED"
    assert decision.execution_authorized is False


def test_h2_pin_encodings_and_tool_bytes(tmp_path):
    """Pins bind exact UTF-8. Tool execution bytes are compared, not wired."""
    from gate_verify.delegation_common import parse_strict_json
    world = build_world(tmp_path)
    path = "src/out.txt"

    def pinned(content, credential_id):
        digest = sha256_hex(content.encode("utf-8"))
        document = credential_document(
            credential_id=credential_id,
            scopes=[{"tool": "write_file", "args": {"path": {"eq": path}, "content": {"sha256": digest}}}],
        )
        return document, digest

    def deny_scope(scopes, credential_id, nonce, request_id):
        document = credential_document(credential_id=credential_id, scopes=scopes)
        result = world.gate.check(
            resign(document, "principal-epoch-1", CREDENTIAL_PREFIX),
            fresh_proof(world.credential, nonce=nonce, request_id=request_id, now=NOW),
            tool="read_file", args={"path": "README.md"}, request_id=request_id, now=NOW,
        )
        assert_rejected(world.gate, result, "DLG_CRED_SCOPE_MALFORMED")

    deny_scope(
        [{"tool": "write_file", "args": {"path": {"eq": path}, "content": {"sha256": "AB" * 32}}}],
        "a1" * 16, "c4" * 16, "request-h2-upper00001",
    )
    deny_scope(
        [{"tool": "write_file", "args": {"path": {"eq": path}, "content": {"sha256": "ab" * 31}}}],
        "a2" * 16, "c5" * 16, "request-h2-short000001",
    )
    deny_scope(
        [{"tool": "write_file", "args": {"path": {"eq": path}, "content": {"sha256": "zz" * 32}}}],
        "a3" * 16, "c6" * 16, "request-h2-nonhex0001",
    )
    deny_scope(
        [{"tool": "write_file", "args": {"path": {"eq": path}, "content": {"sha256": 1}}}],
        "a4" * 16, "c7" * 16, "request-h2-type000001",
    )
    body = "exact bytes"
    good, _digest = pinned(body, "a5" * 16)
    raw = credential_bytes(good)
    duplicate = raw.replace(b'"schema"', b'"schema":"x","schema"', 1)
    denied = world.gate.check(
        duplicate,
        fresh_proof(world.credential, nonce="c8" * 16, request_id="request-h2-dup0000001", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-h2-dup0000001", now=NOW,
    )
    assert_rejected(world.gate, denied, "DLG_CRED_MALFORMED")
    with pytest.raises(ValueError):
        parse_strict_json(b'{"content":"a","content":"b"}')
    assert json.loads('{"content":"a","content":"b"}')["content"] == "b"

    nfc = "caf\u00e9"
    nfd = unicodedata.normalize("NFD", nfc)
    assert nfc != nfd
    document, _digest = pinned(nfc, "a6" * 16)
    allowed = world.gate.check(
        credential_bytes(document),
        fresh_proof(
            document, nonce="c9" * 16, request_id="request-h2-nfc0000001", now=NOW,
            tool="write_file", args={"path": path, "content": nfc},
        ),
        tool="write_file", args={"path": path, "content": nfc},
        request_id="request-h2-nfc0000001", now=NOW,
    )
    assert_permitted(world.gate, allowed)
    normalized = world.gate.check(
        credential_bytes(document),
        fresh_proof(
            document, nonce="ca" * 16, request_id="request-h2-nfd0000001", now=NOW,
            tool="write_file", args={"path": path, "content": nfd},
        ),
        tool="write_file", args={"path": path, "content": nfd},
        request_id="request-h2-nfd0000001", now=NOW,
    )
    assert_rejected(world.gate, normalized, "DLG_SCOPE_NOT_PERMITTED")
    bom = "\ufeff" + body
    bom_doc, _bom_digest = pinned(body, "a7" * 16)
    bom_denied = world.gate.check(
        credential_bytes(bom_doc),
        fresh_proof(
            bom_doc, nonce="cb" * 16, request_id="request-h2-bom0000001", now=NOW,
            tool="write_file", args={"path": path, "content": bom},
        ),
        tool="write_file", args={"path": path, "content": bom},
        request_id="request-h2-bom0000001", now=NOW,
    )
    assert_rejected(world.gate, bom_denied, "DLG_SCOPE_NOT_PERMITTED")
    crlf_doc, _crlf = pinned("line\n", "a8" * 16)
    crlf = world.gate.check(
        credential_bytes(crlf_doc),
        fresh_proof(
            crlf_doc, nonce="cc" * 16, request_id="request-h2-crlf000001", now=NOW,
            tool="write_file", args={"path": path, "content": "line\r\n"},
        ),
        tool="write_file", args={"path": path, "content": "line\r\n"},
        request_id="request-h2-crlf000001", now=NOW,
    )
    assert_rejected(world.gate, crlf, "DLG_SCOPE_NOT_PERMITTED")
    nul = "a\x00b"
    nul_doc, _nul = pinned(nul, "a9" * 16)
    nul_ok = world.gate.check(
        credential_bytes(nul_doc),
        fresh_proof(
            nul_doc, nonce="cd" * 16, request_id="request-h2-nul0000001", now=NOW,
            tool="write_file", args={"path": path, "content": nul},
        ),
        tool="write_file", args={"path": path, "content": nul},
        request_id="request-h2-nul0000001", now=NOW,
    )
    assert_permitted(world.gate, nul_ok)
    typed = world.gate.check(
        credential_bytes(nul_doc),
        fresh_proof(world.credential, nonce="ce" * 16, request_id="request-h2-bytes00001", now=NOW),
        tool="write_file", args={"path": path, "content": b"\xff"},
        request_id="request-h2-bytes00001", now=NOW,
    )
    assert_rejected(world.gate, typed, "DLG_ACTION_ARGS_INVALID")
    escaped = json.loads('"caf\\u00e9"')
    assert escaped == nfc
    escaped_ok = world.gate.check(
        credential_bytes(document),
        fresh_proof(
            document, nonce="cf" * 16, request_id="request-h2-esc0000001", now=NOW,
            tool="write_file", args={"path": path, "content": escaped},
        ),
        tool="write_file", args={"path": path, "content": escaped},
        request_id="request-h2-esc0000001", now=NOW,
    )
    assert_permitted(world.gate, escaped_ok)

    written = tmp_path / "written.txt"
    written.write_text(nfc, encoding="utf-8")
    assert written.read_bytes() == nfc.encode("utf-8")
    outbox = json.dumps({"body": nfc, "to": "ops@example.test"}, sort_keys=True) + "\n"
    assert outbox.encode("utf-8") != nfc.encode("utf-8")
    assert os.fsencode(nfc) == nfc.encode("utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "LANG": "C.UTF-8",
        "GIT_AUTHOR_NAME": "Demo Agent",
        "GIT_AUTHOR_EMAIL": "agent@example.test",
        "GIT_COMMITTER_NAME": "Demo Agent",
        "GIT_COMMITTER_EMAIL": "agent@example.test",
    }
    subprocess.run(["git", "init"], cwd=repo, env=env, check=True, capture_output=True)
    (repo / "f.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "add", "f.txt"], cwd=repo, env=env, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", nfc], cwd=repo, env=env, check=True, capture_output=True)
    commit_object = subprocess.run(
        ["git", "cat-file", "commit", "HEAD"], cwd=repo, env=env, check=True, capture_output=True,
    ).stdout
    stored = commit_object.split(b"\n\n", 1)[1]
    assert stored == (nfc + "\n").encode("utf-8")
    assert stored != nfc.encode("utf-8")


def _ctx_kwargs(world):
    ctx = world.ctx
    return {
        "tenant": ctx.tenant,
        "principal": ctx.principal,
        "audience": ctx.audience,
        "skew_seconds": ctx.skew_seconds,
        "forbidden_keys": frozenset(ctx.forbidden_keys),
        "min_revocation_sequence": ctx.min_revocation_sequence,
        "min_principal_epoch": ctx.min_principal_epoch,
        "min_registry_version": ctx.min_registry_version,
        "max_credential_ids": ctx.max_credential_ids,
    }


def _abrupt_worker(path, registry_raw, forbidden, ctx_kwargs, mode, kind, ready, release, payload):
    """Run one transition and pause either inside it or after COMMIT returns."""
    from gate_verify.delegation_common import DelegationContext
    from gate_verify.delegation_gate import DelegationGate
    gate = DelegationGate.open(
        path, registry_raw=registry_raw, ctx=DelegationContext(**ctx_kwargs), forbidden_keys=frozenset(forbidden),
    )
    try:
        if mode == "before":
            def trace(sql):
                compact = " ".join(sql.split()).upper()
                if compact.startswith("INSERT INTO SECURITY_LOG"):
                    ready.set()
                    release.wait(30)
            gate.state.set_trace(trace)
        if kind == "accept":
            gate.check(
                payload["credential"], payload["proof"], tool="read_file",
                args={"path": "README.md"}, request_id=payload["request_id"], now=payload["now"],
            )
        else:
            gate.ingest_revocation(payload["snapshot"], payload["now"])
        if mode == "after":
            ready.set()
            release.wait(30)
    finally:
        try:
            gate.state.close()
        except Exception:
            pass


def _reopen(world):
    last = None
    for _ in range(30):
        try:
            return DelegationGate.open(
                world.path, registry_raw=world.registry_raw, ctx=world.ctx,
                forbidden_keys=world.ctx.forbidden_keys,
            )
        except DelegationError as exc:
            last = exc
            if exc.code != "DLG_STATE_UNAVAILABLE":
                raise
            time.sleep(0.05)
    raise last


def test_m2_abrupt_kill_is_all_or_nothing(tmp_path):
    """SIGKILL inside a transaction leaves the chain unchanged. SIGKILL after COMMIT keeps it."""
    ctx = multiprocessing.get_context("spawn")
    for kind in ("accept", "ingest"):
        for mode in ("before", "after"):
            for trial in range(3):
                trial_dir = tmp_path / f"{kind}-{mode}-{trial}"
                trial_dir.mkdir()
                world = build_world(trial_dir)
                before = _security_snapshot(world.path)
                world.state.close()
                ready = ctx.Event()
                release = ctx.Event()
                nonce = f"{trial:02x}{ord(mode[0]):02x}" + "a0" * 14
                request_id = f"request-kill-{kind[:3]}-{mode[:1]}{trial}"
                if kind == "accept":
                    payload = {
                        "credential": credential_bytes(world.credential),
                        "proof": fresh_proof(
                            world.credential, nonce=nonce, request_id=request_id, now=NOW,
                        ),
                        "request_id": request_id,
                        "now": NOW,
                    }
                else:
                    payload = {
                        "snapshot": snapshot_bytes(snapshot_document(sequence=6, revoked=[f"{trial:032x}"])),
                        "now": NOW,
                    }
                proc = ctx.Process(
                    target=_abrupt_worker,
                    args=(
                        str(world.path), world.registry_raw, list(world.ctx.forbidden_keys),
                        _ctx_kwargs(world), mode, kind, ready, release, payload,
                    ),
                )
                proc.start()
                assert ready.wait(20), (kind, mode, trial)
                os.kill(proc.pid, signal.SIGKILL)
                proc.join(10)
                gate = _reopen(world)
                try:
                    after = _security_snapshot(world.path)
                    verify_security_log(gate.state._conn, gate.state._conn.execute("SELECT * FROM meta").fetchone())
                    if mode == "before":
                        assert after == before, (kind, trial, before, after)
                    else:
                        assert _counter(after) == _counter(before) + 1, (kind, trial, before, after)
                        if kind == "accept":
                            assert gate.state._conn.execute(
                                "SELECT COUNT(*) FROM replay_nonces WHERE nonce = ?", (nonce,)
                            ).fetchone()[0] == 1
                        else:
                            assert gate.state._conn.execute(
                                "SELECT COUNT(*) FROM revocation_history WHERE sequence = 6"
                            ).fetchone()[0] == 1
                finally:
                    gate.state.close()


def test_m2_commit_after_keeps_the_chain_and_rejection_links_time(tmp_path):
    world = build_world(tmp_path)
    before = _security_snapshot(world.path)
    world.state.failpoint = "commit"
    denied = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="d1" * 16, request_id="request-m2-commit0001", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-m2-commit0001", now=NOW,
    )
    assert denied.permitted is False
    assert _security_snapshot(world.path) == before
    world.state.failpoint = "commit_after"
    ambiguous = world.gate.check(
        credential_bytes(world.credential),
        fresh_proof(world.credential, nonce="d2" * 16, request_id="request-m2-after00001", now=NOW),
        tool="read_file", args={"path": "README.md"}, request_id="request-m2-after00001", now=NOW,
    )
    assert ambiguous.permitted is False
    assert ambiguous.external_code == "DELEGATION_UNAVAILABLE"
    stayed = world.state._conn.execute(
        "SELECT COUNT(*) FROM replay_nonces WHERE nonce = ?", ("d2" * 16,)
    ).fetchone()[0]
    assert stayed == 1
    assert _counter(_security_snapshot(world.path)) == _counter(before) + 1
    same = world.gate.check(
        b"{}", b"{}", tool="read_file", args={"path": "README.md"},
        request_id="request-m2-reject0001", now=NOW,
    )
    assert same.permitted is False
    unchanged = _security_snapshot(world.path)
    assert _counter(unchanged) == _counter(before) + 1
    later = world.gate.check(
        b"{}", b"{}", tool="read_file", args={"path": "README.md"},
        request_id="request-m2-reject0002", now=NOW + 30,
    )
    assert later.permitted is False
    advanced = _security_snapshot(world.path)
    assert _counter(advanced) == _counter(before) + 2
    assert advanced[0][2] == NOW + 30
    verify_security_log(world.state._conn, world.state._conn.execute("SELECT * FROM meta").fetchone())
