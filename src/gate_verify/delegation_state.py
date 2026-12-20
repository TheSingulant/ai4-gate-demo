"""Persistent delegation state. The delegation verifier is offline and stateful.

Component C storage.

``SqliteDelegationState`` is the enforcement store: WAL, ``synchronous=FULL``,
and ``BEGIN IMMEDIATE`` for every security decision. ``MemoryDelegationState``
is not durable and fails closed so it cannot be used as a fallback.

The operator path in ``delegation_admin`` is the only writer of
``registry_sha256`` and the only code that clears the equivocation latch.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gate_verify.delegation_common import (
    EVIDENCE_SCHEMA,
    HISTORY_GENESIS,
    MAX_EVIDENCE_ROWS,
    MAX_LIVE_NONCES,
    MAX_SEQUENCE_STEP,
    NONCE_GC_BATCH,
    PROOF_MAX_AGE,
    REVOCATION_PREFIX,
    S_MAX,
    STATE_SCHEMA,
    DelegationContext,
    DelegationError,
    evidence_envelope,
    extend_history,
    is_hex,
    normalize_error_class,
    normalize_stage,
    parse_strict_json,
    parse_timestamp,
    sha256_hex,
    sha256_prefixed,
)
from gate_verify.delegation_credential import (
    PrincipalRegistry,
    VerifiedCredential,
    VerifiedSnapshot,
    load_principal_registry,
    verify_registry_approval,
    verify_registry_transition,
    verify_revocation_snapshot,
)
from gate_verify.verify import canonical

SCHEMA_SQL: tuple[str, ...] = (
    """
    CREATE TABLE meta (
      singleton              INTEGER PRIMARY KEY CHECK (singleton = 1),
      schema                 TEXT    NOT NULL CHECK (schema = 'ai4.authority.delegation_state.v0.1'),
      store_id               TEXT    NOT NULL CHECK (length(store_id) = 32),
      tenant                 TEXT    NOT NULL,
      principal              TEXT    NOT NULL,
      audience               TEXT    NOT NULL,
      approval_public_key    BLOB    NOT NULL CHECK (length(approval_public_key) = 32),
      registry_sha256        TEXT    NOT NULL CHECK (length(registry_sha256) = 64),
      registry_version       INTEGER NOT NULL CHECK (registry_version >= 1),
      created_at             INTEGER NOT NULL,
      time_hwm               INTEGER NOT NULL,
      revocation_sequence    INTEGER NOT NULL CHECK (revocation_sequence >= 0),
      revocation_sha256      TEXT,
      revocation_raw         BLOB,
      signer_epoch_hwm       INTEGER NOT NULL CHECK (signer_epoch_hwm >= 0),
      min_epoch_hwm          INTEGER NOT NULL CHECK (min_epoch_hwm >= 0),
      latch                  TEXT    CHECK (latch IS NULL OR latch = 'revocation_equivocation'),
      latch_evidence_id      TEXT    CHECK ((latch IS NULL) = (latch_evidence_id IS NULL)),
      commit_counter         INTEGER NOT NULL CHECK (commit_counter >= 0),
      history_head           TEXT    NOT NULL CHECK (length(history_head) = 64),
      evidence_dropped       INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE credential_ids (
      credential_id        TEXT PRIMARY KEY CHECK (length(credential_id) = 32),
      credential_sha256    TEXT    NOT NULL CHECK (length(credential_sha256) = 64),
      principal_key_id     TEXT    NOT NULL CHECK (length(principal_key_id) = 64),
      principal_epoch      INTEGER NOT NULL,
      not_before           INTEGER NOT NULL,
      expires_at           INTEGER NOT NULL,
      first_accepted_at    INTEGER NOT NULL,
      first_commit_counter INTEGER NOT NULL,
      source               TEXT    NOT NULL CHECK (source IN ('accepted','imported'))
    ) WITHOUT ROWID
    """,
    """
    CREATE TABLE revoked_ids (
      credential_id  TEXT PRIMARY KEY CHECK (length(credential_id) = 32),
      first_sequence INTEGER NOT NULL,
      revoked_at     INTEGER NOT NULL,
      signer_epoch   INTEGER NOT NULL
    ) WITHOUT ROWID
    """,
    """
    CREATE TABLE revocation_history (
      sequence             INTEGER PRIMARY KEY,
      snapshot_sha256      TEXT    NOT NULL CHECK (length(snapshot_sha256) = 64),
      snapshot_body_sha256 TEXT    NOT NULL CHECK (length(snapshot_body_sha256) = 64),
      principal_key_id     TEXT    NOT NULL,
      principal_epoch      INTEGER NOT NULL,
      accepted_at          INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE registry_approvals (
      seq                      INTEGER PRIMARY KEY,
      action                   TEXT    NOT NULL CHECK (action IN ('registry_change','latch_clear')),
      approval_sha256          TEXT    NOT NULL,
      approval_raw             BLOB    NOT NULL,
      previous_registry_sha256 TEXT,
      new_registry_sha256      TEXT    NOT NULL,
      new_registry_version     INTEGER NOT NULL,
      registry_raw             BLOB    NOT NULL,
      applied_at               INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE replay_nonces (
      agent_key_id  TEXT NOT NULL CHECK (length(agent_key_id) = 64),
      nonce         TEXT NOT NULL CHECK (length(nonce) = 32),
      credential_id TEXT NOT NULL,
      retain_until  INTEGER NOT NULL,
      PRIMARY KEY (agent_key_id, nonce)
    ) WITHOUT ROWID
    """,
    """
    CREATE TABLE delegation_evidence (
      evidence_id TEXT PRIMARY KEY CHECK (length(evidence_id) = 32),
      recorded_at INTEGER NOT NULL,
      outcome     TEXT NOT NULL CHECK (outcome IN (
                    'accepted','rejected','downstream_failed',
                    'revocation_ingested','revocation_rejected','revocation_equivocation',
                    'registry_applied','latch_set','latch_cleared')),
      record_json TEXT NOT NULL
    ) WITHOUT ROWID
    """,
    """
    CREATE TABLE security_log (
      commit_counter INTEGER PRIMARY KEY,
      kind           TEXT    NOT NULL,
      change_json    TEXT    NOT NULL,
      history_head   TEXT    NOT NULL CHECK (length(history_head) = 64)
    )
    """,
)

_APPEND_ONLY = (
    "credential_ids", "revoked_ids", "revocation_history", "registry_approvals", "security_log",
)

_TRIGGER_SQL: tuple[str, ...] = tuple(
    statement
    for table in _APPEND_ONLY
    for statement in (
        f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} "
        "BEGIN SELECT RAISE(ABORT, 'append-only'); END",
        f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} "
        "BEGIN SELECT RAISE(ABORT, 'append-only'); END",
    )
)

_EXPECTED_TABLES = frozenset({
    "meta", "credential_ids", "revoked_ids", "revocation_history",
    "registry_approvals", "replay_nonces", "delegation_evidence", "security_log",
})

_EXPECTED_COLUMNS: dict[str, tuple[str, ...]] = {
    "meta": (
        "singleton", "schema", "store_id", "tenant", "principal", "audience",
        "approval_public_key", "registry_sha256", "registry_version", "created_at",
        "time_hwm", "revocation_sequence", "revocation_sha256", "revocation_raw",
        "signer_epoch_hwm", "min_epoch_hwm", "latch", "latch_evidence_id",
        "commit_counter", "history_head", "evidence_dropped",
    ),
    "credential_ids": (
        "credential_id", "credential_sha256", "principal_key_id", "principal_epoch",
        "not_before", "expires_at", "first_accepted_at", "first_commit_counter", "source",
    ),
    "revoked_ids": ("credential_id", "first_sequence", "revoked_at", "signer_epoch"),
    "revocation_history": (
        "sequence", "snapshot_sha256", "snapshot_body_sha256",
        "principal_key_id", "principal_epoch", "accepted_at",
    ),
    "registry_approvals": (
        "seq", "action", "approval_sha256", "approval_raw", "previous_registry_sha256",
        "new_registry_sha256", "new_registry_version", "registry_raw", "applied_at",
    ),
    "replay_nonces": ("agent_key_id", "nonce", "credential_id", "retain_until"),
    "delegation_evidence": ("evidence_id", "recorded_at", "outcome", "record_json"),
    "security_log": ("commit_counter", "kind", "change_json", "history_head"),
}

_EXPECTED_TRIGGERS = frozenset(
    name for table in _APPEND_ONLY for name in (f"{table}_no_update", f"{table}_no_delete")
)

_NEVER_DROP = frozenset({
    "revocation_equivocation", "latch_set", "latch_cleared", "registry_applied", "accepted",
})

# Amendment 2: only these audit rows may be deleted to make room.
# revocation_ingested and revocation_rejected stay. They are not droppable.
EVICTABLE_EVIDENCE = ("rejected", "downstream_failed")


def evict_one_droppable_evidence(conn: sqlite3.Connection) -> bool:
    """Delete the oldest rejected or downstream_failed evidence row, if any."""
    row = conn.execute(
        "SELECT evidence_id FROM delegation_evidence WHERE outcome IN (?, ?) "
        "ORDER BY recorded_at, evidence_id LIMIT 1",
        EVICTABLE_EVIDENCE,
    ).fetchone()
    if row is None:
        return False
    conn.execute(
        "DELETE FROM delegation_evidence WHERE evidence_id = ?",
        (row["evidence_id"],),
    )
    return True


def _read_journal_mode(conn: sqlite3.Connection) -> str:
    row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
    return str(row[0]).lower() if row else ""


def configure_connection(conn: sqlite3.Connection) -> None:
    """Apply the normative PRAGMAs. A WAL readback other than ``wal`` is corrupt.

    ``recursive_triggers`` is per connection and is not stored in the file.
    It must be on so a REPLACE conflict runs the BEFORE DELETE trigger.
    Nothing in this module turns it off after this function returns.
    A raw connection that never calls this function is outside that control.
    """
    mode = _read_journal_mode(conn)
    if mode != "wal":
        raise DelegationError("DLG_STATE_CORRUPT", "journal_mode")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA trusted_schema=OFF")
    conn.execute("PRAGMA recursive_triggers=ON")
    expected = {
        "synchronous": 2,
        "busy_timeout": 5000,
        "foreign_keys": 1,
        "trusted_schema": 0,
        "recursive_triggers": 1,
    }
    for name, want in expected.items():
        got = conn.execute(f"PRAGMA {name}").fetchone()
        if got is None or int(got[0]) != want:
            raise DelegationError("DLG_STATE_CORRUPT", name)
    if str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() != "wal":
        raise DelegationError("DLG_STATE_CORRUPT", "journal_mode")


def connect_database(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, isolation_level=None, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        configure_connection(conn)
    except DelegationError:
        conn.close()
        raise
    return conn


def assess_snapshot(
    revocation_raw: bytes | None,
    revocation_sha256: str | None,
    revocation_sequence: int,
    registry: PrincipalRegistry,
    now: int,
) -> str | None:
    """S5 / C1 snapshot status. None means the stored snapshot is current."""
    if revocation_raw is None or revocation_sha256 is None:
        return "DLG_REVOCATION_MISSING"
    if not isinstance(revocation_raw, (bytes, bytearray)):
        revocation_raw = bytes(revocation_raw)
    try:
        document = parse_strict_json(bytes(revocation_raw))
        if not isinstance(document, dict):
            return "DLG_STATE_UNAVAILABLE"
        encoded = canonical(document)
    except (ValueError, RecursionError):
        return "DLG_STATE_UNAVAILABLE"
    if sha256_prefixed(REVOCATION_PREFIX, encoded) != revocation_sha256:
        return "DLG_STATE_UNAVAILABLE"
    if document.get("sequence") != revocation_sequence:
        return "DLG_STATE_UNAVAILABLE"
    key_id = document.get("principal_key_id")
    key = registry.by_id(key_id) if isinstance(key_id, str) else None
    if key is None or key.status == "revoked":
        return "DLG_REVOCATION_MISSING"
    nxt = parse_timestamp(document.get("next_update")) if isinstance(document.get("next_update"), str) else None
    if nxt is None or type(now) is not int or now >= nxt:
        return "DLG_REVOCATION_STALE"
    return None


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    record: dict[str, Any]


@dataclass(frozen=True)
class StateView:
    store_id: str
    tenant: str
    principal: str
    audience: str
    approval_public_key: bytes
    registry_sha256: str
    registry_version: int
    time_hwm: int
    revocation_sequence: int
    revocation_sha256: str | None
    revocation_raw: bytes | None
    signer_epoch_hwm: int
    min_epoch_hwm: int
    latch: str | None
    latch_evidence_id: str | None
    commit_counter: int
    history_head: str
    evidence_dropped: int
    created_at: int


def _view_from_row(row: sqlite3.Row) -> StateView:
    raw = row["revocation_raw"]
    if raw is not None and not isinstance(raw, bytes):
        raw = bytes(raw)
    approval = row["approval_public_key"]
    if not isinstance(approval, bytes):
        approval = bytes(approval)
    return StateView(
        store_id=row["store_id"],
        tenant=row["tenant"],
        principal=row["principal"],
        audience=row["audience"],
        approval_public_key=approval,
        registry_sha256=row["registry_sha256"],
        registry_version=row["registry_version"],
        time_hwm=row["time_hwm"],
        revocation_sequence=row["revocation_sequence"],
        revocation_sha256=row["revocation_sha256"],
        revocation_raw=raw,
        signer_epoch_hwm=row["signer_epoch_hwm"],
        min_epoch_hwm=row["min_epoch_hwm"],
        latch=row["latch"],
        latch_evidence_id=row["latch_evidence_id"],
        commit_counter=row["commit_counter"],
        history_head=row["history_head"],
        evidence_dropped=row["evidence_dropped"],
        created_at=row["created_at"],
    )


def record_genesis(conn: sqlite3.Connection, change: dict[str, Any]) -> str:
    """Persist commit 0. The init link is not an increment of a previous store."""
    if change.get("kind") != "init":
        raise DelegationError("DLG_STATE_UNAVAILABLE", "genesis kind")
    head = extend_history(HISTORY_GENESIS, change)
    conn.execute(
        "INSERT INTO security_log (commit_counter, kind, change_json, history_head) VALUES (0, ?, ?, ?)",
        (change["kind"], canonical(change).decode("utf-8"), head),
    )
    return head


def record_security_event(
    conn: sqlite3.Connection,
    *,
    previous_head: str,
    previous_counter: int,
    change: dict[str, Any],
) -> tuple[int, str]:
    """Append one security event. Counter increases by exactly one."""
    new_counter = int(previous_counter) + 1
    if change.get("commit_counter") != new_counter or change.get("kind") in (None, "init"):
        raise DelegationError("DLG_STATE_UNAVAILABLE", "security event")
    head = extend_history(previous_head, change)
    conn.execute(
        "INSERT INTO security_log (commit_counter, kind, change_json, history_head) VALUES (?, ?, ?, ?)",
        (new_counter, str(change["kind"]), canonical(change).decode("utf-8"), head),
    )
    return new_counter, head


def verify_security_log(conn: sqlite3.Connection, meta: sqlite3.Row) -> None:
    """Recompute the chain. Any gap, tamper, or divergence refuses startup."""
    rows = conn.execute(
        "SELECT commit_counter, kind, change_json, history_head FROM security_log ORDER BY commit_counter"
    ).fetchall()
    if not rows:
        raise DelegationError("DLG_STATE_CORRUPT", "security log")
    previous = HISTORY_GENESIS
    for index, row in enumerate(rows):
        if int(row["commit_counter"]) != index:
            raise DelegationError("DLG_STATE_CORRUPT", "security log sequence")
        try:
            change = parse_strict_json(str(row["change_json"]).encode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise DelegationError("DLG_STATE_CORRUPT", "security log json") from exc
        if not isinstance(change, dict) or change.get("kind") != row["kind"]:
            raise DelegationError("DLG_STATE_CORRUPT", "security log kind")
        if canonical(change).decode("utf-8") != row["change_json"]:
            raise DelegationError("DLG_STATE_CORRUPT", "security log canonical")
        expected = extend_history(previous, change)
        if expected != row["history_head"]:
            raise DelegationError("DLG_STATE_CORRUPT", "security log head")
        previous = expected
    if previous != meta["history_head"] or int(rows[-1]["commit_counter"]) != int(meta["commit_counter"]):
        raise DelegationError("DLG_STATE_CORRUPT", "history divergence")


class SqliteDelegationState:
    """One connection, one thread, explicit ``BEGIN IMMEDIATE`` transactions."""

    durable = True

    def __init__(self, conn: sqlite3.Connection, path: Path) -> None:
        self._conn = conn
        self.path = path
        self.last_step: str | None = None
        self.failpoint: str | None = None

    def close(self) -> None:
        self._conn.close()

    def set_trace(self, callback: Any) -> None:
        self._conn.set_trace_callback(callback)

    def _begin(self) -> None:
        if self._conn.in_transaction:
            self._rollback()
        try:
            self._conn.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            raise DelegationError("DLG_STATE_UNAVAILABLE", "locked") from exc

    def _rollback(self) -> None:
        try:
            self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def _commit(self) -> None:
        if self.failpoint == "commit":
            self.failpoint = None
            raise sqlite3.OperationalError("commit failed")
        self._conn.execute("COMMIT")
        if self.failpoint == "commit_after":
            self.failpoint = None
            raise sqlite3.OperationalError("commit raised after durability")

    def _read_meta(self) -> sqlite3.Row:
        row = self._conn.execute("SELECT * FROM meta WHERE singleton = 1").fetchone()
        if row is None:
            raise DelegationError("DLG_STATE_UNAVAILABLE", "meta")
        return row

    def view(self) -> StateView:
        try:
            row = self._read_meta()
        except sqlite3.Error as exc:
            raise DelegationError("DLG_STATE_UNAVAILABLE", "unreadable") from exc
        return _view_from_row(row)

    def read_evidence(self, evidence_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT record_json FROM delegation_evidence WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchone()
        if row is None:
            return None
        value = json.loads(row["record_json"])
        if not isinstance(value, dict):
            return None
        return value

    def list_evidence(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT record_json FROM delegation_evidence ORDER BY recorded_at, evidence_id"
        ).fetchall()
        return [json.loads(row["record_json"]) for row in rows]

    def _insert_record(self, record: dict[str, Any]) -> None:
        if record.get("execution_authorized") is not False:
            raise DelegationError("DLG_STATE_UNAVAILABLE", "execution_authorized")
        if record.get("schema") != EVIDENCE_SCHEMA:
            raise DelegationError("DLG_STATE_UNAVAILABLE", "evidence schema")
        encoded = canonical(record).decode("utf-8")
        self._conn.execute(
            "INSERT INTO delegation_evidence (evidence_id, recorded_at, outcome, record_json) VALUES (?, ?, ?, ?)",
            (record["evidence_id"], _recorded_at(record), record["outcome"], encoded),
        )

    def _evidence_count(self) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM delegation_evidence").fetchone()[0])

    def _inject(self, name: str) -> None:
        if self.failpoint == name:
            self.failpoint = None
            raise sqlite3.OperationalError("injected " + name)

    def _evict_droppable_evidence(self) -> bool:
        return evict_one_droppable_evidence(self._conn)

    def _note_dropped(self) -> None:
        self._conn.execute(
            "UPDATE meta SET evidence_dropped = evidence_dropped + 1 WHERE singleton = 1"
        )

    def _write_record(self, record: dict[str, Any], *, latch_independent: bool = False) -> bool:
        """Insert one evidence row.

        A full table is pruned by one rejected or downstream_failed row so a
        security evidence row can be stored. Snapshot audit rows are not
        deleted. The equivocation latch does not depend on the insert: if
        nothing evictable remains, return false and leave the latch
        transaction free to commit.
        """
        if self._evidence_count() >= MAX_EVIDENCE_ROWS:
            if record["outcome"] in _NEVER_DROP:
                if self._evict_droppable_evidence():
                    self._note_dropped()
                    self._insert_record(record)
                    return True
                if latch_independent:
                    self._note_dropped()
                    return False
                raise DelegationError("DLG_STATE_CAPACITY", "evidence")
            self._note_dropped()
            return False
        self._insert_record(record)
        return True

    def _advance_time(self, meta: sqlite3.Row, now: int, reason: str, evidence_written: bool) -> None:
        """Move time_hwm only together with one new history link."""
        if type(now) is not int or now <= int(meta["time_hwm"]):
            return
        new_counter = int(meta["commit_counter"]) + 1
        change = {
            "kind": "time_advance",
            "commit_counter": new_counter,
            "evidence_written": evidence_written,
            "now": now,
            "reason": reason,
        }
        counter, head = record_security_event(
            self._conn,
            previous_head=meta["history_head"],
            previous_counter=int(meta["commit_counter"]),
            change=change,
        )
        self._conn.execute(
            "UPDATE meta SET time_hwm = ?, commit_counter = ?, history_head = ? WHERE singleton = 1",
            (now, counter, head),
        )

    def record_rejection(self, evidence: Evidence, now: int) -> None:
        """Best-effort rejection evidence. A failure does not change the caller's outcome."""
        try:
            self._begin()
            meta = self._read_meta()
            wrote = self._write_record(evidence.record)
            self._advance_time(meta, now, str(evidence.record.get("outcome") or "rejection"), wrote)
            if self.failpoint == "rejection_evidence":
                self.failpoint = None
                raise sqlite3.OperationalError("injected evidence failure")
            self._commit()
        except (sqlite3.Error, DelegationError, ValueError, TypeError):
            self._rollback()

    def record_downstream_failure(
        self,
        *,
        accepted_evidence_id: str,
        stage: str,
        error_class: str,
        now: int,
        evidence_id: str,
    ) -> str | None:
        """Link a committed acceptance to a later failure. The nonce stays consumed."""
        try:
            self._begin()
            row = self._conn.execute(
                "SELECT record_json FROM delegation_evidence WHERE evidence_id = ?",
                (accepted_evidence_id,),
            ).fetchone()
            if row is None:
                self._rollback()
                return None
            accepted = json.loads(row["record_json"])
            if not isinstance(accepted, dict) or accepted.get("outcome") != "accepted":
                self._rollback()
                return None
            meta = self._read_meta()
            record = evidence_envelope(
                evidence_id=evidence_id,
                now=now,
                outcome="downstream_failed",
                tenant=meta["tenant"],
                principal=meta["principal"],
                audience=meta["audience"],
                extra={
                    "accepted_evidence_id": accepted_evidence_id,
                    "stage": normalize_stage(stage),
                    "error_class": normalize_error_class(error_class),
                    "request_id": accepted.get("request_id"),
                    "credential_id": accepted.get("credential_id"),
                    "agent_key_id": accepted.get("agent_key_id"),
                    "nonce": accepted.get("nonce"),
                    "nonce_consumed": True,
                    "external_code": None,
                    "internal_code": None,
                    "step": None,
                },
            )
            wrote = self._write_record(record)
            # A downstream failure does not consume a new nonce or id. It advances
            # the chain only when it moves the time marker.
            self._advance_time(meta, now, "downstream_failed", wrote)
            self._commit()
            return evidence_id if wrote else None
        except (sqlite3.Error, DelegationError, ValueError, TypeError, json.JSONDecodeError):
            self._rollback()
            return None

    def commit_acceptance(
        self,
        *,
        cred: VerifiedCredential,
        proof: Any,
        registry: PrincipalRegistry,
        now: int,
        evidence: Evidence,
        max_credential_ids: int,
    ) -> str | None:
        """C1 to C6. None means the acceptance committed."""
        self.last_step = None
        try:
            return self._commit_acceptance(
                cred=cred,
                proof=proof,
                registry=registry,
                now=now,
                evidence=evidence,
                max_credential_ids=max_credential_ids,
            )
        except DelegationError as exc:
            self._rollback()
            self.last_step = self.last_step or "C1"
            if exc.code == "DLG_STATE_CAPACITY":
                return "DLG_STATE_CAPACITY"
            return "DLG_STATE_UNAVAILABLE"
        except sqlite3.Error:
            self._rollback()
            self.last_step = self.last_step or "C6"
            return "DLG_STATE_UNAVAILABLE"

    def _commit_acceptance(
        self,
        *,
        cred: VerifiedCredential,
        proof: Any,
        registry: PrincipalRegistry,
        now: int,
        evidence: Evidence,
        max_credential_ids: int,
    ) -> str | None:
        self._begin()
        meta = self._read_meta()
        code = _recheck(meta, registry, now)
        if code is not None:
            self.last_step = "C1"
            self._rollback()
            return code
        tombstone = self._conn.execute(
            "SELECT 1 FROM revoked_ids WHERE credential_id = ?",
            (cred.credential_id,),
        ).fetchone()
        if tombstone is not None or cred.credential_id in _ids_in_snapshot(meta["revocation_raw"]):
            self.last_step = "C2"
            self._rollback()
            return "DLG_REVOKED"
        if cred.principal_epoch < int(meta["min_epoch_hwm"]):
            self.last_step = "C3"
            self._rollback()
            return "DLG_REVOKED_EPOCH"
        inserted = False
        count = int(self._conn.execute("SELECT COUNT(*) FROM credential_ids").fetchone()[0])
        if count >= max_credential_ids:
            existing = self._conn.execute(
                "SELECT credential_sha256 FROM credential_ids WHERE credential_id = ?",
                (cred.credential_id,),
            ).fetchone()
            if existing is None:
                self.last_step = "C4"
                self._rollback()
                return "DLG_STATE_CAPACITY"
            if existing["credential_sha256"] != cred.credential_sha256:
                self.last_step = "C4"
                self._rollback()
                return "DLG_CREDENTIAL_ID_CONFLICT"
        else:
            try:
                self._conn.execute(
                    "INSERT INTO credential_ids ("
                    "credential_id, credential_sha256, principal_key_id, principal_epoch, "
                    "not_before, expires_at, first_accepted_at, first_commit_counter, source"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'accepted')",
                    (
                        cred.credential_id, cred.credential_sha256, cred.principal_key_id,
                        cred.principal_epoch, cred.not_before, cred.expires_at, now,
                        int(meta["commit_counter"]) + 1,
                    ),
                )
                inserted = True
                self._inject("after_id")
            except sqlite3.IntegrityError as exc:
                if "credential_ids" not in str(exc):
                    raise
                existing = self._conn.execute(
                    "SELECT credential_sha256 FROM credential_ids WHERE credential_id = ?",
                    (cred.credential_id,),
                ).fetchone()
                if existing is None or existing["credential_sha256"] != cred.credential_sha256:
                    self.last_step = "C4"
                    self._rollback()
                    return "DLG_CREDENTIAL_ID_CONFLICT"
        try:
            self._conn.execute(
                "INSERT INTO replay_nonces (agent_key_id, nonce, credential_id, retain_until) "
                "VALUES (?, ?, ?, ?)",
                (
                    proof.agent_key_id, proof.nonce, cred.credential_id,
                    int(proof.issued_at) + PROOF_MAX_AGE + S_MAX,
                ),
            )
        except sqlite3.IntegrityError as exc:
            self._rollback()
            if "replay_nonces" in str(exc):
                self.last_step = "C5"
                return "DLG_REPLAYED"
            self.last_step = "C5"
            return "DLG_STATE_UNAVAILABLE"
        self._conn.execute(
            "DELETE FROM replay_nonces WHERE retain_until < ? AND (agent_key_id, nonce) IN ("
            "SELECT agent_key_id, nonce FROM replay_nonces WHERE retain_until < ? LIMIT ?)",
            (now, now, NONCE_GC_BATCH),
        )
        live = int(self._conn.execute(
            "SELECT COUNT(*) FROM replay_nonces WHERE retain_until >= ?",
            (now,),
        ).fetchone()[0])
        if live > MAX_LIVE_NONCES:
            self.last_step = "C5"
            self._rollback()
            return "DLG_STATE_CAPACITY"
        self._inject("after_nonce")
        if self.failpoint == "before_commit":
            self.failpoint = None
            self.last_step = "C6"
            raise sqlite3.OperationalError("injected before commit")
        new_counter = int(meta["commit_counter"]) + 1
        change = {
            "kind": "acceptance",
            "agent_key_id": proof.agent_key_id,
            "commit_counter": new_counter,
            "credential_id": cred.credential_id,
            "credential_sha256": cred.credential_sha256,
            "evidence_id": evidence.evidence_id,
            "id_inserted": inserted,
            "nonce": proof.nonce,
            "now": now,
        }
        new_counter, new_head = record_security_event(
            self._conn,
            previous_head=meta["history_head"],
            previous_counter=int(meta["commit_counter"]),
            change=change,
        )
        self._conn.execute(
            "UPDATE meta SET time_hwm = MAX(time_hwm, ?), commit_counter = ?, history_head = ? "
            "WHERE singleton = 1",
            (now, new_counter, new_head),
        )
        self._inject("after_security")
        evidence.record["commit_counter"] = new_counter
        self._write_record(evidence.record)
        self.last_step = "C6"
        self._commit()
        self.last_step = None
        return None

    def ingest(
        self,
        snap: VerifiedSnapshot,
        *,
        registry: PrincipalRegistry,
        now: int,
        evidence_id: str,
    ) -> str | None:
        """I2 to I8. None means the snapshot was ingested or was an idempotent no-op."""
        self.last_step = None
        try:
            return self._ingest(snap, registry=registry, now=now, evidence_id=evidence_id)
        except DelegationError as exc:
            self._rollback()
            self.last_step = self.last_step or "I2"
            if exc.code == "DLG_STATE_CAPACITY":
                return "DLG_STATE_CAPACITY"
            return "DLG_STATE_UNAVAILABLE"
        except sqlite3.Error:
            self._rollback()
            self.last_step = self.last_step or "I8"
            return "DLG_STATE_UNAVAILABLE"

    def _ingest(
        self,
        snap: VerifiedSnapshot,
        *,
        registry: PrincipalRegistry,
        now: int,
        evidence_id: str,
    ) -> str | None:
        if not isinstance(snap, VerifiedSnapshot):
            self.last_step = "I2"
            return "DLG_STATE_UNAVAILABLE"
        self._begin()
        meta = self._read_meta()
        if meta["latch"] is not None:
            self.last_step = "I2"
            self._rollback()
            return "DLG_STATE_LATCHED"
        if registry.digest() != meta["registry_sha256"]:
            self.last_step = "I2"
            self._rollback()
            return "DLG_REGISTRY_CHANGED"
        if type(now) is not int or now < int(meta["time_hwm"]):
            self.last_step = "I3"
            self._rollback()
            return "DLG_CLOCK_ROLLBACK"
        if snap.principal_epoch < int(meta["signer_epoch_hwm"]):
            self.last_step = "I4"
            self._rollback()
            return "DLG_REVOCATION_SIGNER_SUPERSEDED"
        hwm = int(meta["revocation_sequence"])
        if snap.sequence > hwm + MAX_SEQUENCE_STEP:
            self.last_step = "I5"
            self._rollback()
            return "DLG_REVOCATION_INVALID"
        if (
            meta["revocation_raw"] is not None
            and snap.sequence == hwm
            and snap.snapshot_sha256 == meta["revocation_sha256"]
        ):
            return self._idempotent(meta, snap, now, evidence_id)
        conflict = self._history_conflict(snap)
        if conflict is not None:
            return self._latch(meta, snap, conflict, now, evidence_id)
        if snap.sequence <= hwm:
            self.last_step = "I5"
            self._rollback()
            return "DLG_REVOCATION_ROLLBACK"
        if snap.min_principal_epoch < int(meta["min_epoch_hwm"]):
            self.last_step = "I6"
            self._rollback()
            return "DLG_REVOCATION_EPOCH_REGRESSION"
        fresh: list[str] = []
        for credential_id in snap.revoked_credential_ids:
            found = self._conn.execute(
                "SELECT 1 FROM revoked_ids WHERE credential_id = ?",
                (credential_id,),
            ).fetchone()
            if found is None:
                fresh.append(credential_id)
            self._conn.execute(
                "INSERT OR IGNORE INTO revoked_ids (credential_id, first_sequence, revoked_at, signer_epoch) "
                "VALUES (?, ?, ?, ?)",
                (credential_id, snap.sequence, now, snap.principal_epoch),
            )
        new_counter = int(meta["commit_counter"]) + 1
        new_epoch = max(int(meta["signer_epoch_hwm"]), snap.principal_epoch)
        new_floor = max(int(meta["min_epoch_hwm"]), snap.min_principal_epoch)
        change = {
            "kind": "revocation",
            "commit_counter": new_counter,
            "min_principal_epoch": snap.min_principal_epoch,
            "new_tombstones": fresh,
            "now": now,
            "principal_epoch": snap.principal_epoch,
            "principal_key_id": snap.principal_key_id,
            "sequence": snap.sequence,
            "snapshot_body_sha256": snap.snapshot_body_sha256,
            "snapshot_sha256": snap.snapshot_sha256,
        }
        new_counter, new_head = record_security_event(
            self._conn,
            previous_head=meta["history_head"],
            previous_counter=int(meta["commit_counter"]),
            change=change,
        )
        self._conn.execute(
            "UPDATE meta SET revocation_sequence = ?, revocation_sha256 = ?, revocation_raw = ?, "
            "signer_epoch_hwm = ?, min_epoch_hwm = ?, time_hwm = MAX(time_hwm, ?), "
            "commit_counter = ?, history_head = ? WHERE singleton = 1",
            (
                snap.sequence, snap.snapshot_sha256, snap.raw, new_epoch, new_floor, now,
                new_counter, new_head,
            ),
        )
        self._inject("after_revocation_security")
        self._conn.execute(
            "INSERT INTO revocation_history ("
            "sequence, snapshot_sha256, snapshot_body_sha256, principal_key_id, principal_epoch, accepted_at"
            ") VALUES (?, ?, ?, ?, ?, ?)",
            (
                snap.sequence, snap.snapshot_sha256, snap.snapshot_body_sha256,
                snap.principal_key_id, snap.principal_epoch, now,
            ),
        )
        record = evidence_envelope(
            evidence_id=evidence_id,
            now=now,
            outcome="revocation_ingested",
            tenant=meta["tenant"],
            principal=meta["principal"],
            audience=meta["audience"],
            extra={
                "commit_counter": new_counter,
                "idempotent": False,
                "internal_code": None,
                "revocation_sequence": snap.sequence,
                "snapshot_sha256": snap.snapshot_sha256,
                "step": "I8",
            },
        )
        self._write_record(record)
        self.last_step = "I8"
        self._commit()
        self.last_step = None
        return None

    def _history_conflict(self, snap: VerifiedSnapshot) -> sqlite3.Row | None:
        row = self._conn.execute(
            "SELECT sequence, snapshot_sha256, principal_key_id, principal_epoch "
            "FROM revocation_history WHERE sequence = ?",
            (snap.sequence,),
        ).fetchone()
        if row is None:
            return None
        if row["snapshot_sha256"] == snap.snapshot_sha256:
            return None
        return row

    def _idempotent(self, meta: sqlite3.Row, snap: VerifiedSnapshot, now: int, evidence_id: str) -> str | None:
        record = evidence_envelope(
            evidence_id=evidence_id,
            now=now,
            outcome="revocation_ingested",
            tenant=meta["tenant"],
            principal=meta["principal"],
            audience=meta["audience"],
            extra={
                "idempotent": True,
                "revocation_sequence": snap.sequence,
                "snapshot_sha256": snap.snapshot_sha256,
                "step": "I5",
            },
        )
        wrote = self._write_record(record)
        # Re-read is unnecessary: time movement is the only security effect here,
        # and it shares this transaction with the evidence insert.
        self._advance_time(meta, now, "revocation_idempotent", wrote)
        self._commit()
        return None

    def _latch(
        self,
        meta: sqlite3.Row,
        snap: VerifiedSnapshot,
        conflict: sqlite3.Row,
        now: int,
        evidence_id: str,
    ) -> str:
        stored_raw = meta["revocation_raw"]
        if stored_raw is not None and not isinstance(stored_raw, bytes):
            stored_raw = bytes(stored_raw)
        new_counter = int(meta["commit_counter"]) + 1
        change = {
            "kind": "latch_set",
            "commit_counter": new_counter,
            "now": now,
            "presented_signer": snap.principal_key_id,
            "presented_snapshot_sha256": snap.snapshot_sha256,
            "sequence": snap.sequence,
            "stored_signer": conflict["principal_key_id"],
            "stored_snapshot_sha256": conflict["snapshot_sha256"],
        }
        new_counter, new_head = record_security_event(
            self._conn,
            previous_head=meta["history_head"],
            previous_counter=int(meta["commit_counter"]),
            change=change,
        )
        self._conn.execute(
            "UPDATE meta SET latch = 'revocation_equivocation', latch_evidence_id = ?, "
            "time_hwm = MAX(time_hwm, ?), commit_counter = ?, history_head = ? WHERE singleton = 1",
            (evidence_id, now, new_counter, new_head),
        )
        self._inject("after_latch_security")
        record = evidence_envelope(
            evidence_id=evidence_id,
            now=now,
            outcome="revocation_equivocation",
            tenant=meta["tenant"],
            principal=meta["principal"],
            audience=meta["audience"],
            extra={
                "internal_code": "DLG_REVOCATION_EQUIVOCATION",
                "presented_raw_sha256": sha256_hex(snap.raw),
                "presented_signer_key_id": snap.principal_key_id,
                "presented_snapshot_sha256": snap.snapshot_sha256,
                "revocation_sequence": snap.sequence,
                "step": "I5",
                "stored_raw_sha256": sha256_hex(stored_raw) if stored_raw else None,
                "stored_signer_key_id": conflict["principal_key_id"],
                "stored_snapshot_sha256": conflict["snapshot_sha256"],
            },
        )
        # Evidence loss must not roll back the latch. Capacity returns false.
        self._write_record(record, latch_independent=True)
        self.last_step = "I5"
        self._commit()
        return "DLG_REVOCATION_EQUIVOCATION"

    @classmethod
    def open(
        cls,
        path: str | Path,
        *,
        ctx: DelegationContext,
        registry_raw: bytes,
        forbidden_keys: frozenset[bytes] = frozenset(),
    ) -> "SqliteDelegationState":
        """Open an existing store. Refuses to create one."""
        candidate = Path(path)
        if not candidate.exists():
            raise DelegationError("DLG_STATE_MISSING", "no store file")
        if not candidate.is_file():
            raise DelegationError("DLG_STATE_CORRUPT", "not a file")
        resolved = candidate.resolve()
        try:
            conn = connect_database(str(resolved))
        except sqlite3.DatabaseError as exc:
            raise DelegationError("DLG_STATE_CORRUPT", "unreadable") from exc
        try:
            # One read snapshot. Separate statements can observe a commit between
            # meta and security_log and report a false chain break.
            conn.execute("BEGIN")
            try:
                _verify_opened(conn, ctx, registry_raw, forbidden_keys)
            finally:
                conn.execute("ROLLBACK")
        except DelegationError:
            conn.close()
            raise
        except sqlite3.DatabaseError as exc:
            conn.close()
            raise DelegationError("DLG_STATE_CORRUPT", "unreadable") from exc
        return cls(conn, resolved)


class MemoryDelegationState:
    """Non-durable stand-in. Every decision fails closed.

    Enforcement requires ``SqliteDelegationState``. This object exists so tests
    can prove ``require_durable=True`` refuses it, and so a missing file can
    never fall back to process memory.
    """

    durable = False

    def view(self) -> StateView:
        raise DelegationError("DLG_STATE_UNAVAILABLE", "memory state is not durable")

    def ingest(self, *args: Any, **kwargs: Any) -> str:
        return "DLG_STATE_UNAVAILABLE"

    def commit_acceptance(self, *args: Any, **kwargs: Any) -> str:
        return "DLG_STATE_UNAVAILABLE"

    def record_rejection(self, evidence: Evidence, now: int) -> None:
        return None

    def record_downstream_failure(self, **kwargs: Any) -> None:
        return None


def _recorded_at(record: dict[str, Any]) -> int:
    stamped = parse_timestamp(record["recorded_at"]) if isinstance(record.get("recorded_at"), str) else None
    if stamped is None:
        raise DelegationError("DLG_STATE_UNAVAILABLE", "recorded_at")
    return stamped


def _ids_in_snapshot(raw: bytes | None) -> set[str]:
    if raw is None:
        return set()
    if not isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw)
    try:
        document = parse_strict_json(bytes(raw))
    except (ValueError, RecursionError):
        raise DelegationError("DLG_STATE_UNAVAILABLE", "snapshot") from None
    values = document.get("revoked_credential_ids") if isinstance(document, dict) else None
    if not isinstance(values, list):
        raise DelegationError("DLG_STATE_UNAVAILABLE", "snapshot")
    return {item for item in values if isinstance(item, str)}


def _recheck(meta: sqlite3.Row, registry: PrincipalRegistry, now: int) -> str | None:
    if meta["latch"] is not None:
        return "DLG_STATE_LATCHED"
    if registry.digest() != meta["registry_sha256"]:
        return "DLG_REGISTRY_CHANGED"
    if type(now) is not int or now < int(meta["time_hwm"]):
        return "DLG_CLOCK_ROLLBACK"
    raw = meta["revocation_raw"]
    if raw is not None and not isinstance(raw, bytes):
        raw = bytes(raw)
    return assess_snapshot(raw, meta["revocation_sha256"], int(meta["revocation_sequence"]), registry, now)


def _verify_opened(
    conn: sqlite3.Connection,
    ctx: DelegationContext,
    registry_raw: bytes,
    forbidden_keys: frozenset[bytes],
) -> PrincipalRegistry:
    integrity = conn.execute("PRAGMA integrity_check").fetchall()
    if [tuple(row) for row in integrity] != [("ok",)]:
        raise DelegationError("DLG_STATE_CORRUPT", "integrity_check")
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if version != 1:
        raise DelegationError("DLG_STATE_CORRUPT", "user_version")
    _verify_shape(conn)
    rows = conn.execute("SELECT * FROM meta").fetchall()
    if len(rows) != 1:
        raise DelegationError("DLG_STATE_CORRUPT", "meta")
    meta = rows[0]
    if meta["schema"] != STATE_SCHEMA:
        raise DelegationError("DLG_STATE_CORRUPT", "schema")
    if (meta["tenant"], meta["principal"], meta["audience"]) != (ctx.tenant, ctx.principal, ctx.audience):
        raise DelegationError("DLG_STATE_MISMATCH", "context")
    approval = meta["approval_public_key"]
    if not isinstance(approval, (bytes, bytearray)):
        approval = bytes(approval)
    from gate_verify.ed25519_strict import validate_ed25519_public_key
    if not validate_ed25519_public_key(bytes(approval)).ok:
        raise DelegationError("DLG_STATE_CORRUPT", "approval key")
    _verify_approval_chain(conn, bytes(approval), meta, ctx)
    forbidden = set(forbidden_keys) | {bytes(approval)}
    try:
        registry = load_principal_registry(registry_raw, forbidden_keys=frozenset(forbidden))
    except DelegationError as exc:
        if exc.code == "DLG_REGISTRY_INVALID" or (exc.code or "").startswith("DLG_KEY_"):
            raise
        raise DelegationError("DLG_REGISTRY_INVALID", exc.detail) from exc
    if (registry.tenant, registry.principal, registry.audience) != (ctx.tenant, ctx.principal, ctx.audience):
        raise DelegationError("DLG_REGISTRY_INVALID", "context")
    if registry.digest() != meta["registry_sha256"] or registry.registry_version != meta["registry_version"]:
        raise DelegationError("DLG_REGISTRY_UNAPPROVED", "digest")
    if (
        int(meta["revocation_sequence"]) < ctx.min_revocation_sequence
        or int(meta["min_epoch_hwm"]) < ctx.min_principal_epoch
        or int(meta["registry_version"]) < ctx.min_registry_version
    ):
        raise DelegationError("DLG_STATE_BEHIND", "floor")
    raw = meta["revocation_raw"]
    if (raw is None) != (meta["revocation_sha256"] is None):
        raise DelegationError("DLG_STATE_CORRUPT", "snapshot")
    if raw is not None:
        if not isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw)
        checked = verify_revocation_snapshot(
            bytes(raw),
            registry=registry,
            ctx=ctx,
            now=0,
            require_fresh=False,
            require_signer_active=False,
        )
        if not isinstance(checked, type(checked)) or not hasattr(checked, "value"):
            raise DelegationError("DLG_STATE_CORRUPT", "snapshot")
        from gate_verify.delegation_common import Ok
        if not isinstance(checked, Ok):
            raise DelegationError("DLG_STATE_CORRUPT", "snapshot")
        if checked.value.snapshot_sha256 != meta["revocation_sha256"]:
            raise DelegationError("DLG_STATE_CORRUPT", "snapshot")
        if checked.value.sequence != int(meta["revocation_sequence"]):
            raise DelegationError("DLG_STATE_CORRUPT", "snapshot")
        history = conn.execute(
            "SELECT snapshot_sha256 FROM revocation_history WHERE sequence = ?",
            (int(meta["revocation_sequence"]),),
        ).fetchone()
        if history is None or history["snapshot_sha256"] != meta["revocation_sha256"]:
            raise DelegationError("DLG_STATE_CORRUPT", "history")
    verify_security_log(conn, meta)
    return registry


def _verify_shape(conn: sqlite3.Connection) -> None:
    tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
    }
    if tables != set(_EXPECTED_TABLES):
        raise DelegationError("DLG_STATE_CORRUPT", "tables")
    for name, columns in _EXPECTED_COLUMNS.items():
        found = tuple(row[1] for row in conn.execute(f"PRAGMA table_info({name})"))
        if found != columns:
            raise DelegationError("DLG_STATE_CORRUPT", "columns")
    triggers = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")
    }
    if triggers != set(_EXPECTED_TRIGGERS):
        raise DelegationError("DLG_STATE_CORRUPT", "triggers")


def _verify_approval_chain(
    conn: sqlite3.Connection,
    approval_key: bytes,
    meta: sqlite3.Row,
    ctx: DelegationContext,
) -> None:
    from gate_verify.delegation_common import Ok

    rows = conn.execute(
        "SELECT seq, action, approval_raw, registry_raw, new_registry_sha256, new_registry_version "
        "FROM registry_approvals ORDER BY seq"
    ).fetchall()
    if not rows:
        raise DelegationError("DLG_STATE_CORRUPT", "approvals")
    previous_digest = "0" * 64
    previous_version: int | None = None
    previous_registry: PrincipalRegistry | None = None
    last_digest: str | None = None
    for index, row in enumerate(rows):
        if int(row["seq"]) != index:
            raise DelegationError("DLG_STATE_CORRUPT", "approval sequence")
        checked = verify_registry_approval(
            bytes(row["approval_raw"]),
            approval_public_key=approval_key,
            store_id=meta["store_id"],
            ctx=ctx,
        )
        if not isinstance(checked, Ok):
            raise DelegationError("DLG_STATE_CORRUPT", "approval signature")
        approval = checked.value
        if approval.previous_registry_sha256 != previous_digest:
            raise DelegationError("DLG_STATE_CORRUPT", "approval link")
        try:
            registry = load_principal_registry(bytes(row["registry_raw"]), forbidden_keys=frozenset({approval_key}))
        except DelegationError as exc:
            raise DelegationError("DLG_STATE_CORRUPT", "stored registry") from exc
        if registry.digest() != approval.new_registry_sha256 or registry.digest() != row["new_registry_sha256"]:
            raise DelegationError("DLG_STATE_CORRUPT", "registry digest")
        if approval.action == "registry_change":
            if previous_registry is None:
                if approval.previous_registry_sha256 != HISTORY_GENESIS or approval.new_registry_version != registry.registry_version:
                    raise DelegationError("DLG_STATE_CORRUPT", "genesis")
            else:
                if approval.new_registry_version != previous_version + 1:
                    raise DelegationError("DLG_STATE_CORRUPT", "version")
                transition = verify_registry_transition(previous_registry, registry)
                if not isinstance(transition, Ok):
                    raise DelegationError("DLG_STATE_CORRUPT", "transition")
            previous_registry = registry
            previous_version = approval.new_registry_version
        elif approval.action == "latch_clear":
            if previous_registry is None or previous_version is None:
                raise DelegationError("DLG_STATE_CORRUPT", "latch")
            if approval.new_registry_version != previous_version:
                raise DelegationError("DLG_STATE_CORRUPT", "latch version")
            if approval.previous_registry_sha256 != approval.new_registry_sha256:
                raise DelegationError("DLG_STATE_CORRUPT", "latch digest")
            if registry.digest() != previous_registry.digest():
                raise DelegationError("DLG_STATE_CORRUPT", "latch registry")
            if not is_hex(approval.clears_latch_evidence_id, 32):
                raise DelegationError("DLG_STATE_CORRUPT", "latch evidence")
        else:
            raise DelegationError("DLG_STATE_CORRUPT", "approval action")
        previous_digest = approval.new_registry_sha256
        last_digest = approval.new_registry_sha256
    if last_digest != meta["registry_sha256"] or previous_version != int(meta["registry_version"]):
        raise DelegationError("DLG_STATE_CORRUPT", "approved head")


def create_schema(conn: sqlite3.Connection) -> None:
    """Create empty v1 tables. Used only by the operator initializer."""
    for statement in SCHEMA_SQL:
        conn.execute(statement)
    for statement in _TRIGGER_SQL:
        conn.execute(statement)
    conn.execute("PRAGMA user_version = 1")
