"""Operator-only delegation state administration.

``initialize``, ``apply_registry_change``, and ``clear_latch`` are not part of
the request path. The Authority server, ``DelegationGate``, and
``SqliteDelegationState`` do not import this module.
"""

from __future__ import annotations

import secrets
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gate_verify.delegation_common import (
    HISTORY_GENESIS,
    DelegationContext,
    DelegationError,
    Ok,
    evidence_envelope,
    is_hex,
    is_int_in,
)
from gate_verify.delegation_credential import (
    PrincipalRegistry,
    load_principal_registry,
    verify_registry_approval,
    verify_registry_transition,
)
from gate_verify.delegation_state import (
    connect_database,
    create_schema,
    evict_one_droppable_evidence,
    record_genesis,
    record_security_event,
)
from gate_verify.ed25519_strict import validate_ed25519_public_key

_EPOCH_MAX = 2**31 - 1


@dataclass(frozen=True)
class ImportedCredential:
    credential_id: str
    credential_sha256: str
    principal_key_id: str
    principal_epoch: int
    not_before: int
    expires_at: int


@dataclass(frozen=True)
class ImportedRevocation:
    credential_id: str
    signer_epoch: int = 0


def _unlink(path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(path) + suffix) if suffix else path
        try:
            if candidate.exists():
                candidate.unlink()
        except OSError:
            pass


class DelegationStateAdmin:
    """Short-lived operator connection. Does not share the gate's connection."""

    def __init__(
        self,
        path: str | Path,
        ctx: DelegationContext,
        *,
        forbidden_keys: frozenset[bytes] = frozenset(),
    ) -> None:
        self.path = Path(path).resolve()
        self.ctx = ctx
        self.forbidden_keys = frozenset(forbidden_keys)
        self.failpoint: str | None = None

    @staticmethod
    def initialize(
        path: str | Path,
        *,
        store_id: str,
        genesis_approval_raw: bytes,
        tenant: str,
        principal: str,
        audience: str,
        approval_public_key: bytes,
        registry_raw: bytes,
        min_revocation_sequence: int,
        min_principal_epoch: int,
        issued_ids: tuple[ImportedCredential, ...] | list[ImportedCredential] = (),
        revoked_ids: tuple[ImportedRevocation, ...] | list[ImportedRevocation] = (),
        now: int,
        forbidden_keys: frozenset[bytes] = frozenset(),
        skew_seconds: int = 0,
    ) -> None:
        """Create a store. Refuses when the file exists or the genesis artifact is invalid."""
        candidate = Path(path)
        if candidate.exists():
            raise DelegationError("DLG_STATE_EXISTS", "store file already exists")
        resolved = candidate.resolve()
        if resolved.exists():
            raise DelegationError("DLG_STATE_EXISTS", "store file already exists")
        ctx = DelegationContext(
            tenant=tenant,
            principal=principal,
            audience=audience,
            skew_seconds=skew_seconds,
            forbidden_keys=forbidden_keys,
        )
        if type(now) is not int or type(min_revocation_sequence) is not int or type(min_principal_epoch) is not int:
            raise DelegationError("DLG_APPROVAL_INVALID", "init types")
        if min_revocation_sequence < 0 or min_principal_epoch < 0:
            raise DelegationError("DLG_APPROVAL_INVALID", "floors")
        if not is_hex(store_id, 32) or not isinstance(approval_public_key, (bytes, bytearray)):
            raise DelegationError("DLG_APPROVAL_INVALID", "store id or approval key")
        approval_key = bytes(approval_public_key)
        outcome = validate_ed25519_public_key(approval_key)
        if not outcome.ok:
            raise DelegationError(outcome.code or "DLG_KEY_LENGTH", "approval key")
        if approval_key in forbidden_keys:
            raise DelegationError("DLG_APPROVAL_INVALID", "approval key collides with a forbidden key")
        registry = load_principal_registry(registry_raw, forbidden_keys=frozenset(set(forbidden_keys) | {approval_key}))
        if (registry.tenant, registry.principal, registry.audience) != (tenant, principal, audience):
            raise DelegationError("DLG_REGISTRY_INVALID", "context")
        checked = verify_registry_approval(
            genesis_approval_raw,
            approval_public_key=approval_key,
            store_id=store_id,
            ctx=ctx,
        )
        if not isinstance(checked, Ok):
            raise DelegationError(checked.code, "genesis")
        approval = checked.value
        if (
            approval.action != "registry_change"
            or approval.previous_registry_sha256 != HISTORY_GENESIS
            or approval.new_registry_sha256 != registry.digest()
            or approval.new_registry_version != registry.registry_version
            or approval.clears_latch_evidence_id is not None
        ):
            raise DelegationError("DLG_APPROVAL_INVALID", "genesis constraints")
        imported, revoked = _validated_imports(issued_ids, revoked_ids)
        init_change = {
            "kind": "init",
            "store_id": store_id,
            "tenant": tenant,
            "principal": principal,
            "audience": audience,
            "approval_key_id": approval.approval_key_id,
            "registry_sha256": registry.digest(),
            "registry_version": registry.registry_version,
            "min_revocation_sequence": min_revocation_sequence,
            "min_principal_epoch": min_principal_epoch,
            "imported_credential_ids": [item.credential_id for item in imported],
            "imported_revoked_ids": [item.credential_id for item in revoked],
            "now": now,
        }
        conn: sqlite3.Connection | None = None
        committed = False
        try:
            resolved.parent.mkdir(parents=True, exist_ok=True)
            conn = connect_database(str(resolved))
            conn.execute("BEGIN IMMEDIATE")
            create_schema(conn)
            head = record_genesis(conn, init_change)
            conn.execute(
                "INSERT INTO meta ("
                "singleton, schema, store_id, tenant, principal, audience, approval_public_key, "
                "registry_sha256, registry_version, created_at, time_hwm, revocation_sequence, "
                "revocation_sha256, revocation_raw, signer_epoch_hwm, min_epoch_hwm, latch, "
                "latch_evidence_id, commit_counter, history_head, evidence_dropped"
                ") VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, ?, NULL, NULL, 0, ?, 0)",
                (
                    "ai4.authority.delegation_state.v0.1", store_id, tenant, principal, audience,
                    approval_key, registry.digest(), registry.registry_version, now, now,
                    min_revocation_sequence, min_principal_epoch, head,
                ),
            )
            conn.execute(
                "INSERT INTO registry_approvals ("
                "seq, action, approval_sha256, approval_raw, previous_registry_sha256, "
                "new_registry_sha256, new_registry_version, registry_raw, applied_at"
                ") VALUES (0, 'registry_change', ?, ?, ?, ?, ?, ?, ?)",
                (
                    approval.approval_sha256, bytes(genesis_approval_raw), HISTORY_GENESIS,
                    registry.digest(), registry.registry_version, bytes(registry_raw), now,
                ),
            )
            for item in imported:
                conn.execute(
                    "INSERT INTO credential_ids ("
                    "credential_id, credential_sha256, principal_key_id, principal_epoch, "
                    "not_before, expires_at, first_accepted_at, first_commit_counter, source"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'imported')",
                    (
                        item.credential_id, item.credential_sha256, item.principal_key_id,
                        item.principal_epoch, item.not_before, item.expires_at, now,
                    ),
                )
            for item in revoked:
                conn.execute(
                    "INSERT INTO revoked_ids (credential_id, first_sequence, revoked_at, signer_epoch) "
                    "VALUES (?, -1, ?, ?)",
                    (item.credential_id, now, item.signer_epoch),
                )
            conn.execute("COMMIT")
            committed = True
        except Exception:
            if conn is not None:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            if not committed:
                _unlink(resolved)
            raise
        finally:
            if conn is not None:
                conn.close()

    def apply_registry_change(self, approval_raw: bytes, registry_raw: bytes, now: int) -> str:
        """Apply one approved registry transition. Returns the evidence id."""
        return self._operate(approval_raw, registry_raw, now, clear=False)

    def clear_latch(self, approval_raw: bytes, now: int) -> str:
        """Clear an equivocation latch with an approved artifact. Returns the evidence id."""
        return self._operate(approval_raw, None, now, clear=True)

    def _operate(self, approval_raw: bytes, registry_raw: bytes | None, now: int, *, clear: bool) -> str:
        if type(now) is not int:
            raise DelegationError("DLG_APPROVAL_INVALID", "now")
        evidence_id = secrets.token_hex(16)
        conn = connect_database(str(self.path))
        try:
            conn.execute("BEGIN IMMEDIATE")
            meta = conn.execute("SELECT * FROM meta WHERE singleton = 1").fetchone()
            if meta is None:
                raise DelegationError("DLG_STATE_CORRUPT", "meta")
            if type(now) is int and now < int(meta["time_hwm"]):
                raise DelegationError("DLG_CLOCK_ROLLBACK", "operator clock")
            approval_key = bytes(meta["approval_public_key"])
            checked = verify_registry_approval(
                approval_raw,
                approval_public_key=approval_key,
                store_id=meta["store_id"],
                ctx=self.ctx,
            )
            if not isinstance(checked, Ok):
                raise DelegationError(checked.code, "approval")
            approval = checked.value
            current_raw = conn.execute(
                "SELECT registry_raw FROM registry_approvals WHERE action = 'registry_change' "
                "ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if current_raw is None:
                raise DelegationError("DLG_STATE_CORRUPT", "registry")
            forbidden = frozenset(set(self.forbidden_keys) | {approval_key})
            current = load_principal_registry(bytes(current_raw["registry_raw"]), forbidden_keys=forbidden)
            if current.digest() != meta["registry_sha256"]:
                raise DelegationError("DLG_STATE_CORRUPT", "registry head")
            if clear:
                evidence_id = self._clear(conn, meta, approval, current, bytes(current_raw["registry_raw"]), approval_raw, now, evidence_id)
            else:
                if registry_raw is None:
                    raise DelegationError("DLG_APPROVAL_INVALID", "registry")
                evidence_id = self._apply(conn, meta, approval, current, registry_raw, approval_raw, now, evidence_id, forbidden)
            if self.failpoint == "before_commit":
                self.failpoint = None
                raise sqlite3.OperationalError("injected before commit")
            conn.execute("COMMIT")
            if self.failpoint == "commit_after":
                self.failpoint = None
                raise sqlite3.OperationalError("injected after commit")
            return evidence_id
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _apply(
        self,
        conn: sqlite3.Connection,
        meta: sqlite3.Row,
        approval: Any,
        current: PrincipalRegistry,
        registry_raw: bytes,
        approval_raw: bytes,
        now: int,
        evidence_id: str,
        forbidden: frozenset[bytes],
    ) -> str:
        if approval.action != "registry_change" or approval.clears_latch_evidence_id is not None:
            raise DelegationError("DLG_APPROVAL_INVALID", "action")
        if approval.previous_registry_sha256 != meta["registry_sha256"] or approval.new_registry_version != int(meta["registry_version"]) + 1:
            raise DelegationError("DLG_APPROVAL_STALE_BASE", "base")
        new = load_principal_registry(registry_raw, forbidden_keys=forbidden)
        if new.digest() != approval.new_registry_sha256 or new.registry_version != approval.new_registry_version:
            raise DelegationError("DLG_APPROVAL_INVALID", "registry digest")
        transition = verify_registry_transition(current, new)
        if not isinstance(transition, Ok):
            raise DelegationError("DLG_REGISTRY_TRANSITION_INVALID", "transition")
        floor = int(meta["min_epoch_hwm"])
        previous = {item.principal_key_id: item for item in current.keys}
        for key in new.keys:
            old = previous.get(key.principal_key_id)
            if old is not None and old.status != "revoked" and key.status == "revoked":
                floor = max(floor, key.epoch + 1)
        new_counter = int(meta["commit_counter"]) + 1
        change = {
            "kind": "registry_applied",
            "commit_counter": new_counter,
            "min_epoch_hwm": floor,
            "new_registry_sha256": new.digest(),
            "new_registry_version": new.registry_version,
            "now": now,
            "previous_registry_sha256": current.digest(),
        }
        new_counter, head = record_security_event(
            conn,
            previous_head=meta["history_head"],
            previous_counter=int(meta["commit_counter"]),
            change=change,
        )
        seq = int(conn.execute("SELECT COALESCE(MAX(seq), -1) + 1 FROM registry_approvals").fetchone()[0])
        conn.execute(
            "INSERT INTO registry_approvals ("
            "seq, action, approval_sha256, approval_raw, previous_registry_sha256, "
            "new_registry_sha256, new_registry_version, registry_raw, applied_at"
            ") VALUES (?, 'registry_change', ?, ?, ?, ?, ?, ?, ?)",
            (
                seq, approval.approval_sha256, bytes(approval_raw), current.digest(),
                new.digest(), new.registry_version, bytes(registry_raw), now,
            ),
        )
        conn.execute(
            "UPDATE meta SET registry_sha256 = ?, registry_version = ?, min_epoch_hwm = ?, "
            "time_hwm = MAX(time_hwm, ?), commit_counter = ?, history_head = ? WHERE singleton = 1",
            (new.digest(), new.registry_version, floor, now, new_counter, head),
        )
        record = evidence_envelope(
            evidence_id=evidence_id,
            now=now,
            outcome="registry_applied",
            tenant=meta["tenant"],
            principal=meta["principal"],
            audience=meta["audience"],
            extra={
                "new_registry_sha256": new.digest(),
                "new_registry_version": new.registry_version,
                "previous_registry_sha256": current.digest(),
                "step": "registry_apply",
            },
        )
        _insert_operator_evidence(conn, record, now)
        return evidence_id

    def _clear(
        self,
        conn: sqlite3.Connection,
        meta: sqlite3.Row,
        approval: Any,
        current: PrincipalRegistry,
        current_raw: bytes,
        approval_raw: bytes,
        now: int,
        evidence_id: str,
    ) -> str:
        if meta["latch"] is None or meta["latch_evidence_id"] is None:
            raise DelegationError("DLG_LATCH_CLEAR_REFUSED", "not latched")
        if approval.action != "latch_clear":
            raise DelegationError("DLG_APPROVAL_INVALID", "action")
        if (
            approval.previous_registry_sha256 != meta["registry_sha256"]
            or approval.new_registry_sha256 != meta["registry_sha256"]
            or approval.new_registry_version != int(meta["registry_version"])
            or approval.clears_latch_evidence_id != meta["latch_evidence_id"]
        ):
            raise DelegationError("DLG_LATCH_CLEAR_REFUSED", "artifact")
        stored_signer, presented_signer = _equivocation_signers(conn, meta["latch_evidence_id"])
        if not is_hex(stored_signer, 64) or not is_hex(presented_signer, 64):
            raise DelegationError("DLG_LATCH_CLEAR_REFUSED", "signers")
        if stored_signer == presented_signer:
            key = current.by_id(stored_signer)
            if key is None or key.status != "revoked":
                raise DelegationError("DLG_LATCH_CLEAR_REFUSED", "same-key equivocation requires revocation")
        new_counter = int(meta["commit_counter"]) + 1
        change = {
            "kind": "latch_cleared",
            "cleared_evidence_id": meta["latch_evidence_id"],
            "commit_counter": new_counter,
            "now": now,
        }
        new_counter, head = record_security_event(
            conn,
            previous_head=meta["history_head"],
            previous_counter=int(meta["commit_counter"]),
            change=change,
        )
        seq = int(conn.execute("SELECT COALESCE(MAX(seq), -1) + 1 FROM registry_approvals").fetchone()[0])
        conn.execute(
            "INSERT INTO registry_approvals ("
            "seq, action, approval_sha256, approval_raw, previous_registry_sha256, "
            "new_registry_sha256, new_registry_version, registry_raw, applied_at"
            ") VALUES (?, 'latch_clear', ?, ?, ?, ?, ?, ?, ?)",
            (
                seq, approval.approval_sha256, bytes(approval_raw), current.digest(),
                current.digest(), current.registry_version, current_raw, now,
            ),
        )
        conn.execute(
            "UPDATE meta SET latch = NULL, latch_evidence_id = NULL, "
            "time_hwm = MAX(time_hwm, ?), commit_counter = ?, history_head = ? WHERE singleton = 1",
            (now, new_counter, head),
        )
        record = evidence_envelope(
            evidence_id=evidence_id,
            now=now,
            outcome="latch_cleared",
            tenant=meta["tenant"],
            principal=meta["principal"],
            audience=meta["audience"],
            extra={
                "cleared_evidence_id": meta["latch_evidence_id"],
                "step": "latch_clear",
            },
        )
        _insert_operator_evidence(conn, record, now)
        return evidence_id


def _equivocation_signers(conn: sqlite3.Connection, evidence_id: str) -> tuple[str, str]:
    import json
    row = conn.execute(
        "SELECT record_json FROM delegation_evidence WHERE evidence_id = ?",
        (evidence_id,),
    ).fetchone()
    if row is not None:
        body = json.loads(row["record_json"])
        if isinstance(body, dict) and body.get("outcome") == "revocation_equivocation":
            stored = body.get("stored_signer_key_id")
            presented = body.get("presented_signer_key_id")
            if is_hex(stored, 64) and is_hex(presented, 64):
                return stored, presented
    log = conn.execute(
        "SELECT change_json FROM security_log WHERE kind = 'latch_set' ORDER BY commit_counter DESC LIMIT 1"
    ).fetchone()
    if log is None:
        raise DelegationError("DLG_LATCH_CLEAR_REFUSED", "evidence")
    change = json.loads(log["change_json"])
    stored = change.get("stored_signer") if isinstance(change, dict) else None
    presented = change.get("presented_signer") if isinstance(change, dict) else None
    if not is_hex(stored, 64) or not is_hex(presented, 64):
        raise DelegationError("DLG_LATCH_CLEAR_REFUSED", "signers")
    return stored, presented


def _insert_operator_evidence(conn: sqlite3.Connection, record: dict, now: int) -> bool:
    """Best-effort audit row for registry apply and latch clear.

    Amendment 2: the security transition commits even when this insert cannot
    be stored. Returns false when the row was skipped.
    """
    from gate_verify.verify import canonical
    from gate_verify.delegation_common import parse_timestamp

    count = int(conn.execute("SELECT COUNT(*) FROM delegation_evidence").fetchone()[0])
    if count >= 100_000:
        if not evict_one_droppable_evidence(conn):
            conn.execute("UPDATE meta SET evidence_dropped = evidence_dropped + 1 WHERE singleton = 1")
            return False
        conn.execute("UPDATE meta SET evidence_dropped = evidence_dropped + 1 WHERE singleton = 1")
    if record.get("execution_authorized") is not False:
        raise DelegationError("DLG_STATE_UNAVAILABLE", "execution_authorized")
    stamped = parse_timestamp(record["recorded_at"])
    if stamped is None:
        raise DelegationError("DLG_STATE_UNAVAILABLE", "recorded_at")
    conn.execute(
        "INSERT INTO delegation_evidence (evidence_id, recorded_at, outcome, record_json) VALUES (?, ?, ?, ?)",
        (record["evidence_id"], stamped, record["outcome"], canonical(record).decode("utf-8")),
    )
    del now
    return True


def _validated_imports(
    issued_ids: tuple[ImportedCredential, ...] | list[ImportedCredential],
    revoked_ids: tuple[ImportedRevocation, ...] | list[ImportedRevocation],
) -> tuple[tuple[ImportedCredential, ...], tuple[ImportedRevocation, ...]]:
    imported: list[ImportedCredential] = []
    seen: set[str] = set()
    for item in issued_ids:
        if not isinstance(item, ImportedCredential):
            raise DelegationError("DLG_APPROVAL_INVALID", "issued id")
        if (
            not is_hex(item.credential_id, 32)
            or not is_hex(item.credential_sha256, 64)
            or not is_hex(item.principal_key_id, 64)
            or not is_int_in(item.principal_epoch, 1, _EPOCH_MAX)
            or type(item.not_before) is not int
            or type(item.expires_at) is not int
            or not item.not_before < item.expires_at
        ):
            raise DelegationError("DLG_APPROVAL_INVALID", "issued id")
        if item.credential_id in seen:
            raise DelegationError("DLG_APPROVAL_INVALID", "duplicate issued id")
        seen.add(item.credential_id)
        imported.append(item)
    revoked: list[ImportedRevocation] = []
    revoked_seen: set[str] = set()
    for item in revoked_ids:
        if not isinstance(item, ImportedRevocation):
            raise DelegationError("DLG_APPROVAL_INVALID", "revoked id")
        if not is_hex(item.credential_id, 32) or type(item.signer_epoch) is not int or item.signer_epoch < 0:
            raise DelegationError("DLG_APPROVAL_INVALID", "revoked id")
        if item.credential_id in revoked_seen:
            raise DelegationError("DLG_APPROVAL_INVALID", "duplicate revoked id")
        revoked_seen.add(item.credential_id)
        revoked.append(item)
    imported.sort(key=lambda item: item.credential_id)
    revoked.sort(key=lambda item: item.credential_id)
    return tuple(imported), tuple(revoked)
