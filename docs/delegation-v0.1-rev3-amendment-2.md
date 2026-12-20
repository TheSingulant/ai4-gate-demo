# Delegation v0.1, normative amendment 2

Status: Approved by operator, 2026-10-30. Where this document is silent, Revision 3 and Amendment 1 remain normative. D1 stays unwired. `execution_authorized` remains false.

This amendment records two owner decisions from the review of `005632f79d6829a51dc068d50ea05221f32f5ba8`: recovery must not depend on evidence capacity (R2), and eviction must not delete snapshot or operator audit rows (R3).

## R3. What may be evicted

### Original text

Revision 3 section 14.3: when the evidence table is full, rejected and `downstream_failed` writes are skipped. `revocation_equivocation`, `latch_*`, and `registry_applied` rows must not be dropped. Those transactions fail instead.

Amendment 1, M1: the equivocation latch commits even when no droppable evidence row can be removed. Evidence for the latch is written when a droppable row can be evicted. Amendment 1 does not name `revocation_ingested` or `revocation_rejected` as droppable.

The implementation at `005632f7` evicted the oldest row whose outcome was `rejected`, `downstream_failed`, `revocation_rejected`, or `revocation_ingested`.

### Change

Eviction may delete only `rejected` and `downstream_failed` evidence rows.

These outcomes are not evicted: `revocation_ingested`, `revocation_rejected`, `revocation_equivocation`, `registry_applied`, `latch_set`, `latch_cleared`, and `accepted`.

A never-drop insert that cannot evict one of the two allowed rows skips its own evidence row when the transition is `latch_set`, `registry_applied`, or `latch_cleared` (see R2). An `accepted` insert in that state still rolls back with `DLG_STATE_CAPACITY`. The security log and the revocation history row for an earlier ingest stay.

`evidence_dropped` is an audit counter, not a security event. It may increase without a new `security_log` row when a write is skipped and `time_hwm` does not move. This amendment does not add an event kind for it.

### Rationale

`revocation_ingested` is the evidence-table record of a committed snapshot. Deleting it to store a later accept or equivocation row drops an audit of a security transition. Amendment 1 did not authorize that deletion. The snapshot itself remains in `revocation_history` and `security_log`, and the evidence row should remain too.

### Tests

- `tests/test_delegation_remediation.py::test_r3_protected_audit_rows_are_not_evicted`
- `tests/test_delegation_remediation.py::test_o07_droppable_saturation_evicts_and_keeps_protected_rows`

## R2. Recovery does not wait on the evidence table

### Original text

Amendment 1 commits `latch_set` without an evidence row when the table cannot accept one. `apply_registry_change` and `clear_latch` still required an evidence row. At `005632f7`, both raised `DLG_STATE_CAPACITY` and rolled the security transition back when every evidence row was non-droppable.

### Change

`registry_applied` and `latch_cleared` commit in the same transaction as their `security_log` row and the meta update, even when `delegation_evidence` holds 100,000 rows and none of them is `rejected` or `downstream_failed`.

The evidence insert is best-effort, as it is for `latch_set`. If it cannot be stored, `evidence_dropped` increments and the security transition still commits. A failure before `COMMIT` rolls the counter, the head, and the state change back together. A failure after `COMMIT` leaves them durable.

Missing evidence capacity must not block an approved registry rotation or an authorized latch clear.

### Rationale

An agent that can fill the evidence table with accepted rows could otherwise stop the approval key from revoking a principal key or from clearing a latch. The lockout and the recovery are security state. The evidence row is an audit record.

### Tests

- `tests/test_delegation_remediation.py::test_r2_apply_and_clear_commit_when_evidence_is_full`
- `tests/test_delegation_remediation.py::test_r2_recovery_failures_are_atomic`
