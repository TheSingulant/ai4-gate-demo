# Delegation v0.1, normative amendment 1

Status: normative for the remediation of increment D1. This amendment overrides the cited sentences of Revision 3. Where this document is silent, Revision 3 remains normative. D1 stays unwired. `execution_authorized` remains false.

## H2. Required content binding

### Original Revision 3 text

Section 6.3 classified these arguments as optional:

| Tool | Argument | Class | Allowed ops |
| --- | --- | --- | --- |
| write_file | content | optional | sha256 |
| git_commit | message | optional | eq, sha256 |
| send_message | body | optional | sha256 |

Section 20 U2 left the pin requirement open and recommended requiring sha256 for `write_file.content` and `send_message.body`. The section 18 baseline credential included `{write_file, path eq src/gate_demo/tools.py}` with no content pin.

### Change

For Delegation v0.1, a scope for `write_file`, `git_commit`, or `send_message` is malformed unless it carries a `sha256` pin of the exact UTF-8 bytes of `content`, `message`, or `body` respectively.

- `content`, `message`, and `body` are required scope arguments.
- The only allowed operator is `sha256`. An `eq` pin is not sufficient and is `DLG_CRED_SCOPE_MALFORMED`.
- A request whose UTF-8 digest differs from the pin is `DLG_SCOPE_NOT_PERMITTED`.
- `derive_action` still accepts any string value. The pin is a delegation ceiling, not a change to `build_action`.

The section 18 baseline write scope is therefore not a valid v0.1 credential unless a content digest is added. Golden credential vectors were regenerated. `read_file` is unchanged and does not require a content pin.

### Rationale

An optional pin lets a credential authorize any bytes at a pinned path. Policy allows writes under `src/` and `tests/`, and `run_tests` later executes that tree. Requiring the digest closes that hole inside v0.1 without waiting for a later spec. Prohibiting the three scopes entirely would also be safe, but it would remove delegated commits and messages that can be made safe with a digest. The digest is over the exact UTF-8 bytes, with no normalization.

### Tests and vectors

- `tests/test_delegation_remediation.py::test_h2_unbound_or_wrong_content_is_rejected`
- `tests/vectors/delegation-v0.1.json` (credential body now includes the content digest)
- `tests/delegation_fixtures.py` `WRITE_SCOPE`

## M1. Evidence capacity must not block the equivocation latch

### Original Revision 3 text

Section 14.3: when the evidence table is full, rejected and `downstream_failed` writes are skipped. `revocation_equivocation`, `latch_*`, and `registry_applied` rows must not be dropped; those transactions fail instead.

### Change

The equivocation latch in `meta.latch` is the lockout. It is committed in the same transaction as its `security_log` row even when `delegation_evidence` is at capacity and no droppable evidence row can be removed. Evidence for the latch is still written when a droppable row can be evicted or the table has room. If it cannot be written, `evidence_dropped` increments and the latch remains. Latch clear reads the evidence row when it exists, and otherwise the `latch_set` security-log entry.

A full evidence table must not be able to keep a conflicting snapshot from locking the gate.

### Rationale

Failing the latch transaction because the audit table is full leaves the gate unlocked. Later checks would still be allowed. The lockout is a security state change; the evidence row is an audit record. Audit loss is recorded in `evidence_dropped`. The lockout is not.

### Tests

- `tests/test_delegation_remediation.py::test_m1_full_evidence_still_latches_and_survives_restart`

## M2. commit_counter and history_head

### Original Revision 3 text

Section 8.6 defines `history_head` over every committed security change (acceptance, tombstone insertion, snapshot advance, registry application, latch change). Section 14.4 said `record_downstream_failure` may modify `commit_counter` and must not modify other high-water marks except `time_hwm` and `evidence_dropped`. The D1 report noted that downstream failure incremented `commit_counter` without extending `history_head`.

### Change

These events are security-relevant. Each one, and only these, advances `commit_counter` by exactly one and extends `history_head` in the same transaction as the state change. A rollback advances neither.

| Event kind | What commits with the link |
| --- | --- |
| `init` | Genesis. `commit_counter` stays 0. This establishes the chain; it is not an increment. |
| `acceptance` | Nonce consumption, the credential-id insert when the id is new, `time_hwm`, and the accepted evidence row. One link, not one link per column. |
| `revocation` | Snapshot advance, tombstones inserted by that snapshot, revocation high-water marks, and `time_hwm`. |
| `latch_set` | Equivocation latch. Evidence is best-effort inside the transaction and is not required for the link (M1). |
| `latch_cleared` | Latch cleared by an approval. |
| `registry_applied` | Approved registry digest, version, and epoch floor. |
| `time_advance` | A transaction whose only security effect is moving `time_hwm` forward (rejection evidence, idempotent re-ingest, or a downstream record). |

`record_downstream_failure` does not advance the counter or the head unless it also moves `time_hwm`. The nonce consumed at acceptance stays consumed either way.

Every security event is appended to `security_log` (append-only). Opening the store recomputes `history_head` from that log and refuses startup with `DLG_STATE_CORRUPT` if the recomputed head, the stored head, or `commit_counter` disagree, or if a row was tampered.

### Tests

- `tests/test_delegation_remediation.py::test_m2_chain_recomputes_and_downstream_does_not_tick`
- `tests/test_delegation_remediation.py::test_m2_fault_injection_is_atomic`
- `tests/test_delegation_remediation.py::test_m2_each_transition_rolls_back_or_commits` (acceptance, revocation, latch, registry approval, latch clear, time advance, downstream record, and init; a failure after each write leaves the committed counter, head, and state unchanged)
- `tests/test_delegation_remediation.py::test_m2_tampered_chain_refuses_startup`
- `tests/test_delegation_vectors.py::test_y08_history_head`

## V04. N conflicting snapshots

### What Revision 3 requires

Section 18.2 V04, written for two processes: exactly one snapshot is ingested, the other returns `DLG_REVOCATION_EQUIVOCATION`, and the latch is set.

The same section also says every V test uses at least 8 processes. Those two sentences describe different widths.

Ingestion order (section 8.3 and section 13 I2) checks `meta.latch` before the sequence comparison. After the first conflict commits the latch, a process that starts its transaction later fails at I2 with `DLG_STATE_LATCHED`. It does not reach the equivocation comparison.

### Valid outcomes for N concurrent conflicting snapshots

For one new sequence and N different valid snapshots, N >= 2:

| Outcome | How many | Why it is valid |
| --- | --- | --- |
| Ingested (`ok`) | exactly one | The first writer commits the snapshot. A second ingest of a different body must not commit. |
| `DLG_REVOCATION_EQUIVOCATION` | at least one | The first process that observes the committed snapshot with a different digest sets the latch. For N = 2 this is the only loser, which is the V04 row. |
| `DLG_STATE_LATCHED` | the rest | Processes whose `BEGIN IMMEDIATE` starts after the latch commit fail at I2. Section 8.3 requires that. Returning equivocation again would mean they did not observe the latch. |

No other outcome is valid for this race. In particular a second `ok` is not valid.

The stricter reading (every loser returns equivocation, including after the latch is already set) contradicts I2. This amendment keeps the two-process row exactly, and treats `DLG_STATE_LATCHED` as the specified result for racers that arrive after the lockout.

### Security invariant

At most one snapshot from the conflicting set is stored. Once any conflict is committed, `meta.latch` is `revocation_equivocation`. No later `check` returns permitted. Closing and reopening the store does not clear the latch.

### Tests

- `tests/test_delegation_concurrency.py::test_v04_two_processes_match_the_rev3_row`
- `tests/test_delegation_concurrency.py::test_v04_conflicting_snapshots` (8 processes, restart, no later permit, one history row)
