# Delegation v0.1 D1 freeze record

This file is a documentation record. It is not the reviewed implementation. It has not been independently reviewed. The freeze is not production readiness and it is not enforcement authorization. `delegation_mode=required` must not be enabled. Enforcement stays gated on H1. D2 has not started.

The reviewed implementation, and the only SHA this freeze approves, is `7120d947817aa7ffd79afdd5c49347ed3713d812` on branch `cursor/delegation-d1-remediation-2-c4f5`, draft PR #14 (https://github.com/TheSingulant/ai4-gate-demo/pull/14).

## Operator decision (verbatim, 2026-10-30)

Received 2026-10-30 4:01 AM PT.

I have reviewed the independent third-pass security report for commit 7120d947817aa7ffd79afdd5c49347ed3713d812.

Decision 1: APPROVED. Amendment 2 is approved as the normative amendment to Delegation v0.1 Revision 3 and Amendment 1.

Decision 2: APPROVED. Freeze D1 at the exact reviewed commit 7120d947817aa7ffd79afdd5c49347ed3713d812, strictly as an unwired, offline verifier.

The approval is based on independent reproduction of R1, R2, R3, R4, preservation of M1, M2, H2, and V04, the unchanged Authority baseline, and the confirmed non-execution boundary.

Record the approval in the D1 documentation and final review record without modifying the frozen implementation commit. If recording the approval requires a new documentation commit, distinguish that commit from the reviewed implementation SHA and do not characterize it as independently reviewed.

Preserve the following residuals in the freeze record:

- H1: HIGH, independent monotonic checkpoint absent.
- H3: MEDIUM, active principal-key compromise.
- H4/M6: MEDIUM, caller-supplied time.
- M3: MEDIUM, single-host SQLite.
- M4: MEDIUM, single approval key.
- M5: MEDIUM, cross-key latch-clear policy unresolved.
- N2: Accepted-evidence capacity ceiling remains.
- N5: Hot-path snapshot signature re-verification remains a documented limitation.
- Connection-level recursive-trigger protection does not defend against unrestricted local database access.

The D1 freeze does not constitute production readiness or enforcement authorization.

Do not merge, deploy, publish, enable delegation_mode=required, wire live execution, or start D2.

Return the final frozen SHA, normative document status, residual-risk register, and confirmation that the implementation remains unchanged.

## Frozen implementation

| Item | Value |
| --- | --- |
| SHA | `7120d947817aa7ffd79afdd5c49347ed3713d812` |
| Branch | `cursor/delegation-d1-remediation-2-c4f5` |
| Draft PR | #14, https://github.com/TheSingulant/ai4-gate-demo/pull/14 |
| Role | Unwired, offline verifier. Not enforcement. |

## Lineage

| Step | PR | SHA |
| --- | --- | --- |
| Authority baseline | #10 | `4c733f028d9a6cc9fe10eb6891c946c44a1fdf2f` |
| Original D1 | #12 | `3b8af9c3065cc432cbc28279df196aa4758f4ac8` |
| Remediation 1 | #13 | `005632f79d6829a51dc068d50ea05221f32f5ba8` |
| Remediation 2, frozen implementation | #14 | `7120d947817aa7ffd79afdd5c49347ed3713d812` |

## Normative document status

- Delegation v0.1 Specification, Revision 3: normative.
- Amendment 1 (`docs/delegation-v0.1-rev3-amendment-1.md`): normative.
- Amendment 2 (`docs/delegation-v0.1-rev3-amendment-2.md`): APPROVED by the operator on 2026-10-30. It is now normative.

## Independent review passes

Each suite count is passed / failed / skipped. The 6 skips are the opt-in cases in `tests/test_authority_real_integration.py`. All 177 pre-existing node ids from PR #10 kept the same outcome at every later SHA (171 passed, 6 skipped). None were missing and none changed outcome.

| Pass | Reviewed SHA | Verdict | Suite |
| --- | --- | --- | --- |
| Authority baseline, PR #10 | `4c733f028d9a6cc9fe10eb6891c946c44a1fdf2f` | Baseline for pre-D1 tests. Not a delegation review. | 171 / 0 / 6 |
| Independent review of original D1, PR #12 | `3b8af9c3065cc432cbc28279df196aa4758f4ac8` | Sound offline verifier. Not fit for enforcement. N1 (REPLACE bypass) blocked remediation sign-off. | 267 / 0 / 6 |
| Independent review of remediation 1, PR #13 | `005632f79d6829a51dc068d50ea05221f32f5ba8` | CONDITIONAL PASS. M1, M2, H2, and V04 held. R1 remained HIGH. R2, R3, and R4 were opened. | 274 / 0 / 6 |
| Independent third pass, PR #14 | `7120d947817aa7ffd79afdd5c49347ed3713d812` | CONDITIONAL PASS. Recommended approving Amendment 2 and freezing the unwired tree. Enforcement stays gated on H1. | 286 / 0 / 6 |

The third pass also reported strict Ed25519 tests 10 passed, and an independent V04 harness of 200 two-process trials and 50 eight-process trials with 0 failures. For two processes the single loser was `DLG_REVOCATION_EQUIVOCATION` on every trial. For eight processes the extra losers were `DLG_STATE_LATCHED`, with exactly one ingest.

## Basis for approval

The operator approved the freeze because the third pass independently reproduced R1, R2, R3, and R4; M1, M2, H2, and V04 were preserved; the Authority baseline was unchanged (177 pre-existing ids, same outcomes); and the non-execution boundary was confirmed (`execution_authorized` stays false, and delegation stays unwired from Authority, MCP, the client, the resolver, and `gate_demo`).

## Residual-risk register

Severities below are the ones the operator and the third-pass review already assigned. This record does not change them.

- H1: HIGH. Independent monotonic checkpoint absent. No checkpoint code was added. An internally consistent history chain does not detect replacement of the store file. Spec section 8.6 requirements P1 to P9 stay unenforced. Enforcement stays blocked on this item. Do not set `delegation_mode=required` on the frozen SHA.
- H3: MEDIUM. Active principal-key compromise. The active key can still mint credentials and advance revocation until an approval rotation revokes it. Not a verifier defect.
- H4/M6: MEDIUM. Caller-supplied time. `DelegationGate.check` still takes `now`. A forward `now` can move `time_hwm` and stick the store. D2 must pass a server clock and must not forward a client timestamp. D2 has not started.
- M3: MEDIUM. Single-host SQLite. There is no filesystem-type check. The pilot stays on one local disk.
- M4: MEDIUM. Single approval key. One signature can still rotate the registry. R2 makes that rotation succeed even when the evidence table is full, which is the intended recovery, not a second approver.
- M5: MEDIUM. Cross-key latch-clear policy unresolved (U16). The Rev 3 rule is unchanged: a cross-key equivocation can be cleared without revoking the new key. R2 only removes the accidental block that a full evidence table used to put on that clear.
- N2: Accepted-evidence capacity ceiling remains. A flood of `rejected` rows is evicted. A table of `accepted` rows still refuses the next accept with `DLG_STATE_CAPACITY` and does not block registry rotation or latch clear. U8 stays open. The third pass did not raise this item.
- N5: Hot-path snapshot signature re-verification remains a documented limitation. Review rating LOW, accepted. `assess_snapshot` checks the stored digest and does not call `strict_ed25519_verify`. `open()` does re-verify the signature.
- Connection-level recursive-trigger protection does not defend against unrestricted local database access. `recursive_triggers` is per connection and is not stored in the file. A raw SQLite connection that leaves the pragma off can `INSERT OR REPLACE` an append-only row. The triggers remain, so the next `open()` still succeeds. The third pass reproduced that limit on purpose and treated it as the same class of local writer as whole-file restore (H1), not as a missed check on library connections opened through `connect_database`.

## What this commit is not

The commit that adds this file changes documentation only. It is not `7120d947817aa7ffd79afdd5c49347ed3713d812`. It has not been independently reviewed. It does not authorize merge, deploy, publish, a tag, a release, enforcement, live execution, or D2.
