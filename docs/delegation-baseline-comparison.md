# Delegation D1 baseline comparison

Offline suite: `python3 -m pytest -q --tb=line` with `PYTHONPATH` set to that tree's `src`. No live calls. MCP extras were installed, so MCP tests ran rather than skipped.

## Counts

| Tree | Commit | Passed | Failed | Skipped | Collected | Time |
| --- | --- | --- | --- | --- | --- | --- |
| PR #10 | `4c733f028d9a6cc9fe10eb6891c946c44a1fdf2f` | 171 | 0 | 6 | 177 | 4.671s |
| D1 (PR #12, frozen) | `3b8af9c3065cc432cbc28279df196aa4758f4ac8` | 267 | 0 | 6 | 273 | 1378.406s |
| Remediation | code in this commit | 274 | 0 | 6 | 280 | 1363.400s |

The six skips are the same cases in `tests/test_authority_real_integration.py` (private Constrain and metering, opt-in only) at every tree.

## Pre-existing tests

Every one of the 177 node ids from PR #10 is present at D1 and at the remediation tree, and each has the same status (171 passed, 6 skipped). No pre-existing test changed outcome. The node lists are:

- `docs/baseline-pr10-4c733f02.txt`
- `docs/baseline-d1-3b8af9c3.txt`
- `docs/baseline-remediation.txt`

## Delegation tests

Delegation-only means a node id that does not exist at PR #10.

- D1 added 96 delegation tests. All passed.
- Remediation has 103 delegation tests. All passed.
- Remediation adds 7 tests that are not in the frozen D1 suite:

- `tests.test_delegation_concurrency::test_v04_two_processes_match_the_rev3_row` (passed)
- `tests.test_delegation_remediation::test_h2_unbound_or_wrong_content_is_rejected` (passed)
- `tests.test_delegation_remediation::test_m1_full_evidence_still_latches_and_survives_restart` (passed)
- `tests.test_delegation_remediation::test_m2_chain_recomputes_and_downstream_does_not_tick` (passed)
- `tests.test_delegation_remediation::test_m2_each_transition_rolls_back_or_commits` (passed)
- `tests.test_delegation_remediation::test_m2_fault_injection_is_atomic` (passed)
- `tests.test_delegation_remediation::test_m2_tampered_chain_refuses_startup` (passed)

Delegation-only at the remediation tree: 103 passed, 0 failed, 0 skipped.

Full suite at the remediation tree: 274 passed, 0 failed, 6 skipped, 0 errors.

