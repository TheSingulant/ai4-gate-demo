# Delegation D1 round 2 baseline comparison

Offline suite: `PYTHONPATH=src python3 -m pytest -q --tb=line`. No live calls. The optional MCP package was installed, so MCP tests ran.

## Counts

| Tree | Commit | Passed | Failed | Skipped | Collected |
| --- | --- | --- | --- | --- | --- |
| PR #10 | `4c733f028d9a6cc9fe10eb6891c946c44a1fdf2f` | 171 | 0 | 6 | 177 |
| Frozen D1 | `3b8af9c3065cc432cbc28279df196aa4758f4ac8` | 267 | 0 | 6 | 273 |
| PR #13 | `005632f79d6829a51dc068d50ea05221f32f5ba8` | 274 | 0 | 6 | 280 |
| Round 2 | code in the commit that adds this file | 286 | 0 | 6 | 292 |

The six skips are the same opt-in cases in `tests/test_authority_real_integration.py` at every tree.

Every one of the 177 node ids from PR #10 has the same status at D1, at PR #13, and at round 2 (171 passed, 6 skipped). Every node id from PR #13 is still present and has the same status. Round 2 adds the node ids listed below, all passed.

Node list: `docs/baseline-round2.txt`. Earlier lists: `docs/baseline-pr10-4c733f02.txt`, `docs/baseline-d1-3b8af9c3.txt`, `docs/baseline-remediation.txt`.

## New since PR #13

- `tests.test_delegation_remediation::test_h2_pin_encodings_and_tool_bytes` (passed)
- `tests.test_delegation_remediation::test_m2_abrupt_kill_is_all_or_nothing` (passed)
- `tests.test_delegation_remediation::test_m2_commit_after_keeps_the_chain_and_rejection_links_time` (passed)
- `tests.test_delegation_remediation::test_n1_configured_connection_cannot_rebind_credential` (passed)
- `tests.test_delegation_remediation::test_n1_raw_connection_without_pragma_can_replace` (passed)
- `tests.test_delegation_remediation::test_o07_droppable_saturation_evicts_and_keeps_protected_rows` (passed)
- `tests.test_delegation_remediation::test_r2_apply_and_clear_commit_when_evidence_is_full` (passed)
- `tests.test_delegation_remediation::test_r2_recovery_failures_are_atomic` (passed)
- `tests.test_delegation_remediation::test_r3_protected_audit_rows_are_not_evicted` (passed)
- `tests.test_delegation_remediation::test_r4_lone_surrogate_is_scope_rejection` (passed)
- `tests.test_delegation_state::test_d_i05_live_nonce_cap_fails_closed` (passed)
- `tests.test_ed25519_strict::test_p13_verify_copies_mutable_inputs` (passed)

Delegation-only at round 2 means a node id that does not exist at PR #10: 115 passed, 0 failed, 0 skipped.

Full suite at round 2: 286 passed, 0 failed, 6 skipped, 0 errors, 1361.61 seconds.

