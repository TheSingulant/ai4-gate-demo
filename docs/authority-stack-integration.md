# Authority stack integration branch

Branch `consolidate/authority-stack`. Built by Claude on 2026-11-10 under the
owner's instruction to consolidate the open pull requests. **Not reviewed as a
combined tree, not merged to main, no pull request opened.**

## What it contains

One merge commit joining the two tips of the open stack:

- `cursor/delegation-d1-freeze-record-c4f5` at `281f027` (PR 15)
- `review/authority-http-bounds-ci-evidence-20261105` at `3851347` (PR 16)

Both descend from `security/authority-canonical-depth-v01` (`4c733f0`), so the
result contains every pull request recommended for merge: 2, 4, 6, 7, 8, 9,
10, 12, 13, 14, 15 and 16. The merge applied with no conflicts. It touches no
delegation file: the eight paths that differ from PR 15's tip are PR 16's own.

Left out on purpose: PR 5 (superseded by PR 8) and PR 11 (hackathon edition,
meant to stay off main).

Result: 72 commits and 69 files ahead of `main` (`aea66f7`).

## Test evidence on the combined tree

Run locally on Python 3.13 (CI uses 3.11 and 3.12):

| Scope | Result |
| --- | --- |
| 32 test files, excluding the two below | 304 passed, 6 skipped (the opt-in real-integration file) |
| Real integration, `AI4_AUTHORITY_REAL_INTEGRATION=1`, at the reviewed pins (ai4-constrain `0f07169`, singulant-proof `bb930a4`) | 6 passed |
| Real integration against current mains (ai4-constrain `f2f0155`, singulant-proof `e26a2f8`) | 6 passed |
| `scripts/check-authority-private.sh` syntax | ok (the script itself requires Python 3.11 or 3.12 and was not run) |

**Not completed locally:** `tests/test_delegation_concurrency.py` and
`tests/test_delegation_state.py`. They are multi-process stress tests (50
trials, 8 spawned workers, 5-second lock timeouts) and did not finish inside
the time available: 7 concurrency tests and 17 state tests passed before the
limit, with no failure seen. Those files are byte-identical to PR 15's tip,
where CI passed on 2026-10-30 in a run that took 2,303 seconds.

**CI has not run on this branch.** The workflow triggers on pushes to `main`
and on pull requests only. A combined-tree CI result needs a pull request (or
a manual trigger added to the workflow). That is the owner's call.

## Notes for the reviewer

1. The Authority pilot pins older commits of both private dependencies. The
   real-integration tests also pass on the current mains, so the pins can
   probably move forward; that should be a deliberate, reviewed change.
2. CI takes about 38 minutes because of the delegation stress tests, for a
   verifier that is offline and not wired into the Gate. Consider moving those
   two files to a separate scheduled job so ordinary changes get a result in
   under a minute.
3. Every assessment still carries `execution_authorized=false`, and the
   Authority API still listens on loopback only. Nothing here changes that.
