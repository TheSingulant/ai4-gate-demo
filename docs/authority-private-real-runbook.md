# Real private-package integration gate: Authority + Constrain + Proof

Status: **Opt-in test prepared, NOT yet executed with all real private
packages in the same runtime.** The default Gate CI skips six opt-in real
tests and only checks that the runner script parses.

## Exact reviewed source pins

- Gate: this draft branch stacked on `feature/authority-meter-proof-v01`
  (PR #6, itself stacked on MCP PR #4 and Authority API PR #2).
- Frozen Constrain: `TheSingulant/ai4-constrain` at
  `0f07169345e0221dae1d3714efef7527436d3d2a`.
- Proof metering: `TheSingulant/singulant-proof` at
  `bb930a45b42308116915ce5fb4b785e22f2df28c`.

The Constrain cost policy / budget / signed-quote branches (PRs #15-17)
are intentionally **NOT** substituted into this baseline evaluation.

## Run in Grokbot's approved isolated workspace

Use clean, trusted checkouts of the two private packages with exact pins.
Run from this Gate branch in a freshly provisioned Python 3.11 or 3.12
environment with already-reviewed Python dependencies (cryptography,
rfc8785==0.1.4, PyYAML, FastAPI, httpx, pydantic, pytest and Gate
dependencies). No new PAT, shared CI secret, public mirror or editable
dependency source substitute is authorized by this document.

```sh
sh scripts/check-authority-private.sh \
  /absolute/trusted/ai4-constrain \
  /absolute/trusted/singulant-proof
```

The script checks the exact HEAD SHAs, clean Git checkouts (including
untracked files), Python version and import origins before setting
`AI4_AUTHORITY_REAL_INTEGRATION=1`. It aborts on an unmet condition.

## Six opt-in real integration cases

1. Actual frozen evaluate-only Constrain report + Gate authority signed
   assessment + real Proof ledger signed metering receipt. Verify distinct
   out-of-band pinned Ed25519 signers and exact action/assessment binding.
   Tampered receipt and wrong meter key **must fail**.
2. Proof checkpoint C1, before write: no committed event before recovery.
3. C2, mid-write torn tail: recovery truncates incomplete entry, retries one
   original signed assessment with a single real signed event.
4. C3, line fsynced before ack: recovery retains a single committed event,
   recreates missing receipt, and **does not fabricate an acknowledgement**.
5. C4, after ack before receipt persistence: recover signed bytes exactly,
   no additional ack and no duplicate.
6. C5, after persistence: retry is idempotent, no duplicate meter event.

All cases assert `execution_authorized=false`. They produce only local
temporary signed evidence with ephemeral test keys. No API keys, account
secrets, wallet keys, live tool invocations, external API, payment or
deployment are part of this test.

## Acceptance evidence

Operator reports: Gate HEAD and both dependency SHAs; Python version;
first precheck exit; `pytest` total pass/fail count; any traceback;
confirmation that zero opted-in tests were skipped; C1-C5 results;
whether the original signed assessment and receipt were identical and
independently validated after recovery.

Stop on *any* test failure, source mismatch, dependency import mismatch,
missing private package, unexpected skipped test, or external call attempt.
Do NOT merge, deploy or substitute a mock. Record the evidence on Gate
Issue #3 with no private keys, tokens or sensitive paths.

A successful test means exactly that the three private implementations
interoperate under this local check. It is NOT proof of real usage delivery,
spending authorization, production safety or token economics.
