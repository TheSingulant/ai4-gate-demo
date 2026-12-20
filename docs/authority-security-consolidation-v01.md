# Authority security consolidation v0.1 (review only)

This draft consolidates PR #5 (context and expiry) with the work already
stacked in PR #6 (separate Proof receipt verifier) and PR #7 (opt-in real
Constrain + Proof crash-recovery tests). No underlying PR has been merged or
deployed. This is a non-executing local pilot.

## What is enforced

1. `verify_assessment`: strict fixed assessment schema, independent
   out-of-band Ed25519 signer, signed action hash and decision fields,
   well-formed timezone-aware issue/expiry window, and maximum **five-minute**
   signed lifetime. It returns a structured invalid result on malformed
   dates including integer, null, list or object values; it never grants
   tool authority. Signature verification itself does not establish that
   an assessment is currently usable or belongs to the caller.
2. `verify_bound_assessment`: in addition, require exact tenant and
   principal pinned by the operator, and signed issue/expiry window
   **[issued_at, expires_at)**. Zero clock-skew tolerance, deliberately
   retained pending separate explicit security policy. `expired` and
   `not_yet_valid` are distinct properties: future evidence is not
   mislabeled as expired.
3. `AuthorityClient`: caller must supply an expected tenant, principal,
   and trusted assessment signer out of band. `evaluate` and
   `get_decision` fail closed on wrong signer, context, expiry,
   unexpected action/request, or non-executable flags. This does not
   independently verify a meter receipt as part of ordinary evaluation.
4. `get_verified_meter_evidence`: optional separate client path from
   PR #6, using a distinct out-of-band pinned Proof signer to verify the
   **whole** signed assessment, metering record, receipt ID, principal
   and action/assessment hash linkage. It still verifies a signed
   *metering assertion*, not actual execution or delivery.
5. MCP `verify_decision`: reports signature status, pinned principal
   match, current/future/expired status, and `usable`. Malformed inputs
   always return structured `usable=false` and
   `execution_authorized=false`, rather than uncaught tool exceptions.
6. Authenticated `POST /v1/verify`: `valid` and `usable` both mean
   current and bound to this configured server tenant and principal;
   separate `signature_valid` reports only signed-schema integrity.
   A signed expired or foreign-principal record may report
   `signature_valid=true`, but it cannot report `valid=true`.

## Explicit exclusions

- No delegation, principal-rotation or tenant-level credential issuance.
  `.ai4` identity/ownership cannot grant authority.
- No production key rotation/revocation, trusted external time source,
  or clock-skew allowance. An honest server ahead by seconds may cause a
  conservative false rejection. Do not weaken the window ad hoc.
- A normal `evaluate` response has a meter receipt ID but DOES NOT prove
  the receipt; only the explicit independently verified meter path does.
- No real compute buying, quote binding, budget payment, wallet custody,
  remote HTTP listening, executable ALLOW, tool execution or token economy.

## Validation and required release gates

Run default CI on Python 3.11 and 3.12 with all ordinary regression tests.
Adversarial tests cover signed expired and future assessments, foreign
principal/tenant, malformed timestamp types including unsigned forged
requests, direct verifier, MCP non-error responses and HTTP non-500 handling,
strict five-minute TTL, exact boundary semantics, wrong identity config,
and two-signer Proof evidence.

The six real private-package integration tests in PR #7 are still
**intentionally skipped in ordinary CI**. A successful GitHub Actions run
does not satisfy the opt-in real Constrain + real Proof gate. Run the
pinned private runbook separately and record the six results (zero skips)
before considering a merge.

Review open issues (not silently fixed):
- No authenticated delegation or multiple identity principals.
- Static signing keys and lack of issuer revocation.
- No independently attested time/clock-skew policy.
- Ordinary response's meter ID is only a pointer, not verification.
- No externally trusted provider quote/usage reconciliation or budget
  execution authority.

Owner approval and independent security review are required before any
merge, release or deployment.
