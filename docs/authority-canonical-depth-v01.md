# Independent Authority canonical depth hardening v0.1

## Security report context

Grokbot's independent PR #9 validation passed all six real Constrain + Proof
tests on Python 3.11 and 3.12, the original 75-case matrix, PR #8's 93
additional cases, and both prior deep-server-input issues L1/L2. It found
one residual fail-closed availability problem (N1): an attacker-supplied
assessment with a deeply nested action.args array could reach
gate_verify.verify_assessment and trigger an uncaught RecursionError during
independent canonical hashing. This could surface as a raw MCP tool error
or HTTP 500 from authenticated /v1/verify.

## Patch (stacked DRAFT, no merge)

- Reject canonical JSON nesting above 64 container levels by raising the
  existing _Encode(ValueError), in the independent gate_verify.verify
  canonicalizer. Normal canonical output and signatures within this limit
  are unchanged. The cap applies consistently to arrays and objects,
  including receipt verification and metering receipt cross-checks.
- Treat RecursionError as a malformed-input failure at the independent
  assessment and Proof-meter verifier boundaries (defense in depth).
- Verify the metering response's assessment before deep dictionary
  equality in the AuthorityClient. Equality on an untrusted malformed
  nested object could otherwise fail before the verifier rejected it.
- No change to schemas, signing keys, trust anchors, network behavior,
  executable authority, Constrain frozen evaluator or Proof ledger.

## Regression acceptance

Tests on Python 3.11 and 3.12:
- Canonical nested arrays at 64 levels remain supported; 65, 600 and
  2000 levels reject with ValueError, without uncaught RecursionError.
- Nested action.args at 65 and 600 levels fail closed in the independent
  Authority verifier, bound verifier, and two-key Proof verifier.
- Authenticated POST /v1/verify with 600 nested levels returns unusable
  evidence, not HTTP 500, without metering side effects.
- All three SDK paths reject a malformed assessment in a hostile local
  HTTP response as AuthorityClientError, including the metering method's
  response-comparison edge.
- MCP evaluate_action and get_decision return structured unavailable/DENY,
  usable=false, execution_authorized=false, not raw tool errors.
- Existing signed receipts and the broader regression suite remain valid.

The six private-source integration tests are opt-in and skipped by
ordinary CI. They must be independently executed on this exact new SHA
with Constrain 0f07169345e0221dae1d3714efef7527436d3d2a and Proof
bb930a45b42308116915ce5fb4b785e22f2df28c before claiming a full
private-integration PASS for this patch.

## Security boundaries

This is still a non-executing local pilot. No authority to execute tools,
delegate identities, spend compute, use wallets, or purchase tokens.
No PR merges, live deployments or identity/financial integrations.
