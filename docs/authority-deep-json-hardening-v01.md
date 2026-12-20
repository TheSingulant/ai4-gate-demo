# AI4 Authority deep JSON hardening v0.1

## Scope

A narrow follow-on to independently validated consolidated PR #8:
- Grokbot report L1: deeply nested authenticated server JSON can trigger
  Python 3.11 RecursionError in the SDK response decoder, exposed through MCP
  as a raw tool error rather than structured fail-closed output.
- Grokbot report L2: malformed, authenticated /v1/evaluate arguments can cause
  FastAPI's default RequestValidationError serialization to recurse and yield
  HTTP 500 on Python 3.12.

Both findings predate PR #8. They do not provide execution authority, but
they degrade error handling and availability.

## Corrections

1. Catch RecursionError alongside HTTP and JSON decoding failures in
   AuthorityClient.evaluate, AuthorityClient.get_decision, and
   AuthorityClient.get_verified_meter_evidence. Each becomes the existing
   AuthorityClientError, which the existing MCP facade turns into structured
   unavailable/DENY evidence with execution_authorized=false.
2. Replace the default RequestValidationError handler for the local pilot
   Authority API with a fixed HTTP 422 payload. Do not serialize/reflect
   malicious user input or a recursively nested validation error. Returned
   JSON includes usable=false and execution_authorized=false.

Tests use directly constructed wire-format nested JSON at 5,000 levels for
the SDK/MCP and 50-1,500 levels for the HTTP server, verify that invalid
requests did not persist assessment rows or meter entries, and assert valid
requests still succeed afterward. Local synthetic test signatures/evaluator
are explicitly not the six real Constrain+Proof tests.

## What is unchanged

- Frozen Constrain, Proof ledger and both signer verification contracts.
- Tenant/principal/expiry checks, five-minute assessment lifetime, zero skew
  and explicit separate two-key verified-meter path.
- Tool execution, payments, wallets, provider APIs, token economics and
  deployment remain completely disabled. ALLOW is not executable.
- No new privileged API, no vendor dependency and no key material.

## Validation

Default Gate CI (Python 3.11 and 3.12): run the full test suite with existing
six opt-in private-package tests explicitly skipped, and the scripted demo.
The same source pins as PR #8 remain required before any claim of six
cross-repository tests passing on this **new** branch.

**Release gate:** independently rerun the L1/L2 deep JSON probes on both
interpreters using this exact head, repeat six pinned real package tests on
the new head, and review any changes. Do not merge or deploy on a green
default CI alone. The previously verified PR #8 is kept untouched.
