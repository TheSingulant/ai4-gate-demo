# AI4 two-signer authority + usage proof (offline verification)

**Status:** Draft, not deployed. Non-executing evidence only.

The original Authority API returns (1) an Ed25519 signed non-executable
assessment and (2) an ID for a separate Singulant Proof signed metering event.
The assessment's signature **does not cover the meter receipt ID**, and
the meter receipt is separately signed. Therefore the two must be explicitly
verified and linked before calling usage independently verifiable.

`gate_verify.authority_meter.verify_metered_assessment` independently
checks the following, with no imports from the Proof library and no network:

- Signed `ai4.authority.assessment.v0.5` (v0.2, v0.3 and v0.4 records still verify) (an AI⁴ Signed Record v1), verified against a previously
  pinned **authority signer**.
- Proof M1 receipt fields and canonical digests, plus Ed25519 signature of
  its stamped record against a separately pinned **meter signer**.
- The entire signed assessment's SHA-256 matches the signed meter record's
  `details.assessment_sha256`.
- Signed meter event ID exactly matches the hash of assessment tenant,
  principal, and request ID.
- Signed meter action digest, decision and tenant match the assessment.
- Signed amount is exactly **zero** USD cents, and subject is
  `authority.check.pilot`.
- Receipt ID recomputes exactly and equals the **separately trusted expected
  receipt ID** supplied by the caller.
- Assessment `execution_authorized` is always `false`.

The verifier deliberately supports the *restricted schema produced by this
Authority pilot*, with ASCII object keys and no floating point data. It is
not a general replacement for the Singulant Proof independent verifier.

## Tests

```sh
pytest -q tests/test_authority_meter.py
```

The deterministic test fixtures are independently signed using fresh
Ed25519 test keys. They are **NOT** real-engine or real-meter integration
evidence. The suite tests tampering of both keys, every signed linkage field,
receipt ID, amount, signer identity and forbidden authority fields.

The opt-in test `tests/test_authority_real_integration.py` now also reads the
**real** `singulant_proof.metering.ledger.Ledger` record after submitting
an actual Constrain-backed assessment, and validates the cross-signature
binding using the independent verifier:

```sh
sh scripts/check-authority-private.sh /trusted/ai4-constrain /trusted/singulant-proof
```

That last test requires both SHA-pinned private checkouts in a trusted isolated
workspace. Default GitHub CI **cannot** access them and skips it. No successful
real dependency integration execution is claimed until the opt-in run passes.

## Trust and threat model

A correctly signed receipt establishes record integrity and signer identity.
It does not establish that the described service was delivered, that the
assessment's semantic reasoning was correct, that any agent was authorized to
act, or that a protected action occurred. Neither signature makes
`ALLOW` executable. Time is still based on service/local clocks; no trusted
timestamp or expiration-based execution grant exists.

The pilot now exposes a **separate authenticated, read-only, single-tenant**
`GET /v1/decisions/{request_id}/metering` route which reads signed receipt
bytes from the underlying real Proof ledger, scoped to the matching completed
assessment. The response is not a trust anchor. The Python SDK's
`get_verified_meter_evidence(request_id=..., trusted_meter_signer_hex=...)`
first independently verifies the assessment against its pinned authority key,
retrieves the receipt, then verifies the signed Proof record with a
**separately supplied meter key** and exact assessment binding.

This is locally hosted only. The existing MCP tools still display the
meter receipt **ID**, not an independently verified meter receipt; the user
must call the Python API SDK verification method for now. Do not represent
an MCP meter receipt ID as independently authenticated usage proof.

No additional payment, telemetry publication, token mechanics, private
credential storage, remote endpoint or action execution is included.
