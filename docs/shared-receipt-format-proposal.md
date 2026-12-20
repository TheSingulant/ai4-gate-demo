# Proposal: one signed-record format for AI⁴

Status: **direction approved by the owner on 2026-11-10. Step 1 (the package)
is merged. Step 2 (Authority assessments issued as signed records) is built on
branch `consolidate/authority-v1-records` and awaits review.**
Author: Claude, 2026-11-10, at the owner's direction. Branch
`consolidate/receipt-format`, this file only.

## Why

AI⁴ signs records in six places. Each was built separately, so a record from
one component cannot be checked by another component's verifier. That is the
main thing standing between "five prototypes" and "one product".

## What exists today

Read from the code on 2026-11-10.

| Component | Bytes that get signed | Where the signature sits | Signature text | Signer named by |
| --- | --- | --- | --- | --- |
| Gate receipts, Authority assessments (`gate_demo/canonical.py`, `receipts.py`, `authority_pilot.py`) | Sorted compact JSON on a restricted subset: ASCII keys, safe integers, no floats | Inside the record, as `signature`, computed over the record without it | Base64, padded | `signer_key_id`: SHA-256 hex of the raw public key |
| Proof metering M1 (`metering/canonical.py`, `receipt.py`) | RFC 8785 via the pinned `rfc8785` library | Separate envelope: `record`, `signature_b64`, `signer_fingerprint`, digests, `receipt_id` | Base64, strict padded | SHA-256 hex of the raw public key |
| Constrain compute quotes (`constrain/compute_quote.py`) | Canonical JSON | Fields `signature_b64`, `signer_key_id` | Base64 | SHA-256 hex of the raw public key |
| Constrain identity (`identity/canonical.py`, `attestation.py`) | RFC 8785 via `rfc8785` | Field `signature` | Hex | The raw public key itself, hex |
| Pay Gate (`ai4_pay_gate/receipts.py`) | Sorted compact JSON, no floats, no integer bound | Envelope `{body, sig}`, hash-chained | Base64url, unpadded | `ed25519:` plus the first 16 hex of SHA-256 |
| Legal (`common.py`, `authority.py`) | Sorted compact JSON with non-ASCII escaped | Envelope `{payload, signature, public_key}` | Hex | The raw public key, hex |

### What already agrees

- Every component uses Ed25519.
- Four of six name a signer the same way: SHA-256 of the raw 32-byte key.
- On the Gate's restricted subset, the Gate's bytes and RFC 8785 bytes are
  identical, so Gate, Authority, Proof and Constrain already agree on bytes
  for any record that stays inside that subset.

### What does not

1. **Three signature encodings**: Base64, Base64url and hex.
2. **Three envelope shapes**: signature inside the record, beside it, or in a
   wrapper with the key.
3. **Three ways to name a signer**: full digest, truncated digest, raw key.
4. **Legal's bytes diverge** from the rest for any text with a non-ASCII
   character, because it escapes them.
5. **No domain separation.** Nothing in the signed bytes says "this is a Gate
   receipt" as opposed to "this is a usage record". Today the records differ
   enough in shape that confusion is unlikely, but nothing prevents it by
   construction.
6. **Different names for the version and type fields.**

## Proposed format: AI⁴ Signed Record v1

```json
{
  "ai4_record": "1",
  "type": "ai4.authority.assessment",
  "body": { "...": "type-specific fields" },
  "body_sha256": "<64 lowercase hex>",
  "signer_key_id": "<64 lowercase hex: SHA-256 of the raw Ed25519 public key>",
  "signature_b64": "<strict padded Base64 of the 64-byte signature>"
}
```

Rules:

1. **Signature beside the body, not inside it.** A verifier never has to
   remove a field before checking. This is the shape Proof M1 already uses.
2. **Signed bytes** are the UTF-8 of
   `AI4-SIGNED-RECORD-v1` + newline + `type` + newline + canonical bytes of
   `body`. The first two lines are the domain separation: a signature made
   for one record type cannot be presented as another.
3. **Canonical bytes** follow RFC 8785 on the Gate's restricted profile:
   ASCII object keys, integers within plus or minus 2^53 minus 1, no floats,
   valid Unicode strings. Inside this profile the `rfc8785` library and plain
   sorted compact JSON give the same bytes, so either can implement it.
4. **Signer** is named by the full SHA-256 of the raw public key. No
   truncation.
5. **Time** is RFC 3339 UTC to the second, ending in `Z`. **Money** is a
   decimal string of integer minor units, as M1 already requires.
6. **Verification takes a pinned key.** A record never carries the key it
   should be trusted under. The verifier checks: envelope fields exact,
   `body_sha256` recomputed, `signer_key_id` matches the pinned key,
   signature valid over the signed bytes, then the type's own rules.
7. **Record types** are registered names: `ai4.gate.receipt`,
   `ai4.authority.assessment`, `ai4.meter.usage`, and so on. A type defines
   its body fields and any chaining. Chaining stays a per-type matter.

Shipped as one small package with a `sign` and a `verify` function and a set
of JSON test vectors, so a second implementation (for example a JavaScript
verifier for the website) can be checked against the same vectors.

## Migration: nothing breaks, nothing is rewritten at once

| Step | Change | Risk |
| --- | --- | --- |
| 1 | Build the package and vectors. No component touched | None |
| 2 | Authority assessments emit v1. They are not deployed anywhere yet, so this is the cheapest moment | Low |
| 3 | The shared verifier gains read-only adapters for today's Gate receipt and Proof M1 receipt, so one tool checks old and new | Low |
| 4 | Gate receipts move to v1 at the next receipt version bump | Medium; needs its own review |
| 5 | Proof M1 stays exactly as accepted. New Proof record types use v1 | None to M1 |
| 6 | Pay Gate and Legal are parked and are not migrated | None |

## Decisions for the owner

1. **Direction.** Approve the envelope above: signature beside the body,
   domain separation by type, full-digest signer id.
2. **Where the package lives.** Options: a new small private repository
   (`ai4-receipts`), inside `ai4-constrain`, or inside this repository. A new
   repository keeps the dependency clean: Gate, Proof and Constrain can all
   depend on it without depending on each other. It is one more repository at
   a time of consolidation, but it replaces five private copies.
3. **Scope.** Confirm that Proof M1, Pay Gate and Legal are left untouched,
   with adapters only.

## What this does not do

It does not add trusted timestamps, key rotation or managed key storage.
Those remain open and matter before any paid or externally relied-on
receipts. It also does not cover wallet or on-chain signatures in the
proof-binding spec, which are a different kind of signature.

## Step 2 as built: Authority assessments

- The Authority API now issues each assessment as a Signed Record v1 of type
  `ai4.authority.assessment`. The body schema is
  `ai4.authority.assessment.v0.2`: the v0.1 fields without `signer_key_id`
  and `signature`, which moved to the envelope.
- **The verifier stays independent.** `gate_verify` does not import
  `ai4_receipts`. It has its own implementation in
  `gate_verify/signed_record.py`, built on its own canonical encoder, and it
  must pass the published vectors (`tests/test_signed_record_vectors.py`).
  Signer and verifier therefore agree through the vectors, not through
  shared code, which keeps the two-implementation check the pilot relied on.
- The meter binding is unchanged in meaning: `assessment_sha256` is the hash
  of the whole signed record, so the usage receipt binds the signature too.
- v0.1 assessments are no longer accepted. The pilot has never been deployed,
  so there are none in the field. A local pilot database from before this
  change holds v0.1 rows and should be discarded.
- `ai4_receipts` is installed together with the Gate package while it lives
  in this repository (`pyproject.toml`, package discovery).
