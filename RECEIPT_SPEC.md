# Receipt format: `gate-receipt/1`

Every decision the gate makes about a tool call (allowed, or refused) produces one receipt: a JSON object signed with Ed25519. Anyone holding the signer's public key can check it offline with `verify.py`. A receipt proves who signed what decision about which exact action and when. It does **not** prove that the tool ran, that it succeeded, or who the approver really was.

## Canonical encoding

Hashes and signatures are computed over canonical JSON bytes:
- UTF-8, no insignificant whitespace, object keys sorted, keys ASCII only;
- integers only, within -(2^53 - 1) to 2^53 - 1; floats are rejected, never rounded;
- strings escaped as RFC 8785 requires (`\" \\ \b \f \n \r \t`, other control characters as `\u00xx`, everything else literal).

For this value space the output is identical to RFC 8785 (JSON Canonicalization Scheme). The gate (`src/gate_demo/canonical.py`) and the verifier (`src/gate_verify/verify.py`) implement the encoding separately, and a test checks that they agree.

## Action

The exact thing a person approves:

```json
{"tool": "git_push", "args": {"remote": "origin", "branch": "main", "commit": "<40-hex sha>"}, "target": "origin/main"}
```

- `args` holds every argument; all values are strings.
- `target` is computed by the gate from `args` (path, `remote/branch`, or recipient).
- `action_hash` = lowercase hex SHA-256 of the action's canonical bytes.
- Changing any byte of the tool, any argument or the target changes the hash.

## Receipt fields

| Field | Type | Meaning |
|---|---|---|
| `receipt_version` | string | `gate-receipt/1` |
| `receipt_id` | string | 32 hex characters, random |
| `authorizer` | string | `reference` or `ai4` |
| `decision` | string | `allowed` or `refused` |
| `reason` | string | reason code (below) |
| `detail` | string | human-readable explanation |
| `proposal_id` | string or null | the proposal the decision is about |
| `action` | object | the action that was proposed or attempted |
| `action_hash` | string | SHA-256 of `action` (recomputed by the verifier) |
| `approved_action_hash` | string or null | hash of the proposed action; differs from `action_hash` on `ACTION_MISMATCH` |
| `approval` | object or null | the approval involved (below) |
| `issued_at` | string | RFC 3339 UTC, whole seconds, `Z` |
| `nonce` | string | 32 hex characters, random |
| `signer_key_id` | string | SHA-256 (hex) of the signer's raw 32-byte Ed25519 public key |
| `signature` | string | base64 Ed25519 signature over the canonical bytes of the receipt **without** `signature` |

No other fields are allowed.

### Approval object

An approver signs the canonical bytes of:

```json
{"approval_version": "gate-approval/1", "approval_id": "...", "proposal_id": "...",
 "action_hash": "...", "approver_key_id": "...", "expires_at": "2026-10-20T17:00:00Z"}
```

The receipt carries `approval_id`, `proposal_id`, `action_hash`, `approver_key_id`, `expires_at` and `signature` (base64). An approval binds one proposal, one exact action hash and one expiry.

## Fallback labelling

`authorizer` names the backend that decided. When the hosted `ai4` service is unavailable and the operator has opted in with `AI4_FALLBACK=reference`, receipts are issued by the reference authorizer with `"authorizer": "reference"` and a `detail` that begins with `FALLBACK: ai4 unavailable, decided by the open reference authorizer.` Both fields are covered by the signature, so a verifier can see that a decision was a fallback and the label cannot be removed without invalidating the receipt. Without the opt-in the gate fails closed and no receipt is issued for calls the backend could not decide.

## Reason codes

| Code | Decision | When |
|---|---|---|
| `POLICY_ALLOW` | allowed | policy allows the action without a person |
| `APPROVED` | allowed | a valid, unexpired approval for this exact action, used for the first time |
| `POLICY_DENY` | refused | policy denies the action (issued at propose and at execute) |
| `NOT_APPROVED` | refused | the action needs an approval and has none |
| `ACTION_MISMATCH` | refused | the action executed differs from the action proposed or approved |
| `APPROVAL_SIGNATURE_INVALID` | refused | the stored approval signature does not verify |
| `APPROVAL_EXPIRED` | refused | the approval's `expires_at` has passed |
| `PROPOSAL_EXPIRED` | refused | an auto-allowed proposal was not used in time (600 s) |
| `ALREADY_CONSUMED` | refused | the proposal was already used once (replay) |
| `UNKNOWN_PROPOSAL` | refused | no such proposal |

Each proposal can be executed successfully at most once. A refused attempt does not use it up.

## Verifier checks (`verify.py receipt.json --trusted-key HEX [--approver-key HEX]`)

1. **Shape:** exactly the fields above, with the right types and version.
2. **Signer:** `signer_key_id` equals SHA-256 of the trusted key, and `signature` verifies over the canonical receipt without `signature`.
3. **Action hash:** `action_hash` equals SHA-256 of the canonical `action`.
4. **Allowed receipts:** `approved_action_hash == action_hash`, and an `APPROVED` receipt carries an approval for the same action and proposal.
5. **Approver:** with `--approver-key`, the approval signature verifies under that key.

Exit status: 0 valid, 1 invalid, 2 input error.

## Limits

- No trusted timestamping: `issued_at` and `expires_at` come from the authorizer's clock.
- Key distribution is out of band: the gate publishes its keys at `GET /keys`, and you must decide to trust them.
- The reference authorizer holds the demo approver key itself. In a real deployment the approver signs on their own device.
