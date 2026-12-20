# Name control v0.1: record on the name (design, not built)

Status: design, revision 4 (revision 3 re-reviewed at 9f8ded6: ACCEPT WITH
CHANGES, R-1 to R-6 applied here). Replaces the signed-statement method as the
first method (that design is kept in
`name-control-signed-statement-deferred.md`). No code. Nothing here
authorizes a record write on any chain, a custody change, a transfer or
publication. Setting a record on a real name is the holder's own act and
needs the owner's explicit approval each time.

## As built (differences from the text below)

The reviewer confirmed revision 4 at 22d4405. The build follows it with
these differences, each for a stated reason. `docs/authority-name-control.md`
describes what was built.

1. **`control` is its own field of the record body, beside `identity`,**
   not a field inside it. Existing checks compare the whole `identity`
   object with an expected claim; a nested field would have broken every
   such check the moment control was added. Control is `null` or an object,
   always present in v0.5, and non-null only beside an `ai4-name` identity.
2. **Three operator commands** instead of flags on `identity-set`:
   `control-statement` (writes the statement text, changes nothing),
   `control-set` and `control-clear`. `control-set` takes `--record-sha256`
   (the operator's reading) and `--referee-key` (from `/v1/keys`), because
   the tool has no access to the signing key.
3. **`record_read_by: "operator"`** is signed into `control`, so a record
   itself says who read the on-chain value.
4. **Manifests are ASCII and at most 4,096 bytes** in v0.1, so the exact
   bytes can be kept in the key file and re-checked at each start. The key
   file becomes version 3 only when a control is present.
5. **The record's `control` has no `not_before`.** The verifier takes the
   window from the statement.
6. **Examples use fictional names.** No live name, no record write, no
   Unstoppable or email work is part of this build.

## Why the method changed

1. A name held in custody cannot sign text, but its holder may still be able
   to set records on it. Unconfirmed for `.ai4` names in Unstoppable custody:
   see "Open facts".
2. A record is revocable by the holder (delete it) and follows the name on
   transfer. A signed statement is neither.
3. The mechanism already exists. AI4 Proof Record Specification v0.1
   (ai4-resolver, `docs/AI4_RECORD_SPEC_V0_1.md`) binds a name to a manifest
   through two UNS records, `ai4.proof` and `ai4.proof.sha256`, and
   ai4-resolver reports `verified` only when the manifest bytes match the
   record, the subject and issuer equal the name, and the manifest's
   `issuer.owner` equals the UNS owner. Control uses the same manifest
   schema and the same checks under its own record keys (next section).
4. No new cryptography. The secp256k1 and Keccak code is not needed.
5. It is the pattern ENS adopted for agents (ENSIP-25: the name owner sets a
   text record). We do not claim compatibility with ENSIP-25.

## Record keys: control has its own pair (R-1)

`ai4.proof` on a name is already spoken for. An existing production proof
package fixes it to a capability manifest (sha256
`0d8e6572588523f262ed45598e72835f791922d9d18df0705702185a616c6fae`, artifact
`application/json`). That package is frozen and this design does not touch
it. Control therefore uses a separate pair:

```
ai4.control         = <absolute https URI of the control manifest>
ai4.control.sha256  = <64 lowercase hex>
```

Same `ai4.proof-manifest.v1` schema, same verification rules, with the
record key pair as a parameter. A name can then carry a general proof and a
control at once.

Consequences:

- ai4-resolver must learn to read one more key pair before it can report on
  control. That is a small separate change that needs the owner's approval
  and is **not part of this build**. Revision 3's "no change to
  ai4-resolver" claim is withdrawn for live use.
- In this build the record key pair is a parameter everywhere (operator
  tool, statement of what was checked, verifier output). Tests run on
  fixtures.
- `identity.evidence_sha256` keeps its v0.4 meaning (the `ai4.proof`
  manifest). Control does not reuse it.

## What is missing today

A v0.4 record says "this name has a verified manifest with this digest". It
does not say the manifest is about *this referee and this agent key*. Any
operator can cite a real name's real manifest. The work is to make the
manifest's artifact a control statement and to check it.

## The chain of evidence

```
UNS records on the name      ai4.control, ai4.control.sha256  (holder sets; public)
        |  sha256 of bytes
manifest (ai4.proof-manifest.v1)   artifact.uri, artifact.sha256
        |  sha256 of bytes
control statement (plain text)     names referee key and agent key
        |  equal fields
assessment record v0.5             identity.control
```

No link is a signature by the holder. The holder's act is the on-chain
record write, which only the name's owner (or its custodian acting for the
holder) can make.

The reader's comparison must be made on the exact name in the Polygon UNS
registry `0xa9a6A3626993D487d2Dbda3173cf58cA1a9D9e9f`, not a mirror and not a
similar-looking name (R-4). Look-alike names are a known open gap.

## The control statement

The artifact the manifest points to. Plain ASCII text, exactly these ten
lines joined by single LF bytes, no trailing newline. Grammar and refusal
rules are those reviewed for revision 2 (strict per-field patterns, nothing
normalized, exact line count and order). Lines 1, 2 and 10 are exact byte
constants. Line 4 must equal `chain: eip155:137` exactly, so a statement
cannot point a reader at another chain or naming system. The name is
lowercase letters, digits and hyphens ending in `.ai4`, the existing rule,
with no internationalized forms (R-3).

```
AI4 name control statement v1
system: AI4 Authority (non-executing referee)
name: example-agent.ai4
chain: eip155:137
referee_key: <64 lowercase hex>
agent: <agent label>
agent_key_id: <64 lowercase hex>
not_before: 2026-11-16T00:00:00Z
expires_at: 2027-02-14T00:00:00Z
The agent key above may carry this name in records signed by the referee key above. This grants no other permission and moves no funds.
```

- `agent_key_id` = `SHA-256("ai4-agent-key-id-v1" + LF + key_sha256)`, as in
  revision 2. The stored key hash is never published.
- `referee_key` must be unique to one deployment.
- Window: `not_before < expires_at <= not_before + 400 days`; tool default
  90 days. Expiry is a second limit beside revocation by deleting the record.
- No nonce and no warning line: nothing is signed in a wallet.
- No tenant line, for the reasons given in revision 2.
- A name carries one `ai4.control` record, so one manifest, so one
  statement: **one bound agent key per name in v0.1.** Several keys later
  would be one statement listing several key ids, not several records.
- Rotation cost (R-5): rotating the agent's key changes `agent_key_id`, so
  it needs a new statement, a new manifest and a new on-chain write. For a
  custodied name each rotation goes back through the custodian. Plan
  rotations so ordinary key hygiene does not silently end a control.

The manifest must have `artifact.media_type` `text/plain` and
`artifact.sha256` equal to the statement's SHA-256.

## Where it is checked

1. **Operator tool**: `authority_keys identity-set --control-manifest M
   --control-statement S --control-record-sha256 H`. Local files and one
   value; no network. `H` is the value of the name's `ai4.control.sha256`
   record as the operator read it. Until ai4-resolver reports on control,
   the tool cannot take this from a profile, and it says in its output that
   `H` is the operator's own reading. Requires: SHA-256 of `M` equals `H`;
   `M` parses as
   `ai4.proof-manifest.v1` with subject and issuer equal to the name;
   `M.artifact.sha256` equals SHA-256 of `S`; `S` parses; its name,
   `referee_key`, `agent` and `agent_key_id` match this deployment and one
   key of that agent; the window contains now. This is a guard against
   mistakes, not proof: nothing here reads a chain.
2. **Referee at startup**: re-checks stored statements against its own key
   and agents. Malformed or mismatched stops the start. Outside the window:
   warn, and issue that identity without control.
3. **Record v0.5**: `identity` gains optional `control`, present only for
   records issued under the bound key inside the window:
   `{"scheme": "uns-control-record", "record": "ai4.control",
   "manifest_sha256": "<64 hex>", "statement_sha256": "<64 hex>",
   "agent_key_id": "<64 hex>", "expires_at": "<RFC 3339>"}`. Because control
   has its own record, `manifest_sha256` is a different manifest from
   `evidence_sha256` and is the only place it appears, so there is nothing
   to disagree (Q4). v0.2 to v0.4 stay valid and unchanged.
4. **Independent verifier** (`gate_verify`): given a record, the manifest
   bytes and the statement bytes, checks both digests, the manifest schema
   and names, the statement grammar, and that name, referee key, agent,
   `agent_key_id` and issue time match. On every run it prints: "this shows
   the manifest and statement match the record. Confirm yourself that the
   name's ai4.control.sha256 record equals manifest_sha256 now, on the exact
   name in the Polygon UNS registry." This line is mandatory.
5. **The reader**: reads the name's records (Unstoppable, a Polygon
   explorer, or ai4-resolver once it reads this pair) and compares
   `ai4.control.sha256` with `manifest_sha256`.
   Outside AI4's code on purpose.

## What a valid control does not mean

- Not that the record is still on the name. The holder may have deleted or
  replaced it; a transfer hands the records to the new owner. Only the
  reader's current lookup settles it. This is the revocation path.
- Not that the record's time is true. The referee sets it and could
  backdate. Compare against the name's records now.
- Not that this record was produced under the bound key (R-2).
  `agent_key_id`, `expires_at` and the issue time are the referee's own
  assertions, and the key hash behind `agent_key_id` is never published, so
  a reader cannot check which agent key produced a record. An operator who
  controls the referee can attach control to a record made under another
  key. This is inherent to a referee-signed record.
- Not that the holder is any particular person or company, that the agent's
  software is what it claims, or that the agent may act, pay or sign.
- A custodian that can write records for a holder can also write them
  without the holder. For a custodied name the evidence is "the custodian's
  wallet set this record", no more.
- ai4-resolver's `verified` comes from one RPC source. Known gap, out of
  scope.

## Costs of this method

- A public on-chain write per binding, visible in the name's history.
- The manifest and statement must be hosted at an https address and stay
  reachable for readers. Both are pinned by hash, so a host cannot alter
  them undetected; availability is the only hosting risk (R-6). Default
  host: `/proof/` on thesingulant.ai, leaving the frozen files untouched.
- The statement publishes the referee's public key and the agent label next
  to the name.

## Open facts: live use waits on one of two gates

Per the reviewer's records. None of this is assumed.

- There is no live reference name. Both gates below are parked: no record
  write path is needed or wanted now.
- A name held in Unstoppable custody is owned on Polygon UNS by a custody
  wallet, not a wallet the holder signs with.
- **Gate A, holder writes the record.** Needs the name in a wallet the
  holder controls. Blocked while the name is in custody. Opening it is a
  custody change and happens only on the owner's explicit order.
- **Gate B, custody kept.** Unstoppable writes the record for the holder.
  The consumer management screen showed no free-form record keys when
  observed. The one candidate is a records-only update through
  Unstoppable's Partner API; its access path was unclear and three
  questions were escalated to Unstoppable engineering on 2026-09-29. Open,
  no reply on record.
- Who pays for the write, and whether it must come from the owning wallet
  or an approved operator, is unconfirmed in both cases.
- Whether the Unstoppable Lite Wallet can sign text matters only for the
  deferred method. Unconfirmed.

Building and testing need none of these: tests use fixture manifests and
statements, as PR #28 did.

## Scope of v0.1

In: the statement format; operator tool; startup check; record v0.5;
verifier; shared vectors; docs; a fixture set; the record key pair as a
parameter. Fixtures only.

Out: the ai4-resolver change to read `ai4.control` (separate, needs owner
approval); signed statements; contract wallets; more than one agent key per name;
`external:` schemes; any chain read by the referee; multi-source owner
lookup; any real record write.

## Review record (revision 3 re-review)

| Item | Disposition |
| --- | --- |
| R-1 | Adopted: `ai4.control` / `ai4.control.sha256`, key pair parameterized, resolver change split out. Owner delegated the choice to the author. |
| R-2, R-3, R-4, R-5, R-6 | Adopted. |
| Open facts | Rewritten as Gate A and Gate B from the reviewer's records. |
| Q1 | Chain complete up to the documented limits. Verifier line mandatory. |
| Q2 | Own key (R-1). |
| Q3 | One key per name in v0.1. |
| Q4 | Moot after R-1: control's manifest differs from `evidence_sha256`, so `manifest_sha256` appears once, in `control`. |
| Operator tool | Changed as a result of R-1: takes the record value as the operator read it, because no resolver profile reports control yet. Reviewer: please confirm. |
