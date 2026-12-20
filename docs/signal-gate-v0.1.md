# Signal gate v0.1

simulated beacon, demonstration only.

A phone app reports a simulated ultrasonic TV beacon. Before anything is
processed, an AI4 gate checks four walls. The third-party handoff is an
in-memory stub. It does not transmit. `execution_authorized` is false on
every decision. This demonstration does not decode audio and does not affect
live beacons.

## The four walls

An agent only acts inside all four.

1. **Authorize.** The gate requires a signed authorization for this purpose
   (for example `ad_matching` or `cross_device_link`), for this app, and for
   this user, unexpired, with a valid signature. The user is matched by a
   salted hash, described below. If anything is missing or wrong, the signal
   is dropped. The gate fails closed.
2. **Scope.** Sharing is a separate permission. Before the stub may note an
   identifier for a third party, the authorization must name that identifier
   type and that recipient. Permission to detect does not note an export.
   A policy deny also blocks the note, even when the authorization names the
   recipient. `needs_approval` is refused on this path: there is no person
   in the loop, so anything other than allow is a refusal.
3. **Gate.** The check runs in the gate process. The app holds an API key
   and can only ask for a decision. The simulated export stub and its
   capability stay in the gate. There is no HTTP route that records a note.
   A caller that reaches the stub without the capability is refused, and
   that refusal is itself a decision report.
4. **Prove.** Every decision is an AI4 Signed Record v1
   (`ai4.signal.decision`). The body names the policy id and policy hash,
   an input digest, `decided_at` (the gate clock, whole seconds),
   `authorization_sha256` (the presented authorization's record id, or
   null), allow or refuse on each wall, `checks_passed` (the walls that
   passed, in the order authorize, scope, gate, prove), the recipient if
   one was named, and whether a simulated note was recorded.
   Reports are hash-chained. When the gate appends one, it checks that
   report against the previous tip. It does not walk the older reports
   again. The gate holds at most 1024 reports. A further decision is
   refused with `CHAIN_FULL` and is not appended. The app receives its own
   decision in the response and has no route that edits, deletes, or
   reorders the stored chain.

`checks_passed` names which walls passed. It does not state that a person,
a company, or a product met a law.

`execution_authorized` is false on every authorization and every decision.
A record that says otherwise is refused by the chain verifier even when the
signature is intact.

## Simulated beacon

The beacon is a JSON object:

- `kind`: `simulated_ultrasonic_tv_beacon` (any other kind is dropped)
- `beacon_id`
- `timestamp` (whole seconds, recorded in the input digest, not used as the
  authorization clock)
- `claimed_purpose`

No samples and no decoder. The flow in this demonstration is: a simulated
TV or ad emits a beacon, the phone app reports it, the gate authorizes and
verifies, and only then may the gate record a simulated note. The note says
`network: false`.

## What is reused

- **Policy.** `gate_demo.policy`, loaded through the existing customer-file
  parser. The file is `examples/tenants/signal-beacon.json`. Its
  `config_sha256` is the policy hash on each decision. The tenant name is
  the policy id.
- **Hashed app keys.** The same SHA-256 key file and constant-time
  comparison as the Authority registry. The service stores the hash, not
  the key. The principal is the app id.
- **HTTP boundary.** `AuthorityHTTPBoundary`, including the 16,384 byte cap
  and the `no-store` header. Responses from that boundary also carry
  `x-ai4-environment: pilot` because this demonstration uses the boundary
  unchanged.
- **Signed records.** Authorizations (`ai4.signal.authorization`) and
  decision reports are AI4 Signed Record v1, produced with `ai4_receipts`.
  There is no second envelope. Shared vectors live in
  `packages/ai4-receipts/vectors/signal-v1.json`. The signer and
  `gate_verify` both run them.

## Salt and the user id

The consent signer and the gate share a salt of at least 16 bytes. This
demonstration uses 32 random bytes created in memory. The salt is not a
field of an authorization, a decision report, or the chain, and the HTTP
API does not return it.

`user_id_hash` is the SHA-256 of these bytes, in order: the ASCII label
`ai4-signal-user-v1`, a newline, the salt, a newline, and the UTF-8 user id.

The app sends the user id on the request so the gate can hash it and
compare it with the authorization. The raw id is not copied into the
report, the chain, the simulated note, or the HTTP response. A value of 64
zero digits means the request had no usable user id. That sentinel is not
a hash of a person.

Test vectors use a published throwaway salt. It protects nothing. A gate
creates its own salt and does not use the vector salt.

If the salt is lost, old authorizations no longer match, and the gate
refuses them. If the salt is written into a log beside the reports, the
hash can be tested against guessed ids. Do not log the salt.

## Who can read the chain

The chain is one sequence. A list of only one app's reports would skip
records, and the previous-record link would no longer point at the
previous item in that list. The offline verifier would then report a
deletion or a broken link. This demonstration therefore does not hand each
app a partial chain.

`GET /v1/signals/reports` and `GET /v1/signals/tip` require an auditor
credential: a hashed key whose principal is named in `auditors` when the
HTTP service is created. An app key can `POST /v1/signals/decide` and
receives that one report in the response. It receives 403 on the chain
routes. Two apps cannot read each other's decisions by listing the chain.

The tip route returns the tip and the count from the gate's counters. It
does not copy the reports.

## Retention

The gate keeps decision reports in process memory only. This demonstration
does not open a database and does not keep reports past the life of the
process. When the process exits, that copy is gone.

`python -m gate_demo.signal_demo --out <directory>` writes a copy of the
reports so a person can run the verifier. That file holds hashes, not raw
user ids, and it does not include the salt. It is not a retention store.
Without the salt, this software cannot match a hash back to a user id.

A deployment that kept reports would have to choose its own bound. This
demonstration does not.

## Verifier

`gate_verify.signal_chain` checks a chain offline. It imports nothing from
`gate_demo` or `ai4_receipts`. It uses this package's signed-record verifier.

It reports:

- `edit`: a report's signature or body digest does not verify, or a link
  was replaced with a value that is not another report in the chain
- `deletion`: a sequence number is missing, or the last report's id is not
  the tip the gate holds
- `reorder`: the same reports are present in a different order
- `malformed`: the envelope verifies but the decision body breaks a rule,
  including `execution_authorized` set to true

Pass the tip the gate holds (`GET /v1/signals/tip` on the gate, not a tip
the app invents). Without that tip, dropping the last report can look like
a shorter intact chain. A missing report in the middle is visible either way.

```bash
python -m gate_verify.signal_chain chain.json --trusted-key <report public hex> --tip <tip>
```

Exit 0 means the chain matches the key and the tip. It does not mean a
beacon was heard or that anything was transmitted.

## Scripted demo

```bash
python -m gate_demo.signal_demo --out demo-output/signal
```

The script shows a detect-only allow (no simulated note), one fully
authorized note, and refusals for a missing authorization, an expired
authorization, the wrong app, the wrong purpose, and a recipient that is
out of scope. It then shows the verifier catching an edit, a deletion, and
a reorder, and a bypass of the stub that records nothing. Keys and the salt
are generated in memory and are not written out. The transcript ends with
`SIGNAL DEMO OK`.

## Limits

An authorization is reusable until it expires. There is no revocation.

One consent service key signs authorizations for every user. Users do not
hold keys. The consent signer and the gate share the salt.

Wall 3 is architectural in this demonstration. The phone app is a client of
the gate process. This is not enforced by a phone operating system. A
program that ignores the gate and contacts a third party on its own is
outside what this process split can stop.

The export path is a simulation stub. It appends a note in memory. It does
not open a connection and does not transmit. `execution_authorized` stays
false. Nothing in this demonstration enables real execution.

simulated beacon, demonstration only. Nothing here claims to stop live
beacons in the wild.

A valid signature means the body is intact and was signed by the pinned
key. It does not mean a person consented on a real device. The consent key
in the demonstration is generated locally.
