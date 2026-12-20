# Name control by signed statement (deferred, not built)

Superseded as the first method by `name-control-v0.1.md` (record on the name).
Kept as a possible second method. Nothing here is scheduled.

Status: design, revision 2, after independent review of 30f6391
(ACCEPT WITH CHANGES, findings N-1 to N-12). No code. Nothing here is
implemented, signed or deployed. Nothing here authorizes a custody change,
a name transfer, a record write on any chain, or publication.

## The gap

Since v0.4 an assessment carries an identity claim such as
`{"scheme": "ai4-name", "id": "example-agent.ai4"}`. The claim is what the
operator typed. Any operator can type any name. A reader of the record
cannot tell whether the holder of the name agreed to it.

## The goal

Let the holder of a `.ai4` name state, in a form anyone can check without
trusting the operator or AI4, that one specific agent key at one specific
referee may carry that name. Then carry a fingerprint of that statement in
records issued under that key.

A record with a control proof then shows: the wallet named in the record
signed a statement naming this referee and this agent key. It does not show
that the agent is safe, honest or authorized to do anything, who is behind
the wallet, or that the wallet owns the name now.

## Facts this rests on

- This design covers `.ai4` names as Unstoppable (UNS) names on Polygon
  (`eip155:137`), registry `0xa9a6A3626993D487d2Dbda3173cf58cA1a9D9e9f`,
  one owner address per name. It covers no other chain.
- ai4-resolver exposes `resolution.owner` (text or null, EIP-55) and
  `resolution.owner_status` (`resolved`, `unavailable`, `unsupported`).
  `resolved` means one RPC lookup found the name. It is one source, not a
  verification. That single-source trust is a known gap outside this design.
- An externally owned account signs text with EIP-191 `personal_sign`.
- The referee never contacts a network. That stays true.
- Agents authenticate with API keys. The key file stores each key's
  SHA-256. An agent (principal) may hold several keys. There are no agent
  public keys.

## A limit on live use today (N-1)

Per the reviewer, a name in Unstoppable custody is held by a custody wallet
(`0xA3Ac252805dbC452c232dFb2b5eEF7F3f274501D`), not a wallet the holder can
sign text with. A name in custody cannot produce a control proof. Live use
for any custodied name waits until that name is held by a wallet its holder
controls. Moving a name is a custody decision for the owner alone and is
not part of this work. Building and testing do not depend on it: tests and
vectors use throwaway keys.

## The statement

Plain text so a wallet shows the holder what they are agreeing to. Exactly
these eleven lines, in this order, joined by single LF bytes, no trailing
newline. The first, second, fourth and eleventh lines are fixed bytes.

```
AI4 name control statement v1
system: AI4 Authority (non-executing referee)
name: example-agent.ai4
chain: eip155:137
referee_key: <64 lowercase hex>
agent: <agent label>
agent_key_id: <64 lowercase hex>
not_before: 2026-11-14T00:00:00Z
expires_at: 2027-02-12T00:00:00Z
nonce: <32 lowercase hex>
Only sign if you set up this agent yourself. This lets the agent key above carry this name in records signed by the referee key above. It grants no other permission and moves no funds.
```

Grammar (N-2). Every variable line is `key`, a colon, exactly one space,
then the value. Any deviation is a refusal. Nothing is trimmed, case-folded
or otherwise normalized.

| Field | Value must fully match |
| --- | --- |
| `name` | `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ai4` (the existing rule) |
| `chain` | the literal `eip155:137` |
| `referee_key` | `[0-9a-f]{64}` |
| `agent` | `[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}` (the key file's principal rule) |
| `agent_key_id` | `[0-9a-f]{64}` |
| `not_before`, `expires_at` | `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z`, a real UTC instant (N-3) |
| `nonce` | `[0-9a-f]{32}` |

The parser splits on LF, requires exactly eleven lines, and matches each
whole line. No value grammar admits LF, CR, colon-space or a space, so a
value cannot introduce a line. The text never begins with a domain followed
by "wants you to sign in", so it is not a Sign-In with Ethereum message
(N-5).

Windows: `not_before < expires_at <= not_before + 400 days`. The tool's
default lifetime is 90 days (N-8).

### What each field is for

- `system` tells the person which kind of system is asking. It is a fixed
  line, not operator text, so an operator cannot put a misleading name
  there. It is a label, not a verified origin.
- `referee_key` pins one deployment. **A referee key must be unique to one
  deployment** (N-7). Two deployments sharing a key and an agent key would
  accept each other's proofs. Rotating the referee key ends every proof made
  for it; holders sign again.
- `agent_key_id` pins one agent key (N-4). It is
  `SHA-256("ai4-agent-key-id-v1" + LF + key_sha256)` in lowercase hex, where
  `key_sha256` is the 64-hex text stored in the key file. The stored hash
  itself is never published. Because the label alone is not binding, an
  operator who reassigns the label, or issues a new key under it, does not
  inherit the proof. Rotating the agent's key ends the proof.
- `agent` is the human-readable label, so the holder can recognize the
  agent. It must equal the principal that owns the key.
- `nonce` makes two statements distinct. It is not replay protection and
  nothing tracks used nonces (N-7).

### Tenant is not in the statement (N-6, differs from the review)

Revision 1 carried the customer name. The reviewer asked for an opaque id
because the proof is public. This revision removes the line instead. A
referee serves one customer and its key is unique to the deployment, so
`referee_key` already pins the customer. A hash of a short customer name
next to a public key could be guessed. Removing it publishes nothing.
Reviewer: please confirm or reject this substitution.

## The control proof file

Strict JSON, exactly these keys:

```
{"version": 1, "scheme": "eip191-uns-owner", "statement": "<the text>", "signature": "0x<130 hex>"}
```

It carries no address. The signer is always recomputed from the statement
and signature (N-11). A file with any other key is refused.

## Where it is checked

1. **Operator tool** (`authority_keys identity-set --control-proof FILE
   --profile PROFILE`). For an `ai4-name` claim with a control proof the
   profile is required (N-12). The tool parses the statement, recovers the
   signer, and requires: name equals the claim's name; `referee_key` equals
   this deployment's; `agent` and `agent_key_id` match one key of that
   agent; the window contains now; the profile is for this name, has
   `owner_status` `resolved`, and its owner is not null, not the zero
   address, and equals the recovered signer (compared as 20 bytes). The
   profile is an unsigned file the operator supplies. This check stops
   mistakes and records that one comparison was made. It is not proof of
   ownership, and the tool says so.
2. **Referee at startup** (Q3). A proof that is malformed, has a bad
   signature, or does not match this referee key, agent or key stops the
   start. A proof that is only outside its window does not stop the start:
   the referee logs a warning and issues that agent's identity without
   control evidence, the same as when a proof expires while running.
3. **Record.** New assessment format v0.5. `identity` gains an optional
   `control` object, present only on records issued under the bound key
   while the window contains the issue time:
   `{"scheme": "eip191-uns-owner", "signer": "<EIP-55 address>",
   "agent_key_id": "<64 hex>", "proof_sha256": "<64 hex>",
   "expires_at": "<RFC 3339>"}`. `signer` means the address that signed the
   statement, nothing more (N-10). v0.2 to v0.4 stay valid and unchanged.
4. **Independent verifier** (`gate_verify`). Given a record and the proof
   file: the file's SHA-256 equals `proof_sha256`; the statement parses; the
   recovered signer equals `control.signer`; name, referee key, agent and
   `agent_key_id` equal the record's; the record's issue time is inside the
   window. On every run it prints: "signer address only; compare with the
   name's current owner yourself."
5. **The reader.** Looks up the name's owner themselves (a Polygon explorer,
   Unstoppable, or ai4-resolver) and compares it with the signer. This is
   deliberately outside AI4's code.

`proof_uri` (Q2, differs from the review): not in v0.1. A URL chosen by the
operator inside a signed record is a link the reader may follow on our
word. The reader receives the proof file from whoever gave them the record.
Listed for v0.2 with a strict https-only grammar. Reviewer: please confirm
or reject.

## What a valid control proof does not mean

- Not that the wallet owns the name now. Names transfer. An old owner's
  proof still verifies. Only the reader's own comparison settles it.
- Not that the record's time is true (N-9). The referee sets the issue
  time. An operator holding the referee key can backdate a record into an
  expired window. Window checks trust the referee's clock. Compare with the
  owner now, or at a block whose time you know independently.
- Not that the agent's software is what it claims. The proof binds a name
  to a key, not to code.
- Not the identity of a person or company.
- Not permission to act, pay or sign. No transaction, approval or gas.
- The holder cannot withdraw a proof before it expires; only the operator
  can remove it (N-8). Hence the 90-day default.

## Cryptography (Q4)

Verification only, pure Python, inside `gate_verify`, no new runtime
dependency. Rules:

- Keccak-256 with padding byte `0x01`. A test shows it differs from
  SHA3-256 (`0x06`) on the same input.
- EIP-191: `"\x19Ethereum Signed Message:\n"` + the decimal byte length of
  the UTF-8 statement + the statement.
- Signature is exactly 65 bytes `r || s || v`. `v` of 27 or 28 is accepted;
  0 or 1 is mapped to 27 or 28. 64-byte compact signatures are refused.
- `r` and `s` must be in `[1, n-1]`. `s > n/2` is refused.
- A recovered point at infinity is refused.
- Addresses are compared as bytes and rendered EIP-55.
- CI cross-checks against `eth-keys` (dev extra only) and published
  Keccak-256 and EIP-191 vectors, including negative vectors. As with the
  RFC 8785 cross-check, a missing library is a skip locally and a failure
  when the cross-check is required.

The issuer side never holds a secp256k1 private key.

## Scope of v0.1

In: `ai4-name` claims on Polygon UNS; one proof per agent key; operator
tool; startup check; record v0.5; independent verifier; shared vectors;
docs.

Out, named for later: holder-side revocation (v0.2, for example a
revocation list signed by the same wallet; any on-chain record write needs
separate owner approval); `proof_uri`; contract wallets (EIP-1271);
ERC-8004 agent wallets as signer; `external:` schemes; any chain read by
the referee; multi-source owner lookup in ai4-resolver.

## Decisions for the owner

1. **Signer.** The wallet that owns the name on Polygon. Accepting this
   means accepting that live use waits, for any name in custody, until the
   holder controls the owning wallet. That is a separate custody decision
   and is not requested here.
2. **Cryptography.** Own verification-only code with library cross-checks.
3. **Scope.** v0.1 as listed.

## Review record

| Finding | Disposition |
| --- | --- |
| F-1, F-2, F-3 | Adopted in "Facts". This design makes no statement about other chains. |
| N-1 | Adopted: "A limit on live use today" and decision 1. |
| N-2, N-3 | Adopted: grammar table, RFC 3339. |
| N-4 | Adopted with a change: agents have API keys, not public keys, so the binding is a derived `agent_key_id`, not the stored hash. |
| N-5 | Adopted: fixed `system` line, warning line, not SIWE-shaped. The line is fixed text, not an operator URL. |
| N-6 | Changed: tenant removed instead of hashed. Needs reviewer confirmation. |
| N-7, N-8, N-9, N-10, N-11, N-12 | Adopted. `signer` kept as the field name with the fixed verifier note. |
| Q2 | `signer` and `proof_sha256` kept. `proof_uri` deferred. Needs reviewer confirmation. |
| Q3, Q4 | Adopted. |
