# Authority API: name control

Status: built and tested on fixtures only. There is no live name. Nothing in
this change reads a chain, writes a record, moves a name or contacts
Unstoppable. Design and review history: `docs/design/name-control-v0.1.md`.

## What this adds

An identity claim (`docs/authority-agent-identity.md`) is what the operator
typed. Any operator can type any name. *Name control* is optional evidence,
carried beside the claim, that the holder of a `.ai4` name agreed to one
specific agent key at one specific referee carrying that name.

The holder's act is setting a record on the name. Nothing is signed in a
wallet.

```
records on the name        ai4.control, ai4.control.sha256      the holder sets these
        |  SHA-256 of the bytes
control manifest           an ai4.proof-manifest.v1 file
        |  SHA-256 of the bytes
control statement          ten lines of plain text
        |  equal fields
assessment record v0.5     "control"
```

`ai4.proof` is never used for control. On a name that record belongs to the
general proof manifest. Control has its own pair, `ai4.control` and
`ai4.control.sha256`, and the record key is a parameter throughout.

## What a record with control shows

The referee's signer attached this manifest and this statement. The manifest
points at the statement. The statement names this referee's key, this agent
and one of its keys, and this name, and the record was issued inside the
statement's time window.

## What it does not show

- **That the record is on the name.** The referee never reads a chain. The
  value was read by the operator, and the record says so
  (`"record_read_by": "operator"`). Only a reader who looks the record up can
  tell. See "The reader's step".
- **That the record is still there.** The holder can delete or replace it,
  and a transfer hands the name's records to the new owner. That is how a
  holder revokes.
- **Which agent key made a given record.** `agent_key_id`, `expires_at` and
  the issue time are the referee's own assertions. The key hash behind
  `agent_key_id` is never published, so a reader cannot check it. An
  operator who controls the referee can attach control to a record made
  under another key, or backdate a record into an expired window.
- **Who the holder is**, that the agent's software is what it claims, or
  that the agent may act, pay or sign.
- For a name held by a custodian, control shows what the custodian's wallet
  set, no more.

## The control statement

Exactly ten lines of ASCII joined by single line feeds, with no trailing
newline. The first, second, fourth and last lines are fixed text. Nothing is
trimmed or normalized; any difference is a refusal.

```
AI4 name control statement v1
system: AI4 Authority (non-executing referee)
name: example-agent.ai4
chain: eip155:137
referee_key: <64 lowercase hex>
agent: <agent name>
agent_key_id: <64 lowercase hex>
not_before: 2026-11-16T00:00:00Z
expires_at: 2027-02-14T00:00:00Z
The agent key above may carry this name in records signed by the referee key above. This grants no other permission and moves no funds.
```

| Field | Rule |
| --- | --- |
| `name` | lowercase letters, digits and hyphens, ending `.ai4`; second level only; no internationalized forms, so a label with `--` in its third and fourth places (the `xn--` shape) is refused |
| `chain` | exactly `eip155:137` |
| `referee_key` | this service's public key, from `/v1/keys` |
| `agent` | the agent's name in the key file |
| `agent_key_id` | SHA-256 of `ai4-agent-key-id-v1`, a line feed, and the key's stored hash (64 hex text) |
| times | UTC, whole seconds, `Z`; `expires_at` after `not_before` and at most 400 days later |

A referee key must belong to one deployment only. Two deployments that share
a signing key and an agent key would accept each other's statements.

## The control manifest

An `ai4.proof-manifest.v1` file whose subject and issuer are the name, and
whose artifact is the statement: `artifact.sha256` is the statement's
SHA-256 and `artifact.media_type` is `text/plain`. In this version it must be
ASCII and at most 4,096 bytes.

Both files are pinned by hash, so whoever hosts them cannot change them
without detection. The only hosting risk is that they become unreachable.

## Steps for an operator

The statement names the referee's key, so the service must have started once.

1. Give the agent a key and an `ai4-name` claim.
2. Read the referee key: `GET /v1/keys`.
3. Write the statement text. This changes nothing:

   ```
   python -m gate_demo.authority_keys control-statement --file KEYS \
       --principal support-bot --key-id <key id> --referee-key <hex> --out statement.txt
   ```

   The default window is 90 days (`--days`, at most 400).
4. The name's holder publishes the statement, publishes a control manifest
   that points at it, and sets `ai4.control` and `ai4.control.sha256` on the
   name. This project does none of that.
5. Read the record value yourself, then bind it:

   ```
   python -m gate_demo.authority_keys control-set --file KEYS --principal support-bot \
       --manifest manifest.json --statement statement.txt \
       --record-sha256 <the value of ai4.control.sha256 as you read it> --referee-key <hex>
   ```

   The tool checks that the files, your reading, the key file and the
   referee key agree. It reads no chain and says so.
6. Restart the service.

`control-clear` removes it. `list` shows it.

## One key per name, and rotation

A name carries one `ai4.control` record, so one statement, so one agent key.
Records made with any other key of the same agent carry the identity claim
without control.

Rotating the bound key needs a new statement, a new manifest and a new
record on the name. For a name held by a custodian, that goes back through
the custodian each time. The tool refuses to remove the bound key, clear the
claim or change the name while a control exists; clear the control first.

## At start-up and at request time

- A binding that is malformed, or does not match this service's key, the
  agent, its claim or one of its keys, stops the start. Nothing is created.
- A binding outside its time window does not stop the start. A warning is
  logged and that agent's records carry identity without control. The same
  happens when a window closes while the service runs.
- A record carries control only when the request was made with the bound
  key and the issue time is inside the window.

## The record format

`ai4.authority.assessment.v0.5` is v0.4 plus `control`, always present:
`null`, or exactly

```
{"scheme": "uns-control-record", "record": "ai4.control", "record_read_by": "operator",
 "manifest_sha256": "<64 hex>", "statement_sha256": "<64 hex>",
 "agent_key_id": "<64 hex>", "expires_at": "2027-02-14T00:00:00Z"}
```

Non-null only beside an `ai4-name` identity. The `identity` object is
unchanged, so an existing check that requires a specific identity keeps
working. The verifier accepts exact v0.2, v0.3, v0.4 and v0.5.

The key file becomes version 3 when it holds a control. It then stores the
record key and the exact manifest and statement text.

A service older than this change does not know v0.5 and reports its own
stored v0.5 records as failing verification. That matters only when rolling
back, and stored records expire within minutes.

## The independent check

```
python -m gate_verify.name_control --record record.json --manifest manifest.json \
    --statement statement.txt --key <referee key hex you pinned>
```

It prints `MATCH` or `NO MATCH`, then, on every run, the reader's step and
the limits above. It shares no code with the issuing side; both are held to
the vectors in `packages/ai4-receipts/vectors/name-control-v1.json`.

## The reader's step

The check above cannot do this part, and it is the part that matters:

> Confirm yourself, now, that the name's `ai4.control.sha256` record equals
> the record's `manifest_sha256`, on the exact name in the Polygon UNS
> registry `0xa9a6A3626993D487d2Dbda3173cf58cA1a9D9e9f`.

Do not rely on a mirror or a similar-looking name. Look-alike names are a
known open gap.

## Not in this change

- Any chain read, record write, custody change or transfer.
- A change to ai4-resolver to read `ai4.control`. Until one is approved and
  built, resolver profiles do not report on control.
- Signed statements (`docs/design/name-control-signed-statement-deferred.md`).
- More than one agent key per name, contract wallets, and `external:` schemes.
