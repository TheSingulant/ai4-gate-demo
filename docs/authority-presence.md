# Presence: answering a stranger's challenge

Status: pilot, fixtures only. No live name is used anywhere in this work.

## What it is

A stranger who meets an agent can ask: is this agent's referee answering for it within the last 60 seconds, for a challenge I chose?

1. The stranger picks 32 fresh random bytes (64 lowercase hex characters) and sends them to the agent, with the stranger's own identifier (the audience).
2. The agent passes both to its referee: `POST /v1/presence` with `{"challenge": "...", "audience": "..."}` and its own key.
3. The referee signs a presence record that lives for 60 seconds.
4. The stranger checks the record with `gate_verify.presence.verify_presence`, pinning the referee's public key, the challenge it chose and its own audience.

The record:

```
type: ai4.authority.presence
body: schema ai4.authority.presence.v0.1, tenant, principal, identity, control,
      challenge, audience, issued_at, expires_at, environment "pilot",
      execution_authorized false
```

`identity` and `control` are the same two fields an assessment carries, filled by the same rules. `control` is present only when the request used the one key the name's control statement binds, inside that statement's window.

`audience` is an https origin with no path (`https://shop.example`) or a `.ai4` name. It is compared as exact text. Each host label is 1 to 63 characters with no leading or trailing hyphen, and no label is empty. The whole host is at most 253 characters, and its last label must contain a letter and must not be a hexadecimal number such as `0x7f`, so an address written in numbers is refused. A port, if given, is 1 to 65535 with no leading zero.

## What a valid result shows

The holder of the pinned referee key says: a request made with one of this agent's keys answered this challenge, for this audience, within the last minute.

## What it does not show

- It does not show that the agent itself holds any key. The referee signs; the agent does not.
- It does not show the agent is the party on the other end of the connection. Someone who can reach the real agent can relay the challenge. The audience field does not stop that.
- The issue time is the referee's own clock. Freshness comes from the challenge being new.
- It is not a decision. It permits no action, payment or signature.
- With name control, every limit in `docs/authority-name-control.md` also applies, including the reader's own step of reading the name's record.

The verifier returns these limits with every result.

## Limits on signing at will

A presence record signs bytes chosen by someone else, so the referee restricts it:

- A presence record can never be read as an assessment, or the other way round. The two have different record types and the signature covers the type. Tests cover both directions.
- The same key asking again with the same challenge and audience gets the same record back until it expires. No second signature, no second meter event.
- Each key: 30 new records per minute. The whole service: 300 per minute. Past either, the answer is 429.
- The record is never written to disk. The meter keeps only its SHA-256.
- If the meter cannot record the event, no record is released (503).
- The verifier refuses any record whose window is longer than 60 seconds, accepts from 5 seconds before `issued_at`, and accepts nothing at or after `expires_at`.

The cache and the counters are in memory in one process. The pilot runs one process. A second process would need shared state first.

## The demonstration

```
python -m gate_demo.name_demo --out DIR
```

Seven steps for a made-up name, `example-agent.ai4`: the name, what it points at, a challenge, three requests, the signed records, a stranger's check, and four refusals. It writes each artifact and a static page (`index.html`, no script, no outside resource).

Stand-ins, labeled in every artifact: the name's record (nothing exists on any chain), the constraint checker (accepts every proposal, so decisions come from the owner's rules alone), and the meter (an in-memory list). The referee code path, the signing, the record formats and the independent verifier are the real ones.

The page says "match", not more. It is not published anywhere by this change.

## In the plugin

The AI4 Names plugin (version 0.2.0) has a `verify_presence` tool that runs this same check offline. The user supplies the challenge and audience; neither is ever taken from the record.

## Not built

- Method B (a key the agent holds itself). Designed, not built.
- Any read of a chain, any write of a record, any live name.
- Deployment. The private install runs the code as of 8d17f68, which has presence but not the last-label rule above. It picks that rule up at its next update.
