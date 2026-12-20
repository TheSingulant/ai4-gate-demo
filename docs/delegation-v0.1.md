# Delegation v0.1, increment D1

This note is the D1 operator summary. The normative text is Delegation v0.1 Specification, Revision 3, as amended by [delegation-v0.1-rev3-amendment-1.md](delegation-v0.1-rev3-amendment-1.md) and by [delegation-v0.1-rev3-amendment-2.md](delegation-v0.1-rev3-amendment-2.md), which the operator approved on 2026-10-30. The freeze record is [delegation-d1-freeze-record.md](delegation-d1-freeze-record.md). The reviewed implementation SHA is `7120d947817aa7ffd79afdd5c49347ed3713d812`. A later documentation commit is not that SHA and is not independently reviewed. Amendment 1 requires sha256 pins for `write_file` content, `git_commit` message, and `send_message` body; commits the equivocation latch even when the evidence table is full; defines which events advance `commit_counter` and `history_head` together; and states the valid outcomes when more than two processes ingest conflicting snapshots. D1 is an offline, stateful verifier. It is not wired into the Authority API, MCP, the client, or the resolver.

## What D1 contains

- A dedicated SQLite store (`delegation_state.sqlite3`) with `journal_mode=WAL`, `synchronous=FULL`, `busy_timeout=5000`, `foreign_keys=ON`, `trusted_schema=OFF`, and `recursive_triggers=ON`. The trigger pragma is set on every connection opened by `connect_database` and is read back. It is not stored in the database file.
- Append-only triggers on `credential_ids`, `revoked_ids`, `revocation_history`, `registry_approvals`, and `security_log`.
- Nonce consumption by a plain `INSERT` inside `BEGIN IMMEDIATE`. The primary key is `(agent_key_id, nonce)`.
- Durable credential-id records and revoked-id tombstones. They are never deleted or updated by the verifier.
- Strict Ed25519 checks in integer arithmetic: canonical point decoding, small-order rejection, prime-order subgroup membership (`[L]P = identity`), `S < L`, and canonical `R`.
- Domain-separated signatures for credentials, proofs, revocation snapshots, and registry approvals.
- Stateless credential verification, stateless request-proof verification, and a stateful orchestrator.
- Operator-only `delegation_admin.py` (`initialize`, `apply_registry_change`, `clear_latch`). No server module imports it.

`execution_authorized` is false on every decision and every evidence row. Delegation does not execute tools and does not change assessment behavior.

## Pilot limitation: backup rollback

D1 cannot detect replacement of the whole store file with an older copy. A restored file has older high-water marks, fewer tombstones, fewer id records, and fewer consumed nonces, and it is internally consistent.

Consequences, bounded by the lifetimes in the spec:

- a revoked credential whose tombstone is missing can be accepted again until it expires (at most 3600 seconds after issue), unless the current snapshot or a configured floor rejects it;
- a consumed nonce can be reused inside its 60 second proof window;
- a credential id can be bound to a different body if its record is missing.

The store keeps `commit_counter` and `history_head` so a future checkpoint has something to compare. Production enforcement requires an independent monotonic checkpoint (spec section 8.6, requirements P1 to P9). `delegation_mode=required` on a real deployment must not be enabled until that checkpoint exists.

Configured floors (`min_revocation_sequence`, `min_principal_epoch`, `min_registry_version`) catch a restore only when an operator keeps them current.

## Exclusions

Not in D1:

- server routes, headers, MCP, client, or resolver changes;
- issuance and operator command-line tools (the library functions they will call are present);
- the production checkpoint;
- hardening of the existing assessment verifier;
- multi-host state;
- evidence export or signing;
- any network, `.ai4`, or chain access.

## Clock

Skew defaults to 0 and must be in `[0, 30]`. Rollback tolerance is the constant 0. There is no `t_back` setting. A clock that jumps forward and is then corrected leaves delegation unavailable until real time passes `time_hwm`.

## Registry changes

The server refuses a registry whose digest is not the approved digest in the store. Only `DelegationStateAdmin.apply_registry_change`, with an approval artifact signed by the pinned operator approval key, may change it. Logging a change is not sufficient.

## Remaining decisions

U2 is closed by amendment 1: those three arguments require a sha256 pin. These stay open (spec section 20): U1 (confirm mixed-order rejection), U3 and U15 (checkpoint mechanism), U5 (single host), U6 (trusted time), U8 (evidence retention), U9 (D2 transport), U10 (claim-check order), U11 (read endpoints), U12 (assessment v0.2), U13 (two-person approval and approval-key rotation), U14 (re-seed after store loss), U16 (rotation details).

D1 implements prime-order key rejection. Content, body, and message pins are required, not optional.

## Report corrections

Labels are not bounded ASCII. `valid_label` accepts `None` or any string of at most 256 characters. Labels are signed and are not consulted for authorization. Tenant, principal, audience, agent id, and `request_id` keep the patterns in `delegation_common.py`.

`history_head` at init is `sha256(history prefix || 64 ASCII zero digits || canonical(init change))`. The previous head is the 64-character string of the digit `0` (byte 0x30), the same genesis text used for `previous_registry_sha256`. It is not 64 NUL bytes.

## Content pin bytes

Amendment 1 pins `sha256` of the exact UTF-8 bytes of the Python `str` passed as `write_file` content, `send_message` body, or `git_commit` message. Delegation does not normalize Unicode, strip a BOM, or convert CRLF. A credential parser rejects duplicate JSON keys. A pin must be 64 lowercase hex characters. These interfaces are not wired together. The bytes they would pass to execution differ as follows:

- `Workspace.write_file` writes `content.encode("utf-8")` via `Path.write_text`. Those bytes match the pin, including NUL, a BOM, and CRLF.
- `Workspace.send_message` appends one JSON object (`{"body", "to"}` with `sort_keys`) plus a newline. That line is not the body bytes. `json.dumps` escapes non-ASCII by default. The pin covers the body string only.
- `Workspace.git_commit` passes the message string to `git commit -m`. On a UTF-8 filesystem encoding, the argv bytes match the pin. The commit object stores the message plus a trailing newline. The pin does not cover the commit object.
- `Path.write_text` translates newlines on Windows (`\n` becomes `\r\n`). This pilot is Linux, where the bytes match the pin. A Windows host would make the file bytes differ from the pin. That is not a digest bypass of the argument the verifier sees.
- MCP tool schemas in this repo type arguments as strings and do not rewrite them. Delegation is not called from MCP. Invalid UTF-8 cannot be a Python `str`, so neither `derive_action` nor the demo tools accept it. `json.loads` keeps the last duplicate key. Delegation's strict parser rejects duplicate keys.

## Append-only REPLACE

`INSERT OR REPLACE` and `REPLACE INTO` rewrite a row by deleting it first. SQLite runs the BEFORE DELETE trigger for that delete only when `recursive_triggers` is on. `connect_database` turns the pragma on and refuses the connection unless it reads back as 1. UPDATE, DELETE, conflicting REPLACE, and `ON CONFLICT DO UPDATE` then raise `append-only` on credential ids, revoked ids, revocation history, registry approvals, and the security log. A plain nonconflicting INSERT still commits.

The pragma is per connection. A process that opens the file with its own SQLite connection and leaves `recursive_triggers` off can still REPLACE a row. The triggers remain, so the next `open()` succeeds and a second valid credential for that id is accepted. That is not a defense against a local SQL writer. Whole-file restore (section 8.6) is the same class of attacker. Production enforcement still requires the external checkpoint.

## Evidence capacity

Retention rules are Amendment 1 plus Amendment 2 (operator approval required for Amendment 2). Eviction deletes only `rejected` and `downstream_failed` evidence rows. It does not delete `revocation_ingested`, `revocation_rejected`, `revocation_equivocation`, `registry_applied`, `latch_set`, `latch_cleared`, `accepted`, credential ids, tombstones, revocation history, approvals, the security log, or nonces.

- A table full of `rejected` or `downstream_failed` rows does not stick the gate. A never-drop insert evicts one of those rows.
- A table full of other rows still commits `latch_set`, `registry_applied`, and `latch_cleared`, with their `security_log` links, even when the audit row cannot be stored. `evidence_dropped` increments. The returned evidence id may have no row.
- `evidence_dropped` is not a security event. It can increase without a new `security_log` row when a droppable write is skipped and `now` does not move `time_hwm`.
- A lone surrogate in a pinned string is `DLG_SCOPE_NOT_PERMITTED`, not `DLG_INTERNAL_ERROR`.
- One hundred thousand live nonces refuse the next consume and roll that transaction back. Expiring a nonce lets one new consume succeed. Live nonces are not evicted.

A flood of rejected checks does not by itself create a persistent outage, because a later accept evicts a rejected row. A flood of accepted rows fills the never-drop ceiling. D1 does not delete those rows. U8 is still open before D2 exposes an endpoint. Missing audit capacity does not block an approved rotation or a latch clear.

## Production gates

These are accepted limits. This round does not turn them into verifier features, and it does not enable enforcement.

- H1, whole-store rollback. HIGH. Still open. An internally consistent history chain does not detect replacement of the file. P1 to P9 remain unenforced.
- H3, stolen active principal key. MEDIUM. The key can burn sequence space, tombstone ids, and sign new credentials until an approval revokes it. No D1 code change.
- H4 and M6, caller-supplied `now`. MEDIUM. A future `now` on a rejected call moves `time_hwm` and sticks the store. D2 must pass a server clock and must not forward a client timestamp.
- M3, single host. MEDIUM. There is no filesystem-type check. The pilot stays on one local disk.
- M4, one approval key. MEDIUM. One signature can change the registry. Rotation is a re-seed (U13).
- M5, cross-key latch clear. MEDIUM. Rev 3 clears a cross-key equivocation without revoking the new key. U16 has to be decided before enforcement.
- N3, canonical JSON. INFO. The pinned canonicalizer is not byte-identical to RFC 8785 for U+2028 and U+2029. Object keys that this verifier accepts are ASCII. No D1 change.
- N5, hot-path snapshot. LOW. `assess_snapshot` checks the stored digest and does not re-verify the signature. `open()` does re-verify. A local writer who changes the raw snapshot and its digest together is in the H1 class. No D1 change.

N4 copies the public key, signature, and message once inside `strict_ed25519_verify` before use.
