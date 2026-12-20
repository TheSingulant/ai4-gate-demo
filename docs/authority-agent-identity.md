# Authority API: agent identity claims

Status: configuration and record format. The service is still loopback only
and `execution_authorized` is `false` in every assessment. Design and review
history: `docs/consolidation/step3-identity.md` on branch
`docs/consolidation-map`.

## What this adds

Until now an agent was a plain label in the key file (`support-bot`). The
operator can now bind one **identity claim** to an agent: who the operator
says that agent is, under a named scheme. The claim is signed into every
assessment issued to that agent.

The service is neutral about who names an agent. It carries the claim; it
never looks an identity up, resolves a name or contacts anything.

## What a record shows, and what it does not

It shows: the assessment answered a request authenticated with an API key
the service maps to this agent label; the operator asserted the agent is X
under scheme Y; and neither that assertion nor its evidence digest can be
changed without breaking the signature.

It does not show which key was used, that the key had not been stolen, or
that the identity is genuine. **A record is not a certificate of identity.**
Say "can carry an agent identity from any system". Do not say the service
verifies identities.

## Schemes

| Scheme | Id | Checked by the service |
| --- | --- | --- |
| `ai4-name` | A second-level `.ai4` name such as `support-bot.ai4`, stored trimmed and lowercased | No. The key tool checks the name's form. If given a profile file, it reads what that file says about itself (below); it does not verify the file or the proof |
| `external:<namespace>` | Any identifier from another system: 1 to 128 printable ASCII characters, no spaces | No. Carried and signed only |

`<namespace>` is lowercase letters, digits and hyphens, starting with a
letter, at most 32 characters. Pick one that names the other system.

`ai4-name` follows the AI4 Proof Binding spec v0.1 §5, which calls this
`issuer.type: uns-name` restricted to `.ai4`. Names with more than two
labels (`a.b.ai4`) are refused.

## Setting a claim

The agent must already have a key.

```
python -m gate_demo.authority_keys identity-set --file /etc/ai4-authority/acme-keys.json \
    --principal support-bot --scheme ai4-name --id support-bot.ai4 \
    --profile /path/to/profile.json

python -m gate_demo.authority_keys identity-set --file /etc/ai4-authority/acme-keys.json \
    --principal billing-bot --scheme external:acme-directory --id agent:4f2c/billing

python -m gate_demo.authority_keys list           --file /etc/ai4-authority/acme-keys.json
python -m gate_demo.authority_keys identity-clear --file /etc/ai4-authority/acme-keys.json --principal billing-bot
```

Changes take effect when the service restarts.

**Evidence.** A claim may carry `evidence_sha256`, the SHA-256 of a
**public** document that backs it. It is published in every record, so never
use the hash of a secret.

- With `--profile` (for `ai4-name`), the evidence is read from a file in the
  `ai4.agent-profile.v0` format that you supply, normally the output of
  ai4-resolver. It is `trust.proof_manifest.computed_sha256`, and only when
  the file itself says all of these: the proof manifest status is
  `verified`, `simulation` is null, the computed and declared digests are
  equal, and the profile's name equals the id. Otherwise the tool refuses.
  `declared` is not `verified`.

  The profile file is not signed. The tool reads its fields; it cannot tell
  whether ai4-resolver really produced it, and it does not fetch or re-check
  the proof. This step stops you from using a profile that reports itself as
  unverified, simulated or about another name. It is not a verification.
- With `--evidence-sha256` you supply the digest yourself.
- With neither, the claim is only your word, and records show no evidence.

A record cannot show how its evidence digest was obtained. A digest read
from a profile and the same digest typed in with `--evidence-sha256` produce
identical records. In every case the digest is part of what the operator
asserted.

## The key file

A file with no claims is unchanged, `"version": 1`. Adding the first claim
makes it `"version": 2` with an `identities` section; clearing the last
claim returns it to version 1.

```json
{"version": 2,
 "tenant": "acme-example",
 "keys": [{"principal": "support-bot", "key_sha256": "…", "label": ""}],
 "identities": {"support-bot": {"scheme": "ai4-name", "id": "support-bot.ai4",
                                "evidence_sha256": "…"}}}
```

- One claim per agent, not per key. Replacing a key cannot change or split
  an agent's identity. Adding and removing keys keeps every claim.
- Every claim must belong to an agent that has a key. At most 256 claims.
- The tool refuses to remove an agent's last key while it has a claim. Clear
  the claim first.
- The single-key setup (`AI4_AUTHORITY_API_KEY`) has no key file and stays
  label-only. Records there carry a null identity.

**Before adding the first claim, keep a copy of the version 1 file.** A
service older than this change refuses to start on a version 2 file. That is
the safe outcome, but a rollback needs the version 1 copy.

**What leaves no trace.** A changed claim is visible, because each record
carries the claim in force when it was issued. A claim that was removed, and
a key moved from one agent to another, are not visible in any record. Keep
dated backups of the key file, or a change log, if you need that history.

## The record format

Since v0.4 an assessment carries `identity`, which is always present,
either `null` or exactly `{scheme, id}` with an optional `evidence_sha256`.
The current format is `ai4.authority.assessment.v0.5`, which adds `control`
beside it (see `docs/authority-name-control.md`). The claim itself is
unchanged.

The operator tool and the referee refuse an `ai4-name` claim whose label has
`--` in its third and fourth places (the `xn--` shape of encoded
international names). The check runs every time a claim is read, so it
applies to claims already stored in a key file as well as new ones: a key
file holding such a claim is refused at load, and the claim must be cleared
or changed before the service will start.

The independent verifier still accepts the older, looser shape, so earlier
records keep verifying. It accepts exact v0.2, v0.3, v0.4 and v0.5 and
nothing else.

A service older than this change does not know v0.4 and reports its own
stored v0.4 records as failing verification. That matters only when rolling
back, and stored records expire within minutes.

## Requiring a specific identity

- **Offline verifier:** `verify_bound_assessment(..., expected_identity={...})`.
  The result has `identity_bound` (`None` when nothing was expected) and
  `usable` is false unless the record carries exactly that claim. A record
  in an older format, or with a null identity, is not bound.
- **Python client:** `AuthorityClient(..., expected_identity={...})`.
- **MCP bridge:** set `AI4_AUTHORITY_EXPECTED_IDENTITY_SCHEME` and
  `AI4_AUTHORITY_EXPECTED_IDENTITY_ID`, and optionally
  `AI4_AUTHORITY_EXPECTED_IDENTITY_EVIDENCE_SHA256`. Setting only some of
  them stops the bridge from starting.

The expected claim must match exactly, including whether evidence is present.

## Not in this change

- No check of any outside credential. An adapter for a specific outside
  scheme is separate work, to be done when a customer names the scheme.
- No call to ai4-resolver from the service, and no change to ai4-resolver.
- No change to the AI4 Proof Binding spec.
- No deployment, no remote access, no execution.
