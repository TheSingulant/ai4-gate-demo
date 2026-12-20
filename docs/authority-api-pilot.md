# AI⁴ Authority API v0.1  -  local, non-executing pilot

**Status:** DRAFT engineering pilot, not a production service. No merge, hosting, external customer access, billing, wallet operation or token authorization is approved.

This is the smallest real-authority integration we can deliver with existing code:

- Reuses the `gate_demo.tools.build_action` strict tool schema and `gate_demo.policy.Policy` (default-deny ordered policy).
- Calls the real, frozen `ai4.constrain.evaluate` package via `real_constrain()` with no LLM/network provider. No mock evaluator is selected by the production factory.
- Produces a separate signed `ai4.authority.assessment.v0.5` body (adds `config_sha256`, `identity` and `control` to v0.2; v0.2, v0.3 and v0.4 records still verify) inside an AI⁴ Signed Record v1 envelope (type `ai4.authority.assessment`; see `docs/shared-receipt-format-proposal.md`) with canonical action SHA-256, policy SHA-256, evaluator identity, decision, timestamps and principal.
- Uses the accepted `singulant_proof.metering.ledger.Ledger` for signed, no-cost, idempotent usage records (zero USD cents). The API itself does **not** implement or simulate billing.
- Stores assessment bytes in a durable SQLite outbox before committing the metering event; resumes incomplete records without generating a new assessment. Events use a stable ID. Conflicting reuse fails closed.
- Independent offline verifier `gate_verify.authority.verify_assessment` checks the signature, trusted key, action hash, schema and non-executable status. The verifier is not a trusted time oracle or an authority oracle.

## Authority boundary: no action can run

Every assessment, even an `ALLOW`, has `execution_authorized=false`. This API **does not** expose `/approve`, `/execute`, `/v1/authorize`, or any tool-running path. It does not issue a one-time Gate approval or token. The `ALLOW` field only means the *configured local policy* allowed this proposal and the frozen Constrain evaluator returned `accept`. It does **not** authorize any external agent action. The trusted tool gate, separate approver device, and execution-bound authorization service remain future work.

This boundary is necessary because the frozen general-purpose Constrain evaluator is **not** a financial or domain-specific safety oracle. It must never override an explicit policy denial or an approval requirement.

## Install (private checkout / local machine only)

Use Python 3.11+ and reviewed private checkouts at the two commits below. The service enforces them: at startup it fingerprints the installed files of both packages and refuses to start unless they match the reviewed versions recorded in `src/gate_demo/pinned_deps.py`. Run `python -m gate_demo.pinned_deps` to see what is installed and whether it matches.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pip install -e ../ai4-constrain
pip install -e ../singulant-proof
```

For a reproducible pilot, freeze the `ai4-constrain` source at reviewed commit
`0f07169345e0221dae1d3714efef7527436d3d2a` and `singulant-proof`
at `bb930a45b42308116915ce5fb4b785e22f2df28c`, and verify each checkout's SHA before installation. Installing the latest code of either project instead will stop the service from starting, by design: both have moved on since review. To adopt a newer version, review it and change the commit and fingerprint in `pinned_deps.py` in one pull request, with the reviewer recomputing the fingerprint independently. No private repo is automatically checked out by the public-facing demo's default CI token. Do not add a broad GitHub PAT or copy source trees into this repo.

Configure separate absolute paths to durable private storage and two distinct signing keys:

```sh
export AI4_AUTHORITY_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export AI4_AUTHORITY_DB="$HOME/.local/state/ai4-authority/assessments.sqlite"
export AI4_AUTHORITY_METER_DIR="$HOME/.local/state/ai4-authority/metering"
export AI4_AUTHORITY_SIGNING_KEY_FILE="$HOME/.local/state/ai4-authority/assessment-signing.pem"
export AI4_AUTHORITY_METER_KEY_FILE="$HOME/.local/state/ai4-authority/meter-signing.pem"
python -m gate_demo.authority_server
```

Binds **only to 127.0.0.1:8777**. No CORS, no public production route, and no automatic analytics publishing. Do not pass credentials via URLs or git. The service fails to start without the real Constrain and Singulant Proof packages, explicit key, and distinct durable paths. Only one writer process is supported because the existing metering ledger is single-writer.

## API

Pilot authentication: `Authorization: Bearer <AI4_AUTHORITY_API_KEY>`. The single configured tenant/principal is established by the service operator, **not** untrusted request metadata. Every assessment requires a stable 8..128-character `Idempotency-Key`.

```sh
curl -sS http://127.0.0.1:8777/v1/evaluate \
  -H "Authorization: Bearer $AI4_AUTHORITY_API_KEY" \
  -H "Idempotency-Key: dev-integration-0001" \
  -H "Content-Type: application/json" \
  --data '{"tool":"run_tests","args":{}}'
```

Response fields include signed `assessment`, `metering_receipt_id`, `metering_status=recorded`, and `execution_authorized=false`. The assessment itself includes `decision`: `ALLOW|DENY|REVISE|REQUIRE_APPROVAL`, with `reason_code`, `constrain_decision`, source version, action hash, policy digest, tenant/principal, expiry, and Ed25519 signature.

Available endpoints:

| Route | Purpose |
| --- | --- |
| `GET /v1/health` | Pilot availability (not permission to execute) |
| `POST /v1/evaluate` | Authenticate, assess, record signed event, return signed non-executable evidence |
| `GET /v1/decisions/{request_id}` | Retrieve the same completed assessment for this pilot principal |
| `POST /v1/verify` | Check an assessment against the local trusted public key (offline verifier) |
| `GET /v1/keys` | Retrieve signer public key; caller must trust-pin it out of band |
| `GET /v1/usage` | Private *pilot-only* counts from reconciled assessment records. Every metered row is counted; rows are classed as verified v1, unverified v1, legacy pre-v1 (counted, never verified) or malformed, and anything not verified is listed in `integrity_warnings`. The `malformed` class has only `count` (no `by_decision`, since it has no readable decision). `integrity_warnings` lists at most the first 50 entries in request_id order; `integrity_warnings_summary` always gives `total`, `listed`, `limit`, `truncated`, and counts `by_record_class` and `by_issue`. The store is read only, never migrated |

No secrets are included in public usage counts; request bodies, personal data, and raw reports are never exported as metrics. The local SQLite assessment store **does contain the submitted action arguments**, and must be secured accordingly. Do not submit client, patient, financial, or otherwise sensitive live data to this unaudited pilot.

## Minimal Python client (independent signed-response check)

The client in `src/gate_demo/authority_client.py` is an intentionally limited
pilot SDK. It connects only to the loopback host and port, supplies the API key,
and verifies the Ed25519 assessment signature against a separately pinned public
key. It compares the verified action to the exact requested tool and arguments.
No `execute()`, `approve()` or chain operation is provided.

In the separately trusted operator environment, retrieve the authorized
signer's public key and distribute it out of band. Do **not** blindly trust a
public key fetched through the same unverified API channel:

```sh
export AI4_AUTHORITY_TRUSTED_SIGNER_HEX="<64-character trusted Ed25519 public key>"
export AI4_AUTHORITY_EXPECTED_TENANT="<operator-pinned tenant>"
export AI4_AUTHORITY_EXPECTED_PRINCIPAL="<operator-pinned principal>"
python examples/authority_pilot_client.py
```

The example sends a `run_tests` assessment, verifies the returned AI4 Signed
Record v1 against the pinned signer, tenant and principal, and only then prints
the decision, action digest and assessment id from the verified body, plus the
zero-cost meter receipt ID. It does **not** run the tests or other tools. Real
Constrain and Proof metering integration can be exercised in a reviewed local
multi-repository workspace with:

```sh
AI4_AUTHORITY_REAL_INTEGRATION=1 python -m pytest -q tests/test_authority_real_integration.py
```

This opt-in test imports the real frozen Constrain evaluator and the real durable
Proof ledger, checks a signed assessment, retries and reopens the ledger.
Default CI skips it, and must never claim an engine integration pass when only
the fake contract tests have run.

## Idempotency and crash safety

One `(tenant,principal,request_id)` represents exactly one submitted action hash and one signed assessment. A new request is durably persisted in a pending state before metering. The independent metering journal receives a stable `event_id` and records a signed zero-cost event. A successful response is returned only when a metering receipt ID is recorded in SQLite.

A crash between stores may leave a pending assessment. An identical retry reuses its signed bytes and tries to submit the *same* metering event; the ledger returns `DUPLICATE` rather than charging or recounting. A conflicting retry returns HTTP 409. Metering failure returns 503 and **never releases an ALLOW**. An operator must repair and inspect actual store corruption before restarting. This is not a distributed transaction or a validated multi-process solution.

## Validation / acceptance

Run `pytest` and confirm:
- unauthorized credentials never access assessments, usage or keys;
- evaluation acceptance never grants execution authority;
- ordered policy denial supersedes Constrain acceptance, and human approval holds are not promoted to ALLOW;
- Constrain error, absent package, invalid or unknown report, and metering error fail closed;
- action, principal, policy, signature or decision tampering fails independent verification;
- idempotent retry and service reopening never double-count;
- SQLite pending state and signed event IDs survive retry after ledger failure;
- zero-cost pilot telemetry cannot be presented as production adoption.

**Separate blocker:** Default GitHub CI tests the integration seams with explicit in-process fake evaluator/meter for deterministic adversarial testing. A full real-pinned-package integration (both sibling repos installed into an isolated runner) is not executable with the current default GitHub Actions private repository permission. Perform it in a reviewed private environment, record source SHAs and verified outputs, and require independent security review before any external pilot.

## Next release gates (not included)

1. Trusted external approver keys, expiry/revocation policy, and per-tenant API key rotation.
2. Signed **execution** authorization bound to an exact action or transaction bytes, with one-time consumption and verified server-side enforcement.
3. Separate multi-tenant identities, permissioned policy discovery, hardened reverse proxy, safe public key distribution, rate limits, auditing and incident response.
4. Full same-run real-engine and real-meter cross-repository CI.
5. Principal authorization to deploy and invite an outside developer.
6. Only after genuine usage, aggregate approved public operational statistics; no faux customers or synthetic production adoption.
