# AI⁴ Authority MCP v0.1 (stdio, local pilot only)

**DRAFT; not merged, not deployed, not production-authorized.**

This is a thin MCP v2 adapter to the **non-executing Authority API pilot** in draft PR #2. It is deliberately NOT a new policy engine or production authorization token. It has no tool executor, no wallet connectivity, no broadcast capability, no public HTTP listener, and no human-approval endpoint.

## Architecture

```text
Local agent/MCP host
    | stdio (host starts process)
    v
ai4-authority-mcp
    | HTTP to 127.0.0.1:8777, Bearer key in process environment
    | verify signed assessment using out-of-band pinned Ed25519 public key
    v
ai4-authority-pilot (separate local server)
    | Gate ordered policy + real frozen Constrain evaluation
    | SQLite durable assessment outbox + real Singulant Proof usage ledger
    v
signed assessment: decision ALLOW|DENY|REVISE|REQUIRE_APPROVAL
                   execution_authorized=false (ALWAYS)
```

The API pilot must already be running locally with **real** `ai4-constrain` and `singulant-proof` installed and configured as in [authority-api-pilot.md](authority-api-pilot.md).

For a controlled real-package integration test, use the SHA-pinned harness
`sh scripts/check-authority-private.sh /trusted/ai4-constrain /trusted/singulant-proof`
from the repository root in an isolated environment with reviewed dependencies.
It **must** be run by an authorized operator who can access both private
repositories. No such combined execution is claimed by this draft PR's CI. Tests in CI use *explicit simulated evaluator/meter* to validate the MCP protocol. Do not confuse those tests with the private same-run real-dependency integration test, which remains a release gate.

## Install

```sh
python -m pip install -e ".[dev,mcp]"
# Ensure the Authority API pilot is already running on 127.0.0.1:8777.
export AI4_AUTHORITY_API_KEY="<read from the same protected local pilot environment>"
export AI4_AUTHORITY_TRUSTED_SIGNER_HEX="<64-char public key pinned out of band>"
python -m gate_demo.authority_mcp
```

The official MCP v2 server defaults to stdio transport, and the module explicitly requests `stdio`. An MCP host should spawn the program itself, using a command equivalent to `python -m gate_demo.authority_mcp`. Configure environment variables in the trusted host's secret store or process supervisor, **not in checked-in JSON configuration files**. Never paste a private signing key: the MCP adapter uses only a Bearer client secret and the public signer key.

**Host trust boundary:** Any MCP host process with access to these environment variables can request evaluations and cause zero-cost metering entries. Only a trusted local agent host should be allowed to run this process. Do not install this unreviewed pilot as a publicly reachable MCP server.

## Three intentionally narrow tools

| Tool | Behavior |
|---|---|
| `evaluate_action(request_id, tool, args)` | Calls the authenticated local Authority API and **independently verifies** the signed, metered response before presenting it |
| `get_decision(request_id)` | Retrieves an already recorded signed assessment, verifying the signer and request identity |
| `verify_decision(assessment)` | Checks the signature and reports the recorded expiry against local time; does NOT grant execution or assert policy correctness |

Every tool returns `execution_authorized=false`. On unavailable authority, malformed result, invalid action, authentication failure, API failure, idempotency collision, or receipt invalidity, the tool returns `decision=DENY` / `status=unavailable` (or `signature_valid=false` for the verification tool). Error details do not echo credentials.

**Absent by design:** `execute_action`, `approve`, `transfer`, wallet tools, external payment tools, public `get_policy` or sensitive usage export. MCP exposure does not authorize action execution; an agent tool host must separately enforce its own permissions.

## Protocol test

```sh
python -m pytest -q tests/test_authority_mcp.py tests/test_authority_client.py
```

This exercises the real MCP protocol via an in-memory SDK client (no port), a mock HTTP transport, the actual Authority API implementation, a deliberately fake frozen-evaluator result, and a fake metering backend. It covers:

- signed ALLOW remains non-executable;
- `REQUIRE_APPROVAL` is never promoted to an execution grant;
- policy DENY is preserved;
- duplicate request IDs do not double-record usage;
- changed request ID binding and unknown requests fail closed;
- tampering with a signed principal fails signature verification;
- no execute or approve tool is exposed.

The test uses Python 3.11/3.12 in GitHub Actions with `mcp>=2,<3`. Passing these tests **does not** replace the separate real-private-package end-to-end acceptance gate.

## Evidence limitations

The `assessment` object is independently signature-verified using the out-of-band
pinned Authority signing key. The API response's `metering_receipt_id` and
`metering_status` are **not independently signed as part of that assessment
envelope**. The MCP client checks their presence and checks the assessment,
but it does **not** verify the full Singulant Proof metering receipt bytes or
the separate metering signer. Consequently, do not represent the returned
metering receipt ID as an independently verified proof of usage. A future
integration must retrieve the signed metering record, verify its *separately*
pinned meter signer, and reconcile its embedded assessment digest.

The signed `expires_at` is informational here: `verify_decision` reports
whether the local clock considers it expired. No result from this pilot is
ever an executable permission, whether expired or not.

## External-access STOP gates

Do not deploy MCP over Streamable HTTP or add remote clients without principal approval and a separate security review: per-customer authentication and quotas, audit retention, signed key rotation and distribution, public SDK packaging, full real-engine+meter CI, trusted execution-side enforcement, incident response, and independently verifiable usage accounting. A signature-verification result is not proof an action was executed.

For API and metering restrictions, see [authority-api-pilot.md](authority-api-pilot.md). For private dependency and external pilot blockers, see GitHub Issue #3.
