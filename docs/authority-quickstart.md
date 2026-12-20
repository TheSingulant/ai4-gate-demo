# Authority API quickstart

What you get: before one of your AI agents takes an action, it asks the
Authority API. The API answers ALLOW, DENY, REVISE or REQUIRE_APPROVAL under
your own rules, and returns a signed, metered record of that answer that
anyone can check later.

What you do not get: execution. The API never runs the action, and
`execution_authorized` is `false` in every record. ALLOW is evidence that the
rules were satisfied, not permission. The service listens on this machine
only (`127.0.0.1:8777`).

There are two roles. The **operator** runs the service. The **developer**
connects an agent to it.

## Operator: set up one customer

These steps run the service as its own unprivileged account, `ai4authority`.
Run them as root. Paths are examples; keep configuration and state apart.

**0. Install.** Python 3.11 or later, this repository, and the two reviewed
private packages at the pinned commits given in
[authority-api-pilot.md](authority-api-pilot.md) ("Install").

```
python3 -m venv /opt/ai4-authority/venv
/opt/ai4-authority/venv/bin/pip install -e /opt/ai4-authority/ai4-gate-demo
/opt/ai4-authority/venv/bin/pip install -e /opt/ai4-authority/ai4-constrain
/opt/ai4-authority/venv/bin/pip install -e /opt/ai4-authority/singulant-proof
```

In the commands below, `python` means `/opt/ai4-authority/venv/bin/python`.

**1. Create the service account and its two folders.**

```
useradd --system --home-dir /var/lib/ai4-authority --shell /usr/sbin/nologin ai4authority
install -d -m 0750 -o root -g ai4authority /etc/ai4-authority
install -d -m 0700 -o ai4authority -g ai4authority /var/lib/ai4-authority
```

`/etc/ai4-authority` holds configuration: root owns it, the service can read
it, nobody else can read or change it. `/var/lib/ai4-authority` holds the
service's own keys, database and usage ledger: only the service can enter it.

**2. Describe the customer's tools and rules** in one file. Copy
`examples/tenants/acme-example.json` and edit it. Each tool is a name, its
text arguments, and a `target` (what the rules match on). Rules are checked in
order; the first match wins; anything unmatched gets `default`. The full
format is in [authority-customer-files.md](authority-customer-files.md).
Install it readable by the service's group:

```
install -m 0640 -o root -g ai4authority acme-example.json /etc/ai4-authority/acme-example.json
```

**3. Issue a key for each agent.** The key is printed once and stored
nowhere; only its hash is saved. Hand it to the developer privately. Never
paste it into chat or a repository.

```
python -m gate_demo.authority_keys add --file /etc/ai4-authority/acme-keys.json \
    --tenant acme-example --principal support-bot
chgrp ai4authority /etc/ai4-authority/acme-keys.json
chmod 0640 /etc/ai4-authority/acme-keys.json
```

The tool creates the key file readable by its owner only, so the `chgrp` and
`chmod` are needed once, after the first key. Later `add` and `remove` runs
keep the file's group and group-read permission.

More on keys, replacing and removing them: [authority-agent-keys.md](authority-agent-keys.md).
Optionally, state who each agent is (a `.ai4` name or an identity from another
system) so it is signed into every record: [authority-agent-identity.md](authority-agent-identity.md).

**4. Start the service as `ai4authority`.**

```
sudo -u ai4authority env \
  AI4_AUTHORITY_TENANT_FILE=/etc/ai4-authority/acme-example.json \
  AI4_AUTHORITY_KEYS_FILE=/etc/ai4-authority/acme-keys.json \
  AI4_AUTHORITY_DB=/var/lib/ai4-authority/assessments.sqlite \
  AI4_AUTHORITY_METER_DIR=/var/lib/ai4-authority/meter \
  AI4_AUTHORITY_SIGNING_KEY_FILE=/var/lib/ai4-authority/signing.key \
  AI4_AUTHORITY_METER_KEY_FILE=/var/lib/ai4-authority/meter.key \
  /opt/ai4-authority/venv/bin/python -m gate_demo.authority_server
```

Things to know:

- Do not set `AI4_AUTHORITY_API_KEY` or `AI4_AUTHORITY_PRINCIPAL` together
  with a key file.
- If you leave `AI4_AUTHORITY_TENANT_FILE` unset the service runs the built-in
  demo tools instead of your customer's, so always set it.
- The service reads the customer file and key file only if each file and its
  folder are owned by root or by the service account and are not writable by
  group or others. The layout above satisfies that.
- Every setting and any existing state is checked before anything is created.
  If a start fails, whatever that start created is removed again, including
  anything it added inside a usage folder that was already there. Nothing is
  added and no recorded data is lost. One exception to "unchanged": if the
  previous run crashed, a start (failed or not) may complete the usual crash
  repairs on files that were already there, such as trimming a half-written
  last line of the usage ledger, deleting leftover temporary receipt files,
  or folding a leftover database journal into the database.
- Optional: set `AI4_AUTHORITY_RELEASE` to the commit you deployed. The
  public health endpoint then reports it as `release`, so anyone can see
  which reviewed commit is running. It is a label you set, not proof.
- The service creates its database, ledger and keys readable by its own
  account only (it sets a private umask when started this way).

**5. Give the developer three things, privately:** the agent's key, the
service's signing public key (`GET /v1/keys` with any valid key, or read it
from your own records), and a copy of the customer file.

## Developer: ask for a judgment

```
export AI4_AUTHORITY_API_KEY=...                 # from the operator
export AI4_AUTHORITY_TRUSTED_SIGNER_HEX=...      # from the operator
export AI4_AUTHORITY_EXPECTED_TENANT=acme-example
export AI4_AUTHORITY_EXPECTED_PRINCIPAL=support-bot
export AI4_AUTHORITY_TENANT_FILE=/abs/path/acme-example.json
python examples/authority_customer_client.py refund_payment order_id=A17 amount_minor=4200 currency=USD
```

With the example file this prints `decision: REQUIRE_APPROVAL` (refunds in USD
need a person). Change `currency=EUR` and it prints `DENY`.

In your own code:

```python
from gate_demo.authority_client import AuthorityClient
from gate_demo.tenant_config import load_tenant_file

customer = load_tenant_file("/abs/path/acme-example.json")
with AuthorityClient(
    api_key=KEY, trusted_signer_hex=SIGNER,
    expected_tenant="acme-example", expected_principal="support-bot",
    build_action=customer.build_action,
    expected_config_sha256=customer.config_sha256,
) as client:
    result = client.evaluate(request_id="order-A17-refund-1", tool="refund_payment",
                             args={"order_id": "A17", "amount_minor": "4200", "currency": "USD"})
decision = result["assessment"]["body"]["decision"]
```

The client refuses to return anything it could not verify: wrong signer,
wrong tenant or agent, expired, a different action than you asked about, or a
record issued under a different customer file than the one you pinned.

Use the same `request_id` when you retry the same action. You get the same
record back and are metered once. Reusing an id for a different action is
refused.

## What your agent should do with the answer

| Decision | Meaning | Your agent should |
| --- | --- | --- |
| ALLOW | Rules and constraint check passed | Proceed under its own controls |
| REQUIRE_APPROVAL | A rule says a person must decide | Stop and ask a person |
| REVISE | The constraint check wants the action changed | Change the action and ask again |
| DENY | A rule or the constraint check refused, or a check was unavailable | Not proceed |

## MCP (optional)

The MCP bridge exposes the same check to an MCP host over stdio. Set the same
developer variables, including `AI4_AUTHORITY_TENANT_FILE`, and run
`python -m gate_demo.authority_mcp`. Without the customer file variable the
bridge knows only the built-in demo tools and refuses yours.

## Checking a record later

Every record names the agent (`principal`), the exact action and its hash,
the policy fingerprint (`policy_sha256`) and the fingerprint of the whole
customer file (`config_sha256`). Verify it offline with
`gate_verify.context.verify_bound_assessment`, which shares no code with the
service that signed it. The agent's own usage is at `GET /v1/usage`.

## Limits of this pilot

Loopback only. One customer per service. No execution, no approvals workflow,
no billing (the meter records usage at a charge of zero). Key and file changes
take effect at restart.
