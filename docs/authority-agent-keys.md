# Authority API: several agents, each with its own key

Status: access configuration only. The service is still loopback only
(`127.0.0.1:8777`) and `execution_authorized` is `false` in every assessment.

## What this adds

Before this change one service had one API key and one agent name. Now a
customer can have several agents on one service. Each agent has its own key
(or keys), its own decisions and its own usage count.

The one-key setup still works and behaves exactly as before.

## The key file

The service never stores an API key. It reads a key file that holds only the
SHA-256 of each key and the agent it belongs to:

```json
{"version": 1,
 "tenant": "acme-example",
 "keys": [{"principal": "support-bot", "key_sha256": "<64 hex>", "label": "issued 2026-11"}]}
```

Set `AI4_AUTHORITY_KEYS_FILE` to its absolute path. Do not also set
`AI4_AUTHORITY_API_KEY` or `AI4_AUTHORITY_PRINCIPAL`: the two setups are
alternatives, and setting both stops startup so there is never a second way in.

The file's `tenant` must match the customer file. The key file and the
customer file, and the folders holding them, must be owned by root or the
service account and must not be writable by group or others; startup refuses
them otherwise, before reading them. The tool below creates the key file
readable by its owner only. If root runs the tool and the service runs as its
own account, give the file to the service's group once, after the first key
(`chgrp <service group> keys.json; chmod 0640 keys.json`); later runs keep
that group and group-read permission. Alternatively run the tool as the
service account in a folder that account owns. The quickstart shows the first
layout. The tool refuses a key file path that is a symbolic link.

## Issuing and removing keys

```
python -m gate_demo.authority_keys add    --file /abs/keys.json --tenant acme-example --principal support-bot
python -m gate_demo.authority_keys list   --file /abs/keys.json
python -m gate_demo.authority_keys remove --file /abs/keys.json --key-id <id from list>
```

`add` prints the new key once on the terminal. It is not written anywhere.
Give it to the agent's owner through a private channel; never paste it into
chat, a ticket or a repository. Keys are 256 random bits, which is why a plain
SHA-256 is an adequate stored form. Do not hand-pick keys.

Changes take effect when the service restarts.

To replace a key without downtime: `add` a second key for the same agent,
switch the agent to it, `remove` the old one, restart.

## What each agent can and cannot do

- A key acts as exactly one agent. The agent name is signed into every
  assessment (`principal`), so a record issued to one agent does not verify
  as another's.
- An agent can read only its own decisions and metering evidence. Another
  agent's request id returns 404.
- Request ids are independent per agent. Two agents may use the same id.
- `GET /v1/usage` returns the calling agent's own usage and now also names
  the `tenant` and `principal` it covers.
- The all-agents count (`AssessmentStore.usage_overview()`) is for the
  operator and is deliberately not available over HTTP.
- An agent whose key was removed keeps its stored history, and the operator
  overview still counts it (`key_active: false`).

## Startup order

Every setting (customer file, key file, single key, names, paths, port) and
any state already on disk (database, meter folder, key files) is checked
before the service creates anything. If a start still fails part way, the
service removes whatever that start created. A failed start adds nothing and
loses no recorded data; after a crash it may still complete the usual crash
repairs on existing files (see the quickstart).

## Metering

The agent charged for a check is the agent whose key made the request. If a
stored, not yet metered record names a different agent, tenant or request,
the service refuses to meter or release it.

## Not in this change

- No key expiry dates, no per-agent policy, no rate limits per agent.
- No deployment, no remote access, no execution.
