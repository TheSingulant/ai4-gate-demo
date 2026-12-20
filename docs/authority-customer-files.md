# Authority API: customer files

Status: configuration only. Nothing here executes an action, and the service
is still loopback only (`127.0.0.1:8777`). `execution_authorized` is `false`
in every assessment.

## What this adds

Before this change the Authority API could only judge the seven demo coding
tools against one built-in policy. A customer file lets the operator describe
a customer's own agent tools and the policy that judges them, without changing
code.

Set `AI4_AUTHORITY_TENANT_FILE` to the absolute path of the file. Leave it
unset to run the built-in demo exactly as before.

## File shape

```json
{
  "version": 1,
  "tenant": "acme-example",
  "tools": [
    {"name": "refund_payment",
     "description": "Refund an order in a currency.",
     "params": ["order_id", "amount_minor", "currency"],
     "target": "{currency}"}
  ],
  "policy": {
    "version": 1,
    "default": "deny",
    "rules": [
      {"tool": "refund_payment", "target": "USD",
       "decision": "needs_approval", "reason": "refunds need a person"},
      {"tool": "refund_payment", "decision": "deny",
       "reason": "refunds are in USD only"}
    ]
  }
}
```

- `tools[].params`: the exact argument names a request must carry. Every value
  is text.
- `tools[].target`: a template naming what the policy matches on. The only
  placeholder form is `{argument_name}` for a declared argument. Everything
  else is literal text. Any other brace is refused when the file loads.
- `policy`: the same ordered, first-match-wins rule list the Gate already
  uses. Anything unmatched gets `default`. Rules may only name declared tools
  (or `*`) and declared arguments.

Four files ship in `examples/tenants/`:

- `demo.json` is the built-in demo expressed as a file. Tests prove it
  produces identical actions, action hashes, policy hash and decisions.
- `acme-example.json` is an invented customer with four business tools.
- `signal-beacon.json` is a demonstration tenant for a simulated beacon. No
  audio is decoded.
- `ai4-telegram-bot.json` is the project's own tenant, `singulant`. It has
  one tool, `post_reply`, for the project's Telegram bot: a reply is allowed
  in a private chat or a group and denied anywhere else.

## What a file cannot do

A file describes; it does not run. Declared tools have no behaviour. Templates
substitute argument text once and are not format strings. The file is read as
strict JSON (no duplicate keys, no floats, at most 262,144 bytes). A malformed
file stops the service from starting. There is no fallback to the demo.

Limits: 64 tools, 16 arguments per tool, names matching `[a-z][a-z0-9_]*` up
to 64 characters.

## Not in this change

- No deployment, no remote access, no execution.

## Added since

- Several agents with their own keys: [authority-agent-keys.md](authority-agent-keys.md).
- Every assessment now carries `config_sha256`, the fingerprint of the whole
  customer file (tools and policy), in assessment format
  `ai4.authority.assessment.v0.3`. It is `null` when the service runs the
  built-in demo. Records in the earlier v0.2 format still verify.
- The service reads the file only if the file and its folder are owned by
  root or the service account and are not writable by group or others.
- Start here: [authority-quickstart.md](authority-quickstart.md).
