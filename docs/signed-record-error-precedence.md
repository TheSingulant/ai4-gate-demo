# Signed Record v1: refusal-code precedence on inputs with two faults

Two independent verifiers implement AI4 Signed Record v1:
`ai4_receipts.verify_record_json` (the signing package) and
`gate_verify.signed_record.verify_signed_record_json` (the Gate's verifier,
which shares no code with it).

Both refuse exactly the same inputs. On every published vector (one fault
each) they also return the same code. When one JSON text has two faults, they
can name different ones:

| ai4_receipts | gate_verify | Typical input |
| --- | --- | --- |
| `MALFORMED` | `UNSUPPORTED_VERSION` | bad `ai4_record` plus a body outside the profile (integer beyond 2^53-1, non-ASCII key, depth over 64, lone surrogate) |
| `MALFORMED` | `TYPE_MISMATCH` | unexpected `type` plus the same kind of body fault |

Why: `ai4_receipts` enforces the whole canonical profile while parsing, before
it reads the envelope. `gate_verify` refuses duplicate keys and floats while
parsing and applies the rest of the profile when it canonicalizes the body,
after the version and type checks.

This is accepted as is. The codes are diagnostics; the accept or refuse
outcome is what carries security weight, and it is identical. Aligning the
order would mean editing verification code in one of two implementations that
are deliberately kept independent. Consumers must not branch on the specific
code of a multi-fault input.

`tests/test_signed_record_dual_fault.py` checks that both verifiers refuse every
case in a 120-case two-fault matrix (11 envelope by 11 body conditions) and in 219 recorded fuzz cases
(`tests/vectors/dual-fault-json-cases.json`), that single faults get identical
codes, and that only the two pairs above ever differ.
