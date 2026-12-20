"""Independent check of name control on an assessment record.

Shares no code with the issuing side: nothing here imports ``gate_demo`` or
``ai4_receipts``. Agreement with the issuer is established by the shared
vectors in ``packages/ai4-receipts/vectors/name-control-v1.json``, which both
sides must pass.

Given a record, the control manifest bytes and the control statement bytes,
this checks that the three agree. It reads no chain, resolves no name and
fetches nothing.

What a valid result shows: the record's signer attached this manifest and
this statement, the manifest points at the statement, and the statement names
this record's referee key, agent and name, with the record issued inside the
statement's window.

What it does not show is in ``LIMITS`` and ``READER_STEP``, which every
result carries and the command line always prints.

Command line::

    python -m gate_verify.name_control --record R.json --manifest M --statement S --key <referee key hex>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from gate_verify.authority import SCHEMA, verify_assessment

UNS_REGISTRY_POLYGON = "0xa9a6A3626993D487d2Dbda3173cf58cA1a9D9e9f"
READER_STEP = (
    "This shows only that the manifest and statement match the record. Confirm yourself, now, that the "
    "name's {record}.sha256 record equals {manifest_sha256}, on the exact name {name} in the Polygon UNS "
    "registry " + UNS_REGISTRY_POLYGON + ". Do not rely on a mirror or a similar-looking name."
)
LIMITS = (
    "The record value was read by the operator, not by the referee or by this check.",
    "agent_key_id, expires_at and the record's issue time are the referee's own assertions; a reader "
    "cannot tell which agent key produced a record, and an operator who controls the referee can backdate.",
    "The holder may have deleted or replaced the record, or transferred the name, since the record was issued.",
    "For a name held by a custodian, the record shows what the custodian's wallet set.",
    "Control binds a name to a key. It does not identify a person or company, vouch for the agent's "
    "software, or permit any action, payment or signature.",
)

_TITLE = "AI4 name control statement v1"
_SYSTEM = "system: AI4 Authority (non-executing referee)"
_CHAIN = "chain: eip155:137"
_CLOSING = ("The agent key above may carry this name in records signed by the referee key above. "
            "This grants no other permission and moves no funds.")
_PATTERNS = (
    # "--" in the third and fourth places is the reserved shape of encoded international names.
    ("name", re.compile(r"(?![a-z0-9-]{2}--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ai4")),
    ("referee_key", re.compile(r"[0-9a-f]{64}")),
    ("agent", re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")),
    ("agent_key_id", re.compile(r"[0-9a-f]{64}")),
    ("not_before", re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")),
    ("expires_at", re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")),
)
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HTTPS = re.compile(r"https://[!-~]{1,2000}")
_MAX_STATEMENT = 1_024
_MAX_MANIFEST = 4_096
_MAX_DAYS = 400


class _Refused(ValueError):
    pass


def _time(text: str) -> datetime:
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise _Refused("a statement time is not a real UTC time") from None


def read_statement(raw: Any) -> dict[str, str]:
    """The six fields of a control statement, or ``_Refused``. Nothing is normalized."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > _MAX_STATEMENT:
        raise _Refused("statement missing or too large")
    try:
        lines = bytes(raw).decode("ascii").split("\n")
    except UnicodeDecodeError:
        raise _Refused("statement is not ASCII") from None
    if len(lines) != 10:
        raise _Refused("statement does not have exactly ten lines")
    if lines[0] != _TITLE or lines[1] != _SYSTEM or lines[9] != _CLOSING:
        raise _Refused("statement constants do not match")
    if lines[3] != _CHAIN:
        raise _Refused("statement chain line is not exactly chain: eip155:137")
    fields: dict[str, str] = {}
    for line, (key, pattern) in zip((lines[2], *lines[4:9]), _PATTERNS):
        prefix = key + ": "
        if not line.startswith(prefix) or not pattern.fullmatch(line[len(prefix):]):
            raise _Refused("statement " + key + " line is missing or malformed")
        fields[key] = line[len(prefix):]
    starts, ends = _time(fields["not_before"]), _time(fields["expires_at"])
    if not starts < ends <= starts + timedelta(days=_MAX_DAYS):
        raise _Refused("statement window is empty or longer than 400 days")
    return fields


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _Refused("manifest has a duplicate key")
        out[key] = value
    return out


def _no_float(_text: str) -> Any:
    raise _Refused("manifest has a non-integer number")


def read_manifest(raw: Any, name: str) -> str:
    """The artifact digest of a control manifest for ``name``, or ``_Refused``."""
    if not isinstance(name, str) or not _PATTERNS[0][1].fullmatch(name):
        raise _Refused("name is not a lowercase second-level .ai4 name")
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > _MAX_MANIFEST:
        raise _Refused("manifest missing or too large")
    if not bytes(raw).isascii():
        raise _Refused("manifest is not ASCII")
    try:
        data = json.loads(bytes(raw).decode("ascii"), object_pairs_hook=_no_duplicates,
                          parse_float=_no_float, parse_constant=_no_float)
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, _Refused):
            raise
        raise _Refused("manifest is not JSON") from None
    required = {"schema_version", "subject", "issued_at", "issuer", "artifact"}
    if not isinstance(data, dict) or not required <= set(data) <= required | {"proof", "metadata"}:
        raise _Refused("manifest fields mismatch")
    if data["schema_version"] != "ai4.proof-manifest.v1" or not isinstance(data["issued_at"], str):
        raise _Refused("manifest is not an ai4.proof-manifest.v1")
    subject, issuer, artifact = data["subject"], data["issuer"], data["artifact"]
    if not isinstance(subject, dict) or set(subject) != {"name"} or subject["name"] != name:
        raise _Refused("manifest is about a different name")
    if (not isinstance(issuer, dict) or not {"type", "name"} <= set(issuer) <= {"type", "name", "owner"}
            or issuer["type"] != "uns-name" or issuer["name"] != name):
        raise _Refused("manifest issuer is not this name")
    if not isinstance(artifact, dict) or set(artifact) != {"uri", "sha256", "media_type"}:
        raise _Refused("manifest artifact fields mismatch")
    if not isinstance(artifact["uri"], str) or not _HTTPS.fullmatch(artifact["uri"]):
        raise _Refused("manifest artifact uri is not https")
    if artifact["media_type"] != "text/plain":
        raise _Refused("manifest artifact is not text/plain")
    if not isinstance(artifact["sha256"], str) or not _HEX64.fullmatch(artifact["sha256"]):
        raise _Refused("manifest artifact digest malformed")
    return artifact["sha256"]


@dataclass(frozen=True)
class ControlVerification:
    valid: bool
    errors: tuple[str, ...]
    name: str | None = None
    record: str | None = None
    manifest_sha256: str | None = None
    reader_step: str | None = None
    limits: tuple[str, ...] = LIMITS
    execution_authorized: bool = False


def verify_control(assessment: Any, trusted_key_hex: str, manifest: Any, statement: Any) -> ControlVerification:
    """Check that a record's control, its manifest and its statement agree.

    ``trusted_key_hex`` is the referee key the caller pinned out of band. It
    is also the key the statement must name.
    """
    if not verify_assessment(assessment, trusted_key_hex).valid:
        return ControlVerification(False, ("the record does not verify under the pinned key",))
    body = assessment["body"]
    control = body.get("control") if body.get("schema") == SCHEMA else None
    if not isinstance(control, dict):
        return ControlVerification(False, ("the record carries no name control",))
    return control_matches(body, trusted_key_hex, manifest, statement)


def control_matches(body: Any, trusted_key_hex: str, manifest: Any, statement: Any) -> ControlVerification:
    """The same check for any record body that has already been verified.

    The caller must have checked the record's signature and that ``control``
    and ``identity`` are well formed (``gate_verify.authority``). The body
    needs ``identity``, ``control``, ``principal`` and ``issued_at``. Used for
    assessments here and for presence records in ``gate_verify.presence``.
    """
    control, identity = body["control"], body["identity"]
    errors: list[str] = []
    try:
        if not isinstance(manifest, (bytes, bytearray)) or not isinstance(statement, (bytes, bytearray)):
            raise _Refused("manifest and statement must be bytes")
        if hashlib.sha256(bytes(manifest)).hexdigest() != control["manifest_sha256"]:
            errors.append("the manifest is not the one the record names")
        if hashlib.sha256(bytes(statement)).hexdigest() != control["statement_sha256"]:
            errors.append("the statement is not the one the record names")
        fields = read_statement(statement)
        if read_manifest(manifest, fields["name"]) != hashlib.sha256(bytes(statement)).hexdigest():
            errors.append("the manifest does not point at this statement")
        if fields["name"] != identity["id"]:
            errors.append("the statement is for a different name")
        if not isinstance(trusted_key_hex, str) or fields["referee_key"] != trusted_key_hex.lower():
            errors.append("the statement names a different referee key")
        if fields["agent"] != body["principal"]:
            errors.append("the statement is for a different agent")
        if fields["agent_key_id"] != control["agent_key_id"]:
            errors.append("the statement names a different agent key")
        if fields["expires_at"] != control["expires_at"]:
            errors.append("the record's control expiry differs from the statement")
        issued = datetime.fromisoformat(body["issued_at"].replace("Z", "+00:00"))
        if not _time(fields["not_before"]) <= issued < _time(fields["expires_at"]):
            errors.append("the record was issued outside the statement's window")
    except _Refused as exc:
        errors.append(str(exc))
    except (ValueError, KeyError, TypeError, AttributeError):
        errors.append("field validation failed")
    step = READER_STEP.format(record=control["record"], manifest_sha256=control["manifest_sha256"],
                              name=identity["id"])
    return ControlVerification(not errors, tuple(errors), identity["id"], control["record"],
                               control["manifest_sha256"], step)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m gate_verify.name_control")
    parser.add_argument("--record", required=True, help="the assessment record (JSON)")
    parser.add_argument("--manifest", required=True, help="the control manifest bytes")
    parser.add_argument("--statement", required=True, help="the control statement bytes")
    parser.add_argument("--key", required=True, help="the referee public key hex you pinned out of band")
    args = parser.parse_args(argv)
    try:
        with open(args.record, "rb") as handle:
            record = json.loads(handle.read(1_048_577))
        with open(args.manifest, "rb") as handle:
            manifest = handle.read(_MAX_MANIFEST + 1)
        with open(args.statement, "rb") as handle:
            statement = handle.read(_MAX_STATEMENT + 1)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read the inputs: {exc}", file=sys.stderr)
        return 2
    result = verify_control(record, args.key, manifest, statement)
    print("MATCH" if result.valid else "NO MATCH")
    for error in result.errors:
        print("  - " + error)
    # Printed on every run, valid or not. This is the part only the reader can do.
    if result.reader_step:
        print(result.reader_step)
    print("Limits:")
    for limit in result.limits:
        print("  - " + limit)
    return 0 if result.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
