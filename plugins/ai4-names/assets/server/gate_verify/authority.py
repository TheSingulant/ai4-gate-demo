"""Independent offline verifier for AI4 pilot assessment envelopes.

No imports from gate_demo; a valid assessment means signed evaluation evidence,
NOT authority to execute a tool. Caller must separately pin the signing key.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from gate_verify.signed_record import verify_signed_record
from gate_verify.verify import canonical

_FIELDS = frozenset({
    "schema", "assessment_id", "tenant", "principal", "request_id", "action",
    "action_hash", "decision", "reason_code", "policy_sha256",
    "constrain_decision", "constrain_schema", "evaluator_id", "runtime_version",
    "issued_at", "expires_at", "environment", "execution_authorized",
})
# An assessment is an AI4 Signed Record v1 of this type. The fields above are
# its body; the signature, signer id and body digest live in the envelope.
RECORD_TYPE = "ai4.authority.assessment"
# v0.3 adds ``config_sha256``: the fingerprint of the customer file (tools and
# policy) the service judged under, or null when it ran the built-in demo.
# v0.2 records, issued before that field existed, still verify.
# v0.4 adds ``identity``: what the operator asserted about who the agent is,
# or null. It is always present. v0.2 and v0.3 records still verify.
# v0.5 adds ``control``: evidence that a .ai4 name's holder agreed to this
# agent key carrying the name, or null. It is always present. Non-null only
# beside an ``ai4-name`` identity. Earlier records still verify.
SCHEMA = "ai4.authority.assessment.v0.5"
SCHEMA_V0_4 = "ai4.authority.assessment.v0.4"
SCHEMA_V0_3 = "ai4.authority.assessment.v0.3"
SCHEMA_V0_2 = "ai4.authority.assessment.v0.2"
_FIELDS_BY_SCHEMA = {
    SCHEMA_V0_2: _FIELDS,
    SCHEMA_V0_3: _FIELDS | {"config_sha256"},
    SCHEMA_V0_4: _FIELDS | {"config_sha256", "identity"},
    SCHEMA: _FIELDS | {"config_sha256", "identity", "control"},
}

# Identity claim shape. Written here independently of the issuing side.
_AI4_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ai4")
_EXTERNAL_SCHEME = re.compile(r"external:[a-z][a-z0-9-]{0,31}")
_EXTERNAL_ID = re.compile(r"[!-~]{1,128}")

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_DECISIONS = frozenset({"ALLOW", "DENY", "REVISE", "REQUIRE_APPROVAL"})


def well_formed_identity(value: Any) -> bool:
    """True for null or a well-formed identity claim.

    A claim is exactly ``{scheme, id}`` with an optional ``evidence_sha256``.
    Well formed says nothing about whether the identity is genuine: the
    record carries what the operator asserted.
    """
    if value is None:
        return True
    if not isinstance(value, dict) or not {"scheme", "id"} <= set(value) <= {"scheme", "id", "evidence_sha256"}:
        return False
    scheme, ident = value["scheme"], value["id"]
    if not isinstance(scheme, str) or not isinstance(ident, str):
        return False
    if scheme == "ai4-name":
        if not _AI4_NAME.fullmatch(ident):
            return False
    elif _EXTERNAL_SCHEME.fullmatch(scheme):
        if not _EXTERNAL_ID.fullmatch(ident):
            return False
    else:
        return False
    if "evidence_sha256" in value:
        evidence = value["evidence_sha256"]
        if not isinstance(evidence, str) or not _HEX64.fullmatch(evidence):
            return False
    return True


_CONTROL_KEYS = frozenset({"scheme", "record", "record_read_by", "manifest_sha256",
                           "statement_sha256", "agent_key_id", "expires_at"})
_CONTROL_RECORD = re.compile(r"[a-z0-9]+(?:\.[a-z0-9]+){1,4}")
_CONTROL_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def well_formed_control(value: Any, identity: Any) -> bool:
    """True for null, or a well-formed control object beside an ``ai4-name`` identity.

    Well formed is about shape only. Whether the manifest and statement match
    is checked by ``gate_verify.name_control``; whether the record is on the
    name is for the reader to check on chain.
    """
    if value is None:
        return True
    if not isinstance(identity, dict) or identity.get("scheme") != "ai4-name":
        return False
    if not isinstance(value, dict) or set(value) != _CONTROL_KEYS:
        return False
    if value["scheme"] != "uns-control-record" or value["record_read_by"] != "operator":
        return False
    record = value["record"]
    if (not isinstance(record, str) or len(record) > 64 or not _CONTROL_RECORD.fullmatch(record)
            or record == "ai4.proof" or record.startswith("ai4.proof.") or record.endswith(".sha256")):
        return False
    for name in ("manifest_sha256", "statement_sha256", "agent_key_id"):
        if not isinstance(value[name], str) or not _HEX64.fullmatch(value[name]):
            return False
    expires = value["expires_at"]
    if not isinstance(expires, str) or not _CONTROL_TIME.fullmatch(expires):
        return False
    try:
        datetime.strptime(expires, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class Verification:
    valid: bool
    errors: tuple[str, ...]
    execution_authorized: bool = False

def verify_assessment(assessment: Any, trusted_key_hex: str) -> Verification:
    errors: list[str] = []
    # Envelope first: pinned key, record type, body digest and signature are
    # checked by the independent signed-record verifier before any field of
    # the body is read.
    try:
        record = verify_signed_record(assessment, trusted_key_hex, RECORD_TYPE)
    except (ValueError, TypeError):
        return Verification(False, ("trusted key rejected",))
    if not record.valid or record.body is None:
        return Verification(False, ("signed record refused: " + record.code,))
    assessment = record.body  # from here on, the verified body only
    schema = assessment.get("schema")
    expected_fields = _FIELDS_BY_SCHEMA.get(schema) if isinstance(schema, str) else None
    if expected_fields is None or set(assessment) != expected_fields:
        return Verification(False, ("assessment schema fields mismatch",))
    try:
        if schema in (SCHEMA, SCHEMA_V0_4) and not well_formed_identity(assessment["identity"]):
            errors.append("invalid identity")
        if schema == SCHEMA and not well_formed_control(assessment["control"], assessment["identity"]):
            errors.append("invalid control")
        if schema in (SCHEMA, SCHEMA_V0_4, SCHEMA_V0_3):
            fingerprint = assessment["config_sha256"]
            if fingerprint is not None and (
                    not isinstance(fingerprint, str) or not _HEX64.fullmatch(fingerprint)):
                errors.append("invalid config_sha256")
        if assessment["environment"] != "pilot" or assessment["execution_authorized"] is not False:
            errors.append("assessment must be non-executable pilot evidence")
        if assessment["decision"] not in _DECISIONS:
            errors.append("unknown decision")
        if not isinstance(assessment["reason_code"], str) or not assessment["reason_code"]:
            errors.append("invalid reason")
        if not isinstance(assessment["assessment_id"], str) or not _HEX32.fullmatch(assessment["assessment_id"]):
            errors.append("bad assessment identifier")
        for name in ("tenant", "principal", "request_id"):
            if not isinstance(assessment[name], str) or not assessment[name]:
                errors.append("invalid " + name)
        for name in ("action_hash", "policy_sha256"):
            if not isinstance(assessment[name], str) or not _HEX64.fullmatch(assessment[name]):
                errors.append("invalid " + name)
        if not isinstance(assessment["action"], dict) or set(assessment["action"]) != {"tool", "args", "target"}:
            errors.append("invalid action")
        elif hashlib.sha256(canonical(assessment["action"])).hexdigest() != assessment["action_hash"]:
            errors.append("action hash mismatch")
        if assessment["constrain_decision"] not in ("accept", "refuse", "revise", "unavailable", "execution_failed", "not_run_policy_denied"):
            errors.append("unknown Constrain decision")
        if assessment["decision"] == "ALLOW" and (
            assessment["constrain_decision"] != "accept" or
            assessment["constrain_schema"] != "0.1.0" or
            not isinstance(assessment["evaluator_id"], str) or
            not assessment["evaluator_id"]):
            errors.append("ALLOW is not supported by verified Constrain provenance")
        if assessment["decision"] == "REQUIRE_APPROVAL" and assessment["constrain_decision"] != "accept":
            errors.append("approval hold is not supported by Constrain accept")
        if assessment["decision"] == "REVISE" and assessment["constrain_decision"] != "revise":
            errors.append("revision decision mismatch")
        if assessment["constrain_decision"] != "accept" and assessment["decision"] in ("ALLOW", "REQUIRE_APPROVAL"):
            errors.append("fail-closed decision mismatch")
        # Check the types *before* calling string methods. Previously an
        # unsigned integer/null/list here raised AttributeError and caused
        # MCP tool errors or HTTP 500 rather than a fail-closed result.
        issued_raw, expires_raw = assessment["issued_at"], assessment["expires_at"]
        if not isinstance(issued_raw, str) or not isinstance(expires_raw, str):
            raise ValueError("assessment timestamps must be strings")
        issued = datetime.fromisoformat(issued_raw.replace("Z", "+00:00"))
        expiry = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
        if (issued.tzinfo is None or expiry.tzinfo is None
                or issued.utcoffset() is None or expiry.utcoffset() is None
                or not issued < expiry <= issued + timedelta(minutes=5)):
            errors.append("invalid assessment validity window")
    except (ValueError, KeyError, TypeError, UnicodeError, OverflowError, AttributeError, RecursionError):
        errors.append("canonical encoding or field validation failed")
    return Verification(valid=not errors, errors=tuple(errors))
