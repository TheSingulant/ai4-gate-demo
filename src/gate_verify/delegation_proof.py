"""Stateless request-proof verification (component B).

The proof is checked against a credential that component A has already
verified. The agent key is taken from that credential, never from the proof.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from gate_verify.delegation_common import (
    PROOF_PREFIX,
    PROOF_SCHEMA,
    CanonicalAction,
    DelegationContext,
    Err,
    Ok,
    action_hash,
    canonical_signature,
    is_hex,
    parse_strict_json,
    parse_timestamp,
    valid_audience,
    valid_request_id,
    valid_tenant,
)
from gate_verify.delegation_credential import VerifiedCredential
from gate_verify.ed25519_strict import strict_ed25519_verify
from gate_verify.verify import canonical

_TOKEN = object()


@dataclass(frozen=True)
class VerifiedProof:
    nonce: str
    agent_key_id: str
    issued_at: int
    credential_id: str
    credential_sha256: str
    action_hash: str
    request_id: str

    def __post_init__(self) -> None:
        if self._token is not _TOKEN:
            raise TypeError("verified delegation objects cannot be constructed directly")

    _token: object = field(default=None, repr=False, compare=False)


def verify_request_proof(
    raw: bytes | None,
    *,
    credential: VerifiedCredential,
    action: CanonicalAction,
    request_id: str,
    ctx: DelegationContext,
    now: int,
) -> Ok | Err:
    """Verify one request proof. Steps B1 to B7. The first failure returns."""
    try:
        return _verify_proof(
            raw,
            credential=credential,
            action=action,
            request_id=request_id,
            ctx=ctx,
            now=now,
        )
    except Exception:
        return Err("DLG_INTERNAL_ERROR", "B2")


def _verify_proof(
    raw: bytes | None,
    *,
    credential: VerifiedCredential,
    action: CanonicalAction,
    request_id: str,
    ctx: DelegationContext,
    now: int,
) -> Ok | Err:
    if not isinstance(credential, VerifiedCredential) or not isinstance(action, CanonicalAction):
        return Err("DLG_INTERNAL_ERROR", "B2")
    if raw is None or raw == b"" or raw == "":
        return Err("DLG_PROOF_MISSING", "B1")
    if not isinstance(raw, (bytes, bytearray)):
        return Err("DLG_PROOF_MALFORMED", "B2")
    try:
        document = parse_strict_json(bytes(raw))
    except (ValueError, RecursionError):
        return Err("DLG_PROOF_MALFORMED", "B2")
    fields = {
        "schema", "credential_id", "credential_sha256", "tenant", "principal", "audience",
        "agent_key_id", "request_id", "action_hash", "nonce", "issued_at", "signature",
    }
    if not isinstance(document, dict) or set(document) != fields or document["schema"] != PROOF_SCHEMA:
        return Err("DLG_PROOF_MALFORMED", "B2")
    if (
        not is_hex(document["credential_id"], 32)
        or not is_hex(document["credential_sha256"], 64)
        or not valid_tenant(document["tenant"])
        or not valid_tenant(document["principal"])
        or not valid_audience(document["audience"])
        or not is_hex(document["agent_key_id"], 64)
        or not valid_request_id(document["request_id"])
        or not is_hex(document["action_hash"], 64)
        or not is_hex(document["nonce"], 32)
        or not isinstance(document["issued_at"], str)
        or not isinstance(document["signature"], str)
    ):
        return Err("DLG_PROOF_MALFORMED", "B2")
    issued = parse_timestamp(document["issued_at"])
    signature = canonical_signature(document["signature"])
    if issued is None or signature is None:
        return Err("DLG_PROOF_MALFORMED", "B2")
    if document["agent_key_id"] != credential.agent_key_id:
        return Err("DLG_PROOF_AGENT_MISMATCH", "B3")
    body = {name: value for name, value in document.items() if name != "signature"}
    try:
        signing_input = PROOF_PREFIX + canonical(body)
    except (ValueError, RecursionError):
        return Err("DLG_PROOF_MALFORMED", "B2")
    if not strict_ed25519_verify(credential.agent_public_key, signing_input, signature):
        return Err("DLG_PROOF_BAD_SIGNATURE", "B4")
    possessed = {"agent_key_id": document["agent_key_id"]}
    if (
        document["credential_id"] != credential.credential_id
        or document["credential_sha256"] != credential.credential_sha256
        or document["tenant"] != ctx.tenant
        or document["principal"] != ctx.principal
        or document["audience"] != ctx.audience
        or document["request_id"] != request_id
    ):
        return Err("DLG_PROOF_BINDING_MISMATCH", "B5", possessed)
    if type(now) is not int or not now - 60 <= issued <= now + ctx.skew_seconds:
        return Err("DLG_PROOF_STALE", "B6", possessed)
    if document["action_hash"] != action_hash(action):
        return Err("DLG_PROOF_ACTION_MISMATCH", "B7", possessed)
    return Ok(VerifiedProof(
        nonce=document["nonce"],
        agent_key_id=document["agent_key_id"],
        issued_at=issued,
        credential_id=document["credential_id"],
        credential_sha256=document["credential_sha256"],
        action_hash=document["action_hash"],
        request_id=document["request_id"],
        _token=_TOKEN,
    ))
