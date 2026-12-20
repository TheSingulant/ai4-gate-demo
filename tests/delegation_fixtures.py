"""Deterministic Delegation v0.1 fixtures. Test-only keys, no PEM files.

Private seeds are sha256(b"ai4-test-only:<role>"). Nothing here is a production secret.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from gate_verify.delegation_admin import DelegationStateAdmin, ImportedCredential, ImportedRevocation
from gate_verify.delegation_common import (
    APPROVAL_PREFIX,
    APPROVAL_SCHEMA,
    CREDENTIAL_PREFIX,
    CREDENTIAL_SCHEMA,
    PROOF_PREFIX,
    PROOF_SCHEMA,
    REGISTRY_PREFIX,
    REGISTRY_SCHEMA,
    REVOCATION_PREFIX,
    REVOCATION_SCHEMA,
    DelegationContext,
    action_hash,
    canonical_signature,
    derive_action,
    format_timestamp,
    sha256_hex,
    sha256_prefixed,
)
from gate_verify.delegation_credential import PrincipalRegistry, load_principal_registry
from gate_verify.delegation_gate import DelegationGate
from gate_verify.delegation_state import SqliteDelegationState
from gate_verify.verify import canonical

TENANT = "acme"
PRINCIPAL = "alice"
AUDIENCE = "ai4-authority-pilot/acme/alice"
ACTIVATED = "2026-09-01T00:00:00Z"
ISSUED = "2026-10-28T20:00:00Z"
EXPIRES = "2026-10-28T21:00:00Z"


def epoch(text: str) -> int:
    from gate_verify.delegation_common import parse_timestamp
    value = parse_timestamp(text)
    if value is None:
        raise ValueError(text)
    return value


NOW = epoch(ISSUED) + 60
NOT_BEFORE = epoch(ISSUED)
EXPIRES_AT = epoch(EXPIRES)


def seed_for(role: str) -> bytes:
    return hashlib.sha256(b"ai4-test-only:" + role.encode("ascii")).digest()


def private_key(role: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed_for(role))


def public_key(role: str) -> bytes:
    return private_key(role).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_id(raw: bytes) -> str:
    return sha256_hex(raw)


def b64_sig(sig: bytes) -> str:
    text = base64.b64encode(sig).decode("ascii")
    if canonical_signature(text) is None:
        raise RuntimeError("signature encoding is not canonical")
    return text


def sign(role: str, prefix: bytes, body: dict[str, Any]) -> str:
    return b64_sig(private_key(role).sign(prefix + canonical(body)))


def context(**overrides: Any) -> DelegationContext:
    data: dict[str, Any] = {
        "tenant": TENANT,
        "principal": PRINCIPAL,
        "audience": AUDIENCE,
        "skew_seconds": 0,
        "forbidden_keys": frozenset({
            public_key("authority"),
            public_key("meter"),
            public_key("approval"),
        }),
    }
    data.update(overrides)
    if "forbidden_keys" in overrides and not isinstance(overrides["forbidden_keys"], frozenset):
        data["forbidden_keys"] = frozenset(overrides["forbidden_keys"])
    return DelegationContext(
        tenant=data["tenant"],
        principal=data["principal"],
        audience=data["audience"],
        skew_seconds=data["skew_seconds"],
        forbidden_keys=data["forbidden_keys"],
        min_revocation_sequence=data.get("min_revocation_sequence", 0),
        min_principal_epoch=data.get("min_principal_epoch", 0),
        min_registry_version=data.get("min_registry_version", 1),
        max_credential_ids=data.get("max_credential_ids", 10_000_000),
    )


def registry_key(
    role: str,
    *,
    epoch_number: int,
    status: str = "active",
    activated_at: str = ACTIVATED,
    retired_at: str | None = None,
    revoked_at: str | None = None,
) -> dict[str, Any]:
    raw = public_key(role)
    return {
        "principal_key_id": key_id(raw),
        "public_key": raw.hex(),
        "epoch": epoch_number,
        "status": status,
        "activated_at": activated_at,
        "retired_at": retired_at,
        "revoked_at": revoked_at,
    }


def registry_document(keys: list[dict[str, Any]], *, version: int = 1, tenant: str = TENANT,
                      principal: str = PRINCIPAL, audience: str = AUDIENCE) -> dict[str, Any]:
    ordered = sorted(keys, key=lambda item: item["epoch"])
    return {
        "schema": REGISTRY_SCHEMA,
        "tenant": tenant,
        "principal": principal,
        "audience": audience,
        "registry_version": version,
        "keys": ordered,
    }


def registry_bytes(document: dict[str, Any]) -> bytes:
    return canonical(document)


def registry_digest(document: dict[str, Any]) -> str:
    return sha256_prefixed(REGISTRY_PREFIX, canonical(document))


def baseline_registry() -> dict[str, Any]:
    return registry_document([registry_key("principal-epoch-1", epoch_number=1)])


def approval_document(
    *,
    action: str,
    store_id: str,
    previous: str,
    new: str,
    version: int,
    clears: str | None,
    approved_at: str,
    reason: str,
    tenant: str = TENANT,
    principal: str = PRINCIPAL,
    audience: str = AUDIENCE,
) -> dict[str, Any]:
    body = {
        "schema": APPROVAL_SCHEMA,
        "action": action,
        "store_id": store_id,
        "tenant": tenant,
        "principal": principal,
        "audience": audience,
        "previous_registry_sha256": previous,
        "new_registry_sha256": new,
        "new_registry_version": version,
        "clears_latch_evidence_id": clears,
        "approved_at": approved_at,
        "approval_key_id": key_id(public_key("approval")),
        "reason": reason,
    }
    body["signature"] = sign("approval", APPROVAL_PREFIX, body)
    return body


def approval_bytes(document: dict[str, Any]) -> bytes:
    return canonical(document)


def scope(tool: str, args: dict[str, dict[str, str]]) -> dict[str, Any]:
    return {"tool": tool, "args": args}


def sort_scopes(scopes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(scopes, key=lambda item: canonical(item))


READ_SCOPE = scope("read_file", {"path": {"eq": "README.md"}})
WRITE_CONTENT = "delegated file body"
WRITE_SCOPE = scope("write_file", {
    "path": {"eq": "src/gate_demo/tools.py"},
    "content": {"sha256": hashlib.sha256(WRITE_CONTENT.encode("utf-8")).hexdigest()},
})


def credential_document(
    *,
    credential_id: str = "3f6c0a9e5b2d4c18a7e90f1b2c3d4e5f",
    scopes: list[dict[str, Any]] | None = None,
    role: str = "principal-epoch-1",
    epoch_number: int = 1,
    agent_role: str = "agent",
    issued_at: str = ISSUED,
    not_before: str = ISSUED,
    expires_at: str = EXPIRES,
    audience: str = AUDIENCE,
    tenant: str = TENANT,
    principal: str = PRINCIPAL,
    execution_authorized: bool = False,
    alg: str = "Ed25519",
) -> dict[str, Any]:
    agent = public_key(agent_role)
    signer = public_key(role)
    body: dict[str, Any] = {
        "schema": CREDENTIAL_SCHEMA,
        "credential_id": credential_id,
        "alg": alg,
        "issuer": {
            "tenant": tenant,
            "principal": principal,
            "principal_key_id": key_id(signer),
            "principal_epoch": epoch_number,
            "label": "architect.ai4",
        },
        "subject": {
            "agent_id": "coder-01",
            "agent_public_key": agent.hex(),
            "agent_key_id": key_id(agent),
            "label": None,
        },
        "audience": audience,
        "scopes": sort_scopes(list(scopes if scopes is not None else [READ_SCOPE, WRITE_SCOPE])),
        "issued_at": issued_at,
        "not_before": not_before,
        "expires_at": expires_at,
        "execution_authorized": execution_authorized,
    }
    body["signature"] = sign(role, CREDENTIAL_PREFIX, body)
    return body


def credential_bytes(document: dict[str, Any]) -> bytes:
    return canonical(document)


def credential_sha256(document: dict[str, Any]) -> str:
    body = {key: value for key, value in document.items() if key != "signature"}
    return sha256_prefixed(CREDENTIAL_PREFIX, canonical(body))


def proof_document(
    credential: dict[str, Any],
    *,
    tool: str = "read_file",
    args: dict[str, str] | None = None,
    nonce: str = "00112233445566778899aabbccddeeff",
    request_id: str = "request-baseline-0001",
    issued_at: str = ISSUED,
    agent_role: str = "agent",
) -> dict[str, Any]:
    if args is None:
        args = {"path": "README.md"}
    derived = derive_action(tool, args)
    if not isinstance(derived, type(derived)) or not hasattr(derived, "value"):
        raise RuntimeError("action rejected")
    from gate_verify.delegation_common import Ok
    if not isinstance(derived, Ok):
        raise RuntimeError(derived.code)
    body = {
        "schema": PROOF_SCHEMA,
        "credential_id": credential["credential_id"],
        "credential_sha256": credential_sha256(credential),
        "tenant": credential["issuer"]["tenant"],
        "principal": credential["issuer"]["principal"],
        "audience": credential["audience"],
        "agent_key_id": key_id(public_key(agent_role)),
        "request_id": request_id,
        "action_hash": action_hash(derived.value),
        "nonce": nonce,
        "issued_at": issued_at,
    }
    body["signature"] = sign(agent_role, PROOF_PREFIX, body)
    return body


def proof_bytes(document: dict[str, Any]) -> bytes:
    return canonical(document)


def snapshot_document(
    *,
    sequence: int = 5,
    role: str = "principal-epoch-1",
    epoch_number: int = 1,
    min_epoch: int = 1,
    revoked: list[str] | None = None,
    issued_at: str = ISSUED,
    next_update: str = EXPIRES,
    tenant: str = TENANT,
    principal: str = PRINCIPAL,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": REVOCATION_SCHEMA,
        "tenant": tenant,
        "principal": principal,
        "principal_key_id": key_id(public_key(role)),
        "principal_epoch": epoch_number,
        "sequence": sequence,
        "min_principal_epoch": min_epoch,
        "revoked_credential_ids": sorted(revoked or []),
        "issued_at": issued_at,
        "next_update": next_update,
    }
    body["signature"] = sign(role, REVOCATION_PREFIX, body)
    return body


def snapshot_bytes(document: dict[str, Any]) -> bytes:
    return canonical(document)


@dataclass
class World:
    ctx: DelegationContext
    registry_doc: dict[str, Any]
    registry_raw: bytes
    registry: PrincipalRegistry
    gate: DelegationGate
    state: SqliteDelegationState
    path: Path
    store_id: str
    credential: dict[str, Any]
    proof: dict[str, Any]
    snapshot: dict[str, Any]


def build_world(
    tmp: Path,
    *,
    credential_id: str = "3f6c0a9e5b2d4c18a7e90f1b2c3d4e5f",
    nonce: str = "00112233445566778899aabbccddeeff",
    request_id: str = "request-baseline-0001",
    ingest: bool = True,
    ctx: DelegationContext | None = None,
    issued_ids: list[ImportedCredential] | None = None,
    revoked_ids: list[ImportedRevocation] | None = None,
    min_revocation_sequence: int = 0,
    min_principal_epoch: int = 0,
) -> World:
    ctx = ctx or context()
    document = baseline_registry()
    raw = registry_bytes(document)
    store_id = "a" * 32
    genesis = approval_document(
        action="registry_change",
        store_id=store_id,
        previous="0" * 64,
        new=registry_digest(document),
        version=1,
        clears=None,
        approved_at="2026-10-28T19:00:00Z",
        reason="genesis",
    )
    path = tmp / "delegation_state.sqlite3"
    DelegationStateAdmin.initialize(
        path,
        store_id=store_id,
        genesis_approval_raw=approval_bytes(genesis),
        tenant=ctx.tenant,
        principal=ctx.principal,
        audience=ctx.audience,
        approval_public_key=public_key("approval"),
        registry_raw=raw,
        min_revocation_sequence=min_revocation_sequence,
        min_principal_epoch=min_principal_epoch,
        issued_ids=issued_ids or [],
        revoked_ids=revoked_ids or [],
        now=NOW,
        forbidden_keys=frozenset(key for key in ctx.forbidden_keys if key != public_key("approval")),
    )
    gate = DelegationGate.open(path, registry_raw=raw, ctx=ctx, forbidden_keys=ctx.forbidden_keys)
    loaded = load_principal_registry(raw, forbidden_keys=frozenset(set(ctx.forbidden_keys) | {public_key("approval")}))
    cred = credential_document(credential_id=credential_id)
    proof = proof_document(cred, nonce=nonce, request_id=request_id, issued_at=format_timestamp(NOW))
    snap = snapshot_document()
    if ingest:
        result = gate.ingest_revocation(snapshot_bytes(snap), NOW)
        if not result.ok:
            raise RuntimeError(result.code)
    return World(ctx, document, raw, loaded, gate, gate.state, path, store_id, cred, proof, snap)


def reload_gate(world: World, *, registry_raw: bytes | None = None, ctx: DelegationContext | None = None) -> DelegationGate:
    world.state.close()
    gate = DelegationGate.open(
        world.path,
        registry_raw=registry_raw if registry_raw is not None else world.registry_raw,
        ctx=ctx or world.ctx,
        forbidden_keys=(ctx or world.ctx).forbidden_keys,
    )
    world.gate = gate
    world.state = gate.state
    return gate


def resign(document: dict[str, Any], role: str, prefix: bytes) -> bytes:
    body = {key: value for key, value in document.items() if key != "signature"}
    body["signature"] = sign(role, prefix, body)
    return canonical(body)


def fresh_proof(
    credential: dict[str, Any],
    *,
    nonce: str,
    request_id: str,
    now: int,
    tool: str = "read_file",
    args: dict[str, str] | None = None,
    agent_role: str = "agent",
) -> bytes:
    return proof_bytes(proof_document(
        credential,
        tool=tool,
        args=args,
        nonce=nonce,
        request_id=request_id,
        issued_at=format_timestamp(now),
        agent_role=agent_role,
    ))


def assert_rejected(gate: DelegationGate, decision: Any, internal: str) -> str | None:
    from gate_verify.delegation_common import external_code_for
    external, got, step = decision_codes(gate, decision)
    assert decision.permitted is False
    assert decision.execution_authorized is False
    assert got == internal, (internal, got, step, decision.external_code)
    assert external == external_code_for(internal)
    assert decision.credential_id is None
    assert decision.agent_key_id is None
    return step


def assert_permitted(gate: DelegationGate, decision: Any) -> dict[str, Any]:
    assert decision.permitted is True
    assert decision.external_code is None
    assert decision.execution_authorized is False
    row = gate.state.read_evidence(decision.evidence_id)
    assert row is not None and row["outcome"] == "accepted"
    assert row["execution_authorized"] is False
    return row


def decision_codes(gate: DelegationGate, decision: Any) -> tuple[str | None, str | None, str | None]:
    """Return (external, internal, step) from the decision and its evidence row."""
    if decision.permitted:
        row = gate.state.read_evidence(decision.evidence_id)
        return None, None, row.get("step") if row else None
    row = gate.state.read_evidence(decision.evidence_id)
    if row is None:
        return decision.external_code, None, None
    return decision.external_code, row.get("internal_code"), row.get("step")
