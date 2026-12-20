"""Stateless delegation credential, registry, approval, and snapshot verification.

Component A. No filesystem, clock, network, or SQLite access. ``now`` is an
integer supplied by the caller. Verified objects cannot be constructed except
by the functions in this module.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from gate_verify.ed25519_strict import strict_ed25519_verify, validate_ed25519_public_key
from gate_verify.verify import canonical
from gate_verify.delegation_common import (
    APPROVAL_PREFIX,
    APPROVAL_SCHEMA,
    CREDENTIAL_PREFIX,
    CREDENTIAL_SCHEMA,
    EPOCH_MAX,
    MAX_REASON_CHARS,
    MAX_REGISTRY_KEYS,
    MAX_REVOKED_IDS,
    MAX_SCOPES,
    MAX_SNAPSHOT_LIFETIME,
    REGISTRY_PREFIX,
    REGISTRY_SCHEMA,
    REVOCATION_PREFIX,
    REVOCATION_SCHEMA,
    SAFE_INT,
    TOOL_SPECS,
    ZERO_DIGEST,
    DelegationContext,
    Err,
    Ok,
    canonical_signature,
    grammar_ok,
    is_hex,
    is_int_in,
    parse_strict_json,
    parse_timestamp,
    sha256_hex,
    sha256_prefixed,
    valid_agent_id,
    valid_audience,
    valid_label,
    valid_tenant,
)

_TOKEN = object()


def _guard(token: object) -> None:
    if token is not _TOKEN:
        raise TypeError("verified delegation objects cannot be constructed directly")


@dataclass(frozen=True)
class RegistryKey:
    principal_key_id: str
    public_key: bytes
    epoch: int
    status: str
    activated_at: int
    retired_at: int | None
    revoked_at: int | None

    def __post_init__(self) -> None:
        _guard(self._token)

    _token: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class PrincipalRegistry:
    tenant: str
    principal: str
    audience: str
    registry_version: int
    keys: tuple[RegistryKey, ...]
    canonical_document: bytes

    def __post_init__(self) -> None:
        _guard(self._token)

    _token: object = field(default=None, repr=False, compare=False)

    def digest(self) -> str:
        return sha256_prefixed(REGISTRY_PREFIX, self.canonical_document)

    def by_id(self, principal_key_id: str) -> RegistryKey | None:
        for item in self.keys:
            if item.principal_key_id == principal_key_id:
                return item
        return None

    def active_key(self) -> RegistryKey:
        for item in self.keys:
            if item.status == "active":
                return item
        raise RuntimeError("registry has no active key")

    def public_keys(self) -> frozenset[bytes]:
        return frozenset(item.public_key for item in self.keys)


@dataclass(frozen=True)
class ParsedScope:
    tool: str
    constraints: tuple[tuple[str, str, str], ...]
    canonical_bytes: bytes


@dataclass(frozen=True)
class VerifiedCredential:
    credential_id: str
    credential_sha256: str
    principal_key_id: str
    principal_epoch: int
    agent_public_key: bytes
    agent_key_id: str
    scopes: tuple[ParsedScope, ...]
    not_before: int
    expires_at: int

    def __post_init__(self) -> None:
        _guard(self._token)

    _token: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class VerifiedSnapshot:
    tenant: str
    principal: str
    principal_key_id: str
    principal_epoch: int
    sequence: int
    min_principal_epoch: int
    revoked_credential_ids: tuple[str, ...]
    issued_at: int
    next_update: int
    snapshot_sha256: str
    snapshot_body_sha256: str
    raw: bytes

    def __post_init__(self) -> None:
        _guard(self._token)

    _token: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class VerifiedApproval:
    action: str
    store_id: str
    tenant: str
    principal: str
    audience: str
    previous_registry_sha256: str
    new_registry_sha256: str
    new_registry_version: int
    clears_latch_evidence_id: str | None
    approved_at: int
    approval_key_id: str
    reason: str
    raw: bytes
    approval_sha256: str

    def __post_init__(self) -> None:
        _guard(self._token)

    _token: object = field(default=None, repr=False, compare=False)


def registry_sha256(registry: PrincipalRegistry) -> str:
    return registry.digest()


def _exact_keys(value: Any, keys: set[str]) -> bool:
    return isinstance(value, dict) and set(value) == keys


def _parse_object(raw: bytes) -> tuple[dict[str, Any] | None, str | None]:
    try:
        value = parse_strict_json(raw)
    except (ValueError, RecursionError):
        return None, "malformed"
    if not isinstance(value, dict):
        return None, "malformed"
    return value, None


def load_principal_registry(raw: bytes, *, forbidden_keys: frozenset[bytes] = frozenset()) -> PrincipalRegistry:
    """Load one principal registry or raise ``DelegationError``.

    A key that fails section 4.2 raises with that ``DLG_KEY_*`` code (D-C03).
    Every other refusal uses ``DLG_REGISTRY_INVALID``.
    """
    from gate_verify.delegation_common import DelegationError

    try:
        return _load_registry(raw, forbidden_keys, DelegationError)
    except DelegationError:
        raise
    except (ValueError, TypeError, RecursionError) as exc:
        raise DelegationError("DLG_REGISTRY_INVALID", "unreadable registry") from exc


def _load_registry(raw: bytes, forbidden_keys: frozenset[bytes], error_type: type) -> PrincipalRegistry:
    document, problem = _parse_object(raw)
    if document is None:
        raise error_type("DLG_REGISTRY_INVALID", problem or "malformed")
    keys_set = {
        "schema", "tenant", "principal", "audience", "registry_version", "keys",
    }
    if not _exact_keys(document, keys_set):
        raise error_type("DLG_REGISTRY_INVALID", "fields")
    if document["schema"] != REGISTRY_SCHEMA:
        raise error_type("DLG_REGISTRY_INVALID", "schema")
    if not valid_tenant(document["tenant"]) or not valid_tenant(document["principal"]):
        raise error_type("DLG_REGISTRY_INVALID", "principal")
    if not valid_audience(document["audience"]):
        raise error_type("DLG_REGISTRY_INVALID", "audience")
    if not is_int_in(document["registry_version"], 1, SAFE_INT):
        raise error_type("DLG_REGISTRY_INVALID", "version")
    entries = document["keys"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_REGISTRY_KEYS:
        raise error_type("DLG_REGISTRY_INVALID", "keys")
    parsed: list[RegistryKey] = []
    epochs: list[int] = []
    seen_keys: set[bytes] = set()
    key_fields = {
        "principal_key_id", "public_key", "epoch", "status",
        "activated_at", "retired_at", "revoked_at",
    }
    for entry in entries:
        if not _exact_keys(entry, key_fields):
            raise error_type("DLG_REGISTRY_INVALID", "key fields")
        if not is_hex(entry["public_key"], 64) or not is_hex(entry["principal_key_id"], 64):
            raise error_type("DLG_REGISTRY_INVALID", "key id")
        if not is_int_in(entry["epoch"], 1, EPOCH_MAX):
            raise error_type("DLG_REGISTRY_INVALID", "epoch")
        if entry["status"] not in ("active", "retired", "revoked"):
            raise error_type("DLG_REGISTRY_INVALID", "status")
        raw_key = bytes.fromhex(entry["public_key"])
        if hashlib.sha256(raw_key).hexdigest() != entry["principal_key_id"]:
            raise error_type("DLG_REGISTRY_INVALID", "key id mismatch")
        outcome = validate_ed25519_public_key(raw_key)
        if not outcome.ok:
            raise error_type(outcome.code or "DLG_KEY_LENGTH", "registry key")
        if raw_key in forbidden_keys or raw_key in seen_keys:
            raise error_type("DLG_REGISTRY_INVALID", "forbidden or duplicate key")
        seen_keys.add(raw_key)
        activated = parse_timestamp(entry["activated_at"])
        if activated is None:
            raise error_type("DLG_REGISTRY_INVALID", "activated_at")
        retired = entry["retired_at"]
        revoked = entry["revoked_at"]
        retired_at = None if retired is None else parse_timestamp(retired)
        revoked_at = None if revoked is None else parse_timestamp(revoked)
        if retired is not None and retired_at is None:
            raise error_type("DLG_REGISTRY_INVALID", "retired_at")
        if revoked is not None and revoked_at is None:
            raise error_type("DLG_REGISTRY_INVALID", "revoked_at")
        status = entry["status"]
        if status == "active":
            if retired is not None or revoked is not None:
                raise error_type("DLG_REGISTRY_INVALID", "active timestamps")
        elif status == "retired":
            if retired_at is None or revoked is not None or not activated <= retired_at:
                raise error_type("DLG_REGISTRY_INVALID", "retired timestamps")
        else:
            if revoked_at is None or not activated <= revoked_at:
                raise error_type("DLG_REGISTRY_INVALID", "revoked timestamps")
            if retired_at is not None and not activated <= retired_at <= revoked_at:
                raise error_type("DLG_REGISTRY_INVALID", "revoked timestamps")
        epochs.append(entry["epoch"])
        parsed.append(RegistryKey(
            principal_key_id=entry["principal_key_id"],
            public_key=raw_key,
            epoch=entry["epoch"],
            status=status,
            activated_at=activated,
            retired_at=retired_at,
            revoked_at=revoked_at,
            _token=_TOKEN,
        ))
    if epochs != sorted(epochs) or len(set(epochs)) != len(epochs):
        raise error_type("DLG_REGISTRY_INVALID", "epoch order")
    active = [item for item in parsed if item.status == "active"]
    if len(active) != 1 or active[0].epoch != max(epochs):
        raise error_type("DLG_REGISTRY_INVALID", "active key")
    try:
        encoded = canonical(document)
    except (ValueError, RecursionError) as exc:
        raise error_type("DLG_REGISTRY_INVALID", "canonical") from exc
    return PrincipalRegistry(
        tenant=document["tenant"],
        principal=document["principal"],
        audience=document["audience"],
        registry_version=document["registry_version"],
        keys=tuple(parsed),
        canonical_document=encoded,
        _token=_TOKEN,
    )


def _scope_ok(scope: Any) -> ParsedScope | None:
    if not _exact_keys(scope, {"tool", "args"}):
        return None
    tool = scope["tool"]
    spec = TOOL_SPECS.get(tool) if isinstance(tool, str) else None
    if spec is None or not isinstance(scope["args"], dict):
        return None
    constraints = scope["args"]
    names = set(constraints)
    if any(spec.arg(name) is None for name in names):
        return None
    for arg in spec.args:
        if arg.required and arg.name not in names:
            return None
    parsed: list[tuple[str, str, str]] = []
    for name, constraint in constraints.items():
        arg = spec.arg(name)
        assert arg is not None
        if not isinstance(constraint, dict) or len(constraint) != 1:
            return None
        op, value = next(iter(constraint.items()))
        if op not in arg.ops or not isinstance(value, str):
            return None
        if op == "eq":
            if not grammar_ok(arg.grammar, value):
                return None
        elif op == "sha256":
            if not is_hex(value, 64):
                return None
        else:
            return None
        parsed.append((name, op, value))
    try:
        encoded = canonical(scope)
    except (ValueError, RecursionError):
        return None
    parsed.sort()
    return ParsedScope(tool=tool, constraints=tuple(parsed), canonical_bytes=encoded)


def verify_credential(
    raw: bytes | None,
    *,
    registry: PrincipalRegistry,
    ctx: DelegationContext,
    now: int,
) -> Ok | Err:
    """Verify one credential. Steps A1 to A12. The first failure returns."""
    try:
        return _verify_credential(raw, registry=registry, ctx=ctx, now=now)
    except Exception:
        return Err("DLG_INTERNAL_ERROR", "A2")


def _verify_credential(
    raw: bytes | None,
    *,
    registry: PrincipalRegistry,
    ctx: DelegationContext,
    now: int,
) -> Ok | Err:
    if raw is None or raw == b"" or raw == "":
        return Err("DLG_CRED_MISSING", "A1")
    if not isinstance(raw, (bytes, bytearray)):
        return Err("DLG_CRED_MALFORMED", "A2")
    document, _problem = _parse_object(bytes(raw))
    if document is None:
        return Err("DLG_CRED_MALFORMED", "A2")
    top = {
        "schema", "credential_id", "alg", "issuer", "subject", "audience", "scopes",
        "issued_at", "not_before", "expires_at", "execution_authorized", "signature",
    }
    if not _exact_keys(document, top):
        return Err("DLG_CRED_MALFORMED", "A2")
    issuer = document["issuer"]
    subject = document["subject"]
    if not _exact_keys(issuer, {"tenant", "principal", "principal_key_id", "principal_epoch", "label"}):
        return Err("DLG_CRED_MALFORMED", "A2")
    if not _exact_keys(subject, {"agent_id", "agent_public_key", "agent_key_id", "label"}):
        return Err("DLG_CRED_MALFORMED", "A2")
    if document["schema"] != CREDENTIAL_SCHEMA or document["execution_authorized"] is not False:
        return Err("DLG_CRED_MALFORMED", "A2")
    if not valid_label(issuer["label"]) or not valid_label(subject["label"]):
        return Err("DLG_CRED_MALFORMED", "A2")
    if not isinstance(document["alg"], str):
        return Err("DLG_CRED_MALFORMED", "A2")
    if document["alg"] != "Ed25519":
        return Err("DLG_CRED_UNSUPPORTED_ALG", "A3")
    if (
        not is_hex(document["credential_id"], 32)
        or not valid_tenant(issuer["tenant"])
        or not valid_tenant(issuer["principal"])
        or not is_hex(issuer["principal_key_id"], 64)
        or not is_int_in(issuer["principal_epoch"], 1, EPOCH_MAX)
        or not valid_agent_id(subject["agent_id"])
        or not is_hex(subject["agent_public_key"], 64)
        or not is_hex(subject["agent_key_id"], 64)
        or not valid_audience(document["audience"])
        or not isinstance(document["scopes"], list)
        or not isinstance(document["issued_at"], str)
        or not isinstance(document["not_before"], str)
        or not isinstance(document["expires_at"], str)
        or not isinstance(document["signature"], str)
    ):
        return Err("DLG_CRED_MALFORMED", "A4")
    issued = parse_timestamp(document["issued_at"])
    not_before = parse_timestamp(document["not_before"])
    expires = parse_timestamp(document["expires_at"])
    if issued is None or not_before is None or expires is None:
        return Err("DLG_CRED_MALFORMED", "A4")
    if not issued <= not_before < expires or expires - issued > 3600:
        return Err("DLG_CRED_MALFORMED", "A4")
    agent_raw = bytes.fromhex(subject["agent_public_key"])
    if subject["agent_key_id"] != sha256_hex(agent_raw):
        return Err("DLG_CRED_MALFORMED", "A4")
    signature = canonical_signature(document["signature"])
    if signature is None:
        return Err("DLG_CRED_MALFORMED", "A4")
    scopes_in = document["scopes"]
    if not 1 <= len(scopes_in) <= MAX_SCOPES:
        return Err("DLG_CRED_SCOPE_MALFORMED", "A4")
    scopes: list[ParsedScope] = []
    for item in scopes_in:
        parsed = _scope_ok(item)
        if parsed is None:
            return Err("DLG_CRED_SCOPE_MALFORMED", "A4")
        scopes.append(parsed)
    blobs = [item.canonical_bytes for item in scopes]
    if blobs != sorted(blobs) or len(set(blobs)) != len(blobs):
        return Err("DLG_CRED_SCOPE_MALFORMED", "A4")
    outcome = validate_ed25519_public_key(agent_raw)
    if not outcome.ok:
        return Err(outcome.code or "DLG_KEY_LENGTH", "A5")
    forbidden = set(ctx.forbidden_keys) | set(registry.public_keys())
    if agent_raw in forbidden:
        return Err("DLG_CRED_AGENT_KEY_FORBIDDEN", "A5")
    if issuer["tenant"] != ctx.tenant or issuer["principal"] != ctx.principal:
        return Err("DLG_CRED_CROSS_PRINCIPAL", "A6")
    key = registry.by_id(issuer["principal_key_id"])
    if key is None:
        return Err("DLG_CRED_UNKNOWN_PRINCIPAL_KEY", "A7")
    if issuer["principal_epoch"] != key.epoch or issued < key.activated_at:
        return Err("DLG_CRED_EPOCH_MISMATCH", "A8")
    if key.status == "revoked":
        return Err("DLG_CRED_PRINCIPAL_KEY_REVOKED", "A8")
    if key.status == "retired":
        if key.retired_at is None or issued >= key.retired_at:
            return Err("DLG_CRED_PRINCIPAL_KEY_RETIRED", "A8")
    elif key.status != "active":
        return Err("DLG_CRED_EPOCH_MISMATCH", "A8")
    body = {name: value for name, value in document.items() if name != "signature"}
    try:
        signing_input = CREDENTIAL_PREFIX + canonical(body)
    except (ValueError, RecursionError):
        return Err("DLG_CRED_MALFORMED", "A4")
    if not strict_ed25519_verify(key.public_key, signing_input, signature):
        return Err("DLG_CRED_BAD_SIGNATURE", "A9")
    signed = {
        "credential_id": document["credential_id"],
        "credential_sha256": sha256_hex(signing_input),
    }
    if document["audience"] != ctx.audience:
        return Err("DLG_CRED_WRONG_AUDIENCE", "A10", signed)
    if type(now) is not int:
        return Err("DLG_INTERNAL_ERROR", "A11", signed)
    if now < not_before - ctx.skew_seconds:
        return Err("DLG_CRED_NOT_YET_VALID", "A11", signed)
    if now >= expires:
        return Err("DLG_CRED_EXPIRED", "A12", signed)
    return Ok(VerifiedCredential(
        credential_id=document["credential_id"],
        credential_sha256=sha256_hex(signing_input),
        principal_key_id=key.principal_key_id,
        principal_epoch=key.epoch,
        agent_public_key=agent_raw,
        agent_key_id=subject["agent_key_id"],
        scopes=tuple(scopes),
        not_before=not_before,
        expires_at=expires,
        _token=_TOKEN,
    ))


def verify_revocation_snapshot(
    raw: bytes,
    *,
    registry: PrincipalRegistry,
    ctx: DelegationContext,
    now: int,
    require_fresh: bool = True,
    require_signer_active: bool = True,
) -> Ok | Err:
    """Verify a revocation snapshot (section 8.2). Freshness and active-signer checks are optional."""
    try:
        return _verify_snapshot(
            raw,
            registry=registry,
            ctx=ctx,
            now=now,
            require_fresh=require_fresh,
            require_signer_active=require_signer_active,
        )
    except Exception:
        return Err("DLG_INTERNAL_ERROR", "I1")


def _verify_snapshot(
    raw: bytes,
    *,
    registry: PrincipalRegistry,
    ctx: DelegationContext,
    now: int,
    require_fresh: bool,
    require_signer_active: bool,
) -> Ok | Err:
    if not isinstance(raw, (bytes, bytearray)) or raw == b"":
        return Err("DLG_REVOCATION_INVALID", "I1")
    document, _problem = _parse_object(bytes(raw))
    if document is None:
        return Err("DLG_REVOCATION_INVALID", "I1")
    fields = {
        "schema", "tenant", "principal", "principal_key_id", "principal_epoch",
        "sequence", "min_principal_epoch", "revoked_credential_ids",
        "issued_at", "next_update", "signature",
    }
    if not _exact_keys(document, fields) or document["schema"] != REVOCATION_SCHEMA:
        return Err("DLG_REVOCATION_INVALID", "I1")
    if (
        not valid_tenant(document["tenant"])
        or not valid_tenant(document["principal"])
        or not is_hex(document["principal_key_id"], 64)
        or not is_int_in(document["principal_epoch"], 1, EPOCH_MAX)
        or not is_int_in(document["min_principal_epoch"], 1, EPOCH_MAX)
        or not is_int_in(document["sequence"], 0, SAFE_INT)
        or not isinstance(document["revoked_credential_ids"], list)
        or not isinstance(document["issued_at"], str)
        or not isinstance(document["next_update"], str)
        or not isinstance(document["signature"], str)
    ):
        return Err("DLG_REVOCATION_INVALID", "I1")
    if document["min_principal_epoch"] > document["principal_epoch"]:
        return Err("DLG_REVOCATION_INVALID", "I1")
    revoked = document["revoked_credential_ids"]
    if len(revoked) > MAX_REVOKED_IDS or any(not is_hex(item, 32) for item in revoked):
        return Err("DLG_REVOCATION_INVALID", "I1")
    if list(revoked) != sorted(revoked) or len(set(revoked)) != len(revoked):
        return Err("DLG_REVOCATION_INVALID", "I1")
    issued = parse_timestamp(document["issued_at"])
    nxt = parse_timestamp(document["next_update"])
    if issued is None or nxt is None or not issued < nxt <= issued + MAX_SNAPSHOT_LIFETIME:
        return Err("DLG_REVOCATION_INVALID", "I1")
    signature = canonical_signature(document["signature"])
    if signature is None:
        return Err("DLG_REVOCATION_INVALID", "I1")
    if document["tenant"] != ctx.tenant or document["principal"] != ctx.principal:
        return Err("DLG_REVOCATION_INVALID", "I1")
    key = registry.by_id(document["principal_key_id"])
    if key is None:
        return Err("DLG_REVOCATION_INVALID", "I1")
    if require_signer_active and key.status != "active":
        return Err("DLG_REVOCATION_SIGNER_NOT_ACTIVE", "I1")
    if document["principal_epoch"] != key.epoch:
        return Err("DLG_REVOCATION_INVALID", "I1")
    body = {name: value for name, value in document.items() if name != "signature"}
    try:
        body_bytes = canonical(body)
        full_bytes = canonical(document)
    except (ValueError, RecursionError):
        return Err("DLG_REVOCATION_INVALID", "I1")
    if not strict_ed25519_verify(key.public_key, REVOCATION_PREFIX + body_bytes, signature):
        return Err("DLG_REVOCATION_INVALID", "I1")
    if require_fresh:
        if type(now) is not int or not issued - ctx.skew_seconds <= now < nxt:
            return Err("DLG_REVOCATION_STALE", "I1")
    return Ok(VerifiedSnapshot(
        tenant=document["tenant"],
        principal=document["principal"],
        principal_key_id=key.principal_key_id,
        principal_epoch=key.epoch,
        sequence=document["sequence"],
        min_principal_epoch=document["min_principal_epoch"],
        revoked_credential_ids=tuple(revoked),
        issued_at=issued,
        next_update=nxt,
        snapshot_sha256=sha256_prefixed(REVOCATION_PREFIX, full_bytes),
        snapshot_body_sha256=sha256_prefixed(REVOCATION_PREFIX, body_bytes),
        raw=bytes(raw),
        _token=_TOKEN,
    ))


def match_scope(cred: VerifiedCredential, action: Any) -> Ok | Err:
    """Return the first matching scope index in canonical order (section 6.5)."""
    try:
        if not isinstance(cred, VerifiedCredential):
            return Err("DLG_INTERNAL_ERROR", "M1")
        tool = action.tool if hasattr(action, "tool") else action["tool"]
        args = dict(action.args) if hasattr(action, "args") else dict(action["args"])
        for index, scope in enumerate(cred.scopes):
            if scope.tool != tool:
                continue
            matched = True
            for name, op, value in scope.constraints:
                have = args.get(name)
                if not isinstance(have, str):
                    matched = False
                    break
                if op == "eq" and have != value:
                    matched = False
                    break
                if op == "sha256":
                    try:
                        digest = sha256_hex(have.encode("utf-8"))
                    except UnicodeEncodeError:
                        matched = False
                        break
                    if digest != value:
                        matched = False
                        break
            if matched:
                return Ok(index)
        return Err("DLG_SCOPE_NOT_PERMITTED", "M1")
    except Exception:
        return Err("DLG_INTERNAL_ERROR", "M1")


def verify_registry_approval(
    raw: bytes,
    *,
    approval_public_key: bytes,
    store_id: str,
    ctx: DelegationContext,
) -> Ok | Err:
    """Verify an approval artifact signature, store id, and context (section 5.3)."""
    try:
        return _verify_approval(raw, approval_public_key=approval_public_key, store_id=store_id, ctx=ctx)
    except Exception:
        return Err("DLG_APPROVAL_INVALID", "R")


def _verify_approval(
    raw: bytes,
    *,
    approval_public_key: bytes,
    store_id: str,
    ctx: DelegationContext,
) -> Ok | Err:
    if not isinstance(raw, (bytes, bytearray)) or not isinstance(approval_public_key, (bytes, bytearray)):
        return Err("DLG_APPROVAL_INVALID", "R")
    if not validate_ed25519_public_key(bytes(approval_public_key)).ok:
        return Err("DLG_APPROVAL_INVALID", "R")
    document, _problem = _parse_object(bytes(raw))
    if document is None:
        return Err("DLG_APPROVAL_INVALID", "R")
    fields = {
        "schema", "action", "store_id", "tenant", "principal", "audience",
        "previous_registry_sha256", "new_registry_sha256", "new_registry_version",
        "clears_latch_evidence_id", "approved_at", "approval_key_id", "reason", "signature",
    }
    if not _exact_keys(document, fields) or document["schema"] != APPROVAL_SCHEMA:
        return Err("DLG_APPROVAL_INVALID", "R")
    action = document["action"]
    if action not in ("registry_change", "latch_clear"):
        return Err("DLG_APPROVAL_INVALID", "R")
    if (
        not is_hex(document["store_id"], 32)
        or not valid_tenant(document["tenant"])
        or not valid_tenant(document["principal"])
        or not valid_audience(document["audience"])
        or not is_hex(document["previous_registry_sha256"], 64)
        or not is_hex(document["new_registry_sha256"], 64)
        or not is_int_in(document["new_registry_version"], 1, SAFE_INT)
        or not is_hex(document["approval_key_id"], 64)
        or not isinstance(document["reason"], str)
        or len(document["reason"]) > MAX_REASON_CHARS
        or not isinstance(document["approved_at"], str)
    ):
        return Err("DLG_APPROVAL_INVALID", "R")
    clears = document["clears_latch_evidence_id"]
    if action == "registry_change":
        if clears is not None:
            return Err("DLG_APPROVAL_INVALID", "R")
    elif not is_hex(clears, 32):
        return Err("DLG_APPROVAL_INVALID", "R")
    approved_at = parse_timestamp(document["approved_at"])
    signature = canonical_signature(document["signature"])
    if approved_at is None or signature is None:
        return Err("DLG_APPROVAL_INVALID", "R")
    if document["approval_key_id"] != sha256_hex(bytes(approval_public_key)):
        return Err("DLG_APPROVAL_INVALID", "R")
    if document["store_id"] != store_id or document["tenant"] != ctx.tenant or document["principal"] != ctx.principal or document["audience"] != ctx.audience:
        return Err("DLG_APPROVAL_INVALID", "R")
    body = {name: value for name, value in document.items() if name != "signature"}
    try:
        signing_input = APPROVAL_PREFIX + canonical(body)
        full = canonical(document)
    except (ValueError, RecursionError):
        return Err("DLG_APPROVAL_INVALID", "R")
    if not strict_ed25519_verify(bytes(approval_public_key), signing_input, signature):
        return Err("DLG_APPROVAL_INVALID", "R")
    return Ok(VerifiedApproval(
        action=action,
        store_id=document["store_id"],
        tenant=document["tenant"],
        principal=document["principal"],
        audience=document["audience"],
        previous_registry_sha256=document["previous_registry_sha256"],
        new_registry_sha256=document["new_registry_sha256"],
        new_registry_version=document["new_registry_version"],
        clears_latch_evidence_id=clears if isinstance(clears, str) else None,
        approved_at=approved_at,
        approval_key_id=document["approval_key_id"],
        reason=document["reason"],
        raw=bytes(raw),
        approval_sha256=sha256_prefixed(APPROVAL_PREFIX, full),
        _token=_TOKEN,
    ))


def verify_registry_transition(prev: PrincipalRegistry, new: PrincipalRegistry) -> Ok | Err:
    """Stateless transition rules between consecutive approved registries (section 5.4)."""
    try:
        return _transition(prev, new)
    except Exception:
        return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")


def _transition(prev: PrincipalRegistry, new: PrincipalRegistry) -> Ok | Err:
    if not isinstance(prev, PrincipalRegistry) or not isinstance(new, PrincipalRegistry):
        return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
    if (prev.tenant, prev.principal, prev.audience) != (new.tenant, new.principal, new.audience):
        return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
    if new.registry_version != prev.registry_version + 1:
        return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
    previous = {item.principal_key_id: item for item in prev.keys}
    current = {item.principal_key_id: item for item in new.keys}
    if not set(previous) <= set(current):
        return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
    added = [item for item in new.keys if item.principal_key_id not in previous]
    if len(added) > 1:
        return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
    for key_id, old in previous.items():
        nxt = current[key_id]
        if (
            nxt.public_key != old.public_key
            or nxt.epoch != old.epoch
            or nxt.activated_at != old.activated_at
            or nxt.principal_key_id != old.principal_key_id
        ):
            return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
        if old.retired_at is not None and nxt.retired_at != old.retired_at:
            return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
        if old.revoked_at is not None and nxt.revoked_at != old.revoked_at:
            return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
        if old.status == nxt.status:
            if nxt.retired_at != old.retired_at or nxt.revoked_at != old.revoked_at:
                return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
            continue
        allowed = {("active", "retired"), ("active", "revoked"), ("retired", "revoked")}
        if (old.status, nxt.status) not in allowed:
            return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
        if nxt.status == "retired" and (nxt.retired_at is None or nxt.revoked_at is not None):
            return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
        if nxt.status == "revoked" and nxt.revoked_at is None:
            return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
    if added:
        created = added[0]
        if created.status != "active" or created.epoch <= max(item.epoch for item in prev.keys):
            return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
        old_active = prev.active_key()
        moved = current[old_active.principal_key_id]
        if moved.status not in ("retired", "revoked"):
            return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
    active = [item for item in new.keys if item.status == "active"]
    if len(active) != 1 or active[0].epoch != max(item.epoch for item in new.keys):
        return Err("DLG_REGISTRY_TRANSITION_INVALID", "R")
    return Ok(None)
