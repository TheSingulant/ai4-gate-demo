"""Stateful delegation orchestrator (component C).

The delegation verifier is offline and stateful. The only I/O is the delegation
SQLite store. ``execution_authorized``
is false on every decision. This module does not import the operator admin
path and does not grant execution.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from gate_verify.delegation_common import (
    EXTERNAL_CODES,
    EXTERNAL_UNAVAILABLE,
    TOOL_SPECS,
    DelegationContext,
    DelegationError,
    Err,
    Ok,
    evidence_envelope,
    external_code_for,
    is_hex,
    valid_request_id,
)
from gate_verify.delegation_credential import (
    PrincipalRegistry,
    VerifiedCredential,
    load_principal_registry,
    match_scope,
    verify_credential,
    verify_revocation_snapshot,
)
from gate_verify.delegation_proof import verify_request_proof
from gate_verify.delegation_state import (
    Evidence,
    MemoryDelegationState,
    SqliteDelegationState,
    StateView,
    assess_snapshot,
)
from gate_verify.delegation_common import derive_action
from gate_verify.verify import canonical

CommitHook = Callable[[], int | None]
RegistryReader = Callable[[], PrincipalRegistry]


@dataclass(frozen=True)
class GateDecision:
    permitted: bool
    external_code: str | None
    evidence_id: str
    credential_id: str | None = None
    agent_key_id: str | None = None
    matched_scope: int | None = None
    action_hash: str | None = None
    execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.execution_authorized is not False:
            raise ValueError("execution_authorized must be false")
        if self.permitted:
            if self.external_code is not None:
                raise ValueError("a permitted decision has no external code")
        elif self.external_code not in EXTERNAL_CODES:
            raise ValueError("external code must be one of the three caller-visible codes")


@dataclass(frozen=True)
class IngestResult:
    ok: bool
    code: str | None
    evidence_id: str | None
    execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.execution_authorized is not False:
            raise ValueError("execution_authorized must be false")


def external_body(decision: GateDecision) -> dict[str, Any]:
    """Caller-visible body. No internal code, step, or input echo."""
    if decision.permitted:
        return {"execution_authorized": False}
    return {
        "error": decision.external_code,
        "evidence_id": decision.evidence_id,
        "execution_authorized": False,
    }


class DelegationGate:
    """Orchestrates stateless verification and the durable store.

    There is no ``t_back`` parameter. Skew comes from ``ctx`` and must already
    lie in ``[0, 30]``.
    """

    def __init__(
        self,
        registry: PrincipalRegistry,
        ctx: DelegationContext,
        state: SqliteDelegationState | MemoryDelegationState,
        *,
        require_durable: bool = True,
        evidence_id_source: Callable[..., str] = secrets.token_hex,
        registry_reader: RegistryReader | None = None,
        commit_hook: CommitHook | None = None,
    ) -> None:
        if require_durable and not getattr(state, "durable", False):
            raise DelegationError("DLG_STATE_UNAVAILABLE", "enforcement requires a durable store")
        if not isinstance(ctx, DelegationContext):
            raise TypeError("ctx must be a DelegationContext")
        if not isinstance(registry, PrincipalRegistry):
            raise TypeError("registry must be a PrincipalRegistry")
        self.registry = registry
        self.ctx = ctx
        self.state = state
        self._evidence_id_source = evidence_id_source
        self._registry_reader = registry_reader
        self._commit_hook = commit_hook
        if getattr(state, "durable", False):
            view = state.view()
            if registry.digest() != view.registry_sha256:
                raise DelegationError("DLG_REGISTRY_UNAPPROVED", "loaded registry is not the approved digest")

    @classmethod
    def open(
        cls,
        path: str | Path,
        *,
        registry_raw: bytes,
        ctx: DelegationContext,
        forbidden_keys: frozenset[bytes] = frozenset(),
        require_durable: bool = True,
        evidence_id_source: Callable[..., str] = secrets.token_hex,
        registry_reader: RegistryReader | None = None,
    ) -> "DelegationGate":
        """Open a durable gate. A missing store raises and creates no file."""
        state = SqliteDelegationState.open(
            path, ctx=ctx, registry_raw=registry_raw, forbidden_keys=forbidden_keys,
        )
        approval = state.view().approval_public_key
        registry = load_principal_registry(
            registry_raw, forbidden_keys=frozenset(set(forbidden_keys) | {approval}),
        )
        return cls(
            registry,
            ctx,
            state,
            require_durable=require_durable,
            evidence_id_source=evidence_id_source,
            registry_reader=registry_reader,
        )

    def check(
        self,
        credential_raw: bytes | None,
        proof_raw: bytes | None,
        *,
        tool: str,
        args: Mapping[str, str],
        request_id: str,
        now: int,
        action: Mapping[str, Any] | None = None,
    ) -> GateDecision:
        """Run S, A, X, B, M, then C. The first failure is the decision."""
        try:
            return self._check(
                credential_raw,
                proof_raw,
                tool=tool,
                args=args,
                request_id=request_id,
                now=now,
                action=action,
            )
        except Exception:
            return self._crash_decision(now if type(now) is int else 0, credential_raw, proof_raw, request_id, tool)

    def ingest_revocation(self, raw: bytes, now: int) -> IngestResult:
        evidence_id = self._new_evidence_id()
        try:
            registry = self._registry_now()
            if type(now) is not int:
                raise DelegationError("DLG_INTERNAL_ERROR", "now")
            checked = verify_revocation_snapshot(raw, registry=registry, ctx=self.ctx, now=now)
            if isinstance(checked, Err):
                self._operator_evidence(
                    evidence_id, now, "revocation_rejected", checked.code, checked.step, registry,
                )
                return IngestResult(False, checked.code, evidence_id)
            code = self.state.ingest(
                checked.value,
                registry=registry,
                now=now,
                evidence_id=evidence_id,
            )
            if code is None:
                return IngestResult(True, None, evidence_id)
            if code == "DLG_REVOCATION_EQUIVOCATION":
                return IngestResult(False, code, evidence_id)
            step = getattr(self.state, "last_step", None) or "I2"
            self._operator_evidence(evidence_id, now, "revocation_rejected", code, step, registry)
            return IngestResult(False, code, evidence_id)
        except Exception:
            return IngestResult(False, "DLG_INTERNAL_ERROR", evidence_id)

    def _check(
        self,
        credential_raw: bytes | None,
        proof_raw: bytes | None,
        *,
        tool: str,
        args: Mapping[str, str],
        request_id: str,
        now: int,
        action: Mapping[str, Any] | None,
    ) -> GateDecision:
        evidence_id = self._new_evidence_id()
        known_tool = tool if isinstance(tool, str) and tool in TOOL_SPECS else None
        disclosed: dict[str, Any] = {
            "tool": known_tool,
            "request_id": request_id if valid_request_id(request_id) else None,
            "credential_input_sha256": _sha(credential_raw),
            "proof_input_sha256": _sha(proof_raw),
        }
        if type(now) is not int:
            return self._reject(evidence_id, "DLG_INTERNAL_ERROR", "S1", now=0, disclosed=disclosed, registry=None)
        try:
            view = self.state.view()
        except (DelegationError, Exception):
            return self._reject(evidence_id, "DLG_STATE_UNAVAILABLE", "S1", now=now, disclosed=disclosed, registry=None)
        disclosed["revocation_sequence"] = view.revocation_sequence if view.revocation_raw is not None else None
        if view.latch is not None:
            return self._reject(evidence_id, "DLG_STATE_LATCHED", "S2", now=now, disclosed=disclosed, view=view)
        try:
            registry = self._registry_now()
        except DelegationError:
            return self._reject(evidence_id, "DLG_REGISTRY_CHANGED", "S3", now=now, disclosed=disclosed, view=view)
        if registry.digest() != view.registry_sha256:
            return self._reject(evidence_id, "DLG_REGISTRY_CHANGED", "S3", now=now, disclosed=disclosed, view=view)
        if now < view.time_hwm:
            return self._reject(evidence_id, "DLG_CLOCK_ROLLBACK", "S4", now=now, disclosed=disclosed, view=view)
        snapshot_code = assess_snapshot(
            view.revocation_raw, view.revocation_sha256, view.revocation_sequence, registry, now,
        )
        if snapshot_code is not None:
            step = "S5"
            return self._reject(evidence_id, snapshot_code, step, now=now, disclosed=disclosed, view=view)
        cred = verify_credential(credential_raw, registry=registry, ctx=self.ctx, now=now)
        if isinstance(cred, Err):
            if cred.partial:
                disclosed.update(cred.partial)
            return self._reject(evidence_id, cred.code, cred.step, now=now, disclosed=disclosed, view=view)
        verified: VerifiedCredential = cred.value
        disclosed["credential_id"] = verified.credential_id
        disclosed["credential_sha256"] = verified.credential_sha256
        derived = derive_action(tool, args)
        if isinstance(derived, Err):
            return self._reject(evidence_id, derived.code, derived.step, now=now, disclosed=disclosed, view=view)
        try:
            disclosed["action_hash"] = hashlib.sha256(canonical(derived.value.as_dict())).hexdigest()
        except ValueError as exc:
            if "lone surrogate" not in str(exc):
                raise
            return self._reject(
                evidence_id, "DLG_SCOPE_NOT_PERMITTED", "M1", now=now, disclosed=disclosed, view=view,
            )
        if action is not None:
            try:
                given = canonical(dict(action))
                expect = canonical(derived.value.as_dict())
            except (TypeError, ValueError):
                return self._reject(
                    evidence_id, "DLG_ACTION_TARGET_MISMATCH", "X2", now=now, disclosed=disclosed, view=view,
                )
            if given != expect:
                return self._reject(
                    evidence_id, "DLG_ACTION_TARGET_MISMATCH", "X2", now=now, disclosed=disclosed, view=view,
                )
        proof = verify_request_proof(
            proof_raw,
            credential=verified,
            action=derived.value,
            request_id=request_id,
            ctx=self.ctx,
            now=now,
        )
        if isinstance(proof, Err):
            if proof.partial:
                disclosed.update(proof.partial)
            return self._reject(evidence_id, proof.code, proof.step, now=now, disclosed=disclosed, view=view)
        disclosed["agent_key_id"] = proof.value.agent_key_id
        matched = match_scope(verified, derived.value)
        if isinstance(matched, Err):
            return self._reject(evidence_id, matched.code, matched.step, now=now, disclosed=disclosed, view=view)
        disclosed["matched_scope_index"] = matched.value
        disclosed["nonce"] = proof.value.nonce
        commit_now = now
        if self._commit_hook is not None:
            hooked = self._commit_hook()
            if type(hooked) is int:
                commit_now = hooked
        accepted = evidence_envelope(
            evidence_id=evidence_id,
            now=commit_now,
            outcome="accepted",
            tenant=self.ctx.tenant,
            principal=self.ctx.principal,
            audience=self.ctx.audience,
            extra=_request_extra(disclosed, external_code=None, internal_code=None, step="C7"),
        )
        code = self.state.commit_acceptance(
            cred=verified,
            proof=proof.value,
            registry=registry,
            now=commit_now,
            evidence=Evidence(evidence_id, accepted),
            max_credential_ids=self.ctx.max_credential_ids,
        )
        if code is None:
            return GateDecision(
                True,
                None,
                evidence_id,
                credential_id=verified.credential_id,
                agent_key_id=proof.value.agent_key_id,
                matched_scope=matched.value,
                action_hash=disclosed["action_hash"],
                execution_authorized=False,
            )
        step = getattr(self.state, "last_step", None) or "C1"
        # A failed commit must not keep acceptance fields that were not committed,
        # except credential id and agent key id, which A9 and B4 already passed.
        disclosed["matched_scope_index"] = None
        disclosed["nonce"] = None
        failure_id = self._new_evidence_id()
        return self._reject(failure_id, code, step, now=commit_now, disclosed=disclosed, view=view)

    def _reject(
        self,
        evidence_id: str,
        code: str,
        step: str,
        *,
        now: int,
        disclosed: dict[str, Any],
        view: StateView | None = None,
        registry: PrincipalRegistry | None = None,
    ) -> GateDecision:
        del registry
        try:
            external = external_code_for(code)
        except KeyError:
            external = EXTERNAL_UNAVAILABLE
            code = "DLG_INTERNAL_ERROR"
        if view is not None and "revocation_sequence" not in disclosed:
            disclosed["revocation_sequence"] = view.revocation_sequence if view.revocation_raw is not None else None
        record = evidence_envelope(
            evidence_id=evidence_id,
            now=now,
            outcome="rejected",
            tenant=self.ctx.tenant,
            principal=self.ctx.principal,
            audience=self.ctx.audience,
            extra=_request_extra(disclosed, external_code=external, internal_code=code, step=step),
        )
        try:
            self.state.record_rejection(Evidence(evidence_id, record), now)
        except Exception:
            pass
        return GateDecision(False, external, evidence_id, execution_authorized=False)

    def _crash_decision(
        self,
        now: int,
        credential_raw: bytes | None,
        proof_raw: bytes | None,
        request_id: str,
        tool: str,
    ) -> GateDecision:
        try:
            evidence_id = self._new_evidence_id()
        except Exception:
            evidence_id = "0" * 32
        disclosed = {
            "tool": tool if isinstance(tool, str) and tool in TOOL_SPECS else None,
            "request_id": request_id if valid_request_id(request_id) else None,
            "credential_input_sha256": _sha(credential_raw),
            "proof_input_sha256": _sha(proof_raw),
        }
        return self._reject(evidence_id, "DLG_INTERNAL_ERROR", "C7", now=now, disclosed=disclosed)

    def _operator_evidence(
        self,
        evidence_id: str,
        now: int,
        outcome: str,
        code: str,
        step: str,
        registry: PrincipalRegistry,
    ) -> None:
        del registry
        record = evidence_envelope(
            evidence_id=evidence_id,
            now=now,
            outcome=outcome,
            tenant=self.ctx.tenant,
            principal=self.ctx.principal,
            audience=self.ctx.audience,
            extra={"internal_code": code, "step": step},
        )
        try:
            self.state.record_rejection(Evidence(evidence_id, record), now)
        except Exception:
            pass

    def _registry_now(self) -> PrincipalRegistry:
        if self._registry_reader is None:
            return self.registry
        try:
            loaded = self._registry_reader()
        except DelegationError as exc:
            raise DelegationError("DLG_REGISTRY_CHANGED", exc.code) from exc
        if not isinstance(loaded, PrincipalRegistry):
            raise DelegationError("DLG_REGISTRY_CHANGED", "reader")
        self.registry = loaded
        return loaded

    def _new_evidence_id(self) -> str:
        value = self._evidence_id_source(16)
        if not is_hex(value, 32):
            raise RuntimeError("evidence id source must return 32 lowercase hex characters")
        return value


def _sha(raw: bytes | None) -> str | None:
    if raw is None or raw == b"":
        return None
    if not isinstance(raw, (bytes, bytearray)):
        return None
    return hashlib.sha256(bytes(raw)).hexdigest()


def _request_extra(
    disclosed: dict[str, Any],
    *,
    external_code: str | None,
    internal_code: str | None,
    step: str | None,
) -> dict[str, Any]:
    return {
        "external_code": external_code,
        "internal_code": internal_code,
        "step": step,
        "request_id": disclosed.get("request_id"),
        "credential_input_sha256": disclosed.get("credential_input_sha256"),
        "proof_input_sha256": disclosed.get("proof_input_sha256"),
        "credential_id": disclosed.get("credential_id"),
        "credential_sha256": disclosed.get("credential_sha256"),
        "agent_key_id": disclosed.get("agent_key_id"),
        "tool": disclosed.get("tool"),
        "action_hash": disclosed.get("action_hash"),
        "matched_scope_index": disclosed.get("matched_scope_index"),
        "nonce": disclosed.get("nonce"),
        "revocation_sequence": disclosed.get("revocation_sequence"),
    }
