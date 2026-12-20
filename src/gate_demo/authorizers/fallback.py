"""Explicit, labelled fallback from the hosted AI4 service to the reference authorizer.

Used only when AUTHORIZER=ai4 and AI4_FALLBACK=reference are both set. Without
that opt-in the gate fails closed when the hosted service is unreachable.

Rules:

* New proposals go to the hosted service while it works. The first backend
  failure (or a failed health check at startup) switches new proposals to the
  reference authorizer, and the switch is sticky until restart.
* A proposal stays with the backend that created it. If the hosted service
  fails while approving or executing one of its own proposals, that call fails
  closed; it is never re-decided by the reference authorizer.
* Every reference decision made here is labelled: receipts carry
  ``authorizer: "reference"`` and a ``detail`` that starts with ``FALLBACK``
  (both are signed), and ``status()`` / ``backend_for()`` let the gate label
  every API response and the UI.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from gate_demo.authorizers.base import Approval, AuthorizerError, ExecutionDecision, Proposal

log = logging.getLogger(__name__)


class FallbackAuthorizer:
    def __init__(self, primary: Any, reference: Any, *, check_health: bool = True) -> None:
        self.primary = primary
        self.reference = reference
        self.configured = primary.name
        self._lock = threading.Lock()
        self._routes: dict[str, str] = {}
        self._primary_keys: dict[str, Any] | None = None
        self.fallback_active = False
        self.fallback_reason: str | None = None
        if check_health and not primary.health():
            self._activate(f"{primary.name} health check failed at startup")

    # ---------------------------------------------------------------- state
    @property
    def name(self) -> str:
        return self.reference.name if self.fallback_active else self.primary.name

    def _activate(self, reason: str) -> None:
        with self._lock:
            if not self.fallback_active:
                log.warning("FALLBACK: %s; new proposals now go to the reference authorizer", reason)
            self.fallback_active = True
            self.fallback_reason = reason

    def _backend(self, proposal_id: str) -> Any:
        route = self._routes.get(proposal_id)
        if route == "primary":
            return self.primary
        if route == "reference":
            return self.reference
        return self.reference if self.fallback_active else self.primary

    def backend_for(self, proposal_id: str | None) -> str:
        if proposal_id is None:
            return self.name
        return self._backend(proposal_id).name

    def status(self) -> dict[str, Any]:
        return {
            "configured": self.configured,
            "backend": self.name,
            "mode": "fallback_opt_in",
            "fallback": self.fallback_active,
            "notice": (f"FALLBACK: {self.configured} is unavailable ({self.fallback_reason}). "
                       "Decisions are made by the open reference authorizer.") if self.fallback_active else None,
        }

    # ----------------------------------------------------------------- calls
    def health(self) -> bool:
        return True

    def public_keys(self) -> dict[str, Any]:
        signers = [self.reference.public_keys()["receipt_signer"]]
        if self._primary_keys is None and not self.fallback_active:
            try:
                self._primary_keys = self.primary.public_keys()
            except AuthorizerError as exc:
                if not exc.backend_failure:
                    raise
                self._activate(f"{exc.code} while fetching keys")
        if self._primary_keys is not None:
            signers.append(self._primary_keys["receipt_signer"])
        active = self.reference.public_keys() if self.fallback_active or self._primary_keys is None \
            else self._primary_keys
        return {**active, "receipt_signers": signers, **{k: v for k, v in self.status().items() if k != "backend"}}

    def propose(self, action: dict[str, Any]) -> Proposal:
        if not self.fallback_active:
            try:
                proposal = self.primary.propose(action)
            except AuthorizerError as exc:
                if not exc.backend_failure:
                    raise
                self._activate(f"{exc.code} on propose")
            else:
                self._routes[proposal.proposal_id] = "primary"
                return proposal
        proposal = self.reference.propose(action)
        self._routes[proposal.proposal_id] = "reference"
        return proposal

    def _call(self, proposal_id: str, method: str, *args: Any) -> Any:
        backend = self._backend(proposal_id)
        try:
            return getattr(backend, method)(proposal_id, *args)
        except AuthorizerError as exc:
            if exc.backend_failure and backend is self.primary:
                self._activate(f"{exc.code} on {method}")
            raise  # this proposal fails closed either way

    def approve(self, proposal_id: str, action_hash: str, ttl_seconds: int = 300) -> Approval:
        return self._call(proposal_id, "approve", action_hash, ttl_seconds)

    def authorize_execution(self, proposal_id: str, action: dict[str, Any]) -> ExecutionDecision:
        return self._call(proposal_id, "authorize_execution", action)
