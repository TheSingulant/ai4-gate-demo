"""The gate: the only path from an agent to its tools.

``propose`` -> ``approve`` (a person, when policy asks) -> ``execute``.
``execute`` rebuilds the action from what it is handed, asks the authorizer,
verifies the returned receipt with the independent verifier, and only then
runs the tool. A refusal never runs anything.

Fail closed: if the authorizer backend is unreachable or errors, the call
raises an ``AuthorizerError`` that names the backend and nothing runs. Every
response carries ``backend`` and ``fallback`` labels (see ``status``).
"""

from __future__ import annotations

import threading
import time
from typing import Any

from gate_demo.authorizers.base import Authorizer, AuthorizerError, NEEDS_APPROVAL
from gate_demo.tools import TOOLS, ToolError, build_action
from gate_demo.workspace import Workspace, WorkspaceError
from gate_verify.verify import verify_receipt


class Gate:
    def __init__(self, authorizer: Authorizer, workspace: Workspace) -> None:
        self.authorizer = authorizer
        self.workspace = workspace
        self.events: list[dict[str, Any]] = []
        self.receipts: list[dict[str, Any]] = []
        self.pending: dict[str, dict[str, Any]] = {}
        self._outcome: dict[str, str] = {}
        self._cond = threading.Condition()
        self._keys: dict[str, Any] | None = None
        self.last_backend_error: dict[str, Any] | None = None

    # ---------------------------------------------------------------- state
    def keys(self) -> dict[str, Any]:
        if self._keys is None or bool(getattr(self.authorizer, "fallback_active", False)) != bool(self._keys.get("fallback")):
            self._keys = self._guard("keys", None, self.authorizer.public_keys)
        return self._keys

    def status(self) -> dict[str, Any]:
        status = getattr(self.authorizer, "status", None)
        out = status() if status else {"configured": self.authorizer.name, "backend": self.authorizer.name,
                                       "mode": "fail_closed" if self.authorizer.name != "reference" else "offline",
                                       "fallback": False, "notice": None}
        return {**out, "last_backend_error": self.last_backend_error}

    def labels(self, proposal_id: str | None = None) -> dict[str, Any]:
        """Which backend decided, and whether that was a fallback. Added to every response."""
        backend_for = getattr(self.authorizer, "backend_for", None)
        backend = backend_for(proposal_id) if backend_for else self.authorizer.name
        configured = getattr(self.authorizer, "configured", self.authorizer.name)
        fallback = backend != configured
        notice = self.status()["notice"] if fallback else None
        return {"backend": backend, "fallback": fallback, "fallback_notice": notice}

    def _guard(self, op: str, proposal_id: str | None, fn: Any, *args: Any) -> Any:
        try:
            return fn(*args)
        except AuthorizerError as exc:
            if exc.backend_failure:
                self.last_backend_error = {"backend": exc.backend, "code": exc.code, "message": str(exc), "op": op}
                self.log("backend_failure", op=op, backend=exc.backend, code=exc.code, message=str(exc),
                         proposal_id=proposal_id, fail_closed=True)
            raise

    def log(self, kind: str, **data: Any) -> None:
        with self._cond:
            self.events.append({"seq": len(self.events), "kind": kind, **data})

    def _store_receipt(self, receipt: dict[str, Any] | None) -> None:
        if receipt is not None:
            with self._cond:
                self.receipts.append(receipt)

    def receipt_ok(self, receipt: dict[str, Any]) -> bool:
        keys = self.keys()
        ring = {k["key_id"]: k["public_key_hex"] for k in [keys["receipt_signer"], *keys.get("receipt_signers", [])]}
        signer = ring.get(receipt.get("signer_key_id"), keys["receipt_signer"]["public_key_hex"])
        return verify_receipt(receipt, signer).valid

    # ---------------------------------------------------------------- calls
    def propose(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        action = build_action(tool, args)
        proposal = self._guard("propose", None, self.authorizer.propose, action)
        self._store_receipt(proposal.receipt)
        response = {
            "proposal_id": proposal.proposal_id,
            "action": action,
            "action_hash": proposal.action_hash,
            "decision": proposal.decision,
            "reason": proposal.reason,
            "expires_at": proposal.expires_at,
            "receipt": proposal.receipt,
            **self.labels(proposal.proposal_id),
        }
        if proposal.decision == NEEDS_APPROVAL:
            with self._cond:
                self.pending[proposal.proposal_id] = {k: response[k] for k in
                                                     ("proposal_id", "action", "action_hash", "reason", "expires_at",
                                                      "backend", "fallback", "fallback_notice")}
        self.log("propose", tool=tool, target=action["target"], decision=proposal.decision,
                 proposal_id=proposal.proposal_id, reason=proposal.reason, backend=response["backend"],
                 fallback=response["fallback"])
        return response

    def approve(self, proposal_id: str, action_hash: str, ttl_seconds: int = 300) -> dict[str, Any]:
        approval = self._guard("approve", proposal_id, self.authorizer.approve, proposal_id, action_hash, ttl_seconds)
        with self._cond:
            self.pending.pop(proposal_id, None)
            self._outcome[proposal_id] = "approved"
            self._cond.notify_all()
        self.log("approve", proposal_id=proposal_id, approval_id=approval.approval_id, expires_at=approval.expires_at)
        return {**approval.as_dict(), **self.labels(proposal_id)}

    def decline(self, proposal_id: str) -> None:
        with self._cond:
            if self.pending.pop(proposal_id, None) is None:
                raise AuthorizerError("NOT_PENDING", "no pending proposal with that id")
            self._outcome[proposal_id] = "declined"
            self._cond.notify_all()
        self.log("decline", proposal_id=proposal_id)

    def wait_for_decision(self, proposal_id: str, timeout: float) -> str:
        deadline = time.monotonic() + timeout
        with self._cond:
            while proposal_id not in self._outcome:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return "timeout"
                self._cond.wait(remaining)
            return self._outcome[proposal_id]

    def execute(self, proposal_id: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        action = build_action(tool, args)
        decision = self._guard("execute", proposal_id, self.authorizer.authorize_execution, proposal_id, action)
        receipt = decision.receipt
        labels = self.labels(proposal_id)
        self._store_receipt(receipt)
        if not self.receipt_ok(receipt):
            self.log("execute", tool=tool, target=action["target"], allowed=False, reason="RECEIPT_UNVERIFIED", **labels)
            return {"allowed": False, "reason": "RECEIPT_UNVERIFIED", "receipt": receipt, "result": None, **labels}
        allowed = decision.allowed and receipt.get("decision") == "allowed"
        result: dict[str, Any] | None = None
        if allowed:
            try:
                result = TOOLS[tool].run(self.workspace, action["args"])
            except WorkspaceError as exc:
                result = {"error": str(exc)}
        self.log("execute", tool=tool, target=action["target"], allowed=allowed, reason=decision.reason,
                 proposal_id=proposal_id, receipt_id=receipt.get("receipt_id"), **labels)
        return {"allowed": allowed, "reason": decision.reason, "receipt": receipt, "result": result, **labels}


__all__ = ["Gate", "ToolError", "AuthorizerError"]
