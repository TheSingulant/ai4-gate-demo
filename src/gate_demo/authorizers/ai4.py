"""Adapter for an external hosted authorization service (AUTHORIZER=ai4).

A generic HTTPS JSON client. It is configured only by environment variables
and ships with no default endpoint:

    AI4_ENDPOINT_URL   base URL, must start with https://   (required)
    AI4_API_KEY        sent as ``Authorization: Bearer <key>``  (required)

Wire protocol (every body is JSON; see README "Hosted backend protocol"):

    GET  {base}/v1/health                -> {"ok": true}
    GET  {base}/v1/keys                  -> same shape as ReferenceAuthorizer.public_keys()
    POST {base}/v1/propose   {"action"}  -> {"proposal_id","action_hash","decision","reason","expires_at","receipt"}
    POST {base}/v1/approve   {"proposal_id","action_hash","ttl_seconds"} -> approval fields
    POST {base}/v1/authorize {"proposal_id","action"} -> {"allowed","reason","receipt"}

The adapter never trusts the service's arithmetic: it recomputes every action
hash locally and the gate verifies every receipt with the independent verifier
against the service's published receipt key before running anything.

Failures (unreachable, timeout, HTTP 5xx, malformed body) raise
``AuthorizerError(backend="ai4", backend_failure=True)``. The gate fails
closed on them. Falling back to the open reference authorizer happens only
when AI4_FALLBACK=reference is set explicitly (see ``fallback.py``).
"""

from __future__ import annotations

from typing import Any, Mapping
from urllib.parse import urlparse

import httpx

from gate_demo.authorizers.base import (BACKEND_UNAVAILABLE, Approval, AuthorizerError, ExecutionDecision,
                                       Proposal)
from gate_demo.canonical import action_hash

_DECISIONS = {"auto_allow", "needs_approval", "deny"}


class Ai4ConfigError(RuntimeError):
    """AUTHORIZER=ai4 is selected but not configured correctly."""


class Ai4Authorizer:
    name = "ai4"

    def __init__(self, endpoint_url: str, api_key: str, *, transport: httpx.BaseTransport | None = None,
                 timeout: float = 10.0) -> None:
        parsed = urlparse(endpoint_url or "")
        if parsed.scheme != "https" or not parsed.hostname:
            raise Ai4ConfigError("AI4_ENDPOINT_URL must be an https:// URL")
        if not api_key:
            raise Ai4ConfigError("AI4_API_KEY is required")
        self._base = endpoint_url.rstrip("/")
        self._client = httpx.Client(
            base_url=self._base, transport=transport, timeout=timeout,
            headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
            follow_redirects=False,
        )

    def __repr__(self) -> str:  # never show the key
        return f"Ai4Authorizer(endpoint={self._base!r})"

    @classmethod
    def from_env(cls, env: Mapping[str, str], **kwargs: Any) -> "Ai4Authorizer":
        url = env.get("AI4_ENDPOINT_URL", "")
        if not url:
            raise Ai4ConfigError("AUTHORIZER=ai4 needs AI4_ENDPOINT_URL (there is no default)")
        return cls(url, env.get("AI4_API_KEY", ""), **kwargs)

    @property
    def endpoint(self) -> str:
        return self._base

    # ------------------------------------------------------------- transport
    def _fail(self, code: str, message: str) -> AuthorizerError:
        return AuthorizerError(code, f"ai4 authorization service at {self._base}: {message}",
                               backend=self.name, backend_failure=True)

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            response = self._client.request(method, path, json=payload)
        except httpx.HTTPError as exc:
            raise self._fail(BACKEND_UNAVAILABLE, f"unreachable ({type(exc).__name__})") from None
        try:
            body = response.json()
        except ValueError:
            body = None
        if response.status_code >= 500:
            raise self._fail(BACKEND_UNAVAILABLE, f"HTTP {response.status_code}")
        if response.status_code >= 400:
            code = body.get("code") if isinstance(body, dict) else None
            raise AuthorizerError(code or f"HTTP_{response.status_code}", "authorization service refused the request",
                                  backend=self.name)
        if not isinstance(body, dict):
            raise self._fail("BAD_RESPONSE", "returned a non-object body")
        return body

    def health(self) -> bool:
        try:
            return self._request("GET", "/v1/health").get("ok") is True
        except AuthorizerError:
            return False

    def public_keys(self) -> dict[str, Any]:
        return self._request("GET", "/v1/keys")

    # ------------------------------------------------------------- interface
    def propose(self, action: dict[str, Any]) -> Proposal:
        local_hash = action_hash(action)
        body = self._request("POST", "/v1/propose", {"action": action})
        if body.get("action_hash") != local_hash:
            raise self._fail("BAD_RESPONSE", "hashed a different action")
        if body.get("decision") not in _DECISIONS:
            raise self._fail("BAD_RESPONSE", "returned an unknown decision")
        return Proposal(str(body["proposal_id"]), action, local_hash, body["decision"], str(body.get("reason", "")),
                        str(body.get("expires_at", "")), body.get("receipt"))

    def approve(self, proposal_id: str, action_hash_hex: str, ttl_seconds: int = 300) -> Approval:
        body = self._request("POST", "/v1/approve",
                             {"proposal_id": proposal_id, "action_hash": action_hash_hex, "ttl_seconds": ttl_seconds})
        if body.get("action_hash") != action_hash_hex or body.get("proposal_id") != proposal_id:
            raise self._fail("BAD_RESPONSE", "approved a different action")
        try:
            return Approval(body["approval_id"], proposal_id, action_hash_hex, body["approver_key_id"],
                            body["expires_at"], body["signature"])
        except KeyError as exc:
            raise self._fail("BAD_RESPONSE", f"approval missing {exc}") from None

    def authorize_execution(self, proposal_id: str, action: dict[str, Any]) -> ExecutionDecision:
        local_hash = action_hash(action)
        body = self._request("POST", "/v1/authorize", {"proposal_id": proposal_id, "action": action})
        receipt = body.get("receipt")
        if not isinstance(receipt, dict) or receipt.get("action_hash") != local_hash:
            raise self._fail("BAD_RESPONSE", "receipt does not bind this action")
        return ExecutionDecision(body.get("allowed") is True, str(body.get("reason", "")), receipt)
