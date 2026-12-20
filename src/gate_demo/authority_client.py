"""Minimal pilot Python SDK: authenticate, evaluate, independently verify.

Never exposes tool execution. The private pilot client only connects to
localhost, requires an out-of-band trusted Ed25519 public key, and rejects
malformed, tampered, incorrectly scoped, or executable responses.
"""
from __future__ import annotations

import dataclasses
import re
from urllib.parse import quote
from typing import Any, Callable

import httpx

from gate_demo.agent_identity import IdentityError, parse_claim
from gate_demo.tools import build_action
from gate_verify.context import valid_context_identifier, verify_bound_assessment
from gate_verify.authority_meter import verify_metered_assessment

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")


class AuthorityClientError(RuntimeError):
    """No usable authenticated and verified assessment was received."""


class AuthorityClient:
    def __init__(self, *, api_key: str, trusted_signer_hex: str,
                 base_url: str = "http://127.0.0.1:8777",
                 transport: httpx.BaseTransport | None = None,
                 expected_tenant: str | None = None,
                 expected_principal: str | None = None,
                 build_action: Callable[[str, Any], dict[str, Any]] = build_action,
                 expected_config_sha256: str | None = None,
                 expected_identity: dict[str, str] | None = None) -> None:
        # ``expected_identity`` requires every accepted record to carry exactly
        # this identity claim ({"scheme", "id"} and, if given, "evidence_sha256").
        # A match shows what the operator asserted about the agent, not that
        # the identity is genuine.
        if expected_identity is not None:
            try:
                expected_identity = parse_claim(dict(expected_identity)).to_mapping()
            except (IdentityError, TypeError, ValueError):
                raise ValueError("expected identity must be a well-formed, normalized claim") from None
        self._identity = expected_identity
        # ``expected_config_sha256`` pins the customer file the service must
        # have judged under (``TenantConfig.config_sha256``). When set, an
        # assessment issued under any other file, or under the demo, is refused.
        if expected_config_sha256 is not None and not _HEX64.fullmatch(expected_config_sha256):
            raise ValueError("expected customer file fingerprint must be 64 lowercase hex")
        self._config = expected_config_sha256
        # ``build_action`` computes the action this client expects the service
        # to have judged. Default: the built-in demo tools. With a customer
        # file, pass ``load_tenant_file(path).build_action``.
        self._build_action = build_action
        if not api_key or len(api_key) < 32:
            raise ValueError("API key must be 32 characters or longer")
        if not _HEX64.fullmatch(trusted_signer_hex):
            raise ValueError("trusted Ed25519 signer key must be 64 lowercase hex")
        if base_url.rstrip("/") not in ("http://127.0.0.1:8777", "http://localhost:8777"):
            # No HTTP to remote hosts. An externally deployed SDK needs HTTPS,
            # auth isolation, key rotation and a separate review.
            raise ValueError("pilot client permits loopback port 8777 only")
        if not valid_context_identifier(expected_tenant) or not valid_context_identifier(expected_principal):
            raise ValueError("operator-pinned expected tenant and principal are required")
        self._tenant = expected_tenant
        self._principal = expected_principal
        self._trusted = trusted_signer_hex
        self._client = httpx.Client(
            base_url=base_url, timeout=10, transport=transport,
            follow_redirects=False, trust_env=False,
            headers={"Authorization": "Bearer " + api_key, "Accept": "application/json"},
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "AuthorityClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _checked(self, body: Any, request_id: str, expected: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) != {
            "assessment", "metering_receipt_id", "metering_status", "execution_authorized"
        }:
            raise AuthorityClientError("unexpected authority response fields")
        if body.get("execution_authorized") is not False or (
            body.get("metering_status") != "recorded"
        ) or not isinstance(body.get("metering_receipt_id"), str) or (
            not body["metering_receipt_id"]
        ):
            raise AuthorityClientError("response lacks non-executing metered provenance")
        a = body.get("assessment")
        if not isinstance(a, dict):
            raise AuthorityClientError("missing assessment")
        result = self.verify_decision_details(a)
        if result.identity_bound is False and result.signature_valid:
            raise AuthorityClientError("assessment does not carry the expected agent identity")
        if not result.usable:
            raise AuthorityClientError("assessment signature, principal, or validity window rejected")
        signed_body = a["body"]  # the record verified above
        if signed_body["request_id"] != request_id or signed_body.get("execution_authorized") is not False:
            raise AuthorityClientError("assessment request or authority mismatch")
        if self._config is not None and signed_body.get("config_sha256") != self._config:
            raise AuthorityClientError("assessment was issued under a different customer file")
        if expected is not None and signed_body["action"] != expected:
            raise AuthorityClientError("assessment does not match requested action")
        return body

    def evaluate(self, *, request_id: str, tool: str, args: dict[str, str]) -> dict[str, Any]:
        expected = self._build_action(tool, args)
        if not _REQUEST_ID.fullmatch(request_id):
            raise AuthorityClientError("invalid idempotency key")
        try:
            response = self._client.post(
                "/v1/evaluate", headers={"Idempotency-Key": request_id},
                json={"tool": tool, "args": args},
            )
            if response.status_code != 200:
                raise AuthorityClientError("authority API refused or failed the request")
            body = response.json()
        except (httpx.HTTPError, ValueError, RecursionError) as exc:
            raise AuthorityClientError("authority API unavailable or malformed") from exc
        return self._checked(body, request_id, expected)

    def get_decision(self, *, request_id: str) -> dict[str, Any]:
        if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
            raise AuthorityClientError("invalid request identifier")
        try:
            response = self._client.get("/v1/decisions/" + quote(request_id, safe=""))
            if response.status_code != 200:
                raise AuthorityClientError("decision unavailable")
            body = response.json()
        except (httpx.HTTPError, ValueError, RecursionError) as exc:
            raise AuthorityClientError("decision API unavailable or malformed") from exc
        return self._checked(body, request_id)

    def get_verified_meter_evidence(
        self, *, request_id: str, trusted_meter_signer_hex: str,
    ) -> dict[str, Any]:
        """Retrieve Proof receipt and verify both independent pinned signers.

        Does not grant permission to execute. The meter public key must be
        supplied from a trusted channel, not obtained from this API.
        """
        assessed = self.get_decision(request_id=request_id)
        try:
            response = self._client.get(
                "/v1/decisions/" + quote(request_id, safe="") + "/metering"
            )
            if response.status_code != 200:
                raise AuthorityClientError("signed metering evidence unavailable")
            body = response.json()
        except (httpx.HTTPError, ValueError, RecursionError) as exc:
            raise AuthorityClientError("meter API unavailable or malformed") from exc
        if not isinstance(body, dict) or set(body) != {
            "assessment", "metering_receipt", "metering_receipt_id", "execution_authorized"
        } or body["execution_authorized"] is not False or (
            body["metering_receipt_id"] != assessed["metering_receipt_id"]
        ):
            raise AuthorityClientError("meter response does not match original assessment")
        # Validate untrusted nested assessment shape *before* dict equality.
        # An attacker can otherwise force recursive equality over deeply
        # nested action.args, bypassing the verifier's bounded canonicalizer.
        if not self.verify_decision_details(body["assessment"]).usable:
            raise AuthorityClientError("meter response assessment is invalid or out of scope")
        if body["assessment"] != assessed["assessment"]:
            raise AuthorityClientError("meter response does not match original assessment")
        verified = verify_metered_assessment(
            body["assessment"], body["metering_receipt"],
            trusted_assessment_key_hex=self._trusted,
            trusted_meter_key_hex=trusted_meter_signer_hex,
            expected_meter_receipt_id=assessed["metering_receipt_id"],
        )
        if not verified.valid:
            raise AuthorityClientError("signed meter evidence invalid or mismatched")
        return {
            "assessment": assessed["assessment"],
            "metering_receipt": body["metering_receipt"],
            "metering_receipt_id": assessed["metering_receipt_id"],
            "signatures_verified": True,
            "execution_authorized": False,
        }

    def verify_decision_details(self, assessment: dict[str, Any]):
        result = verify_bound_assessment(
            assessment, self._trusted,
            expected_tenant=self._tenant,
            expected_principal=self._principal,
            expected_identity=self._identity,
        )
        # Same rule as evaluate() and get_decision(): with a customer file
        # pinned, a record issued under any other file, or under the demo, is
        # not usable. The body is read only after the signature has verified.
        if self._config is not None and result.usable and (
                assessment["body"].get("config_sha256") != self._config):
            result = dataclasses.replace(result, usable=False)
        return result

    def verify_decision(self, assessment: dict[str, Any]) -> bool:
        """Check signed, context-bound, current NON-EXECUTING evidence only."""
        return self.verify_decision_details(assessment).usable
