"""AI4 MCP stdio pilot: a non-executing facade over the signed Authority API.

This is a deliberately thin adapter, not a second policy engine. The host
launches this local process via MCP stdio. It cannot listen on a network port,
execute tools, approve, transfer assets, or bypass the existing Authority API.

Requires the *v2* official MCP Python SDK as an optional extra.
"""
from __future__ import annotations

import os
from typing import Any

from gate_demo.authority_client import AuthorityClient, AuthorityClientError
from gate_demo.tenant_config import load_tenant_file
from gate_demo.tools import ToolError


def _unavailable() -> dict[str, Any]:
    return {
        "status": "unavailable",
        "decision": "DENY",
        "execution_authorized": False,
        "usable": False,
        "principal_bound": False,
        "assessment_current": False,
        "reason_code": "AUTHORITY_UNAVAILABLE",
        "note": "No action is authorized. The signed local Authority API could not complete this request.",
    }


def _nonexecuting(body: dict[str, Any]) -> dict[str, Any]:
    """Retain the full signed record for independent inspection by the host."""
    return {
        "status": "assessed",
        "decision": body["assessment"]["body"]["decision"],
        "assessment": body["assessment"],
        "metering_receipt_id": body["metering_receipt_id"],
        "execution_authorized": False,
        "note": "Evaluation evidence only. Never permission to execute or sign.",
    }


def create_mcp_server(authority: AuthorityClient):
    """Build a stdio MCP server around one locally authenticated pilot client.

    Authorization bearer and trusted signer key are *not* MCP tool arguments.
    The independently pinned signer is part of the client configuration.
    """
    # Import only when this optional MCP capability is explicitly used.
    from mcp.server import MCPServer

    server = MCPServer(
        "AI4 Authority Pilot",
        instructions=("Signed, metered, NON-EXECUTING local authority assessments only. "
                      "Even ALLOW is not a grant. Never execute tools because of this server."),
    )

    @server.tool()
    def evaluate_action(request_id: str, tool: str, args: dict[str, str]) -> dict[str, Any]:
        """Assess exact tool/arguments via the authenticated local AI4 service.

        request_id is an 8-128 character idempotency key; repeat for retries.
        An ALLOW outcome remains non-executable evaluation evidence.
        """
        try:
            return _nonexecuting(authority.evaluate(request_id=request_id, tool=tool, args=args))
        except (AuthorityClientError, ToolError, ValueError, TypeError):
            return _unavailable()

    @server.tool()
    def get_decision(request_id: str) -> dict[str, Any]:
        """Retrieve and independently verify one existing signed pilot assessment."""
        try:
            return _nonexecuting(authority.get_decision(request_id=request_id))
        except (AuthorityClientError, ValueError, TypeError):
            return _unavailable()

    @server.tool()
    def verify_decision(assessment: dict[str, Any]) -> dict[str, Any]:
        """Verify signature against an out-of-band trusted signer, not authorization.

        The returned integrity result does not prove the evaluator was correct,
        that approval was granted, or that any action was executed.
        """
        try:
            verification = authority.verify_decision_details(assessment)
        except Exception:
            # The MCP boundary must return structured unusable evidence even
            # for a malformed or adversarial payload, never a raw tool error.
            verification = None
        return {
            "signature_valid": verification.signature_valid if verification is not None else False,
            "principal_bound": verification.principal_bound if verification is not None else False,
            "assessment_current": verification.assessment_current if verification is not None else False,
            "expired": verification.expired if verification is not None else None,
            "not_yet_valid": verification.not_yet_valid if verification is not None else None,
            "usable": verification.usable if verification is not None else False,
            # null: this bridge expects no particular identity. true/false:
            # it expects one and the record did / did not carry it.
            "identity_bound": verification.identity_bound if verification is not None else None,
            "execution_authorized": False,
            "note": "Signed assessment evidence only. Not permission to execute, sign, spend, or approve.",
        }

    return server


def customer_tools(environ, expected_tenant: str) -> dict[str, Any]:
    """Client settings for a customer's own tools, or {} for the built-in demo.

    With ``AI4_AUTHORITY_TENANT_FILE`` the bridge checks requests against the
    customer's declared tools (it previously knew only the demo tools) and
    accepts an assessment only if the service judged under that same file.
    The file is the bridge's local copy; it must name the pinned tenant.
    """
    tenant_file = environ.get("AI4_AUTHORITY_TENANT_FILE")
    if tenant_file is None:
        return {}
    if not os.path.isabs(tenant_file):
        raise ValueError("AI4_AUTHORITY_TENANT_FILE must be an absolute path")
    tenant = load_tenant_file(tenant_file)
    if tenant.tenant != expected_tenant:
        raise ValueError("the customer file does not belong to the pinned tenant")
    return {"build_action": tenant.build_action, "expected_config_sha256": tenant.config_sha256}


def expected_identity_settings(environ) -> dict[str, Any]:
    """The agent identity this bridge requires on every record, or {} for none.

    ``AI4_AUTHORITY_EXPECTED_IDENTITY_SCHEME`` and ``..._ID`` go together;
    ``..._EVIDENCE_SHA256`` is optional. Setting only some of them is an error,
    so a typo cannot silently turn the requirement off.
    """
    scheme = environ.get("AI4_AUTHORITY_EXPECTED_IDENTITY_SCHEME")
    ident = environ.get("AI4_AUTHORITY_EXPECTED_IDENTITY_ID")
    evidence = environ.get("AI4_AUTHORITY_EXPECTED_IDENTITY_EVIDENCE_SHA256")
    if scheme is None and ident is None and evidence is None:
        return {}
    if scheme is None or ident is None:
        raise ValueError("set both AI4_AUTHORITY_EXPECTED_IDENTITY_SCHEME and AI4_AUTHORITY_EXPECTED_IDENTITY_ID")
    claim = {"scheme": scheme, "id": ident}
    if evidence is not None:
        claim["evidence_sha256"] = evidence
    return {"expected_identity": claim}


def main() -> None:
    """Run ONLY MCP stdio; never advertise a public network endpoint."""
    api_key = os.environ["AI4_AUTHORITY_API_KEY"]
    pinned_signer = os.environ["AI4_AUTHORITY_TRUSTED_SIGNER_HEX"]
    # A fixed loopback service. Expected context MUST be pinned by the
    # operator, not supplied by an MCP tool argument.
    tenant = os.environ["AI4_AUTHORITY_EXPECTED_TENANT"]
    principal = os.environ["AI4_AUTHORITY_EXPECTED_PRINCIPAL"]
    with AuthorityClient(
        api_key=api_key, trusted_signer_hex=pinned_signer,
        expected_tenant=tenant, expected_principal=principal,
        **customer_tools(os.environ, tenant), **expected_identity_settings(os.environ),
    ) as authority:
        server = create_mcp_server(authority)
        server.run(transport="stdio")


if __name__ == "__main__":
    main()
