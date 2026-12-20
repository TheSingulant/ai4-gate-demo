"""Ask the local Authority API to judge one of a customer's own tool calls.

Nothing is executed. The answer is signed evidence, checked here against a
signer key, tenant, agent and customer file that you pinned yourself.

    export AI4_AUTHORITY_API_KEY=...                 # the agent's key, from the operator
    export AI4_AUTHORITY_TRUSTED_SIGNER_HEX=...      # from the operator, out of band
    export AI4_AUTHORITY_EXPECTED_TENANT=acme-example
    export AI4_AUTHORITY_EXPECTED_PRINCIPAL=support-bot
    export AI4_AUTHORITY_TENANT_FILE=/abs/path/acme-example.json   # your copy of the customer file
    python examples/authority_customer_client.py refund_payment order_id=A17 amount_minor=4200 currency=USD
"""
from __future__ import annotations

import os
import sys
import uuid
from typing import Any

from gate_demo.authority_client import AuthorityClient
from gate_demo.authority_mcp import customer_tools


def parse_args(argv: list[str]) -> tuple[str, dict[str, str]]:
    if not argv:
        raise SystemExit("usage: authority_customer_client.py TOOL [name=value ...]")
    args: dict[str, str] = {}
    for item in argv[1:]:
        name, sep, value = item.partition("=")
        if not sep or not name or name in args:
            raise SystemExit(f"bad argument {item!r}; use name=value, each name once")
        args[name] = value
    return argv[0], args


def judge(client: AuthorityClient, tool: str, args: dict[str, str], request_id: str | None = None) -> dict[str, Any]:
    """One judged call. The client has already verified everything it returns."""
    result = client.evaluate(request_id=request_id or "quickstart-" + uuid.uuid4().hex, tool=tool, args=args)
    body = result["assessment"]["body"]  # verified by the client before it returned
    return {
        "decision": body["decision"],
        "reason_code": body["reason_code"],
        "tool": body["action"]["tool"],
        "target": body["action"]["target"],
        "agent": body["principal"],
        "customer_file_sha256": body["config_sha256"],
        "assessment_id": body["assessment_id"],
        "metering_receipt_id": result["metering_receipt_id"],
        "execution_authorized": False,
    }


def main(argv: list[str] | None = None) -> None:
    tool, args = parse_args(sys.argv[1:] if argv is None else argv)
    tenant = os.environ["AI4_AUTHORITY_EXPECTED_TENANT"]
    with AuthorityClient(
        api_key=os.environ["AI4_AUTHORITY_API_KEY"],
        trusted_signer_hex=os.environ["AI4_AUTHORITY_TRUSTED_SIGNER_HEX"],
        expected_tenant=tenant,
        expected_principal=os.environ["AI4_AUTHORITY_EXPECTED_PRINCIPAL"],
        **customer_tools(os.environ, tenant),
    ) as client:
        for name, value in judge(client, tool, args).items():
            print(f"{name}: {value}")
    print("Nothing was executed. ALLOW is evidence, not permission.")


if __name__ == "__main__":
    main()
