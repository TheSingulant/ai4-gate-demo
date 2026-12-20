"""Local external-client demonstration. Does NOT execute the requested tool.

Run only after the pinned private Constrain + Proof packages and the local
pilot server are installed/configured as docs/authority-api-pilot.md.

Assessments are AI4 Signed Record v1 envelopes. Nothing in the envelope's
body is read until the record has been verified against the separately
pinned signer and the operator-pinned tenant and principal.
"""
from __future__ import annotations

import os
import uuid
from typing import Any

from gate_demo.authority_client import AuthorityClient
from gate_verify.context import verify_bound_assessment


class UnverifiedAssessment(ValueError):
    """The assessment did not verify; none of its body was used."""


def verified_summary(result: dict[str, Any], *, trusted_signer_hex: str,
                     expected_tenant: str, expected_principal: str) -> dict[str, Any]:
    """Verify the signed record first, then read fields from its verified body only."""
    assessment = result.get("assessment") if isinstance(result, dict) else None
    check = verify_bound_assessment(
        assessment, trusted_signer_hex,
        expected_tenant=expected_tenant, expected_principal=expected_principal,
    )
    if not check.usable:
        raise UnverifiedAssessment("assessment signature, principal, or validity window rejected")
    body = assessment["body"]  # verified above
    if body["execution_authorized"] is not False:
        raise UnverifiedAssessment("assessment is not non-executable evidence")
    return {
        "decision": body["decision"],
        "action_hash": body["action_hash"],
        "assessment_id": body["assessment_id"],
        "metering_receipt_id": result.get("metering_receipt_id"),
        "execution_authorized": False,
    }


def main() -> None:
    api_key = os.environ["AI4_AUTHORITY_API_KEY"]
    # These MUST come from a separately trusted channel or operator
    # configuration, not from the connection used for the evaluation.
    signer = os.environ["AI4_AUTHORITY_TRUSTED_SIGNER_HEX"]
    tenant = os.environ["AI4_AUTHORITY_EXPECTED_TENANT"]
    principal = os.environ["AI4_AUTHORITY_EXPECTED_PRINCIPAL"]
    with AuthorityClient(api_key=api_key, trusted_signer_hex=signer,
                         expected_tenant=tenant, expected_principal=principal) as client:
        result = client.evaluate(
            request_id="developer-example-" + uuid.uuid4().hex,
            tool="run_tests",
            args={},
        )
    summary = verified_summary(result, trusted_signer_hex=signer,
                               expected_tenant=tenant, expected_principal=principal)
    print("pilot decision:", summary["decision"])
    print("action digest:", summary["action_hash"])
    print("signed evidence id:", summary["assessment_id"])
    print("metering receipt:", summary["metering_receipt_id"])
    print("tool executed? NO. This result is evaluation evidence, not an execution grant.")


if __name__ == "__main__":
    main()
