"""Context-bound, time-bounded verification of non-executing pilot assessments.

Out-of-band trust anchors are mandatory: independent signing key and operator
tenant/principal. This is neither delegation verification nor permission to
execute a tool, approve a payment, or spend a budget.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from gate_verify.authority import verify_assessment, well_formed_identity

_TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def valid_context_identifier(value: Any) -> bool:
    return isinstance(value, str) and _TENANT.fullmatch(value) is not None


@dataclass(frozen=True)
class BoundVerification:
    signature_valid: bool
    principal_bound: bool
    assessment_current: bool
    usable: bool
    expired: bool | None = None
    not_yet_valid: bool | None = None
    # None: no identity was expected. True/False: an identity was expected and
    # the record did / did not carry exactly that claim.
    identity_bound: bool | None = None
    execution_authorized: bool = False


def verify_bound_assessment(
    assessment: Any,
    trusted_key_hex: str,
    *,
    expected_tenant: str,
    expected_principal: str,
    now: datetime | None = None,
    expected_identity: Any = None,
) -> BoundVerification:
    """Check signed evidence, pinned principal, and inclusive/exclusive window.

    'usable' is suitable as evaluation evidence ONLY. It does NOT grant
    execution or spending authority. Clock skew tolerance is intentionally
    ZERO for this pilot, avoiding acceptance outside the signed window.

    ``expected_identity`` (optional) is an identity claim the record must
    carry exactly: ``{"scheme": ..., "id": ...}`` with ``evidence_sha256`` if
    and only if the expected claim has one. When it is given, a record in an
    older format, or one whose identity is null, is not bound and so not
    usable. A matching claim shows what the operator asserted about the
    agent; it does not show that the identity is genuine.
    """
    signed = verify_assessment(assessment, trusted_key_hex).valid
    # Read fields only from the body of a record that verified.
    body = assessment["body"] if signed else {}
    bound = bool(
        signed
        and valid_context_identifier(expected_tenant)
        and valid_context_identifier(expected_principal)
        and body["tenant"] == expected_tenant
        and body["principal"] == expected_principal
    )
    current, expired, future = False, None, None
    if signed:
        try:
            instant = now if now is not None else datetime.now(timezone.utc)
            if not isinstance(instant, datetime) or instant.tzinfo is None or instant.utcoffset() is None:
                raise ValueError("clock must be timezone aware")
            issued = datetime.fromisoformat(body["issued_at"].replace("Z", "+00:00"))
            expires = datetime.fromisoformat(body["expires_at"].replace("Z", "+00:00"))
            expired = instant >= expires
            future = instant < issued
            current = not expired and not future
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
            current, expired, future = False, None, None
    identity_bound: bool | None = None
    if expected_identity is not None:
        # Compared only against the body of a record that verified. An
        # expectation that is itself malformed, or null-like, binds nothing.
        identity_bound = bool(
            signed
            and isinstance(expected_identity, dict)
            and well_formed_identity(expected_identity)
            and isinstance(body.get("identity"), dict)
            and body["identity"] == expected_identity
        )
    return BoundVerification(
        signature_valid=bool(signed),
        principal_bound=bound,
        assessment_current=current,
        usable=bool(signed and bound and current and identity_bound is not False),
        expired=expired,
        not_yet_valid=future,
        identity_bound=identity_bound,
    )
