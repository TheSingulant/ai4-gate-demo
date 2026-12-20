"""Build the authorizer and planner from environment variables."""

from __future__ import annotations

import logging
from typing import Any, Mapping

from gate_demo.authorizers.ai4 import Ai4Authorizer
from gate_demo.authorizers.fallback import FallbackAuthorizer
from gate_demo.authorizers.reference import ReferenceAuthorizer
from gate_demo.keys import load_or_create
from gate_demo.policy import Policy, default_policy

log = logging.getLogger(__name__)

FALLBACK_OFF = {"", "off", "none"}


def _reference(env: Mapping[str, str], **kwargs: Any) -> ReferenceAuthorizer:
    policy_path = env.get("GATE_POLICY")
    policy = Policy.load(policy_path) if policy_path else default_policy()
    key_file = env.get("GATE_SIGNING_KEY_FILE") or None
    approver_file = env.get("GATE_APPROVER_KEY_FILE") or None
    kwargs.setdefault("signing_key", load_or_create(key_file))
    kwargs.setdefault("approver_key", load_or_create(approver_file))
    kwargs.setdefault("db_path", env.get("GATE_DB", ":memory:"))
    return ReferenceAuthorizer(policy, **kwargs)


def build_authorizer(env: Mapping[str, str], **reference_kwargs: Any):
    """AUTHORIZER=reference (default, offline) or ai4.

    With ai4 the gate fails closed: if the hosted service is unreachable or
    errors, nothing runs and the error names the ai4 backend. Falling back to
    the open reference authorizer requires the explicit opt-in
    AI4_FALLBACK=reference, and every fallback decision is labelled.
    """
    choice = env.get("AUTHORIZER", "reference").strip().lower()
    if choice not in {"reference", "ai4"}:
        raise ValueError("AUTHORIZER must be reference or ai4")
    ai4_kwargs = reference_kwargs.pop("ai4_kwargs", {})
    if choice == "reference":
        return _reference(env, **reference_kwargs)
    fallback = env.get("AI4_FALLBACK", "").strip().lower()
    if fallback not in FALLBACK_OFF | {"reference"}:
        raise ValueError("AI4_FALLBACK must be unset, off, or reference")
    adapter = Ai4Authorizer.from_env(env, **ai4_kwargs)
    if fallback == "reference":
        return FallbackAuthorizer(adapter, _reference(env, fallback_for=adapter.name, **reference_kwargs))
    if not adapter.health():
        log.error("ai4 authorization service at %s is unreachable; the gate fails closed (nothing will run). "
                  "Set AI4_FALLBACK=reference to opt in to a labelled fallback.", adapter.endpoint)
    return adapter
