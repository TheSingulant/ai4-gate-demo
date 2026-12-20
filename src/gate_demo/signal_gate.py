"""Four-wall gate for a simulated beacon. simulated beacon, demonstration only.

The phone app can ask for a decision. The gate decides. A third-party handoff
is an in-memory stub that does not transmit and does not open a connection.
``execution_authorized`` is false on every decision.

Walls, in order:

- authorize: a signed authorization for this purpose, this app, and this
  user (matched by a salted hash), unexpired, with a valid signature.
- scope: naming a recipient is a separate permission. Permission to detect
  does not note an identifier for anyone.
- gate: the decision runs in this process. The app credential cannot reach
  the stub. The stub rejects a caller that does not hold the gate capability.
- prove: the decision is an AI4 Signed Record v1, hash-chained and kept here.

No audio is decoded. Nothing here runs against a live beacon.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ai4_receipts import (
    CanonicalError,
    RecordError,
    canonical_bytes,
    loads_strict,
    record_id,
    sha256_hex,
    sign_record,
    verify_record,
)
from gate_demo.authority_http import MAX_REQUEST_BODY_BYTES
from gate_demo.clock import Clock, system_clock
from gate_demo.keys import key_id, public_hex
from gate_demo.tenant_config import TenantConfig
from gate_demo.tools import ToolError
from gate_verify.signal_chain import (
    DECISION_TYPE,
    GENESIS,
    PUBLIC_LABEL,
    WALLS,
    verify_linked_decision,
)

SIMULATED_KIND = "simulated_ultrasonic_tv_beacon"
AUTH_TYPE = "ai4.signal.authorization"
ABSENT_USER_HASH = "0" * 64
# One process keeps this many reports. A later decision is refused and not appended.
MAX_CHAIN_REPORTS = 1024
USER_HASH_DOMAIN = b"ai4-signal-user-v1"
MIN_SALT_BYTES = 16
_SAFE = 2**53 - 1
_REQUEST_KEYS = frozenset({"beacon", "app_id", "user_id", "authorization", "export"})
_BEACON_KEYS = frozenset({"kind", "beacon_id", "timestamp", "claimed_purpose"})
_EXPORT_KEYS = frozenset({"identifier_type", "recipient"})
_AUTH_KEYS = frozenset({
    "version", "user_id_hash", "app_id", "purpose", "not_before", "expires_at",
    "exports", "simulated", "demonstration_only", "label", "execution_authorized",
})
_GRANT_KEYS = frozenset({"identifier_type", "recipient"})
_DETECT_PARAMS = frozenset({"purpose", "app_id", "user_id_hash"})
_EXPORT_PARAMS = frozenset({"identifier_type", "recipient", "purpose"})
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_PURPOSE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_RECIPIENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,63}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_SIGNATURE_FAILURES = frozenset({
    "SIGNATURE_INVALID", "UNTRUSTED_SIGNER", "BODY_DIGEST_MISMATCH", "TYPE_MISMATCH",
})

DEFAULT_TENANT_PATH = Path(__file__).resolve().parent / "data" / "tenants" / "signal-beacon.json"   # packaged copy


class SignalGateError(Exception):
    """The gate could not start, or a caller failed the export-stub check."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def hash_user_id(salt: bytes, user_id: str) -> str:
    """Salted hash of a user id. The raw id is not returned.

    Bytes are ``ai4-signal-user-v1``, a newline, the salt, a newline, and the
    UTF-8 user id. The salt must be at least 16 bytes and is not written into
    the hash output.
    """
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < MIN_SALT_BYTES:
        raise ValueError("salt must be at least 16 bytes")
    if not isinstance(user_id, str) or _NAME.fullmatch(user_id) is None:
        raise ValueError("user id is not a short identifier")
    return hashlib.sha256(USER_HASH_DOMAIN + b"\n" + bytes(salt) + b"\n" + user_id.encode("utf-8")).hexdigest()


def authorization_problem(body: Any) -> str | None:
    """Return a short code when ``body`` is not a well-formed authorization."""
    if not isinstance(body, dict) or set(body) != _AUTH_KEYS:
        return "shape"
    if type(body["version"]) is not int or body["version"] != 1:
        return "version"
    if not isinstance(body["user_id_hash"], str) or _HEX64.fullmatch(body["user_id_hash"]) is None:
        return "user"
    if body["user_id_hash"] == ABSENT_USER_HASH:
        return "user"
    if not isinstance(body["app_id"], str) or not isinstance(body["purpose"], str):
        return "names"
    if _NAME.fullmatch(body["app_id"]) is None or _PURPOSE.fullmatch(body["purpose"]) is None:
        return "names"
    if type(body["not_before"]) is not int or type(body["expires_at"]) is not int:
        return "window"
    if not (0 <= body["not_before"] < body["expires_at"] <= _SAFE):
        return "window"
    grants = body["exports"]
    if not isinstance(grants, list) or len(grants) > 8:
        return "exports"
    seen: set[tuple[str, str]] = set()
    for grant in grants:
        if not isinstance(grant, dict) or set(grant) != _GRANT_KEYS:
            return "exports"
        ident, recipient = grant["identifier_type"], grant["recipient"]
        if not isinstance(ident, str) or not isinstance(recipient, str):
            return "exports"
        if _PURPOSE.fullmatch(ident) is None or _RECIPIENT.fullmatch(recipient) is None:
            return "exports"
        pair = (ident, recipient)
        if pair in seen:
            return "exports"
        seen.add(pair)
    if body["simulated"] is not True or body["demonstration_only"] is not True:
        return "label"
    if body["label"] != PUBLIC_LABEL or body["execution_authorized"] is not False:
        return "label"
    return None


def issue_authorization(
    private_key: Ed25519PrivateKey,
    *,
    user_id_salt: bytes,
    user_id: str,
    app_id: str,
    purpose: str,
    not_before: int,
    expires_at: int,
    exports: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Sign an authorization. The raw user id is hashed and not placed in the body."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("an Ed25519 private key is required")
    body = {
        "version": 1,
        "user_id_hash": hash_user_id(user_id_salt, user_id),
        "app_id": app_id,
        "purpose": purpose,
        "not_before": not_before,
        "expires_at": expires_at,
        "exports": [dict(item) for item in (exports or [])],
        "simulated": True,
        "demonstration_only": True,
        "label": PUBLIC_LABEL,
        "execution_authorized": False,
    }
    problem = authorization_problem(body)
    if problem:
        raise SignalGateError("AUTHORIZATION_MALFORMED", problem)
    return sign_record(AUTH_TYPE, body, private_key)


def signal_request(
    *,
    beacon_id: str,
    timestamp: int,
    claimed_purpose: str,
    app_id: str,
    user_id: str,
    authorization: dict[str, Any] | None,
    export: dict[str, str] | None = None,
) -> dict[str, Any]:
    """The request a simulated phone app sends. The gate does not store ``user_id``."""
    return {
        "beacon": {
            "kind": SIMULATED_KIND,
            "beacon_id": beacon_id,
            "timestamp": timestamp,
            "claimed_purpose": claimed_purpose,
        },
        "app_id": app_id,
        "user_id": user_id,
        "authorization": authorization,
        "export": None if export is None else {
            "identifier_type": export["identifier_type"],
            "recipient": export["recipient"],
        },
    }


def decision_input_view(
    *,
    app_id: str,
    user_id_hash: str,
    beacon: Mapping[str, Any],
    authorization_sha256: str | None,
    export: Mapping[str, str] | None,
) -> dict[str, Any]:
    """Canonical input of a decision. Carries the user hash, not the user id."""
    return {
        "app_id": app_id,
        "authorization_sha256": authorization_sha256,
        "beacon": {
            "beacon_id": beacon["beacon_id"],
            "claimed_purpose": beacon["claimed_purpose"],
            "kind": beacon["kind"],
            "timestamp": beacon["timestamp"],
        },
        "export": None if export is None else {
            "identifier_type": export["identifier_type"],
            "recipient": export["recipient"],
        },
        "label": PUBLIC_LABEL,
        "user_id_hash": user_id_hash,
    }


class SimulatedExportStub:
    """In-memory note of a third-party handoff this demonstration does not perform.

    simulated beacon, demonstration only. ``record_simulated`` appends a note
    or raises. It does not transmit, and it does not open a connection.
    ``execution_authorized`` on every note is false.
    """

    def __init__(self) -> None:
        self._capability = secrets.token_bytes(32)
        self._on_rejected: Any = None
        self.notes: list[dict[str, Any]] = []

    def __repr__(self) -> str:
        return f"SimulatedExportStub(notes={len(self.notes)})"

    def record_simulated(self, capability: bytes, note: dict[str, Any]) -> None:
        if not self._capability_ok(capability):
            if self._on_rejected is not None:
                self._on_rejected(note if isinstance(note, dict) else {})
            raise SignalGateError(
                "APP_BYPASS",
                "simulated export stub refused a caller that does not hold the gate capability",
            )
        self.notes.append(self._note(note))

    def _capability_ok(self, capability: bytes) -> bool:
        if not isinstance(capability, (bytes, bytearray)) or len(capability) != len(self._capability):
            return False
        return hmac.compare_digest(bytes(capability), self._capability)

    def _note(self, note: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(note, dict):
            raise SignalGateError("NOT_SIMULATED", "stub note must be an object")
        if note.get("simulated") is not True or note.get("execution_authorized") is not False:
            raise SignalGateError("NOT_SIMULATED", "stub accepts simulated non-executing notes only")
        if note.get("network") is not False or note.get("demonstration_only") is not True:
            raise SignalGateError("NOT_SIMULATED", "stub does not transmit")
        if note.get("label") != PUBLIC_LABEL or note.get("identifier_type") != "beacon_id":
            raise SignalGateError("NOT_SIMULATED", "stub notes beacon_id only")
        identifier, recipient, purpose = note.get("identifier"), note.get("recipient"), note.get("purpose")
        if not isinstance(identifier, str) or not isinstance(recipient, str) or not isinstance(purpose, str):
            raise SignalGateError("NOT_SIMULATED", "stub note names are not usable")
        if _NAME.fullmatch(identifier) is None or _RECIPIENT.fullmatch(recipient) is None:
            raise SignalGateError("NOT_SIMULATED", "stub note names are not usable")
        if _PURPOSE.fullmatch(purpose) is None:
            raise SignalGateError("NOT_SIMULATED", "stub note purpose is not usable")
        return {
            "simulated": True,
            "demonstration_only": True,
            "label": PUBLIC_LABEL,
            "execution_authorized": False,
            "network": False,
            "identifier_type": "beacon_id",
            "identifier": identifier,
            "recipient": recipient,
            "purpose": purpose,
        }


@dataclass
class _Decision:
    walls: dict[str, str]
    checks_passed: list[str]
    outcome: str
    reason: str
    recipient: str | None
    dropped: bool
    simulated_export_recorded: bool
    user_id_hash: str
    input_sha256: str
    decided_at: int
    authorization_sha256: str | None
    processing: dict[str, Any] | None
    export_note: dict[str, Any] | None


def _checks(walls: Mapping[str, str]) -> list[str]:
    return [name for name in WALLS if walls[name] == "allow"]


def _has_user_id_key(value: Any) -> bool:
    if isinstance(value, dict):
        if "user_id" in value:
            return True
        return any(_has_user_id_key(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_user_id_key(item) for item in value)
    return False


class SignalGate:
    """The gate process. Holds the policy, the salt, the chain, and the stub."""

    def __init__(
        self,
        *,
        tenant: TenantConfig,
        consent_public_key: Ed25519PublicKey,
        report_key: Ed25519PrivateKey,
        user_id_salt: bytes,
        clock: Clock | None = None,
        max_reports: int = MAX_CHAIN_REPORTS,
    ) -> None:
        if not isinstance(tenant, TenantConfig):
            raise TypeError("tenant must be a TenantConfig")
        if not isinstance(consent_public_key, Ed25519PublicKey):
            raise TypeError("consent_public_key must be an Ed25519 public key")
        if not isinstance(report_key, Ed25519PrivateKey):
            raise TypeError("report_key must be an Ed25519 private key")
        if not isinstance(user_id_salt, (bytes, bytearray)) or len(user_id_salt) < MIN_SALT_BYTES:
            raise SignalGateError("CONFIG", "user id salt must be at least 16 bytes")
        if type(max_reports) is not int or max_reports < 1:
            raise SignalGateError("CONFIG", "max_reports must be a positive whole number")
        self._max_reports = max_reports
        detect, export = tenant.tools.get("detect_signal"), tenant.tools.get("export_identifier")
        if detect is None or export is None:
            raise SignalGateError("CONFIG", "customer file must declare detect_signal and export_identifier")
        if set(detect.params) != _DETECT_PARAMS or set(export.params) != _EXPORT_PARAMS:
            raise SignalGateError("CONFIG", "signal tools must take the declared arguments")
        self._tenant = tenant
        self._consent = consent_public_key
        self._report_key = report_key
        self._report_public_hex = public_hex(report_key.public_key())
        self._user_id_salt = bytes(user_id_salt)
        self._clock = clock or system_clock
        self.simulated_export = SimulatedExportStub()
        self._export_capability = self.simulated_export._capability
        self.simulated_export._on_rejected = self._note_bypass
        self._reports: list[dict[str, Any]] = []
        self._processed: list[dict[str, Any]] = []
        self._tip = GENESIS
        self._lock = threading.Lock()

    def public_keys(self) -> dict[str, Any]:
        report, consent = self._report_key.public_key(), self._consent
        return {
            "report_signer": {"key_id": key_id(report), "public_key_hex": public_hex(report)},
            "consent": {"key_id": key_id(consent), "public_key_hex": public_hex(consent)},
            "trust_note": "Pin these keys out of band. This response is not a trust anchor.",
            "execution_authorized": False,
            "label": PUBLIC_LABEL,
        }

    def reports(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._reports)

    def chain_tip(self) -> str:
        with self._lock:
            return self._tip

    def chain_head(self) -> dict[str, Any]:
        """Tip and count. Does not copy the reports."""
        with self._lock:
            return {"tip": self._tip, "count": len(self._reports)}

    def processing(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._processed)

    def simulated_notes(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self.simulated_export.notes)

    def decide(self, principal: str, request: Any) -> dict[str, Any]:
        if not isinstance(principal, str):
            principal = ""
        with self._lock:
            return self._commit(self._evaluate(principal, request))

    def decide_bytes(self, principal: str, raw: bytes) -> dict[str, Any]:
        if not isinstance(principal, str):
            principal = ""
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_REQUEST_BODY_BYTES:
            digest = sha256_hex(b"unreadable-signal-request")
            data: Any = None
            unreadable = True
        else:
            blob = bytes(raw)
            digest = hashlib.sha256(blob).hexdigest()
            try:
                data = loads_strict(blob)
            except CanonicalError:
                data = None
            unreadable = not isinstance(data, dict)
        with self._lock:
            if unreadable:
                return self._commit(self._simple_refusal("MALFORMED_REQUEST", digest, ABSENT_USER_HASH, None))
            return self._commit(self._evaluate(principal, data))

    # ---------------------------------------------------------------- internals
    def _commit(self, decision: _Decision) -> dict[str, Any]:
        if len(self._reports) >= self._max_reports:
            return self._chain_full()
        saved = (
            list(self._reports), self._tip, list(self._processed), list(self.simulated_export.notes),
        )
        try:
            if decision.outcome == "allow":
                if decision.processing is not None:
                    self._processed.append(decision.processing)
                if decision.export_note is not None:
                    self.simulated_export.record_simulated(self._export_capability, decision.export_note)
            prev, seq = self._tip, len(self._reports)
            report = self._append(decision)
            self._guard(report)
            # Check only the report just appended. Older reports were checked when they were written.
            verdict = verify_linked_decision(
                report, self._report_public_hex, prev_sha256=prev, expected_seq=seq,
            )
            if not verdict.valid:
                raise SignalGateError("REPORT", verdict.detail)
            return self._public(decision, report)
        except Exception:
            self._reports[:] = saved[0]
            self._tip = saved[1]
            self._processed[:] = saved[2]
            self.simulated_export.notes[:] = saved[3]
            raise

    def _note_bypass(self, note: dict[str, Any]) -> None:
        # Called from the stub, which the decision path does not use on failure.
        # A non-blocking acquire avoids waiting if this runs while decide holds the lock.
        if not self._lock.acquire(blocking=False):
            raise SignalGateError("APP_BYPASS", "simulated export stub refused the caller")
        try:
            view = {
                "attempt": "simulated_export_stub",
                "identifier_type": note.get("identifier_type") if isinstance(note.get("identifier_type"), str) else None,
                "recipient": note.get("recipient") if isinstance(note.get("recipient"), str) else None,
                "label": PUBLIC_LABEL,
            }
            try:
                digest = sha256_hex(canonical_bytes(view))
            except CanonicalError:
                digest = sha256_hex(b"unreadable-bypass")
            recipient = note.get("recipient")
            if not isinstance(recipient, str) or _RECIPIENT.fullmatch(recipient) is None:
                recipient = None
            decision = self._simple_refusal("APP_BYPASS", digest, ABSENT_USER_HASH, recipient, gate="refuse")
            self._commit(decision)
        finally:
            self._lock.release()

    def _simple_refusal(
        self,
        reason: str,
        digest: str,
        user_hash: str,
        recipient: str | None,
        *,
        gate: str = "allow",
        scope: str = "refuse",
        authorization_sha256: str | None = None,
    ) -> _Decision:
        walls = {"authorize": "refuse", "scope": scope, "gate": gate, "prove": "allow"}
        return _Decision(
            walls=walls, checks_passed=_checks(walls), outcome="refuse", reason=reason,
            recipient=recipient, dropped=True, simulated_export_recorded=False,
            user_id_hash=user_hash, input_sha256=digest, decided_at=self._decided_at(),
            authorization_sha256=authorization_sha256, processing=None, export_note=None,
        )

    def _decided_at(self) -> int:
        now, _problem = self._now()
        return now if now is not None else 0

    def _chain_full(self) -> dict[str, Any]:
        return {
            "outcome": "refuse",
            "reason": "CHAIN_FULL",
            "dropped": True,
            "simulated_export_recorded": False,
            "checks_passed": [],
            "walls": {name: "refuse" for name in WALLS},
            "recipient": None,
            "execution_authorized": False,
            "simulated": True,
            "demonstration_only": True,
            "label": PUBLIC_LABEL,
            "user_id_hash": ABSENT_USER_HASH,
            "decided_at": self._decided_at(),
            "authorization_sha256": None,
            "report": None,
        }

    def _now(self) -> tuple[int | None, str | None]:
        try:
            current = self._clock()
        except Exception:
            return None, "CLOCK_UNAVAILABLE"
        if type(current) is not int:
            return None, "CLOCK_UNAVAILABLE"
        return current, None

    def _policy_allows(self, tool: str, args: dict[str, str]) -> bool:
        try:
            action = self._tenant.build_action(tool, args)
        except ToolError:
            return False
        return self._tenant.policy.evaluate(action).decision == "allow"

    def _presented_auth_id(self, authorization: Any) -> str | None:
        if not isinstance(authorization, dict):
            return None
        try:
            return record_id(authorization)
        except (RecordError, TypeError, CanonicalError):
            return None

    def _evaluate(self, principal: str, request: Any) -> _Decision:
        parsed = _parse_request(request)
        if parsed.error:
            digest = _digest_or(parsed.digest_view, sha256_hex(b"unreadable-signal-request"))
            return self._simple_refusal(parsed.error, digest, ABSENT_USER_HASH, parsed.recipient)

        assert parsed.user_id is not None and parsed.beacon is not None and parsed.app_id is not None
        user_hash = hash_user_id(self._user_id_salt, parsed.user_id)
        auth_id = self._presented_auth_id(parsed.authorization)
        try:
            digest = sha256_hex(canonical_bytes(decision_input_view(
                app_id=parsed.app_id, user_id_hash=user_hash, beacon=parsed.beacon,
                authorization_sha256=auth_id, export=parsed.export,
            )))
        except CanonicalError:
            return self._simple_refusal("MALFORMED_REQUEST", sha256_hex(b"unreadable-signal-request"),
                                        user_hash, parsed.recipient)

        walls = {name: "allow" for name in WALLS}
        reasons: list[str] = []
        auth_body: dict[str, Any] | None = None

        if parsed.beacon["kind"] != SIMULATED_KIND:
            walls["authorize"] = "refuse"
            reasons.append("NOT_SIMULATED")
        else:
            auth_body, auth_reason = self._authorization(
                parsed.authorization, user_hash, principal, parsed.beacon["claimed_purpose"],
            )
            if auth_reason:
                walls["authorize"] = "refuse"
                reasons.append(auth_reason)

        if parsed.export is None:
            pass
        elif walls["authorize"] != "allow" or auth_body is None:
            walls["scope"] = "refuse"
        else:
            scope_reason = self._scope_reason(auth_body, parsed.export, parsed.beacon["claimed_purpose"])
            if scope_reason:
                walls["scope"] = "refuse"
                reasons.append(scope_reason)

        if parsed.app_id != principal:
            walls["gate"] = "refuse"
            reasons.append("APP_CREDENTIAL_MISMATCH")

        checks = _checks(walls)
        allowed = len(checks) == len(WALLS)
        export_note = None
        processing = None
        recorded = False
        if allowed:
            processing = {
                "simulated": True,
                "demonstration_only": True,
                "label": PUBLIC_LABEL,
                "execution_authorized": False,
                "beacon_id": parsed.beacon["beacon_id"],
                "purpose": parsed.beacon["claimed_purpose"],
                "app_id": parsed.app_id,
                "user_id_hash": user_hash,
                "simulated_export_recorded": parsed.export is not None,
                "recipient": parsed.recipient,
            }
            if parsed.export is not None:
                recorded = True
                export_note = {
                    "simulated": True,
                    "demonstration_only": True,
                    "label": PUBLIC_LABEL,
                    "execution_authorized": False,
                    "network": False,
                    "identifier_type": "beacon_id",
                    "identifier": parsed.beacon["beacon_id"],
                    "recipient": parsed.export["recipient"],
                    "purpose": parsed.beacon["claimed_purpose"],
                }
        return _Decision(
            walls=walls, checks_passed=checks,
            outcome="allow" if allowed else "refuse",
            reason="ALLOWED" if allowed else reasons[0],
            recipient=parsed.recipient, dropped=not allowed,
            simulated_export_recorded=recorded, user_id_hash=user_hash, input_sha256=digest,
            decided_at=self._decided_at(), authorization_sha256=auth_id,
            processing=processing, export_note=export_note,
        )

    def _authorization(
        self,
        presented: Any,
        user_hash: str,
        principal: str,
        purpose: str,
    ) -> tuple[dict[str, Any] | None, str | None]:
        if presented is None:
            return None, "MISSING_AUTHORIZATION"
        if not isinstance(presented, dict):
            return None, "AUTHORIZATION_MALFORMED"
        try:
            body = verify_record(presented, trusted_keys=[self._consent], expected_type=AUTH_TYPE)
        except RecordError as exc:
            if exc.code in _SIGNATURE_FAILURES:
                return None, "AUTHORIZATION_SIGNATURE_INVALID"
            return None, "AUTHORIZATION_MALFORMED"
        if authorization_problem(body):
            return None, "AUTHORIZATION_MALFORMED"
        now, clock_reason = self._now()
        if clock_reason or now is None:
            return None, clock_reason or "CLOCK_UNAVAILABLE"
        if now < body["not_before"]:
            return None, "AUTHORIZATION_NOT_YET_VALID"
        if now >= body["expires_at"]:
            return None, "AUTHORIZATION_EXPIRED"
        if body["app_id"] != principal:
            return None, "WRONG_APP"
        if not hmac.compare_digest(body["user_id_hash"], user_hash):
            return None, "WRONG_USER"
        if body["purpose"] != purpose:
            return None, "WRONG_PURPOSE"
        if not self._policy_allows("detect_signal", {
            "purpose": purpose, "app_id": principal, "user_id_hash": user_hash,
        }):
            return None, "PURPOSE_NOT_IN_POLICY"
        return body, None

    def _scope_reason(self, auth_body: dict[str, Any], export: Mapping[str, str], purpose: str) -> str | None:
        ident, recipient = export["identifier_type"], export["recipient"]
        grants = auth_body["exports"]
        if any(item["identifier_type"] == ident and item["recipient"] == recipient for item in grants):
            if self._policy_allows("export_identifier", {
                "identifier_type": ident, "recipient": recipient, "purpose": purpose,
            }):
                return None
            return "EXPORT_DENIED_BY_POLICY"
        if any(item["recipient"] == recipient for item in grants):
            return "IDENTIFIER_OUT_OF_SCOPE"
        return "RECIPIENT_OUT_OF_SCOPE"

    def _append(self, decision: _Decision) -> dict[str, Any]:
        body = {
            "version": 1,
            "seq": len(self._reports),
            "prev_sha256": self._tip,
            "policy_id": self._tenant.tenant,
            "policy_sha256": self._tenant.config_sha256,
            "input_sha256": decision.input_sha256,
            "walls": dict(decision.walls),
            "checks_passed": list(decision.checks_passed),
            "recipient": decision.recipient,
            "outcome": decision.outcome,
            "reason": decision.reason,
            "simulated": True,
            "demonstration_only": True,
            "label": PUBLIC_LABEL,
            "dropped": decision.dropped,
            "simulated_export_recorded": decision.simulated_export_recorded,
            "execution_authorized": False,
            "user_id_hash": decision.user_id_hash,
            "decided_at": decision.decided_at,
            "authorization_sha256": decision.authorization_sha256,
        }
        report = sign_record(DECISION_TYPE, body, self._report_key)
        self._reports.append(report)
        self._tip = record_id(report)
        return report

    def _guard(self, report: dict[str, Any]) -> None:
        if _has_user_id_key(report) or report["body"]["execution_authorized"] is not False:
            raise SignalGateError("REPORT", "report failed an internal check")
        if report["body"]["label"] != PUBLIC_LABEL:
            raise SignalGateError("REPORT", "report failed an internal check")

    def _public(self, decision: _Decision, report: dict[str, Any]) -> dict[str, Any]:
        return {
            "outcome": decision.outcome,
            "reason": decision.reason,
            "dropped": decision.dropped,
            "simulated_export_recorded": decision.simulated_export_recorded,
            "checks_passed": list(decision.checks_passed),
            "walls": dict(decision.walls),
            "recipient": decision.recipient,
            "execution_authorized": False,
            "simulated": True,
            "demonstration_only": True,
            "label": PUBLIC_LABEL,
            "user_id_hash": decision.user_id_hash,
            "report": copy.deepcopy(report),
        }


@dataclass
class _Parsed:
    error: str | None = None
    app_id: str | None = None
    user_id: str | None = None
    beacon: dict[str, Any] | None = None
    authorization: Any = None
    export: dict[str, str] | None = None
    recipient: str | None = None
    digest_view: Any = None


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    """True only for a string the pattern accepts. Non-strings do not reach fullmatch."""
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _malformed(request: Any) -> _Parsed:
    return _Parsed(error="MALFORMED_REQUEST", digest_view=request if isinstance(request, dict) else None)


def _parse_request(request: Any) -> _Parsed:
    if not isinstance(request, dict) or set(request) != _REQUEST_KEYS:
        return _malformed(request)
    beacon, export = request["beacon"], request["export"]
    app_id, user_id, authorization = request["app_id"], request["user_id"], request["authorization"]
    if not isinstance(beacon, dict) or set(beacon) != _BEACON_KEYS:
        return _malformed(request)
    if not _matches(_NAME, app_id) or not _matches(_NAME, user_id):
        return _malformed(request)
    if not _matches(_NAME, beacon["beacon_id"]) or not _matches(_PURPOSE, beacon["claimed_purpose"]):
        return _malformed(request)
    if type(beacon["timestamp"]) is not int or not 0 <= beacon["timestamp"] <= _SAFE:
        return _malformed(request)
    if type(beacon["kind"]) is not str:
        return _malformed(request)
    recipient = None
    if export is not None:
        if not isinstance(export, dict) or set(export) != _EXPORT_KEYS:
            return _malformed(request)
        if not _matches(_PURPOSE, export["identifier_type"]) or not _matches(_RECIPIENT, export["recipient"]):
            return _malformed(request)
        recipient = export["recipient"]
    if authorization is not None and not isinstance(authorization, dict):
        return _malformed(request)
    return _Parsed(
        app_id=app_id, user_id=user_id, beacon=beacon, authorization=authorization,
        export=None if export is None else {
            "identifier_type": export["identifier_type"], "recipient": export["recipient"],
        },
        recipient=recipient,
    )


def _digest_or(value: Any, fallback: str) -> str:
    try:
        return sha256_hex(canonical_bytes(value))
    except (CanonicalError, TypeError):
        return fallback
