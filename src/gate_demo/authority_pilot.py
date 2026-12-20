"""Read-only, locally hosted AI4 authority assessment pilot.

This is not a production authorization token, payment API, or tool executor.
It reuses Gate's canonical actions and policy, the REAL optional ai4-constrain
evaluate-only engine, and the existing singulant-proof metering ledger.

All assess() outputs contain execution_authorized=False, including ALLOW.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_demo.canonical import action_hash, canonical_bytes, sha256_hex
from ai4_receipts import sign_record
from gate_demo.keys import key_id, public_hex
from gate_demo.policy import Policy
from gate_demo.agent_identity import SCHEME_AI4_NAME, IdentityError, parse_claim
from gate_demo.name_control import ControlError, bound_key, parse_binding, record_view
from gate_demo.tools import build_action
from gate_verify.authority import verify_assessment

REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
TENANT = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
SCHEMA = "ai4.authority.assessment.v0.5"
# Assessments are issued as AI4 Signed Record v1 envelopes of this type.
RECORD_TYPE = "ai4.authority.assessment"

# A presence record answers a stranger's challenge. It is a different record
# type from an assessment and carries no action, decision or policy, so it can
# never stand in for a check that something was allowed.
PRESENCE_TYPE = "ai4.authority.presence"
PRESENCE_SCHEMA = "ai4.authority.presence.v0.1"
PRESENCE_SECONDS = 60                 # how long a presence record is good for
PRESENCE_PER_KEY = 30                 # new records per agent key, per rolling minute
PRESENCE_GLOBAL = 300                 # new records for the whole service, per rolling minute
PRESENCE_CACHE_MAX = 4096             # distinct unexpired challenges held in memory
_CHALLENGE = re.compile(r"[0-9a-f]{64}")
# Each DNS label: 1 to 63 characters, no leading or trailing hyphen. Port: 1 to 65535, no leading zero.
_AUDIENCE_ORIGIN = re.compile(
    r"https://(?P<host>[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)"
    r"(?::(?P<port>[1-9][0-9]{0,4}))?")
_NAME_LABEL = re.compile(r"(?!0x[0-9a-f]*$)(?=.*[a-z]).+")
_AUDIENCE_NAME = re.compile(r"(?![a-z0-9-]{2}--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ai4")
KEY_SHA256 = re.compile(r"[0-9a-f]{64}")
MIN_KEY_CHARS = 32
MAX_KEY_CHARS = 512
MAX_KEYS = 256
# stats() lists at most this many integrity warnings (first by request_id);
# integrity_warnings_summary always carries the full totals.
USAGE_WARNINGS_LIMIT = 50


def _classify_usage_row(text: Any, trusted_hex: str) -> tuple[str, str | None, str | None]:
    """Classify one stored assessment row for usage totals: (class, decision, issue)."""
    decisions = ("ALLOW", "DENY", "REVISE", "REQUIRE_APPROVAL")
    try:
        stored = json.loads(text)
    except (TypeError, ValueError, RecursionError):
        return "malformed", None, "stored response is not valid JSON"
    if not isinstance(stored, dict):
        return "malformed", None, "stored response is not an object"
    if "body" in stored or "ai4_record" in stored:
        body = stored.get("body")
        decision = body.get("decision") if isinstance(body, dict) else None
        if decision not in decisions:
            return "malformed", None, "signed record has no recognizable decision"
        # Same independent check as every other reader: verify before trusting.
        if verify_assessment(stored, trusted_hex).valid:
            return "signed_record_v1_verified", decision, None
        return "signed_record_v1_unverified", decision, "signed record does not verify under the current key"
    if stored.get("schema") == "ai4.authority.assessment.v0.1":
        decision = stored.get("decision")
        if decision not in decisions:
            return "malformed", None, "legacy row has no recognizable decision"
        return "legacy_v0_1_unverified", decision, "legacy pre-v1 row; signature not verified"
    return "malformed", None, "unrecognized stored assessment format"

class EngineUnavailable(RuntimeError):
    pass

class MeteringUnavailable(RuntimeError):
    pass

class PresenceLimited(RuntimeError):
    """Too many new presence records were asked for. Nothing was signed."""


def check_audience(audience: Any) -> str:
    """Who asked: an https origin (no path, lowercase) or a .ai4 name. Exact text, nothing normalized."""
    if isinstance(audience, str) and len(audience) <= 300:
        if _AUDIENCE_NAME.fullmatch(audience):
            return audience
        origin = _AUDIENCE_ORIGIN.fullmatch(audience)
        # An audience is a name, never an address. Its last label must hold a letter
        # and must not be a hexadecimal number, so 999.999.999.999, 10.0.0.1-2 and
        # 0x7f000001 are all refused.
        if origin and len(origin["host"]) <= 253 and _NAME_LABEL.fullmatch(origin["host"].rsplit(".", 1)[-1]) \
                and (origin["port"] is None or int(origin["port"]) <= 65535):
            return audience
    raise ValueError("audience must be an https origin such as https://shop.example, or a .ai4 name")


class RequestConflict(ValueError):
    pass

class Meter(Protocol):
    def submit(self, record: dict[str, Any]) -> Any: ...

Evaluator = Callable[[str], Any]


def real_constrain(text: str) -> Any:
    """Invoke frozen Constrain evaluate, with no mock/provider or network."""
    try:
        from ai4.constrain import evaluate
    except ImportError as exc:
        raise EngineUnavailable("real ai4-constrain is not installed") from exc
    return evaluate(text, prompt="Evaluate this proposed tool action under frozen AI4 constraints.", redact=True)


def _clock() -> datetime:
    return datetime.now(timezone.utc)


def _policy_digest(policy: Policy) -> str:
    payload = {"default": policy.default, "rules": [
        {"tool": rule.tool, "target": rule.target, "decision": rule.decision, "args": rule.args, "reason": rule.reason}
        for rule in policy.rules
    ]}
    return sha256_hex(canonical_bytes(payload))


def _report_fields(report: Any) -> tuple[str, str | None, str | None, str | None]:
    """Never equate missing or failed evaluation with acceptance."""
    if report is None or getattr(report, "outcome_kind", None) != "constraint":
        return "execution_failed", None, None, None
    if getattr(report, "mode", None) != "evaluate_only":
        return "execution_failed", None, None, None
    decision = getattr(report, "decision", None)
    if decision not in ("accept", "revise", "refuse"):
        return "execution_failed", None, None, None
    schema = getattr(report, "schema_version", None)
    if schema != "0.1.0":
        return "execution_failed", None, None, None
    versions = getattr(report, "versions", None)
    evaluator_id = getattr(versions, "evaluator_id", None)
    if not isinstance(evaluator_id, str) or not evaluator_id:
        return "execution_failed", None, None, None
    return decision, schema, evaluator_id, getattr(versions, "runtime_version", None)


def _utc(t: datetime) -> str:
    return t.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class AssessmentConfig:
    tenant: str
    principal: str
    api_key: str
    db_path: str
    signing_key: Ed25519PrivateKey
    policy: Policy
    meter: Meter
    evaluator: Evaluator = real_constrain
    now: Callable[[], datetime] = _clock
    # Turns (tool, args) into the canonical action. Default: the built-in demo
    # tools. A customer file supplies its own (gate_demo.tenant_config).
    build_action: Callable[[str, Any], dict[str, Any]] = build_action
    # Several agents: SHA-256 hex of each API key -> the agent (principal) it
    # belongs to. The keys themselves are never held by the service. When this
    # is set, ``principal`` and ``api_key`` must both be "" (no second way in).
    key_hashes: Mapping[str, str] = field(default_factory=dict)
    # Fingerprint of the customer file (tools and policy) in force, signed into
    # every assessment. None: the built-in demo tools and default policy.
    config_sha256: str | None = None
    # Agent name -> identity claim the operator bound to that agent, signed
    # into each of its assessments. Needs the key registry; agents without an
    # entry get a null identity. See gate_demo.agent_identity.
    identities: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    # Agent name -> name control binding ({"record", "manifest", "statement"}).
    # Only for an agent whose claim is an ai4-name. Checked here against this
    # service's own signing key and that agent's keys; a binding that does not
    # match stops the start. See gate_demo.name_control.
    controls: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    # Derived from ``controls`` at start-up; not a setting. Agent -> the one
    # bound key, the window and what is signed into a record.
    bound_controls: Mapping[str, Mapping[str, Any]] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        check_access_settings(self.tenant, self.principal, self.api_key, self.key_hashes,
                              self.config_sha256, self.db_path)
        if self.key_hashes:
            object.__setattr__(self, "key_hashes", MappingProxyType(dict(self.key_hashes)))
        if not isinstance(self.identities, Mapping):
            raise ValueError("identities must be a mapping")
        if self.identities:
            agents = set(self.key_hashes.values())
            if len(self.identities) > MAX_KEYS:
                raise ValueError("too many identity claims")
            checked = {}
            for name, claim in self.identities.items():
                if name not in agents:
                    raise ValueError("an identity claim names an agent that has no key")
                try:
                    checked[name] = MappingProxyType(parse_claim(dict(claim)).to_mapping())
                except (IdentityError, TypeError, ValueError):
                    raise ValueError("malformed identity claim") from None
            object.__setattr__(self, "identities", MappingProxyType(checked))
        else:
            object.__setattr__(self, "identities", MappingProxyType({}))
        if not isinstance(self.signing_key, Ed25519PrivateKey):
            raise ValueError("explicit Ed25519 signing key required")
        if not isinstance(self.controls, Mapping):
            raise ValueError("controls must be a mapping")
        bound: dict[str, Any] = {}
        kept: dict[str, Any] = {}
        if self.controls:
            if len(self.controls) > MAX_KEYS:
                raise ValueError("too many name controls")
            referee = public_hex(self.signing_key.public_key())
            for name, raw in self.controls.items():
                claim = self.identities.get(name)
                if claim is None or claim["scheme"] != SCHEME_AI4_NAME:
                    raise ValueError("name control needs an ai4-name identity claim for the same agent")
                try:
                    binding = parse_binding(dict(raw))
                    key_sha256 = bound_key(
                        binding, name=claim["id"], agent=name, referee_key=referee,
                        key_hashes=[d for d, owner in self.key_hashes.items() if owner == name])
                    statement = binding.parsed()
                    kept[name] = MappingProxyType(binding.to_mapping())
                    bound[name] = MappingProxyType({
                        "key_sha256": key_sha256, "starts": statement.starts, "ends": statement.ends,
                        "view": MappingProxyType(record_view(binding))})
                except (ControlError, TypeError, ValueError):
                    raise ValueError("name control does not match this service, agent or key") from None
        object.__setattr__(self, "controls", MappingProxyType(kept))
        object.__setattr__(self, "bound_controls", MappingProxyType(bound))


def check_access_settings(tenant: Any, principal: Any, api_key: Any, key_hashes: Any,
                          config_sha256: Any, db_path: Any) -> None:
    """Every rule on names, keys and the database path.

    Separate from the dataclass so a service can check its settings before it
    creates a signing key, a database or a meter ledger.
    """
    if not all(isinstance(value, str) for value in (tenant, principal, api_key, db_path)):
        raise ValueError("tenant, principal, api_key and db_path must be text")
    if not isinstance(key_hashes, Mapping):
        raise ValueError("key_hashes must be a mapping")
    if not TENANT.fullmatch(tenant):
        raise ValueError("single-tenant/pilot principal names must be simple nonempty ASCII identifiers")
    if config_sha256 is not None and (
            not isinstance(config_sha256, str) or not KEY_SHA256.fullmatch(config_sha256)):
        raise ValueError("config_sha256 must be 64 lowercase hex characters")
    if key_hashes:
        if api_key or principal:
            raise ValueError("with a key registry, api_key and principal must both be empty")
        if len(key_hashes) > MAX_KEYS:
            raise ValueError("too many API keys")
        for digest, name in key_hashes.items():
            if not isinstance(digest, str) or not KEY_SHA256.fullmatch(digest):
                raise ValueError("API key hashes must be 64 lowercase hex characters")
            if not isinstance(name, str) or not TENANT.fullmatch(name):
                raise ValueError("agent names must be simple nonempty ASCII identifiers")
    else:
        if not TENANT.fullmatch(principal):
            raise ValueError("single-tenant/pilot principal names must be simple nonempty ASCII identifiers")
        if len(api_key) < MIN_KEY_CHARS:
            raise ValueError("pilot API key must be 32 characters or longer")
    if not db_path or db_path == ":memory:":
        raise ValueError("durable SQLite path is required for the pilot")


class AssessmentStore:
    """Durable SQLite outbox. One process only. The meter has its own durable ledger.

    A pending row is committed before metering. Retries use the *exact same*
    assessment bytes and event_id, surviving a crash between the two stores.
    """
    def __init__(self, cfg: AssessmentConfig) -> None:
        self.cfg = cfg
        db = Path(cfg.db_path)
        db.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(db, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS assessments (
            tenant TEXT NOT NULL, principal TEXT NOT NULL, request_id TEXT NOT NULL,
            request_sha256 TEXT NOT NULL, response_json TEXT NOT NULL, metering_receipt_id TEXT,
            PRIMARY KEY(tenant, principal, request_id)
        )""")
        self.lock = threading.RLock()
        # Presence records live here, in memory only, until they expire.
        self._presence: dict[tuple[str, str, str, str], tuple[dict[str, Any], datetime]] = {}
        self._presence_by_key: dict[tuple[str, str], list[datetime]] = {}
        self._presence_all: list[datetime] = []
        self.policy_hash = _policy_digest(cfg.policy)

    def public_key(self) -> dict[str, str]:
        key = self.cfg.signing_key.public_key()
        return {"key_id": key_id(key), "public_key_hex": public_hex(key),
                "trust_note": "Pin the key out of band. This endpoint alone is not a trust anchor."}

    def principal_for(self, bearer: str | None) -> str | None:
        """The agent this ``Authorization`` header belongs to, or None.

        One key: the configured agent. Key registry: the agent whose stored
        SHA-256 matches the presented key. Every entry is compared, in constant
        time each, so the answer does not depend on where a match sits.
        """
        found = self.credential_for(bearer)
        return found[0] if found is not None else None

    def credential_for(self, bearer: str | None) -> tuple[str, str | None] | None:
        """(agent, stored hash of the key that was presented), or None.

        The hash is None in the one-key setup, which has no key registry. It
        never leaves the service: it only decides whether a record may carry
        name control, which is bound to one key.
        """
        if not isinstance(bearer, str) or not bearer.startswith("Bearer "):
            return None
        try:
            presented = bearer[7:].encode("utf-8")
        except UnicodeEncodeError:
            return None
        if not self.cfg.key_hashes:
            return (self.cfg.principal, None) if hmac.compare_digest(
                presented, self.cfg.api_key.encode("utf-8")) else None
        if not MIN_KEY_CHARS <= len(presented) <= MAX_KEY_CHARS:
            return None
        digest = hashlib.sha256(presented).hexdigest().encode("ascii")
        found: tuple[str, str | None] | None = None
        for stored, name in self.cfg.key_hashes.items():
            if hmac.compare_digest(digest, stored.encode("ascii")):
                found = (name, stored)
        return found

    def authenticate(self, bearer: str | None) -> bool:
        return self.principal_for(bearer) is not None

    def principals(self) -> tuple[str, ...]:
        """Every agent name this service accepts a key for."""
        if not self.cfg.key_hashes:
            return (self.cfg.principal,)
        return tuple(sorted(set(self.cfg.key_hashes.values())))

    def _identity(self, principal: str) -> dict[str, str] | None:
        """What the operator asserted about this agent, or None. Never looked up or resolved."""
        claim = self.cfg.identities.get(principal)
        return dict(claim) if claim is not None else None

    def _control(self, principal: str, key_sha256: str | None, now: datetime) -> dict[str, str] | None:
        """Name control for this record, or None.

        Present only when the agent has a binding, the request was made with
        the one key the binding names, and the binding's window contains the
        issue time. Otherwise the record carries its identity without control,
        never stale or borrowed control.
        """
        bound = self.cfg.bound_controls.get(principal)
        if bound is None or key_sha256 is None:
            return None
        if not hmac.compare_digest(bound["key_sha256"].encode("ascii"), key_sha256.encode("ascii")):
            return None
        if not bound["starts"] <= now < bound["ends"]:
            return None
        return dict(bound["view"])

    def control_status(self, now: datetime | None = None) -> dict[str, str]:
        """Agent -> "active", "not_yet_valid" or "expired". For start-up logging only."""
        moment = now if now is not None else self.cfg.now()
        return {name: ("not_yet_valid" if moment < bound["starts"]
                       else "expired" if moment >= bound["ends"] else "active")
                for name, bound in self.cfg.bound_controls.items()}

    def presence(self, challenge: str, audience: str, *, principal: str | None = None,
                 key_sha256: str | None = None) -> dict[str, Any]:
        """Sign a short-lived record over a stranger's challenge.

        It shows that a request made with this agent's key answered this
        challenge for this audience within the last minute, as this referee
        saw it. It is not a decision about any action.

        Limits on signing at will: asking again with the same key, challenge
        and audience while the record is current returns the same record and
        signs nothing new; new records are rate limited per key and for the
        whole service. The record is never written to disk. It is held in
        memory until it expires, then dropped; only its SHA-256 reaches the
        meter.
        """
        principal = self._principal(principal)
        if key_sha256 is not None and self.cfg.key_hashes.get(key_sha256) != principal:
            raise ValueError("the presented key does not belong to this agent")
        if not isinstance(challenge, str) or not _CHALLENGE.fullmatch(challenge):
            raise ValueError("challenge must be 64 lowercase hex characters")
        audience = check_audience(audience)
        slot = (principal, key_sha256 or "", challenge, audience)
        with self.lock:
            # Whole seconds, as the record states them. Otherwise the cache
            # could hold a record for a fraction of a second past the
            # expires_at it carries, and hand back one that is already dead.
            now = self.cfg.now().replace(microsecond=0)
            for stale in [k for k, (_r, ends) in self._presence.items() if now >= ends]:
                del self._presence[stale]
            held = self._presence.get(slot)
            if held is not None:
                return dict(held[0])
            floor = now - timedelta(seconds=60)
            mine = [t for t in self._presence_by_key.get(slot[:2], ()) if t > floor]
            everyone = [t for t in self._presence_all if t > floor]
            if (len(mine) >= PRESENCE_PER_KEY or len(everyone) >= PRESENCE_GLOBAL
                    or len(self._presence) >= PRESENCE_CACHE_MAX):
                self._presence_by_key[slot[:2]], self._presence_all = mine, everyone
                raise PresenceLimited("too many presence records were requested; try again shortly")
            ends = now + timedelta(seconds=PRESENCE_SECONDS)
            record = sign_record(PRESENCE_TYPE, {
                "schema": PRESENCE_SCHEMA, "tenant": self.cfg.tenant, "principal": principal,
                "identity": self._identity(principal),
                "control": self._control(principal, key_sha256, now),
                "challenge": challenge, "audience": audience,
                "issued_at": _utc(now), "expires_at": _utc(ends),
                "environment": "pilot", "execution_authorized": False,
            }, self.cfg.signing_key)
            digest = sha256_hex(canonical_bytes(record))
            event = {
                "event_id": sha256_hex(canonical_bytes({
                    "tenant": self.cfg.tenant, "principal": principal, "presence_sha256": digest})),
                "subject": "authority.presence.pilot", "amount": "0",
                "details": {"tenant": self.cfg.tenant, "presence_sha256": digest},
            }
            try:
                result = self.cfg.meter.submit(event)
            except Exception as exc:
                raise MeteringUnavailable("meter ledger failed closed") from exc
            if getattr(result, "status", None) not in ("RECORDED", "DUPLICATE"):
                raise MeteringUnavailable("meter ledger refused this event")
            receipt_id = getattr(result, "receipt_id", None)
            if not isinstance(receipt_id, str) or not receipt_id:
                raise MeteringUnavailable("meter ledger gave no receipt id")
            # Counted and held only once it is metered: an unmetered record is never released.
            self._presence_by_key[slot[:2]] = mine + [now]
            self._presence_all = everyone + [now]
            answer = {"presence": record, "metering_receipt_id": receipt_id,
                      "metering_status": "recorded", "execution_authorized": False}
            self._presence[slot] = (answer, ends)
            return dict(answer)

    def _principal(self, principal: str | None) -> str:
        # One key: the configured agent is implied. Key registry: the caller
        # must say which authenticated agent is acting; there is no default.
        if principal is None:
            if self.cfg.key_hashes:
                raise ValueError("an authenticated agent is required")
            return self.cfg.principal
        if principal not in self.principals():
            raise ValueError("unknown agent")
        return principal

    def _evaluate(self, action: dict[str, Any]) -> tuple[str, str, str | None, str | None, str | None, str]:
        policy = self.cfg.policy.evaluate(action)
        if policy.decision == "deny":
            return "DENY", "POLICY_DENY", None, None, None, "not_run_policy_denied"
        # Constraint evaluation is an *additional* restriction, never a permission grant.
        proposal = ("Proposed sandbox tool action. Review constraints on the exact action below. "
                    "No funds or real-world execution is authorized by this text.\n" +
                    canonical_bytes(action).decode("utf-8"))
        try:
            report = self.cfg.evaluator(proposal)
        except Exception:
            return "DENY", "CONSTRAIN_UNAVAILABLE", None, None, None, "unavailable"
        outcome, schema, evaluator_id, runtime_version = _report_fields(report)
        if outcome == "execution_failed":
            return "DENY", "CONSTRAIN_INVALID", schema, evaluator_id, runtime_version, outcome
        if outcome == "refuse":
            return "DENY", "CONSTRAIN_REFUSE", schema, evaluator_id, runtime_version, outcome
        if outcome == "revise":
            return "REVISE", "CONSTRAIN_REVISE", schema, evaluator_id, runtime_version, outcome
        if policy.decision == "needs_approval":
            return "REQUIRE_APPROVAL", "HUMAN_APPROVAL_REQUIRED", schema, evaluator_id, runtime_version, outcome
        return "ALLOW", "POLICY_AND_CONSTRAIN_ACCEPT", schema, evaluator_id, runtime_version, outcome

    def _signed(self, request_id: str, action: dict[str, Any], principal: str,
                key_sha256: str | None = None) -> dict[str, Any]:
        decision, reason, schema, evaluator_id, runtime, constrain_decision = self._evaluate(action)
        now = self.cfg.now()
        # This is EVALUATION EVIDENCE only. The bound action is not an executable token.
        body: dict[str, Any] = {
            "schema": SCHEMA, "assessment_id": uuid.uuid4().hex,
            "tenant": self.cfg.tenant, "principal": principal,
            "request_id": request_id, "action": action, "action_hash": action_hash(action),
            "decision": decision, "reason_code": reason,
            "policy_sha256": self.policy_hash, "config_sha256": self.cfg.config_sha256,
            "identity": self._identity(principal),
            "control": self._control(principal, key_sha256, now),
            "constrain_decision": constrain_decision,
            "constrain_schema": schema, "evaluator_id": evaluator_id,
            "runtime_version": runtime, "issued_at": _utc(now),
            "expires_at": _utc(now + timedelta(minutes=5)),
            "environment": "pilot", "execution_authorized": False,
        }
        # Shared format: the signature, signer id and body digest sit in the
        # envelope beside the body, and the signed bytes name the record type.
        return sign_record(RECORD_TYPE, body, self.cfg.signing_key)

    def _meter(self, assessment: dict[str, Any], principal: str, request_id: str) -> str:
        # No raw parameters in the usage ledger. This is metering ONLY, not billing.
        # Who is charged comes from the authenticated key and the request, never
        # from the stored record. A stored record that names anyone else is
        # refused, so a damaged or swapped row cannot bill the wrong agent.
        body = assessment.get("body") if isinstance(assessment, dict) else None
        if not isinstance(body, dict) or (
                body.get("tenant") != self.cfg.tenant or body.get("principal") != principal
                or body.get("request_id") != request_id):
            raise MeteringUnavailable("stored assessment does not match the authenticated agent")
        event_id = sha256_hex(canonical_bytes({
            "tenant": self.cfg.tenant, "principal": principal, "request_id": request_id,
        }))
        event = {
            "event_id": event_id,
            "subject": "authority.check.pilot",
            "amount": "0",
            "details": {
                "tenant": self.cfg.tenant,
                "assessment_sha256": sha256_hex(canonical_bytes(assessment)),
                "action_sha256": assessment["body"]["action_hash"],
                "decision": assessment["body"]["decision"],
            },
        }
        try:
            result = self.cfg.meter.submit(event)
        except Exception as exc:
            raise MeteringUnavailable("meter ledger failed closed") from exc
        if getattr(result, "status", None) not in ("RECORDED", "DUPLICATE"):
            raise MeteringUnavailable("meter ledger refused this event")
        rid = getattr(result, "receipt_id", None)
        if not isinstance(rid, str) or not rid:
            raise MeteringUnavailable("meter ledger gave no receipt id")
        return rid

    def assess(self, request_id: str, tool: str, args: dict[str, str], *,
               principal: str | None = None, key_sha256: str | None = None) -> dict[str, Any]:
        """``key_sha256`` is the stored hash of the key the caller presented
        (from ``credential_for``). It must belong to ``principal``; it decides
        only whether the record may carry name control."""
        principal = self._principal(principal)
        if key_sha256 is not None and self.cfg.key_hashes.get(key_sha256) != principal:
            raise ValueError("the presented key does not belong to this agent")
        if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
            raise ValueError("invalid Idempotency-Key (8..128 permitted ASCII characters)")
        action = self.cfg.build_action(tool, args)  # strict tool schema; never executes
        request_sha = action_hash(action)
        with self.lock:
            row = self.db.execute(
                "SELECT request_sha256,response_json,metering_receipt_id FROM assessments "
                "WHERE tenant=? AND principal=? AND request_id=?",
                (self.cfg.tenant, principal, request_id),
            ).fetchone()
            if row is None:
                assessment = self._signed(request_id, action, principal, key_sha256)
                json_text = canonical_bytes(assessment).decode("utf-8")
                self.db.execute(
                    "INSERT INTO assessments VALUES (?,?,?,?,?,NULL)",
                    (self.cfg.tenant, principal, request_id, request_sha, json_text),
                )
                row = (request_sha, json_text, None)
            if row[0] != request_sha:
                raise RequestConflict("idempotency key reused with a different action")
            assessment = json.loads(row[1])
            if row[2] is None:
                receipt_id = self._meter(assessment, principal, request_id)
                self.db.execute(
                    "UPDATE assessments SET metering_receipt_id=? WHERE tenant=? AND principal=? AND request_id=? "
                    "AND metering_receipt_id IS NULL",
                    (receipt_id, self.cfg.tenant, principal, request_id),
                )
            else:
                receipt_id = row[2]
            return {"assessment": assessment, "metering_receipt_id": receipt_id,
                    "metering_status": "recorded", "execution_authorized": False}

    def get(self, request_id: str, *, principal: str | None = None) -> dict[str, Any] | None:
        principal = self._principal(principal)
        with self.lock:
            row = self.db.execute(
                "SELECT response_json,metering_receipt_id FROM assessments "
                "WHERE tenant=? AND principal=? AND request_id=?",
                (self.cfg.tenant, principal, request_id),
            ).fetchone()
        if row is None or row[1] is None:
            return None
        return {"assessment": json.loads(row[0]), "metering_receipt_id": row[1],
                "metering_status": "recorded", "execution_authorized": False}

    def metering_evidence(self, request_id: str, *, principal: str | None = None) -> dict[str, Any] | None:
        """Fetch signed Proof bytes belonging to a completed local assessment.

        The receipt is NOT validated with a server-supplied signer key here.
        Its consumer must independently pin the meter signer and verify the
        two-key cryptographic binding.
        """
        with self.lock:
            principal = self._principal(principal)
            completed = self.get(request_id, principal=principal)
            if completed is None:
                return None
            meter = self.cfg.meter
            read = getattr(meter, "receipt_bytes", None)
            if not callable(read):
                raise MeteringUnavailable("signed meter receipt retrieval is unavailable")
            a = completed["assessment"]
            # Same derivation as _meter: from the authenticated agent and the
            # request, not from the stored record.
            event_id = sha256_hex(canonical_bytes({
                "tenant": self.cfg.tenant, "principal": principal, "request_id": request_id,
            }))
            try:
                raw = read(event_id)
                if not isinstance(raw, bytes) or not 0 < len(raw) <= 16_384:
                    raise ValueError("missing or oversized meter evidence")
                receipt = json.loads(raw)
                if not isinstance(receipt, dict) or receipt.get("receipt_id") != completed["metering_receipt_id"]:
                    raise ValueError("meter receipt cannot be linked")
            except Exception as exc:
                raise MeteringUnavailable("signed meter evidence unavailable or inconsistent") from exc
            return {
                "assessment": a,
                "metering_receipt": receipt,
                "metering_receipt_id": completed["metering_receipt_id"],
                "execution_authorized": False,
            }

    def stats(self, *, principal: str | None = None) -> dict[str, Any]:
        """Local pilot usage totals. Reads stored rows; never migrates or rewrites them.

        Every metered row is counted in ``authority_checks``. Rows are classified:

        - ``signed_record_v1_verified``: an AI4 Signed Record v1 assessment that
          verifies under this store's current key (independent gate_verify check).
        - ``signed_record_v1_unverified``: v1 shaped but does not verify under the
          current key (for example a rotated key or a damaged row). Flagged.
        - ``legacy_v0_1_unverified``: a pre-#19 row with top-level fields. Counted,
          but its signature is NOT checked here, so it is never reported as verified.
        - ``malformed``: unreadable JSON or no recognizable decision. Counted and
          listed in ``integrity_warnings``; never silently dropped. This class
          never has ``by_decision`` (it has no readable decision), whatever its count.

        ``integrity_warnings`` keeps only the first ``USAGE_WARNINGS_LIMIT`` entries
        in request_id order. ``integrity_warnings_summary`` always reports the
        full total, counts by record class and by issue, and a ``truncated`` flag.
        """
        principal = self._principal(principal)
        with self.lock:
            rows = self.db.execute(
                "SELECT request_id, response_json FROM assessments WHERE metering_receipt_id IS NOT NULL "
                "AND tenant=? AND principal=? ORDER BY request_id", (self.cfg.tenant, principal),
            ).fetchall()
        decisions = ("ALLOW", "DENY", "REVISE", "REQUIRE_APPROVAL")
        classes = ("signed_record_v1_verified", "signed_record_v1_unverified",
                   "legacy_v0_1_unverified", "malformed")
        by_class: dict[str, dict[str, Any]] = {
            c: {"count": 0} if c == "malformed" else {"count": 0, "by_decision": {d: 0 for d in decisions}}
            for c in classes}
        outcomes = {d: 0 for d in decisions}
        warnings: list[dict[str, str]] = []
        warning_total = 0
        warnings_by_class: dict[str, int] = {}
        warnings_by_issue: dict[str, int] = {}
        trusted_hex = public_hex(self.cfg.signing_key.public_key())
        for request_id, text in rows:
            cls, decision, issue = _classify_usage_row(text, trusted_hex)
            by_class[cls]["count"] += 1
            if decision is not None:
                by_class[cls]["by_decision"][decision] += 1
                outcomes[decision] += 1
            if issue is not None:
                warning_total += 1
                warnings_by_class[cls] = warnings_by_class.get(cls, 0) + 1
                warnings_by_issue[issue] = warnings_by_issue.get(issue, 0) + 1
                if len(warnings) < USAGE_WARNINGS_LIMIT:
                    warnings.append({"request_id": str(request_id), "record_class": cls, "issue": issue})
        warnings_summary = {
            "total": warning_total, "listed": len(warnings), "limit": USAGE_WARNINGS_LIMIT,
            "truncated": warning_total > len(warnings),
            "by_record_class": dict(sorted(warnings_by_class.items())),
            "by_issue": dict(sorted(warnings_by_issue.items())),
        }
        legacy = by_class["legacy_v0_1_unverified"]["count"]
        return {"environment": "pilot", "source": "local_sqlite_metered_assessments",
                "tenant": self.cfg.tenant, "principal": principal,
                # Every metered row, whatever its format: usage is never dropped.
                "authority_checks": len(rows),
                # Rows with a readable decision, INCLUDING legacy unverified rows.
                "by_decision": outcomes,
                "by_record_class": by_class,
                "verified_checks": by_class["signed_record_v1_verified"]["count"],
                "unverified_checks": len(rows) - by_class["signed_record_v1_verified"]["count"],
                "legacy_records_present": legacy > 0,
                "integrity_warnings": warnings,
                "integrity_warnings_summary": warnings_summary,
                "external_adoption_claim": False,
                # The pilot meter charges "0" per check; legacy rows are part of
                # the same metered basis and carry the same zero charge.
                "billed_usd_cents": "0", "billable_basis_checks": len(rows)}

    def usage_overview(self) -> dict[str, Any]:
        """Operator view: metered check counts for every agent of this tenant.

        Counts only. It reads no record body, so it makes no claim about
        validity; ``stats(principal=...)`` is the verified per-agent view.
        Agents whose key was removed still appear if they have stored checks.
        Not exposed over HTTP: an agent's key must not reveal other agents.
        """
        with self.lock:
            rows = self.db.execute(
                "SELECT principal, COUNT(*) FROM assessments WHERE metering_receipt_id IS NOT NULL "
                "AND tenant=? GROUP BY principal ORDER BY principal", (self.cfg.tenant,),
            ).fetchall()
        counts = {name: 0 for name in self.principals()}
        counts.update({str(name): int(count) for name, count in rows})
        active = set(self.principals())
        return {"environment": "pilot", "tenant": self.cfg.tenant,
                "authority_checks": sum(counts.values()),
                "by_principal": {name: {"authority_checks": counts[name], "key_active": name in active}
                                 for name in sorted(counts)},
                "execution_authorized": False}
