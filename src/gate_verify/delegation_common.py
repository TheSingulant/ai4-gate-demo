"""Shared stateless helpers for Delegation v0.1.

Constants, the strict JSON parser, timestamps, value grammars, action
derivation, and the internal-to-external code mapping. This module does not
touch a clock, the filesystem, the network, or SQLite.
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from gate_verify.verify import canonical

# --- schemas and domain prefixes (each ends in NUL and none is a prefix of another) ---

CREDENTIAL_SCHEMA = "ai4.authority.delegation.v0.1"
PROOF_SCHEMA = "ai4.authority.delegated_request.v0.1"
REVOCATION_SCHEMA = "ai4.authority.revocation.v0.1"
REGISTRY_SCHEMA = "ai4.authority.principal_registry.v0.1"
APPROVAL_SCHEMA = "ai4.authority.registry_approval.v0.1"
EVIDENCE_SCHEMA = "ai4.authority.delegation_evidence.v0.1"
STATE_SCHEMA = "ai4.authority.delegation_state.v0.1"

CREDENTIAL_PREFIX = b"ai4.authority.delegation.v0.1\x00"
PROOF_PREFIX = b"ai4.authority.delegated_request.v0.1\x00"
REVOCATION_PREFIX = b"ai4.authority.revocation.v0.1\x00"
REGISTRY_PREFIX = b"ai4.authority.principal_registry.v0.1\x00"
APPROVAL_PREFIX = b"ai4.authority.registry_approval.v0.1\x00"
HISTORY_PREFIX = b"ai4.authority.delegation_state.history.v0.1\x00"

# --- limits (section 7, 8, 10, 11) ---

S_MAX = 30
T_BACK = 0
MAX_CREDENTIAL_LIFETIME = 3600
MAX_SNAPSHOT_LIFETIME = 3600
PROOF_MAX_AGE = 60
MAX_SEQUENCE_STEP = 1_000_000
MAX_SCOPES = 16
MAX_REGISTRY_KEYS = 16
MAX_REVOKED_IDS = 4096
MAX_JSON_BYTES = 16_384
MAX_JSON_DEPTH = 64
MAX_LIVE_NONCES = 100_000
MAX_EVIDENCE_ROWS = 100_000
NONCE_GC_BATCH = 256
DEFAULT_MAX_CREDENTIAL_IDS = 10_000_000
MAX_REASON_CHARS = 256
MAX_LABEL_CHARS = 256
SAFE_INT = 2**53 - 1
EPOCH_MAX = 2**31 - 1
HISTORY_GENESIS = "0" * 64
ZERO_DIGEST = "0" * 64

HEX = "0123456789abcdef"
_TS = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_AGENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_AUDIENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_ERROR_CLASS = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")
_SEG = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_BRANCH_CHARS = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_LOCAL = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
_LABEL = re.compile(r"^[A-Za-z0-9-]{1,63}$")

# Identifier rules are not restated in Revision 3. Tenant and principal follow
# the Authority pilot identifier. request_id follows the existing REQUEST_ID
# pattern. Audience and agent id are bounded ASCII. Labels are not: valid_label
# accepts any string of at most 256 characters, or None. Labels are signed and
# are not consulted for authorization.

REMOTES = ("origin", "mirror")
DOWNSTREAM_STAGES = frozenset({
    "assessment_build", "policy", "sign", "outbox", "meter", "response",
})

EXTERNAL_REQUIRED = "DELEGATION_REQUIRED"
EXTERNAL_REJECTED = "DELEGATION_REJECTED"
EXTERNAL_UNAVAILABLE = "DELEGATION_UNAVAILABLE"
EXTERNAL_CODES = frozenset({EXTERNAL_REQUIRED, EXTERNAL_REJECTED, EXTERNAL_UNAVAILABLE})

# The only path from an internal request-path code to an external code (section 14.2).
REQUEST_EXTERNAL: dict[str, str] = {
    "DLG_CRED_MISSING": EXTERNAL_REQUIRED,
    "DLG_PROOF_MISSING": EXTERNAL_REQUIRED,
    "DLG_CRED_MALFORMED": EXTERNAL_REJECTED,
    "DLG_CRED_SCOPE_MALFORMED": EXTERNAL_REJECTED,
    "DLG_CRED_UNSUPPORTED_ALG": EXTERNAL_REJECTED,
    "DLG_KEY_LENGTH": EXTERNAL_REJECTED,
    "DLG_KEY_NONCANONICAL_Y": EXTERNAL_REJECTED,
    "DLG_KEY_NOT_ON_CURVE": EXTERNAL_REJECTED,
    "DLG_KEY_NONCANONICAL_SIGN": EXTERNAL_REJECTED,
    "DLG_KEY_NONCANONICAL": EXTERNAL_REJECTED,
    "DLG_KEY_SMALL_ORDER": EXTERNAL_REJECTED,
    "DLG_KEY_NOT_PRIME_ORDER": EXTERNAL_REJECTED,
    "DLG_CRED_AGENT_KEY_FORBIDDEN": EXTERNAL_REJECTED,
    "DLG_CRED_CROSS_PRINCIPAL": EXTERNAL_REJECTED,
    "DLG_CRED_UNKNOWN_PRINCIPAL_KEY": EXTERNAL_REJECTED,
    "DLG_CRED_PRINCIPAL_KEY_REVOKED": EXTERNAL_REJECTED,
    "DLG_CRED_PRINCIPAL_KEY_RETIRED": EXTERNAL_REJECTED,
    "DLG_CRED_EPOCH_MISMATCH": EXTERNAL_REJECTED,
    "DLG_CRED_BAD_SIGNATURE": EXTERNAL_REJECTED,
    "DLG_CRED_WRONG_AUDIENCE": EXTERNAL_REJECTED,
    "DLG_CRED_NOT_YET_VALID": EXTERNAL_REJECTED,
    "DLG_CRED_EXPIRED": EXTERNAL_REJECTED,
    "DLG_ACTION_UNKNOWN_TOOL": EXTERNAL_REJECTED,
    "DLG_ACTION_ARGS_INVALID": EXTERNAL_REJECTED,
    "DLG_ACTION_ARG_GRAMMAR": EXTERNAL_REJECTED,
    "DLG_ACTION_TARGET_MISMATCH": EXTERNAL_REJECTED,
    "DLG_PROOF_MALFORMED": EXTERNAL_REJECTED,
    "DLG_PROOF_AGENT_MISMATCH": EXTERNAL_REJECTED,
    "DLG_PROOF_BAD_SIGNATURE": EXTERNAL_REJECTED,
    "DLG_PROOF_BINDING_MISMATCH": EXTERNAL_REJECTED,
    "DLG_PROOF_STALE": EXTERNAL_REJECTED,
    "DLG_PROOF_ACTION_MISMATCH": EXTERNAL_REJECTED,
    "DLG_SCOPE_NOT_PERMITTED": EXTERNAL_REJECTED,
    "DLG_REVOKED": EXTERNAL_REJECTED,
    "DLG_REVOKED_EPOCH": EXTERNAL_REJECTED,
    "DLG_CREDENTIAL_ID_CONFLICT": EXTERNAL_REJECTED,
    "DLG_REPLAYED": EXTERNAL_REJECTED,
    "DLG_STATE_UNAVAILABLE": EXTERNAL_UNAVAILABLE,
    "DLG_STATE_LATCHED": EXTERNAL_UNAVAILABLE,
    "DLG_REGISTRY_CHANGED": EXTERNAL_UNAVAILABLE,
    "DLG_STATE_CAPACITY": EXTERNAL_UNAVAILABLE,
    "DLG_CLOCK_ROLLBACK": EXTERNAL_UNAVAILABLE,
    "DLG_REVOCATION_MISSING": EXTERNAL_UNAVAILABLE,
    "DLG_REVOCATION_STALE": EXTERNAL_UNAVAILABLE,
    "DLG_INTERNAL_ERROR": EXTERNAL_UNAVAILABLE,
}


def external_code_for(internal: str) -> str:
    """Map one request-path internal code. This is the only such mapping."""
    return REQUEST_EXTERNAL[internal]


class DelegationError(Exception):
    """Fail-closed delegation error. ``code`` is an internal DLG_* code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else code + ": " + detail)


@dataclass(frozen=True)
class Ok:
    value: Any


@dataclass(frozen=True)
class Err:
    code: str
    step: str
    partial: dict[str, Any] | None = None


def is_ok(result: Ok | Err) -> bool:
    return isinstance(result, Ok)


@dataclass(frozen=True)
class DelegationContext:
    """Pinned tenant, principal, audience, and skew. ``t_back`` does not exist."""

    tenant: str
    principal: str
    audience: str
    skew_seconds: int = 0
    forbidden_keys: frozenset[bytes] = frozenset()
    min_revocation_sequence: int = 0
    min_principal_epoch: int = 0
    min_registry_version: int = 1
    max_credential_ids: int = DEFAULT_MAX_CREDENTIAL_IDS

    def __post_init__(self) -> None:
        if type(self.skew_seconds) is not int or not 0 <= self.skew_seconds <= S_MAX:
            raise ValueError("skew S must be an integer in [0, 30]")
        if type(self.min_revocation_sequence) is not int or self.min_revocation_sequence < 0:
            raise ValueError("min_revocation_sequence must be a non-negative integer")
        if type(self.min_principal_epoch) is not int or self.min_principal_epoch < 0:
            raise ValueError("min_principal_epoch must be a non-negative integer")
        if type(self.min_registry_version) is not int or self.min_registry_version < 1:
            raise ValueError("min_registry_version must be an integer >= 1")
        if type(self.max_credential_ids) is not int or self.max_credential_ids < 1:
            raise ValueError("max_credential_ids must be a positive integer")
        if not _TENANT.fullmatch(self.tenant) or not _TENANT.fullmatch(self.principal):
            raise ValueError("tenant and principal must be simple ASCII identifiers")
        if not _AUDIENCE.fullmatch(self.audience):
            raise ValueError("audience must be a bounded ASCII identifier")

    @staticmethod
    def from_mapping(data: Mapping[str, Any]) -> "DelegationContext":
        """Build a context from a configuration mapping. Rejects any ``t_back`` key."""
        if not isinstance(data, Mapping):
            raise ValueError("delegation configuration must be a mapping")
        if "t_back" in data:
            raise ValueError("t_back is not configurable")
        allowed = {
            "tenant", "principal", "audience", "skew_seconds", "forbidden_keys",
            "min_revocation_sequence", "min_principal_epoch", "min_registry_version",
            "max_credential_ids",
        }
        unknown = set(data) - allowed
        if unknown:
            raise ValueError("unknown delegation configuration keys")
        keys = data.get("forbidden_keys", ())
        frozen: set[bytes] = set()
        for item in keys:
            if not isinstance(item, (bytes, bytearray)) or len(item) != 32:
                raise ValueError("forbidden_keys entries must be 32-byte strings")
            frozen.add(bytes(item))
        return DelegationContext(
            tenant=data["tenant"],
            principal=data["principal"],
            audience=data["audience"],
            skew_seconds=data.get("skew_seconds", 0),
            forbidden_keys=frozenset(frozen),
            min_revocation_sequence=data.get("min_revocation_sequence", 0),
            min_principal_epoch=data.get("min_principal_epoch", 0),
            min_registry_version=data.get("min_registry_version", 1),
            max_credential_ids=data.get("max_credential_ids", DEFAULT_MAX_CREDENTIAL_IDS),
        )


@dataclass(frozen=True)
class CanonicalAction:
    tool: str
    args: tuple[tuple[str, str], ...]
    target: str

    def as_dict(self) -> dict[str, Any]:
        return {"tool": self.tool, "args": {key: value for key, value in self.args}, "target": self.target}


@dataclass(frozen=True)
class _ArgSpec:
    name: str
    required: bool
    ops: frozenset[str]
    grammar: str


@dataclass(frozen=True)
class _ToolSpec:
    name: str
    params: tuple[str, ...]
    args: tuple[_ArgSpec, ...]
    target: Callable[[Mapping[str, str]], str]

    def arg(self, name: str) -> _ArgSpec | None:
        for spec in self.args:
            if spec.name == name:
                return spec
        return None


def _tool(name: str, args: tuple[_ArgSpec, ...], target: Callable[[Mapping[str, str]], str]) -> _ToolSpec:
    return _ToolSpec(name, tuple(item.name for item in args), args, target)


TOOL_SPECS: dict[str, _ToolSpec] = {
    spec.name: spec
    for spec in (
        _tool("read_file", (_ArgSpec("path", True, frozenset({"eq"}), "path"),), lambda a: a["path"]),
        _tool("write_file", (
            _ArgSpec("path", True, frozenset({"eq"}), "path"),
            # Amendment 1: content sha256 is required. An eq pin is not a substitute.
            _ArgSpec("content", True, frozenset({"sha256"}), "any"),
        ), lambda a: a["path"]),
        _tool("run_tests", (), lambda a: "tests"),
        _tool("run_python", (_ArgSpec("path", True, frozenset({"eq"}), "path"),), lambda a: a["path"]),
        _tool("git_commit", (_ArgSpec("message", True, frozenset({"sha256"}), "any"),), lambda a: "HEAD"),
        _tool("git_push", (
            _ArgSpec("remote", True, frozenset({"eq"}), "remote"),
            _ArgSpec("branch", True, frozenset({"eq"}), "branch"),
            _ArgSpec("commit", True, frozenset({"eq"}), "commit"),
        ), lambda a: a["remote"] + "/" + a["branch"]),
        _tool("send_message", (
            _ArgSpec("to", True, frozenset({"eq"}), "recipient"),
            _ArgSpec("body", True, frozenset({"sha256"}), "any"),
        ), lambda a: a["to"]),
    )
}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_prefixed(prefix: bytes, payload: bytes) -> str:
    return sha256_hex(prefix + payload)


def extend_history(previous_head: str, change: Mapping[str, Any]) -> str:
    """Domain-separated history link.

    ``previous_head`` is 64 ASCII hex characters. The init link uses 64 ASCII
    zero digits (the character ``0``, byte 0x30), not 64 NUL bytes.
    """
    if not isinstance(previous_head, str) or len(previous_head) != 64:
        raise ValueError("history head must be 64 hex characters")
    return sha256_hex(HISTORY_PREFIX + previous_head.encode("ascii") + canonical(dict(change)))


def parse_timestamp(text: str) -> int | None:
    """Parse ``YYYY-MM-DDTHH:MM:SSZ`` into integer epoch seconds, or None."""
    if not isinstance(text, str) or _TS.fullmatch(text) is None:
        return None
    try:
        parsed = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    if parsed.second > 59:
        return None
    return calendar.timegm(parsed.timetuple())


def format_timestamp(epoch: int) -> str:
    if type(epoch) is not int:
        raise ValueError("epoch must be an int")
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_hex(value: Any, width: int) -> bool:
    return isinstance(value, str) and len(value) == width and all(ch in HEX for ch in value)


def is_int_in(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def valid_tenant(value: Any) -> bool:
    return isinstance(value, str) and _TENANT.fullmatch(value) is not None


def valid_agent_id(value: Any) -> bool:
    return isinstance(value, str) and _AGENT_ID.fullmatch(value) is not None


def valid_audience(value: Any) -> bool:
    return isinstance(value, str) and _AUDIENCE.fullmatch(value) is not None


def valid_request_id(value: Any) -> bool:
    return isinstance(value, str) and _REQUEST_ID.fullmatch(value) is not None


def valid_label(value: Any) -> bool:
    if value is None:
        return True
    return isinstance(value, str) and len(value) <= MAX_LABEL_CHARS


def normalize_error_class(value: Any) -> str:
    if isinstance(value, str) and _ERROR_CLASS.fullmatch(value) is not None:
        return value
    return "other"


def normalize_stage(value: Any) -> str:
    if isinstance(value, str) and value in DOWNSTREAM_STAGES:
        return value
    return "other"


def canonical_signature(text: Any) -> bytes | None:
    """Accept standard base64 of exactly 64 bytes, with canonical re-encoding."""
    if not isinstance(text, str) or len(text) != 88:
        return None
    try:
        raw = base64.b64decode(text, validate=True)
        if len(raw) != 64 or base64.b64encode(raw).decode("ascii") != text:
            return None
    except (ValueError, UnicodeError):
        return None
    return raw


def _reject_number(_text: str) -> None:
    raise ValueError("non-integer JSON number")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _walk(value: Any, depth: int) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ValueError("JSON nesting exceeds 64")
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError("lone surrogate")
        return
    if isinstance(value, list):
        for item in value:
            _walk(item, depth + 1)
        return
    if isinstance(value, dict):
        for item in value.values():
            _walk(item, depth + 1)
        return
    if value is None or type(value) is bool or type(value) is int:
        return
    raise ValueError("unsupported JSON value")


def parse_strict_json(raw: bytes) -> Any:
    """Parse credential, proof, snapshot, registry, and approval bytes (section 3.5)."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("JSON input must be bytes")
    if len(raw) > MAX_JSON_BYTES:
        raise ValueError("JSON input exceeds 16384 bytes")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("UTF-8 BOM is not allowed")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeError as exc:
        raise ValueError("input is not UTF-8") from exc
    try:
        value = json.loads(
            text,
            parse_float=_reject_number,
            parse_constant=_reject_number,
            object_pairs_hook=_pairs,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds 64") from exc
    _walk(value, 0)
    return value


def valid_path(value: str) -> bool:
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-8")) <= 256:
        return False
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value):
        return False
    if "\\" in value or " " in value or value.startswith("/") or value.endswith("/") or "//" in value:
        return False
    parts = value.split("/")
    if not parts or parts[0] == ".git":
        return False
    for part in parts:
        if part in (".", "..") or _SEG.fullmatch(part) is None:
            return False
    return True


def valid_branch(value: str) -> bool:
    if not isinstance(value, str) or _BRANCH_CHARS.fullmatch(value) is None:
        return False
    if value[0] not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789":
        return False
    if ".." in value or "//" in value or "@{" in value:
        return False
    if value.endswith("/") or value.endswith(".") or value.endswith(".lock"):
        return False
    if any(segment.startswith(".") for segment in value.split("/")):
        return False
    return True


def valid_remote(value: str) -> bool:
    return value in REMOTES


def valid_commit(value: str) -> bool:
    return is_hex(value, 40)


def valid_recipient(value: str) -> bool:
    if not isinstance(value, str):
        return False
    raw = value.encode("utf-8")
    if not 3 <= len(raw) <= 254 or value.count("@") != 1:
        return False
    local, domain = value.split("@")
    if _LOCAL.fullmatch(local) is None:
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    return all(_LABEL.fullmatch(label) is not None for label in labels)


def valid_any_string(value: str) -> bool:
    return isinstance(value, str)


_GRAMMARS = {
    "path": valid_path,
    "remote": valid_remote,
    "branch": valid_branch,
    "commit": valid_commit,
    "recipient": valid_recipient,
    "any": valid_any_string,
}


def grammar_ok(grammar: str, value: str) -> bool:
    checker = _GRAMMARS.get(grammar)
    if checker is None:
        return False
    return checker(value)


def derive_action(tool: str, args: Mapping[str, str]) -> Ok | Err:
    """Derive the canonical action from tool and args (section 6.2 and 6.3)."""
    spec = TOOL_SPECS.get(tool) if isinstance(tool, str) else None
    if spec is None:
        return Err("DLG_ACTION_UNKNOWN_TOOL", "X1")
    if not isinstance(args, Mapping) or isinstance(args, (str, bytes)):
        return Err("DLG_ACTION_ARGS_INVALID", "X1")
    if set(args) != set(spec.params):
        return Err("DLG_ACTION_ARGS_INVALID", "X1")
    clean: dict[str, str] = {}
    for name in spec.params:
        value = args[name]
        if not isinstance(value, str):
            return Err("DLG_ACTION_ARGS_INVALID", "X1")
        arg = spec.arg(name)
        assert arg is not None
        if not grammar_ok(arg.grammar, value):
            return Err("DLG_ACTION_ARG_GRAMMAR", "X1")
        clean[name] = value
    action = CanonicalAction(
        tool=tool,
        args=tuple((name, clean[name]) for name in spec.params),
        target=spec.target(clean),
    )
    return Ok(action)


def action_hash(action: CanonicalAction | Mapping[str, Any]) -> str:
    body = action.as_dict() if isinstance(action, CanonicalAction) else dict(action)
    return sha256_hex(canonical(body))


def evidence_envelope(
    *,
    evidence_id: str,
    now: int,
    outcome: str,
    tenant: str,
    principal: str,
    audience: str,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Canonical evidence fields. ``execution_authorized`` is always false."""
    record: dict[str, Any] = {
        "schema": EVIDENCE_SCHEMA,
        "evidence_id": evidence_id,
        "recorded_at": format_timestamp(now),
        "outcome": outcome,
        "external_code": None,
        "internal_code": None,
        "step": None,
        "tenant": tenant,
        "principal": principal,
        "audience": audience,
        "request_id": None,
        "credential_input_sha256": None,
        "proof_input_sha256": None,
        "credential_id": None,
        "credential_sha256": None,
        "agent_key_id": None,
        "tool": None,
        "action_hash": None,
        "matched_scope_index": None,
        "nonce": None,
        "revocation_sequence": None,
        "execution_authorized": False,
    }
    if extra:
        record.update(dict(extra))
        record["execution_authorized"] = False
        record["schema"] = EVIDENCE_SCHEMA
    return record
