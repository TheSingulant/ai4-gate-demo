"""Name control: evidence that a ``.ai4`` name's holder agreed to an agent carrying it.

An identity claim (``gate_demo.agent_identity``) is what the operator typed.
*Control* is a separate, optional piece of evidence beside it::

    UNS records on the name     ai4.control, ai4.control.sha256   (holder sets)
            |  SHA-256 of the bytes
    control manifest            ai4.proof-manifest.v1, artifact.sha256
            |  SHA-256 of the bytes
    control statement           plain text naming a referee key and an agent key
            |  equal fields
    assessment record v0.5      body.control

Nothing here reads a chain, resolves a name or fetches a URL. The operator
supplies the manifest and statement files and the record value *as they read
it*. This module checks that those are consistent with each other and with
this deployment. It is a guard against mistakes, not proof: only a reader who
looks up the record on the name can tell whether the holder really set it.

The record key pair is a parameter. The default pair is ``ai4.control`` /
``ai4.control.sha256``. ``ai4.proof`` is never used for control: on a name
that record is reserved for the general proof manifest.

Limits of v0.1: ASCII-only manifests of at most 4,096 bytes; one bound agent
key per agent (and so per name); no signed statements.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from ai4_receipts import CanonicalError, loads_strict

SCHEME = "uns-control-record"
DEFAULT_RECORD = "ai4.control"
RESERVED_RECORD = "ai4.proof"            # the general proof manifest; never control
RECORD_READ_BY = "operator"              # who read the on-chain value: not the referee, not a verifier
MANIFEST_SCHEMA = "ai4.proof-manifest.v1"
MEDIA_TYPE = "text/plain"
MAX_MANIFEST_BYTES = 4_096
MAX_STATEMENT_BYTES = 1_024
MAX_DAYS = 400
DEFAULT_DAYS = 90
KEY_ID_DOMAIN = b"ai4-agent-key-id-v1\n"

# Exact byte constants. A statement with any other first, second, fourth or
# last line is refused; nothing is trimmed, case-folded or normalized.
LINE_TITLE = "AI4 name control statement v1"
LINE_SYSTEM = "system: AI4 Authority (non-executing referee)"
LINE_CHAIN = "chain: eip155:137"
LINE_CLOSING = ("The agent key above may carry this name in records signed by the referee key above. "
                "This grants no other permission and moves no funds.")

# Second level only. A label with "--" in its third and fourth places is refused: that
# shape is reserved for encoded international names (xn--...), and this format has none.
_NAME = re.compile(r"(?![a-z0-9-]{2}--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ai4")
_AGENT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_RECORD = re.compile(r"[a-z0-9]+(?:\.[a-z0-9]+){1,4}")
_HTTPS = re.compile(r"https://[!-~]{1,2000}")
_MANIFEST_KEYS = frozenset({"schema_version", "subject", "issued_at", "issuer", "artifact", "proof", "metadata"})
_MANIFEST_REQUIRED = frozenset({"schema_version", "subject", "issued_at", "issuer", "artifact"})
_STORED_KEYS = frozenset({"record", "manifest", "statement"})


class ControlError(ValueError):
    """The control statement, manifest or binding is not acceptable."""


def agent_key_id(key_sha256: str) -> str:
    """Public id of one agent key. Derived, so the stored key hash is never published."""
    if not isinstance(key_sha256, str) or not _HEX64.fullmatch(key_sha256):
        raise ControlError("an agent key hash must be 64 lowercase hex characters")
    return hashlib.sha256(KEY_ID_DOMAIN + key_sha256.encode("ascii")).hexdigest()


def check_record_key(record: Any) -> str:
    """The base record key (``ai4.control``). The digest lives at ``<key>.sha256``."""
    if not isinstance(record, str) or not _RECORD.fullmatch(record) or len(record) > 64:
        raise ControlError("the record key must be dotted lowercase labels, such as ai4.control")
    if record == RESERVED_RECORD or record.startswith(RESERVED_RECORD + "."):
        raise ControlError("ai4.proof is reserved for the general proof manifest and is never used for control")
    if record.endswith(".sha256"):
        raise ControlError("give the base record key; its digest record is <key>.sha256")
    return record


def _instant(text: str, field: str) -> datetime:
    if not _TIME.fullmatch(text):
        raise ControlError(f"{field} must look like 2026-11-16T00:00:00Z")
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise ControlError(f"{field} is not a real UTC time") from None


def format_instant(moment: datetime) -> str:
    if not isinstance(moment, datetime) or moment.tzinfo is None or moment.utcoffset() is None:
        raise ControlError("a time must be timezone aware")
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Statement:
    name: str
    referee_key: str
    agent: str
    agent_key_id: str
    not_before: str          # exactly as written
    expires_at: str          # exactly as written

    @property
    def starts(self) -> datetime:
        return _instant(self.not_before, "not_before")

    @property
    def ends(self) -> datetime:
        return _instant(self.expires_at, "expires_at")

    def contains(self, moment: datetime) -> bool:
        """Start inclusive, end exclusive."""
        return self.starts <= moment < self.ends

    def to_bytes(self) -> bytes:
        return "\n".join((
            LINE_TITLE, LINE_SYSTEM, f"name: {self.name}", LINE_CHAIN,
            f"referee_key: {self.referee_key}", f"agent: {self.agent}",
            f"agent_key_id: {self.agent_key_id}", f"not_before: {self.not_before}",
            f"expires_at: {self.expires_at}", LINE_CLOSING,
        )).encode("ascii")


def _field(line: str, key: str, pattern: re.Pattern[str]) -> str:
    prefix = key + ": "
    if not line.startswith(prefix) or not pattern.fullmatch(line[len(prefix):]):
        raise ControlError(f"the {key} line is missing or malformed")
    return line[len(prefix):]


def parse_statement(raw: Any) -> Statement:
    """Read a control statement. Exact line count and order; nothing is normalized."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ControlError("a control statement must be bytes")
    if len(raw) > MAX_STATEMENT_BYTES:
        raise ControlError(f"a control statement is at most {MAX_STATEMENT_BYTES} bytes")
    try:
        text = bytes(raw).decode("ascii")
    except UnicodeDecodeError:
        raise ControlError("a control statement must be plain ASCII") from None
    lines = text.split("\n")             # LF only: a CR stays in its line and fails that line's pattern
    if len(lines) != 10:
        raise ControlError("a control statement has exactly ten lines and no trailing newline")
    if lines[0] != LINE_TITLE or lines[1] != LINE_SYSTEM:
        raise ControlError("the first two lines are not the fixed control statement header")
    if lines[3] != LINE_CHAIN:
        raise ControlError("the chain line must be exactly 'chain: eip155:137'")
    if lines[9] != LINE_CLOSING:
        raise ControlError("the closing sentence is not the fixed text")
    statement = Statement(
        name=_field(lines[2], "name", _NAME),
        referee_key=_field(lines[4], "referee_key", _HEX64),
        agent=_field(lines[5], "agent", _AGENT),
        agent_key_id=_field(lines[6], "agent_key_id", _HEX64),
        not_before=_field(lines[7], "not_before", _TIME),
        expires_at=_field(lines[8], "expires_at", _TIME),
    )
    starts, ends = statement.starts, statement.ends
    if not starts < ends <= starts + timedelta(days=MAX_DAYS):
        raise ControlError(f"expires_at must be after not_before and at most {MAX_DAYS} days later")
    if statement.to_bytes() != bytes(raw):
        raise ControlError("the statement does not round-trip to the same bytes")
    return statement


def build_statement(*, name: str, referee_key: str, agent: str, key_sha256: str,
                    not_before: datetime, days: int = DEFAULT_DAYS) -> bytes:
    """The statement text for one agent key. Whole seconds; refused if it would not parse."""
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_DAYS:
        raise ControlError(f"days must be between 1 and {MAX_DAYS}")
    if not isinstance(not_before, datetime) or not_before.tzinfo is None or not_before.utcoffset() is None:
        raise ControlError("not_before must be timezone aware")
    starts = not_before.astimezone(timezone.utc).replace(microsecond=0)
    for value, pattern, label in ((name, _NAME, "name"), (referee_key, _HEX64, "referee key"),
                                  (agent, _AGENT, "agent")):
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise ControlError(f"the {label} is malformed")
    raw = Statement(name, referee_key, agent, agent_key_id(key_sha256),
                    format_instant(starts), format_instant(starts + timedelta(days=days))).to_bytes()
    parse_statement(raw)
    return raw


def manifest_artifact_sha256(raw: Any, name: str) -> str:
    """Check a control manifest and return the digest of the artifact it points to.

    The manifest is an ``ai4.proof-manifest.v1`` whose subject and issuer are
    ``name`` and whose artifact is ``text/plain``. v0.1 accepts ASCII-only
    manifests of at most 4,096 bytes, so the exact bytes can be kept in the
    key file and re-checked at every start.
    """
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ControlError("the name must be a lowercase second-level .ai4 name with no encoded international form")
    if not isinstance(raw, (bytes, bytearray)):
        raise ControlError("a control manifest must be bytes")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ControlError(f"a control manifest is at most {MAX_MANIFEST_BYTES} bytes")
    if not bytes(raw).isascii():
        raise ControlError("a control manifest must be plain ASCII in v0.1")
    try:
        data = loads_strict(bytes(raw))
    except CanonicalError as exc:
        raise ControlError(f"the control manifest is not strict JSON: {exc}") from None
    if not isinstance(data, dict) or not _MANIFEST_REQUIRED <= set(data) <= _MANIFEST_KEYS:
        raise ControlError("the control manifest has missing or unknown fields")
    if data["schema_version"] != MANIFEST_SCHEMA:
        raise ControlError(f"the control manifest is not an {MANIFEST_SCHEMA}")
    subject, issuer, artifact = data["subject"], data["issuer"], data["artifact"]
    if not isinstance(subject, dict) or set(subject) != {"name"} or subject["name"] != name:
        raise ControlError("the control manifest is about a different name")
    if (not isinstance(issuer, dict) or not {"type", "name"} <= set(issuer) <= {"type", "name", "owner"}
            or issuer["type"] != "uns-name" or issuer["name"] != name):
        raise ControlError("the control manifest's issuer is not this name")
    if not isinstance(data["issued_at"], str):
        raise ControlError("the control manifest's issued_at must be text")
    if (not isinstance(artifact, dict)
            or not {"uri", "sha256", "media_type"} <= set(artifact) <= {"uri", "sha256", "media_type"}):
        raise ControlError("the control manifest's artifact needs uri, sha256 and media_type, nothing else")
    if not isinstance(artifact["uri"], str) or not _HTTPS.fullmatch(artifact["uri"]):
        raise ControlError("the control manifest's artifact uri must be https")
    if artifact["media_type"] != MEDIA_TYPE:
        raise ControlError(f"the control manifest's artifact must be {MEDIA_TYPE}")
    digest = artifact["sha256"]
    if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
        raise ControlError("the control manifest's artifact sha256 must be 64 lowercase hex characters")
    return digest


@dataclass(frozen=True)
class ControlBinding:
    """What the operator keeps: the record key and the exact manifest and statement bytes."""
    record: str
    manifest: str
    statement: str

    def to_mapping(self) -> dict[str, str]:
        return {"record": self.record, "manifest": self.manifest, "statement": self.statement}

    @property
    def manifest_sha256(self) -> str:
        return hashlib.sha256(self.manifest.encode("ascii")).hexdigest()

    @property
    def statement_sha256(self) -> str:
        return hashlib.sha256(self.statement.encode("ascii")).hexdigest()

    def parsed(self) -> Statement:
        return parse_statement(self.statement.encode("ascii"))


def parse_binding(data: Any) -> ControlBinding:
    """Read a stored binding and check that the manifest points at the statement."""
    if not isinstance(data, dict) or set(data) != _STORED_KEYS:
        raise ControlError("a control binding needs record, manifest and statement, nothing else")
    record = check_record_key(data["record"])
    manifest, statement = data["manifest"], data["statement"]
    if not isinstance(manifest, str) or not isinstance(statement, str) \
            or not manifest.isascii() or not statement.isascii():
        raise ControlError("the stored manifest and statement must be ASCII text")
    binding = ControlBinding(record, manifest, statement)
    parsed = binding.parsed()
    if manifest_artifact_sha256(manifest.encode("ascii"), parsed.name) != binding.statement_sha256:
        raise ControlError("the control manifest's artifact is not this statement")
    return binding


def make_binding(*, manifest: Any, statement: Any, record_sha256: Any,
                 record: str = DEFAULT_RECORD) -> ControlBinding:
    """A binding from the operator's files and their own reading of the record.

    ``record_sha256`` is the value of ``<record>.sha256`` on the name as the
    operator read it. It is only compared with the manifest's digest. Nothing
    here confirms that the record exists.
    """
    if not isinstance(record_sha256, str) or not _HEX64.fullmatch(record_sha256):
        raise ControlError("the record value must be 64 lowercase hex characters")
    if not isinstance(manifest, (bytes, bytearray)) or not isinstance(statement, (bytes, bytearray)):
        raise ControlError("the manifest and statement must be bytes")
    parsed = parse_statement(statement)
    manifest_artifact_sha256(manifest, parsed.name)
    if hashlib.sha256(bytes(manifest)).hexdigest() != record_sha256:
        raise ControlError("the manifest's SHA-256 does not equal the record value you gave")
    return parse_binding({"record": record, "manifest": bytes(manifest).decode("ascii"),
                          "statement": bytes(statement).decode("ascii")})


def bound_key(binding: ControlBinding, *, name: str, agent: str, key_hashes: Any,
              referee_key: str | None = None) -> str:
    """The stored hash of the one key this binding is about.

    Requires the statement to be for ``name`` and ``agent``, to name exactly
    one of that agent's keys, and, when ``referee_key`` is given, to name this
    referee. Raises if not. The time window is not checked here.
    """
    parsed = binding.parsed()
    if parsed.name != name:
        raise ControlError("the control statement is for a different name")
    if parsed.agent != agent:
        raise ControlError("the control statement is for a different agent")
    if referee_key is not None and parsed.referee_key != referee_key:
        raise ControlError("the control statement names a different referee key")
    matches = [digest for digest in key_hashes if agent_key_id(digest) == parsed.agent_key_id]
    if len(matches) != 1:
        raise ControlError("the control statement does not name a current key of this agent")
    return matches[0]


def record_view(binding: ControlBinding) -> dict[str, str]:
    """Exactly what is signed into a record's ``control`` field."""
    parsed = binding.parsed()
    return {
        "scheme": SCHEME, "record": binding.record, "record_read_by": RECORD_READ_BY,
        "manifest_sha256": binding.manifest_sha256, "statement_sha256": binding.statement_sha256,
        "agent_key_id": parsed.agent_key_id, "expires_at": parsed.expires_at,
    }
