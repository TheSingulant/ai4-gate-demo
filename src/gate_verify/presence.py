"""Independent check of a presence record: a referee's answer to a stranger's challenge.

Shares no code with the issuing side: nothing here imports ``gate_demo`` or
``ai4_receipts``.

A stranger picks 32 random bytes, sends them to an agent, and gets back a
record signed by the agent's referee. A valid result shows: the holder of the
pinned referee key says a request made with one of this agent's keys answered
*this* challenge for *this* audience inside the last minute.

It does not show that the agent itself holds any key, or that the agent is
the party on the other end of the connection. Someone who can reach the real
agent can relay the challenge, and ``audience`` does not stop that. See
``LIMITS``, which every result carries.

A presence record is not an assessment. It carries no action, decision or
policy. ``verify_presence`` refuses an assessment, and
``gate_verify.authority.verify_assessment`` refuses a presence record,
because the two have different record types.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from gate_verify.authority import well_formed_control, well_formed_identity
from gate_verify.name_control import LIMITS as CONTROL_LIMITS
from gate_verify.name_control import control_matches
from gate_verify.signed_record import verify_signed_record

RECORD_TYPE = "ai4.authority.presence"
SCHEMA = "ai4.authority.presence.v0.1"
MAX_SECONDS = 60          # a record claiming a longer life is refused, whatever the clock says
EARLY_SECONDS = 5         # allowance for the verifier's clock running behind the referee's

LIMITS = (
    "This shows what the referee says. It does not show that the agent itself holds any key.",
    "It does not show the agent is the party on the other end of your connection. Someone who can reach "
    "the real agent can relay your challenge, and the audience field does not stop that.",
    "The issue time is the referee's own clock. Freshness comes from your challenge being new, not from "
    "the time in the record.",
    "A presence record is not a decision. It permits no action, payment or signature.",
)

_FIELDS = frozenset({"schema", "tenant", "principal", "identity", "control", "challenge", "audience",
                     "issued_at", "expires_at", "environment", "execution_authorized"})
_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_CHALLENGE = re.compile(r"[0-9a-f]{64}")
# Each DNS label: 1 to 63 characters, no leading or trailing hyphen. Port: 1 to 65535, no leading zero.
_ORIGIN = re.compile(
    r"https://(?P<host>[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)"
    r"(?::(?P<port>[1-9][0-9]{0,4}))?")
_NAME_LABEL = re.compile(r"(?!0x[0-9a-f]*$)(?=.*[a-z]).+")
_AI4 = re.compile(r"(?![a-z0-9-]{2}--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ai4")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def well_formed_audience(value: Any) -> bool:
    """An https origin with no path, or a .ai4 name. Exact text."""
    if not isinstance(value, str) or len(value) > 300:
        return False
    if _AI4.fullmatch(value):
        return True
    origin = _ORIGIN.fullmatch(value)
    # An audience is a name, never an address. Its last label must hold a letter
    # and must not be a hexadecimal number, so 999.999.999.999, 10.0.0.1-2 and
    # 0x7f000001 are all refused.
    return bool(origin and len(origin["host"]) <= 253 and _NAME_LABEL.fullmatch(origin["host"].rsplit(".", 1)[-1])
                and (origin["port"] is None or int(origin["port"]) <= 65535))


def _instant(text: Any) -> datetime:
    if not isinstance(text, str) or not _TIME.fullmatch(text):
        raise ValueError("time")
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class PresenceVerification:
    valid: bool
    errors: tuple[str, ...]
    principal: str | None = None
    identity: Any = None
    has_name_control: bool = False
    control_matches: bool | None = None      # None: no manifest and statement were given
    reader_step: str | None = None
    limits: tuple[str, ...] = LIMITS
    execution_authorized: bool = False


def verify_presence(record: Any, trusted_key_hex: str, *, expected_challenge: str, expected_audience: str,
                    now: datetime | None = None, manifest: Any = None, statement: Any = None,
                    ) -> PresenceVerification:
    """Check a presence record against the challenge and audience you chose.

    ``expected_challenge`` must be the value you generated for this exchange
    and have not used before. ``expected_audience`` must be your own
    identifier. Pass ``manifest`` and ``statement`` together to also check the
    record's name control; that part returns the reader's step and adds the
    name control limits.
    """
    checked = verify_signed_record(record, trusted_key_hex, RECORD_TYPE)
    if not checked.valid:
        return PresenceVerification(False, ("signed record refused: " + checked.code,))
    body = record["body"]
    errors: list[str] = []
    try:
        if set(body) != _FIELDS or body["schema"] != SCHEMA:
            raise ValueError("fields")
        if body["execution_authorized"] is not False or body["environment"] != "pilot":
            errors.append("execution authority or environment invalid")
        for name in ("tenant", "principal"):
            if not isinstance(body[name], str) or not _NAME.fullmatch(body[name]):
                errors.append("invalid " + name)
        if not well_formed_identity(body["identity"]):
            errors.append("invalid identity")
        if not well_formed_control(body["control"], body["identity"]):
            errors.append("invalid control")
        if not isinstance(body["challenge"], str) or not _CHALLENGE.fullmatch(body["challenge"]):
            errors.append("invalid challenge")
        if not well_formed_audience(body["audience"]):
            errors.append("invalid audience")
        issued, expires = _instant(body["issued_at"]), _instant(body["expires_at"])
        if not timedelta(0) < expires - issued <= timedelta(seconds=MAX_SECONDS):
            errors.append("the record's window is empty or longer than 60 seconds")
        if not isinstance(expected_challenge, str) or not _CHALLENGE.fullmatch(expected_challenge) \
                or body["challenge"] != expected_challenge:
            errors.append("this record does not answer your challenge")
        if not well_formed_audience(expected_audience) or body["audience"] != expected_audience:
            errors.append("this record was made for a different audience")
        moment = now if now is not None else datetime.now(timezone.utc)
        if moment.tzinfo is None or moment.utcoffset() is None:
            raise ValueError("now")
        if moment < issued - timedelta(seconds=EARLY_SECONDS):
            errors.append("the record is not yet valid")
        if moment >= expires:
            errors.append("the record has expired")
    except (ValueError, KeyError, TypeError, AttributeError):
        errors.append("field validation failed")
    if errors:
        return PresenceVerification(False, tuple(errors))
    has_control = isinstance(body["control"], dict)
    if manifest is None and statement is None:
        return PresenceVerification(True, (), body["principal"], body["identity"], has_control)
    if not has_control:
        return PresenceVerification(False, ("the record carries no name control",), body["principal"],
                                    body["identity"], False, False)
    control = control_matches(body, trusted_key_hex, manifest, statement)
    return PresenceVerification(
        control.valid, tuple(control.errors), body["principal"], body["identity"], True, control.valid,
        control.reader_step, LIMITS + CONTROL_LIMITS)
