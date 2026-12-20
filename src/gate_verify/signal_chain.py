"""Offline verifier for a hash chain of AI4 signal DecisionReports.

Each report is an AI4 Signed Record v1 envelope (type ``ai4.signal.decision``).
This module checks that envelope with ``gate_verify.signed_record`` and then
checks the chain: sequence numbers, previous-record links, and the tip the
gate holds.

It imports nothing from ``gate_demo`` or ``ai4_receipts``. A valid chain means
the bytes were signed by the pinned key and were not edited, deleted, or
reordered relative to the tip. It does not mean a beacon was heard, that a
third party was contacted, or that execution was authorized.

simulated beacon, demonstration only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from typing import Any

from gate_verify.signed_record import verify_signed_record
from gate_verify.verify import _Encode, canonical

DECISION_TYPE = "ai4.signal.decision"
GENESIS = "0" * 64
PUBLIC_LABEL = "simulated beacon, demonstration only"
WALLS = ("authorize", "scope", "gate", "prove")

_HEX64 = re.compile(r"[0-9a-f]{64}")
_REASON = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_BODY_KEYS = frozenset({
    "version", "seq", "prev_sha256", "policy_id", "policy_sha256", "input_sha256",
    "walls", "checks_passed", "recipient", "outcome", "reason", "simulated",
    "demonstration_only", "label", "dropped", "simulated_export_recorded",
    "execution_authorized", "user_id_hash", "decided_at", "authorization_sha256",
})
_SAFE = 2**53 - 1
_WALL_KEYS = frozenset(WALLS)


@dataclass(frozen=True)
class ChainVerdict:
    valid: bool
    fault: str | None  # None, "edit", "deletion", "reorder", "malformed"
    index: int | None
    detail: str


def record_id(record: dict[str, Any]) -> str:
    """SHA-256 of the canonical envelope. Same rule as AI4 Signed Record v1."""
    return hashlib.sha256(canonical(record)).hexdigest()


def _no(fault: str, index: int | None, detail: str) -> ChainVerdict:
    return ChainVerdict(False, fault, index, detail)


def _schema_problem(body: dict[str, Any]) -> str | None:
    if set(body) != _BODY_KEYS:
        return "SCHEMA"
    if type(body["version"]) is not int or body["version"] != 1:
        return "SCHEMA"
    if type(body["seq"]) is not int or body["seq"] < 0:
        return "SCHEMA"
    for name in ("prev_sha256", "policy_sha256", "input_sha256", "user_id_hash"):
        if not isinstance(body[name], str) or _HEX64.fullmatch(body[name]) is None:
            return "SCHEMA"
    if not isinstance(body["policy_id"], str) or not body["policy_id"] or len(body["policy_id"]) > 64:
        return "SCHEMA"
    if not isinstance(body["reason"], str) or _REASON.fullmatch(body["reason"]) is None:
        return "SCHEMA"
    if type(body["decided_at"]) is not int or not 0 <= body["decided_at"] <= _SAFE:
        return "SCHEMA"
    auth_hash = body["authorization_sha256"]
    if auth_hash is not None and (not isinstance(auth_hash, str) or _HEX64.fullmatch(auth_hash) is None):
        return "SCHEMA"
    walls = body["walls"]
    if not isinstance(walls, dict) or set(walls) != _WALL_KEYS:
        return "WALLS"
    if any(value not in ("allow", "refuse") for value in walls.values()):
        return "WALLS"
    expect = [name for name in WALLS if walls[name] == "allow"]
    if body["checks_passed"] != expect:
        return "CHECKS"
    recipient = body["recipient"]
    if recipient is not None and (type(recipient) is not str or not recipient or len(recipient) > 64):
        return "SCHEMA"
    if body["outcome"] not in ("allow", "refuse"):
        return "SCHEMA"
    for name in ("simulated", "demonstration_only", "dropped", "simulated_export_recorded", "execution_authorized"):
        if type(body[name]) is not bool:
            return "SCHEMA"
    if body["label"] != PUBLIC_LABEL or body["simulated"] is not True or body["demonstration_only"] is not True:
        return "LABEL"
    if body["execution_authorized"] is not False:
        return "EXECUTION_AUTHORIZED"
    all_allow = expect == list(WALLS)
    if (body["outcome"] == "allow") != all_allow:
        return "CONSISTENCY"
    if body["dropped"] is not (body["outcome"] == "refuse"):
        return "CONSISTENCY"
    if body["simulated_export_recorded"] and (body["outcome"] != "allow" or not isinstance(recipient, str)):
        return "CONSISTENCY"
    if body["outcome"] == "refuse" and body["simulated_export_recorded"] is not False:
        return "CONSISTENCY"
    return None


def _sequence_fault(seqs: list[int]) -> tuple[str, int] | None:
    count = len(seqs)
    if seqs == list(range(count)):
        return None
    if len(set(seqs)) != count:
        seen: set[int] = set()
        for index, seq in enumerate(seqs):
            if seq in seen:
                return "edit", index
            seen.add(seq)
        return "edit", 0
    if sorted(seqs) == list(range(count)):
        for index, seq in enumerate(seqs):
            if seq != index:
                return "reorder", index
        return "reorder", 0
    for index, seq in enumerate(seqs):
        if seq != index:
            return "deletion", index
    return "deletion", 0


def verify_linked_decision(
    record: Any,
    trusted_key_hex: str,
    *,
    prev_sha256: str,
    expected_seq: int,
) -> ChainVerdict:
    """Check one new report against the previous tip.

    This is the check the gate runs when it appends. It does not walk older
    reports. The offline chain verifier still checks a whole list.
    """
    if not isinstance(prev_sha256, str) or _HEX64.fullmatch(prev_sha256) is None:
        raise ValueError("prev_sha256 must be 64 lowercase hex characters")
    if type(expected_seq) is not int or expected_seq < 0:
        raise ValueError("expected_seq must be a whole number")
    if not isinstance(trusted_key_hex, str):
        raise ValueError("trusted key must be hex")
    checked = verify_signed_record(record, trusted_key_hex, DECISION_TYPE)
    if not checked.valid or checked.body is None:
        return _no("edit", expected_seq, checked.code)
    problem = _schema_problem(checked.body)
    if problem:
        return _no("malformed", expected_seq, problem)
    if checked.body["seq"] != expected_seq:
        return _no("deletion", expected_seq, "sequence number does not follow the previous tip")
    if checked.body["prev_sha256"] != prev_sha256:
        return _no("edit", expected_seq, "prev hash does not match the previous tip")
    return ChainVerdict(True, None, None, "ok")


def verify_decision_chain(
    records: Any,
    trusted_key_hex: str,
    *,
    expected_tip: str | None = None,
) -> ChainVerdict:
    """Verify a chain of decision reports.

    ``expected_tip`` is the record id the gate holds. Without it, dropping the
    last report can look like a shorter valid chain. Pass the tip to detect
    that deletion. Middle deletions and reordering are visible either way.
    """
    if expected_tip is not None and (not isinstance(expected_tip, str) or _HEX64.fullmatch(expected_tip) is None):
        raise ValueError("expected_tip must be 64 lowercase hex characters")
    if not isinstance(trusted_key_hex, str):
        raise ValueError("trusted key must be hex")
    if not isinstance(records, list):
        return _no("malformed", None, "chain must be a list")

    bodies: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        checked = verify_signed_record(record, trusted_key_hex, DECISION_TYPE)
        if not checked.valid or checked.body is None:
            return _no("edit", index, checked.code)
        problem = _schema_problem(checked.body)
        if problem:
            return _no("malformed", index, problem)
        bodies.append(checked.body)

    fault = _sequence_fault([body["seq"] for body in bodies])
    if fault is not None:
        return _no(fault[0], fault[1], "sequence numbers are not a single unbroken chain")

    ids: list[str] = []
    try:
        for record in records:
            ids.append(record_id(record))
    except (_Encode, RecursionError):
        return _no("malformed", None, "record is not canonical")
    known = set(ids)
    expected = GENESIS
    for index, body in enumerate(bodies):
        prev = body["prev_sha256"]
        if prev != expected:
            if prev in known:
                return _no("reorder", index, "prev hash points at another report in the chain")
            return _no("edit", index, "prev hash does not match the previous report")
        expected = ids[index]

    if expected_tip is not None:
        tip = ids[-1] if ids else GENESIS
        if tip != expected_tip:
            return _no("deletion", len(records), "chain tip does not match the tip held by the gate")
    return ChainVerdict(True, None, None, "ok")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a signal decision chain offline. simulated beacon, demonstration only."
    )
    parser.add_argument("chain", help="JSON list of reports, or an object with reports and tip")
    parser.add_argument("--trusted-key", required=True, help="report signer public key, 64 hex characters")
    parser.add_argument("--tip", help="record id the gate holds; overrides a tip in the file")
    parser.add_argument("--json", action="store_true", help="print the verdict as JSON")
    args = parser.parse_args(argv)
    try:
        with open(args.chain, encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            records = data["reports"]
            tip = args.tip if args.tip is not None else data.get("tip")
        elif isinstance(data, list):
            records = data
            tip = args.tip
        else:
            raise ValueError("chain file must be a list or an object")
        verdict = verify_decision_chain(records, args.trusted_key, expected_tip=tip)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({
            "valid": verdict.valid, "fault": verdict.fault, "index": verdict.index,
            "detail": verdict.detail, "label": PUBLIC_LABEL,
        }, sort_keys=True))
    else:
        print("VALID" if verdict.valid else "INVALID")
        print(f"  label: {PUBLIC_LABEL}")
        print(f"  fault: {verdict.fault}")
        print(f"  detail: {verdict.detail}")
        print("This checks chain integrity only. It does not show that a beacon was heard")
        print("or that anything was transmitted. execution is not authorized.")
    return 0 if verdict.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
