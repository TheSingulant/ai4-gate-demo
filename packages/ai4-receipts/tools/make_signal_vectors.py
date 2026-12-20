#!/usr/bin/env python3
"""Regenerate vectors/signal-v1.json. Deterministic: fixed TEST-ONLY keys.

The seeds below are published test values. They protect nothing and must
never be used to sign real records. simulated beacon, demonstration only.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ai4_receipts import canonical_bytes, key_id, record_id, sign_record, signing_input  # noqa: E402

LABEL = "simulated beacon, demonstration only"
GENESIS = "0" * 64
WALLS = ("authorize", "scope", "gate", "prove")
# Published test id. It is hashed into the vectors and is not written into them.
TEST_USER_ID = "user-7f3a"


def test_key(name: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"ai4-receipts TEST-ONLY vector key: {name}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def pub_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    ).hex()


def user_hash(salt: bytes) -> str:
    return hashlib.sha256(b"ai4-signal-user-v1\n" + salt + b"\n" + TEST_USER_ID.encode()).hexdigest()


def decision(seq: int, prev: str, reason: str, walls: dict[str, str], recipient: str | None,
             recorded: bool, policy_sha: str, user: str) -> dict:
    checks = [name for name in WALLS if walls[name] == "allow"]
    outcome = "allow" if checks == list(WALLS) else "refuse"
    return {
        "version": 1,
        "seq": seq,
        "prev_sha256": prev,
        "policy_id": "signal-demo",
        "policy_sha256": policy_sha,
        "input_sha256": hashlib.sha256(f"ai4 signal input TEST-ONLY {seq}".encode()).hexdigest(),
        "walls": walls,
        "checks_passed": checks,
        "recipient": recipient,
        "outcome": outcome,
        "reason": reason,
        "simulated": True,
        "demonstration_only": True,
        "label": LABEL,
        "dropped": outcome == "refuse",
        "simulated_export_recorded": recorded,
        "execution_authorized": False,
        "user_id_hash": user,
        "decided_at": 1_790_000_000 + seq,
        "authorization_sha256": None if reason == "MISSING_AUTHORIZATION" else "ab" * 32,
    }


def described(record: dict, record_type: str) -> dict:
    body = record["body"]
    return {
        "type": record_type,
        "record": record,
        "canonical_body_utf8": canonical_bytes(body).decode("utf-8"),
        "signing_input_b64": base64.b64encode(signing_input(record_type, body)).decode("ascii"),
    }


def build() -> dict:
    consent, report = test_key("signal-consent"), test_key("signal-report")
    salt = hashlib.sha256(b"ai4-receipts TEST-ONLY signal salt").digest()
    user = user_hash(salt)
    policy_sha = hashlib.sha256(b"ai4 signal-demo TEST-ONLY policy").hexdigest()
    allow_walls = {name: "allow" for name in WALLS}
    missing_walls = {"authorize": "refuse", "scope": "refuse", "gate": "allow", "prove": "allow"}
    scope_walls = {"authorize": "allow", "scope": "refuse", "gate": "allow", "prove": "allow"}
    bodies = [
        decision(0, GENESIS, "ALLOWED", allow_walls, "ad-network.example", True, policy_sha, user),
        decision(1, "", "MISSING_AUTHORIZATION", missing_walls, "ad-network.example", False, policy_sha, user),
        decision(2, "", "RECIPIENT_OUT_OF_SCOPE", scope_walls, "other-network.example", False, policy_sha, user),
    ]
    signed = []
    prev = GENESIS
    for body in bodies:
        body["prev_sha256"] = prev
        record = sign_record("ai4.signal.decision", body, report)
        signed.append(record)
        prev = record_id(record)
    tip = record_id(signed[-1])

    authorization = sign_record("ai4.signal.authorization", {
        "version": 1,
        "user_id_hash": user,
        "app_id": "phone-listener",
        "purpose": "ad_matching",
        "not_before": 1790000000,
        "expires_at": 1790003600,
        "exports": [{"identifier_type": "beacon_id", "recipient": "ad-network.example"}],
        "simulated": True,
        "demonstration_only": True,
        "label": LABEL,
        "execution_authorized": False,
    }, consent)

    edited = copy.deepcopy(signed)
    edited[1]["body"]["outcome"] = "allow"
    executing = copy.deepcopy(signed[0])
    executing_body = copy.deepcopy(signed[0]["body"])
    executing_body["execution_authorized"] = True
    executing = sign_record("ai4.signal.decision", executing_body, report)

    def chain(name: str, records: list, expect: str, chain_tip: str, fault_index: int | None = None) -> dict:
        item = {"name": name, "expect": expect, "tip": chain_tip, "records": records}
        if fault_index is not None:
            item["fault_index"] = fault_index
        return item

    return {
        "format": "AI4 Signed Record v1 signal-gate vectors",
        "warning": "TEST-ONLY keys and salt. They protect nothing. Never use them outside these vectors.",
        "label": LABEL,
        "domain_label": "AI4-SIGNED-RECORD-v1",
        "test_salt_hex": salt.hex(),
        "user_id_hash": user,
        "keys": {
            "consent": {"public_key_hex": pub_hex(consent), "key_id": key_id(consent.public_key()),
                        "derivation": "ai4-receipts TEST-ONLY vector key: signal-consent"},
            "report": {"public_key_hex": pub_hex(report), "key_id": key_id(report.public_key()),
                       "derivation": "ai4-receipts TEST-ONLY vector key: signal-report"},
        },
        "records": [
            {"name": "authorization", "expect_signature": "OK", **described(authorization, "ai4.signal.authorization")},
            {"name": "decision_allow", "expect_signature": "OK", **described(signed[0], "ai4.signal.decision")},
            {"name": "decision_edited", "expect_signature": "BODY_DIGEST_MISMATCH", "record": edited[1]},
            {"name": "decision_execution_authorized", "expect_signature": "OK", "expect_chain": "malformed",
             **described(executing, "ai4.signal.decision")},
        ],
        "chains": [
            chain("intact", signed, "ok", tip),
            chain("edited", edited, "edit", tip, fault_index=1),
            chain("deleted_middle", [signed[0], signed[2]], "deletion", tip),
            chain("reordered", [signed[0], signed[2], signed[1]], "reorder", tip),
            chain("deleted_tail", [signed[0], signed[1]], "deletion", tip),
        ],
    }


def render() -> str:
    return json.dumps(build(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[1] / "vectors" / "signal-v1.json"
    out.write_text(render(), encoding="utf-8")
    text = out.read_text(encoding="utf-8")
    if TEST_USER_ID in text:
        raise SystemExit("vector file contains the raw test user id")
    print(f"wrote {out}")
