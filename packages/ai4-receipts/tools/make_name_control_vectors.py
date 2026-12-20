#!/usr/bin/env python3
"""Regenerate vectors/name-control-v1.json. Deterministic: fixed TEST-ONLY keys and times.

The seeds below are published test values. They protect nothing and must
never be used to sign real records. Every name here is fictional. Fixtures
only: no record exists on any chain for these values.

The statements and manifests are written out by hand here, not built with
the issuing code, so the issuer and the independent verifier are both checked
against a third spelling of the format.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ai4_receipts import canonical_bytes, sign_record  # noqa: E402

NAME = "example-agent.ai4"
AGENT = "support-bot"
RECORD = "ai4.control"
NOT_BEFORE = "2026-11-16T00:00:00Z"
EXPIRES_AT = "2027-02-14T00:00:00Z"
ISSUED_AT = "2026-11-20T12:00:00Z"
TITLE = "AI4 name control statement v1"
SYSTEM = "system: AI4 Authority (non-executing referee)"
CHAIN = "chain: eip155:137"
CLOSING = ("The agent key above may carry this name in records signed by the referee key above. "
           "This grants no other permission and moves no funds.")


def test_key(name: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"ai4-receipts TEST-ONLY vector key: {name}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def pub_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    ).hex()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


REFEREE = test_key("name-control referee")
OTHER_REFEREE = test_key("name-control other referee")
# A published stand-in for the stored SHA-256 of an agent's API key.
KEY_SHA256 = sha(b"ai4-receipts TEST-ONLY agent key: support-bot key 1")
OTHER_KEY_SHA256 = sha(b"ai4-receipts TEST-ONLY agent key: support-bot key 2")


def key_id_of(key_sha256: str) -> str:
    return sha(b"ai4-agent-key-id-v1\n" + key_sha256.encode("ascii"))


def statement(**changes: str) -> bytes:
    fields = {"name": NAME, "referee_key": pub_hex(REFEREE), "agent": AGENT,
              "agent_key_id": key_id_of(KEY_SHA256), "not_before": NOT_BEFORE, "expires_at": EXPIRES_AT}
    fields.update(changes)
    return "\n".join((
        TITLE, SYSTEM, "name: " + fields["name"], CHAIN, "referee_key: " + fields["referee_key"],
        "agent: " + fields["agent"], "agent_key_id: " + fields["agent_key_id"],
        "not_before: " + fields["not_before"], "expires_at: " + fields["expires_at"], CLOSING,
    )).encode("ascii")


def manifest(artifact_sha256: str, **changes) -> bytes:
    data = {
        "schema_version": "ai4.proof-manifest.v1",
        "subject": {"name": NAME},
        "issued_at": "2026-11-16T00:00:00Z",
        "issuer": {"type": "uns-name", "name": NAME},
        "artifact": {"uri": "https://proof.example/control/example-agent-ai4.txt",
                     "sha256": artifact_sha256, "media_type": "text/plain"},
    }
    data.update(changes)
    return json.dumps(data, indent=2).encode("ascii") + b"\n"


def record(control, *, identity=None, principal=AGENT, issued_at=ISSUED_AT, key=REFEREE,
           schema="ai4.authority.assessment.v0.5") -> dict:
    action = {"tool": "run_tests", "args": {}, "target": "tests"}
    expires = issued_at[:14] + "05:00Z"                 # five minutes later; issue times end in :00:00Z
    body = {
        "schema": schema, "assessment_id": "ab" * 16, "tenant": "acme-example", "principal": principal,
        "request_id": "req-vector-0001", "action": action, "action_hash": sha(canonical_bytes(action)),
        "decision": "ALLOW", "reason_code": "POLICY_AND_CONSTRAIN_ACCEPT",
        "policy_sha256": "1" * 64, "config_sha256": None,
        "identity": {"scheme": "ai4-name", "id": NAME} if identity is None else identity,
        "control": control, "constrain_decision": "accept", "constrain_schema": "0.1.0",
        "evaluator_id": "v0.1-regex", "runtime_version": "0.7.0", "issued_at": issued_at,
        "expires_at": expires, "environment": "pilot", "execution_authorized": False,
    }
    if schema != "ai4.authority.assessment.v0.5":
        body.pop("control")
    return sign_record("ai4.authority.assessment", body, key)


def control(manifest_bytes: bytes, statement_bytes: bytes, **changes) -> dict:
    view = {"scheme": "uns-control-record", "record": RECORD, "record_read_by": "operator",
            "manifest_sha256": sha(manifest_bytes), "statement_sha256": sha(statement_bytes),
            "agent_key_id": key_id_of(KEY_SHA256), "expires_at": EXPIRES_AT}
    view.update(changes)
    return view


def build() -> dict:
    good = statement()
    lines = good.decode("ascii").split("\n")

    def edited(index: int, text: str) -> bytes:
        return "\n".join(lines[:index] + [text] + lines[index + 1:]).encode("ascii")

    statements = [
        ("valid", True, good),
        ("valid-one-second-window", True, statement(expires_at="2026-11-16T00:00:01Z")),
        ("valid-400-days", True, statement(expires_at="2027-12-21T00:00:00Z")),
        ("valid-hyphen-elsewhere", True, statement(name="a--b.ai4")),
        ("valid-one-letter", True, statement(name="a.ai4")),
        ("trailing-newline", False, good + b"\n"),
        ("crlf", False, good.replace(b"\n", b"\r\n")),
        ("eleven-lines-injected-referee", False,
         edited(5, "agent: support-bot\nreferee_key: " + pub_hex(OTHER_REFEREE))),
        ("nine-lines", False, "\n".join(lines[:8] + lines[9:]).encode("ascii")),
        ("lines-swapped", False, "\n".join(lines[:5] + [lines[6], lines[5]] + lines[7:]).encode("ascii")),
        ("wrong-title", False, edited(0, "AI4 name control statement v2")),
        ("wrong-system", False, edited(1, "system: AI4 Authority")),
        ("wrong-chain", False, edited(3, "chain: eip155:1")),
        ("chain-trailing-space", False, edited(3, "chain: eip155:137 ")),
        ("wrong-closing", False, edited(9, CLOSING + " ")),
        ("name-uppercase", False, statement(name="Example-Agent.ai4")),
        ("name-third-level", False, statement(name="a.example-agent.ai4")),
        ("name-other-tld", False, statement(name="example-agent.eth")),
        ("name-punycode-like-non-ascii", False, statement().replace(b"example-agent", "exаmple-agent".encode())),
        ("name-encoded-international", False, statement(name="xn--e1afmkfd.ai4")),
        ("name-reserved-double-hyphen", False, statement(name="ab--cd.ai4")),
        ("name-hyphens-three-and-four", False, statement(name="a---b.ai4")),
        ("name-leading-hyphen", False, statement(name="-agent.ai4")),
        ("name-trailing-hyphen", False, statement(name="agent-.ai4")),
        ("two-spaces-after-colon", False, edited(2, "name:  " + NAME)),
        ("no-space-after-colon", False, edited(2, "name:" + NAME)),
        ("referee-key-uppercase", False, statement(referee_key=pub_hex(REFEREE).upper())),
        ("referee-key-short", False, statement(referee_key=pub_hex(REFEREE)[:-1])),
        ("agent-with-space", False, statement(agent="support bot")),
        ("agent-key-id-not-hex", False, statement(agent_key_id="g" * 64)),
        ("time-with-offset", False, statement(not_before="2026-11-16T00:00:00+00:00")),
        ("time-not-real", False, statement(not_before="2026-02-30T00:00:00Z")),
        ("time-epoch-seconds", False, statement(not_before="1794787200")),
        ("window-empty", False, statement(expires_at=NOT_BEFORE)),
        ("window-reversed", False, statement(expires_at="2026-11-15T00:00:00Z")),
        ("window-over-400-days", False, statement(expires_at="2027-12-21T00:00:01Z")),
        ("empty", False, b""),
    ]

    good_manifest = manifest(sha(good))
    manifests = [
        ("valid", True, good_manifest),
        ("valid-with-owner-and-metadata", True, manifest(
            sha(good), issuer={"type": "uns-name", "name": NAME, "owner": None}, metadata={"note": "fixture"})),
        ("other-name-subject", False, manifest(sha(good), subject={"name": "another-agent.ai4"})),
        ("other-name-issuer", False, manifest(sha(good), issuer={"type": "uns-name", "name": "another-agent.ai4"})),
        ("issuer-type", False, manifest(sha(good), issuer={"type": "dns", "name": NAME})),
        ("wrong-schema", False, manifest(sha(good), schema_version="ai4.proof-manifest.v2")),
        ("unknown-field", False, manifest(sha(good), extra=1)),
        ("artifact-json", False, manifest(sha(good), artifact={
            "uri": "https://proof.example/x.json", "sha256": sha(good), "media_type": "application/json"})),
        ("artifact-no-media-type", False, manifest(sha(good), artifact={
            "uri": "https://proof.example/x.txt", "sha256": sha(good)})),
        ("artifact-http", False, manifest(sha(good), artifact={
            "uri": "http://proof.example/x.txt", "sha256": sha(good), "media_type": "text/plain"})),
        ("artifact-digest-uppercase", False, manifest(sha(good).upper())),
        ("duplicate-key", False,
         good_manifest.replace(b'{\n', b'{\n  "schema_version": "ai4.proof-manifest.v1",\n', 1)),
        ("float", False, manifest(sha(good), metadata={"n": 1.5})),
        ("not-json", False, b"not json"),
        ("non-ascii", False, manifest(sha(good), metadata={"note": "x"}).replace(b'"x"', '"é"'.encode())),
    ]

    other_statement = statement(agent_key_id=key_id_of(OTHER_KEY_SHA256))
    late = "2027-02-14T00:00:00Z"                              # exactly at expiry: outside
    records = [
        ("valid", True, record(control(good_manifest, good)), "valid", "valid"),
        ("valid-at-window-start", True, record(control(good_manifest, good), issued_at=NOT_BEFORE),
         "valid", "valid"),
        ("issued-at-expiry", False, record(control(good_manifest, good), issued_at=late), "valid", "valid"),
        ("issued-before-window", False,
         record(control(good_manifest, good), issued_at="2026-11-15T23:00:00Z"), "valid", "valid"),
        ("other-agent", False, record(control(good_manifest, good), principal="billing-bot"), "valid", "valid"),
        ("other-name", False, record(control(good_manifest, good),
                                     identity={"scheme": "ai4-name", "id": "another-agent.ai4"}), "valid", "valid"),
        ("other-agent-key-id", False,
         record(control(good_manifest, good, agent_key_id=key_id_of(OTHER_KEY_SHA256))), "valid", "valid"),
        ("other-expiry", False,
         record(control(good_manifest, good, expires_at="2027-02-15T00:00:00Z")), "valid", "valid"),
        ("other-referee", False, record(control(good_manifest, good), key=OTHER_REFEREE), "valid", "valid"),
        ("no-control", False, record(None), "valid", "valid"),
        ("older-format", False, record(None, schema="ai4.authority.assessment.v0.4"), "valid", "valid"),
        ("manifest-names-another-statement", False,
         record(control(manifest(sha(other_statement)), good)), "manifest-for-other-statement", "valid"),
    ]
    extra_manifest = manifest(sha(other_statement))

    return {
        "note": "TEST-ONLY. Fictional names and published test keys. No record exists on any chain.",
        "name": NAME, "agent": AGENT, "record": RECORD,
        "referee_public_key_hex": pub_hex(REFEREE),
        "other_referee_public_key_hex": pub_hex(OTHER_REFEREE),
        "key_sha256": KEY_SHA256, "agent_key_id": key_id_of(KEY_SHA256),
        "other_key_sha256": OTHER_KEY_SHA256, "other_agent_key_id": key_id_of(OTHER_KEY_SHA256),
        "statements": [{"id": i, "valid": ok, "b64": b64(raw), "sha256": sha(raw)} for i, ok, raw in statements],
        "manifests": [{"id": i, "valid": ok, "b64": b64(raw), "sha256": sha(raw)} for i, ok, raw in manifests]
                     + [{"id": "manifest-for-other-statement", "valid": True, "b64": b64(extra_manifest),
                         "sha256": sha(extra_manifest)}],
        "records": [{"id": i, "control_valid": ok, "record": rec, "manifest": m, "statement": s,
                     "trusted_key_hex": pub_hex(REFEREE)} for i, ok, rec, m, s in records],
    }


def render() -> str:
    return json.dumps(build(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[1] / "vectors" / "name-control-v1.json"
    out.write_text(render(), encoding="ascii")
    print(f"wrote {out}")
