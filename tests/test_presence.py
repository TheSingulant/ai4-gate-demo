"""Presence: a referee's short-lived signed answer to a stranger's challenge.

Fixtures only, fictional names. Covered: what is signed and when, the three
limits on signing at will, that nothing is written to disk, the independent
check, and that a presence record and an assessment can never stand in for
each other.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from ai4_receipts import sign_record
from gate_demo import authority_pilot
from gate_demo.authority_keys import hash_key
from gate_demo.authority_pilot import (
    PRESENCE_SCHEMA, PRESENCE_TYPE, AssessmentConfig, AssessmentStore, MeteringUnavailable, PresenceLimited,
    check_audience,
)
from gate_demo.authority_server import create_authority_app
from gate_demo.keys import public_hex
from gate_demo.name_control import build_statement, make_binding, record_view
from gate_demo.policy import default_policy
from gate_verify.authority import verify_assessment
from gate_verify.name_control import verify_control
from gate_verify.presence import LIMITS, verify_presence, well_formed_audience

NAME = "example-agent.ai4"
KEY_A = "agent-a-key-" + "A" * 40
KEY_A2 = "agent-a-key-two-" + "C" * 40
KEY_B = "agent-b-key-" + "B" * 40
CLAIM = {"scheme": "ai4-name", "id": NAME}
START = datetime(2026, 11, 16, tzinfo=timezone.utc)
CHALLENGE = "5a" * 32
AUDIENCE = "https://shop.example"


class _Clock:
    def __init__(self, moment):
        self.moment = moment

    def __call__(self):
        return self.moment

    def advance(self, seconds):
        self.moment += timedelta(seconds=seconds)


@dataclass
class _MeterResult:
    status: str
    receipt_id: str


class _Meter:
    def __init__(self):
        self.events = []
        self.fail = False

    def submit(self, record):
        if self.fail:
            raise RuntimeError("ledger down")
        self.events.append(record)
        return _MeterResult("RECORDED", "receipt-" + record["event_id"])


def _report():
    return SimpleNamespace(
        mode="evaluate_only", outcome_kind="constraint", decision="accept", schema_version="0.1.0",
        versions=SimpleNamespace(evaluator_id="v0.1-regex", runtime_version="0.7.0"))


def _manifest_for(statement: bytes) -> bytes:
    return json.dumps({
        "schema_version": "ai4.proof-manifest.v1", "subject": {"name": NAME},
        "issued_at": "2026-11-16T00:00:00Z", "issuer": {"type": "uns-name", "name": NAME},
        "artifact": {"uri": "https://proof.example/control/example-agent-ai4.txt",
                     "sha256": hashlib.sha256(statement).hexdigest(), "media_type": "text/plain"},
    }, indent=2).encode("ascii")


def _setup(tmp_path, name="p"):
    signing_key = Ed25519PrivateKey.generate()
    referee = public_hex(signing_key.public_key())
    statement = build_statement(name=NAME, referee_key=referee, agent="agent-a", key_sha256=hash_key(KEY_A),
                                not_before=START, days=90)
    manifest = _manifest_for(statement)
    binding = make_binding(manifest=manifest, statement=statement,
                           record_sha256=hashlib.sha256(manifest).hexdigest())
    clock, meter = _Clock(START + timedelta(days=4)), _Meter()
    cfg = AssessmentConfig(
        tenant="one", principal="", api_key="", db_path=str(tmp_path / f"{name}.sqlite"),
        signing_key=signing_key, policy=default_policy(), meter=meter, evaluator=lambda text: _report(),
        key_hashes={hash_key(KEY_A): "agent-a", hash_key(KEY_A2): "agent-a", hash_key(KEY_B): "agent-b"},
        identities={"agent-a": dict(CLAIM)}, controls={"agent-a": binding.to_mapping()}, now=clock)
    return SimpleNamespace(cfg=cfg, store=AssessmentStore(cfg), referee=referee, statement=statement,
                           manifest=manifest, binding=binding, clock=clock, meter=meter, key=signing_key)


def _ask(kit, key=KEY_A, agent="agent-a", challenge=CHALLENGE, audience=AUDIENCE):
    return kit.store.presence(challenge, audience, principal=agent, key_sha256=hash_key(key))


def _check(kit, record, **overrides):
    arguments = dict(expected_challenge=CHALLENGE, expected_audience=AUDIENCE, now=kit.clock())
    arguments.update(overrides)
    return verify_presence(record, kit.referee, **arguments)


# ---- what is signed ------------------------------------------------------------------

def test_presence_record_shape_and_binding(tmp_path):
    kit = _setup(tmp_path)
    answer = _ask(kit)
    record = answer["presence"]
    assert answer["execution_authorized"] is False and answer["metering_status"] == "recorded"
    assert record["type"] == PRESENCE_TYPE == "ai4.authority.presence"
    body = record["body"]
    assert body == {
        "schema": PRESENCE_SCHEMA, "tenant": "one", "principal": "agent-a", "identity": CLAIM,
        "control": record_view(kit.binding), "challenge": CHALLENGE, "audience": AUDIENCE,
        "issued_at": "2026-11-20T00:00:00Z", "expires_at": "2026-11-20T00:01:00Z",
        "environment": "pilot", "execution_authorized": False}
    result = _check(kit, record)
    assert result.valid and result.principal == "agent-a" and result.identity == CLAIM
    assert result.has_name_control is True and result.control_matches is None and result.limits == LIMITS
    assert result.execution_authorized is False
    # The agent's other key and the other agent: a record, but no name control.
    assert _ask(kit, key=KEY_A2)["presence"]["body"]["control"] is None
    other = _ask(kit, key=KEY_B, agent="agent-b")["presence"]["body"]
    assert other["control"] is None and other["identity"] is None
    assert hash_key(KEY_A) not in json.dumps(record)
    with pytest.raises(ValueError):                                  # a key that is not the agent's
        kit.store.presence(CHALLENGE, AUDIENCE, principal="agent-a", key_sha256=hash_key(KEY_B))


def test_bad_challenge_and_audience_are_refused(tmp_path):
    kit = _setup(tmp_path)
    for challenge in ("5A" * 32, "5a" * 31, "5a" * 33, "", None, 7, "zz" * 32):
        with pytest.raises(ValueError):
            _ask(kit, challenge=challenge)
    good = ("https://shop.example", "https://shop.example:8443", "https://a.b-c.example", "example-agent.ai4",
            "a--b.ai4", "https://shop.example:1", "https://shop.example:65535", "https://localhost", "https://4chan.example",
            "https://shop.e4", "https://123.example", "https://0x7f.example", "https://shop.0xg", "https://shop.x0",
            "https://" + "a" * 63 + ".example")
    bad = ("http://shop.example", "https://shop.example/", "https://shop.example/path", "https://Shop.example",
           "https://shop.example?x=1", "https://user@shop.example", "https://shop..example", "https://",
           "shop.example", "Example-Agent.ai4", "xn--e1afmkfd.ai4", "a---b.ai4", "sub.example-agent.ai4",
           "any text", "", None, 7, "https://" + "a" * 400 + ".example",
           # Review t90u fix 2: ports 1 to 65535, labels 1 to 63 with no edge hyphen, no empty label.
           "https://shop.example:99999", "https://shop.example:65536", "https://shop.example:0",
           "https://shop.example:080", "https://shop.example:", "https://a.-b.example", "https://a-.b.example",
           "https://-a.example", "https://a.example-", "https://a..b", "https://.a.example", "https://a.example.",
           "https://" + "a" * 64 + ".example", "https://" + ".".join(["a" * 63] * 4) + ".example",
           # Review t91u: an audience is a name, never a row of numbers.
           "https://999.999.999.999", "https://10.0.0.1", "https://127.0.0.1:8443", "https://1", "https://a.b.123",
           # Review of PR 33: the last label needs a letter and may not be a hexadecimal number.
           "https://1-2", "https://10.0.0.1-2", "https://0x7f000001", "https://127.0.0.0x1",
           "https://0x7f.0x0.0x0.0x1", "https://0x1", "https://0x", "https://shop.0xff:8443")
    for audience in good:
        assert check_audience(audience) == audience and well_formed_audience(audience)
    for audience in bad:
        assert not well_formed_audience(audience)
        with pytest.raises(ValueError):
            check_audience(audience)
        with pytest.raises(ValueError):
            _ask(kit, audience=audience)
    assert kit.meter.events == []                                    # nothing was signed or metered


# ---- limits on signing at will -------------------------------------------------------

def test_repeat_request_returns_the_same_record(tmp_path):
    kit = _setup(tmp_path)
    first = _ask(kit)
    kit.clock.advance(30)
    assert _ask(kit) == first and len(kit.meter.events) == 1         # no second signature, no second meter event
    assert _ask(kit, audience="https://other.example")["presence"] != first["presence"]
    assert _ask(kit, challenge="6b" * 32)["presence"] != first["presence"]
    assert _ask(kit, key=KEY_A2)["presence"] != first["presence"]    # another key is another slot
    assert len(kit.meter.events) == 4
    kit.clock.advance(30)                                            # exactly at expiry: dropped
    again = _ask(kit)
    assert again["presence"] != first["presence"] and again["presence"]["body"]["issued_at"] == "2026-11-20T00:01:00Z"
    assert not _check(kit, first["presence"]).valid                  # the old one has expired
    assert _check(kit, again["presence"]).valid


def test_repeat_just_after_expiry_never_returns_a_dead_record(tmp_path):
    """Review t90u fix 1. The record states whole seconds, so the cache must end on the same second."""
    kit = _setup(tmp_path)
    kit.clock.advance(0.7)                                           # asked part way through a second
    first = _ask(kit)["presence"]
    assert first["body"]["issued_at"] == "2026-11-20T00:00:00Z" and first["body"]["expires_at"] == "2026-11-20T00:01:00Z"
    kit.clock.advance(59.2)                                          # 59.9 s: still inside the stated window
    assert _ask(kit)["presence"] == first and _check(kit, first).valid
    kit.clock.advance(0.4)                                           # 0.3 s after the stated expires_at
    assert not _check(kit, first).valid
    second = _ask(kit)["presence"]
    assert second != first and second["body"]["issued_at"] == "2026-11-20T00:01:00Z"
    assert _check(kit, second).valid and len(kit.meter.events) == 2


def test_rate_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(authority_pilot, "PRESENCE_PER_KEY", 3)
    monkeypatch.setattr(authority_pilot, "PRESENCE_GLOBAL", 5)
    kit = _setup(tmp_path)
    challenge = lambda n: f"{n:064x}"  # noqa: E731
    for n in range(3):
        _ask(kit, challenge=challenge(n))
    with pytest.raises(PresenceLimited):
        _ask(kit, challenge=challenge(3))
    assert _ask(kit, challenge=challenge(0))                         # a repeat is still answered from memory
    for n in range(2):                                               # the agent's other key has its own allowance
        _ask(kit, key=KEY_A2, challenge=challenge(10 + n))
    with pytest.raises(PresenceLimited):                             # the whole-service cap of 5 is reached
        _ask(kit, key=KEY_B, agent="agent-b", challenge=challenge(20))
    assert len(kit.meter.events) == 5
    kit.clock.advance(61)
    assert _ask(kit, challenge=challenge(3))["presence"]["body"]["challenge"] == challenge(3)
    assert len(kit.meter.events) == 6


def test_memory_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(authority_pilot, "PRESENCE_CACHE_MAX", 2)
    kit = _setup(tmp_path)
    _ask(kit, challenge="01" * 32)
    _ask(kit, challenge="02" * 32)
    with pytest.raises(PresenceLimited):
        _ask(kit, challenge="03" * 32)
    kit.clock.advance(60)
    _ask(kit, challenge="03" * 32)


def test_unmetered_presence_is_never_released(tmp_path):
    kit = _setup(tmp_path)
    kit.meter.fail = True
    with pytest.raises(MeteringUnavailable):
        _ask(kit)
    kit.meter.fail = False
    assert kit.store._presence == {} and kit.store._presence_all == []   # not held, not counted
    assert _ask(kit)["presence"]


def test_presence_is_never_written_to_disk(tmp_path):
    kit = _setup(tmp_path)
    answer = _ask(kit)
    kit.store.assess("req-presence-0001", "run_tests", {}, principal="agent-a", key_sha256=hash_key(KEY_A))
    raw = open(kit.cfg.db_path, "rb").read()
    assert CHALLENGE.encode() not in raw and b"ai4.authority.presence" not in raw
    rows = sqlite3.connect(kit.cfg.db_path).execute("SELECT COUNT(*) FROM assessments").fetchone()[0]
    assert rows == 1                                                 # only the assessment
    event = kit.meter.events[0]
    assert event["subject"] == "authority.presence.pilot" and set(event["details"]) == {"tenant", "presence_sha256"}
    assert CHALLENGE not in json.dumps(event) and AUDIENCE not in json.dumps(event)
    assert len(event["details"]["presence_sha256"]) == 64 and answer["metering_receipt_id"].startswith("receipt-")


# ---- the independent check -----------------------------------------------------------

def _resign(kit, record, record_type=PRESENCE_TYPE, **changes):
    return sign_record(record_type, {**record["body"], **changes}, kit.key)


def test_verifier_refusals(tmp_path):
    kit = _setup(tmp_path)
    record = _ask(kit)["presence"]
    assert _check(kit, record).valid
    assert not _check(kit, record, expected_challenge="6b" * 32).valid
    assert not _check(kit, record, expected_challenge=None).valid
    assert not _check(kit, record, expected_audience="https://other.example").valid
    assert not _check(kit, record, expected_audience="any text").valid
    assert not verify_presence(record, "0" * 64, expected_challenge=CHALLENGE, expected_audience=AUDIENCE,
                               now=kit.clock()).valid
    issued = kit.clock()
    assert _check(kit, record, now=issued - timedelta(seconds=5)).valid        # clock tolerance
    assert not _check(kit, record, now=issued - timedelta(seconds=6)).valid
    assert _check(kit, record, now=issued + timedelta(seconds=59)).valid
    assert not _check(kit, record, now=issued + timedelta(seconds=60)).valid   # nothing after expiry
    assert not _check(kit, record, now=datetime(2026, 11, 20)).valid           # a time without a zone
    for changes in (dict(expires_at="2026-11-20T00:01:01Z"),                   # a life longer than 60 seconds
                    dict(expires_at="2026-11-20T00:00:00Z"), dict(expires_at="2026-11-19T23:59:00Z"),
                    dict(execution_authorized=True), dict(environment="production"),
                    dict(schema="ai4.authority.presence.v0.2"), dict(extra=1), dict(principal="agent a"),
                    dict(challenge="5A" * 32), dict(audience="https://shop.example/x"),
                    dict(identity={"scheme": "ai4-name"}), dict(control={"scheme": "x"}),
                    dict(issued_at="2026-11-20T00:00:00+00:00"), dict(issued_at=1794787200)):
        assert not _check(kit, _resign(kit, record, **changes), expected_audience=changes.get(
            "audience", AUDIENCE)).valid, changes
    missing = {k: v for k, v in record["body"].items() if k != "audience"}
    assert not _check(kit, sign_record(PRESENCE_TYPE, missing, kit.key)).valid
    for junk in (None, {}, [], "x", 7):
        assert not _check(kit, junk).valid


def test_presence_and_assessment_never_stand_in_for_each_other(tmp_path):
    """Review D3. A presence record signs bytes a stranger chose; it must not be acceptable as anything else."""
    kit = _setup(tmp_path)
    presence = _ask(kit)["presence"]
    assessment = kit.store.assess("req-presence-0002", "run_tests", {}, principal="agent-a",
                                  key_sha256=hash_key(KEY_A))["assessment"]
    assert verify_assessment(assessment, kit.referee).valid and _check(kit, presence).valid
    assert not verify_assessment(presence, kit.referee).valid
    assert not _check(kit, assessment).valid
    assert not verify_control(presence, kit.referee, kit.manifest, kit.statement).valid
    # The same body under the other record type: the signature covers the type, so it fails either way.
    assert not verify_assessment(_resign(kit, presence, record_type="ai4.authority.assessment"), kit.referee).valid
    assert not _check(kit, sign_record(PRESENCE_TYPE, assessment["body"], kit.key)).valid
    relabeled = dict(presence, type="ai4.authority.assessment")          # unsigned relabel
    assert not verify_assessment(relabeled, kit.referee).valid
    relabeled = dict(assessment, type=PRESENCE_TYPE)
    assert not _check(kit, relabeled).valid


def test_presence_with_name_control(tmp_path):
    kit = _setup(tmp_path)
    record = _ask(kit)["presence"]
    result = _check(kit, record, manifest=kit.manifest, statement=kit.statement)
    assert result.valid and result.control_matches is True
    assert "Confirm yourself, now" in result.reader_step and NAME in result.reader_step
    assert len(result.limits) == len(LIMITS) + 5                    # presence limits and name control limits
    other = build_statement(name=NAME, referee_key=kit.referee, agent="agent-a", key_sha256=hash_key(KEY_A2),
                            not_before=START, days=90)
    wrong = _check(kit, record, manifest=kit.manifest, statement=other)
    assert not wrong.valid and wrong.control_matches is False
    assert not _check(kit, record, manifest=kit.manifest).valid     # one file without the other
    plain = _ask(kit, key=KEY_A2)["presence"]                       # a record with no control
    assert _check(kit, plain).valid
    no_control = _check(kit, plain, manifest=kit.manifest, statement=kit.statement)
    assert not no_control.valid and no_control.control_matches is False
    # Outside the statement's window the referee leaves control off, so there is nothing to match.
    kit.clock.advance(90 * 86400)
    late = _ask(kit, challenge="7c" * 32)["presence"]
    assert late["body"]["control"] is None and late["body"]["identity"] == CLAIM


# ---- the route -----------------------------------------------------------------------

def test_http_route(tmp_path, monkeypatch):
    kit = _setup(tmp_path)
    app = create_authority_app(kit.cfg)
    client = TestClient(app)

    def post(key=KEY_A, **body):
        payload = {"challenge": CHALLENGE, "audience": AUDIENCE, **body}
        return client.post("/v1/presence", json=payload, headers={"Authorization": "Bearer " + key})

    first = post()
    assert first.status_code == 200 and first.json()["execution_authorized"] is False
    record = first.json()["presence"]
    assert verify_presence(record, kit.referee, expected_challenge=CHALLENGE, expected_audience=AUDIENCE,
                           now=kit.clock()).valid
    assert record["body"]["control"] == record_view(kit.binding)
    assert post().json() == first.json()
    assert post(key=KEY_A2).json()["presence"]["body"]["control"] is None
    assert post(key="wrong-" + "x" * 40).status_code == 401
    assert client.post("/v1/presence", json={"challenge": CHALLENGE, "audience": AUDIENCE}).status_code == 401
    for bad in (dict(challenge="5A" * 32), dict(audience="http://shop.example"), dict(audience=""),
                dict(challenge="5a"), dict(extra="x")):
        assert post(**bad).status_code == 422, bad
    assert client.get("/v1/presence", headers={"Authorization": "Bearer " + KEY_A}).status_code == 405
    monkeypatch.setattr(authority_pilot, "PRESENCE_PER_KEY", 1)
    limited = post(challenge="6b" * 32)
    assert limited.status_code == 429 and limited.headers["Retry-After"] == "60"
    monkeypatch.setattr(authority_pilot, "PRESENCE_PER_KEY", 30)
    kit.meter.fail = True
    assert post(challenge="7c" * 32).status_code == 503
