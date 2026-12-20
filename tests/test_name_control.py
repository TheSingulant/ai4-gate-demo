"""Name control v0.1: evidence that a .ai4 name's holder agreed to an agent key carrying it.

Fixtures only. Every name here is fictional and no record exists on any
chain. Covered: the statement and manifest formats against the shared
vectors (issuer and independent verifier), the record key rule, the key file
and operator tool, what the referee signs and when, the HTTP route, and the
independent check with its mandatory reader step.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from ai4_receipts import sign_record
from gate_demo import authority_keys
from gate_demo.authority_keys import (
    KeyFileError, add_key, clear_control, clear_identity, control_statement, hash_key, load_key_file,
    parse_key_file, remove_key, set_control, set_identity,
)
from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.authority_server import access_settings, create_authority_app
from gate_demo.keys import public_hex
from gate_demo.name_control import (
    DEFAULT_RECORD, ControlError, agent_key_id, bound_key, build_statement, check_record_key,
    make_binding, manifest_artifact_sha256, parse_binding, parse_statement, record_view,
)
from gate_demo.policy import default_policy
from gate_verify import name_control as verifier
from gate_verify.authority import RECORD_TYPE, SCHEMA, verify_assessment, well_formed_control
from gate_verify.context import verify_bound_assessment

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "packages" / "ai4-receipts" / "vectors" / "name-control-v1.json").read_text())
NAME = "example-agent.ai4"
KEY_A = "agent-a-key-" + "A" * 40
KEY_A2 = "agent-a-key-two-" + "C" * 40
KEY_B = "agent-b-key-" + "B" * 40
CLAIM = {"scheme": "ai4-name", "id": NAME}
START = datetime(2026, 11, 16, tzinfo=timezone.utc)
INSIDE = START + timedelta(days=4)


def _raw(case):
    return base64.b64decode(case["b64"])


def _vector(group, case_id):
    return _raw(next(case for case in VECTORS[group] if case["id"] == case_id))


# ---- shared vectors: issuer and independent verifier must agree ----------------------

@pytest.mark.parametrize("case", VECTORS["statements"], ids=lambda case: case["id"])
def test_statement_vectors(case):
    raw = _raw(case)
    assert hashlib.sha256(raw).hexdigest() == case["sha256"]
    if case["valid"]:
        parsed = parse_statement(raw)
        fields = verifier.read_statement(raw)
        assert parsed.to_bytes() == raw
        assert (parsed.name, parsed.referee_key, parsed.agent, parsed.agent_key_id,
                parsed.not_before, parsed.expires_at) == tuple(fields[k] for k in (
                    "name", "referee_key", "agent", "agent_key_id", "not_before", "expires_at"))
    else:
        with pytest.raises(ControlError):
            parse_statement(raw)
        with pytest.raises(verifier._Refused):
            verifier.read_statement(raw)


@pytest.mark.parametrize("case", VECTORS["manifests"], ids=lambda case: case["id"])
def test_manifest_vectors(case):
    raw = _raw(case)
    if case["valid"]:
        assert manifest_artifact_sha256(raw, NAME) == verifier.read_manifest(raw, NAME)
    else:
        with pytest.raises(ControlError):
            manifest_artifact_sha256(raw, NAME)
        with pytest.raises(verifier._Refused):
            verifier.read_manifest(raw, NAME)


@pytest.mark.parametrize("case", VECTORS["records"], ids=lambda case: case["id"])
def test_record_vectors(case):
    result = verifier.verify_control(case["record"], case["trusted_key_hex"],
                                     _vector("manifests", case["manifest"]),
                                     _vector("statements", case["statement"]))
    assert result.valid is case["control_valid"], result.errors
    assert result.execution_authorized is False and result.limits == verifier.LIMITS
    if case["control_valid"]:
        assert not result.errors and NAME in result.reader_step


def test_key_id_derivation_matches_the_vectors():
    assert agent_key_id(VECTORS["key_sha256"]) == VECTORS["agent_key_id"]
    assert agent_key_id(VECTORS["other_key_sha256"]) == VECTORS["other_agent_key_id"]
    assert VECTORS["key_sha256"] not in json.dumps(VECTORS["records"])     # the stored hash is never published
    for bad in ("A" * 64, "a" * 63, "", None, 7):
        with pytest.raises(ControlError):
            agent_key_id(bad)


def test_issuer_builds_the_vector_statement_byte_for_byte():
    built = build_statement(name=NAME, referee_key=VECTORS["referee_public_key_hex"], agent=VECTORS["agent"],
                            key_sha256=VECTORS["key_sha256"], not_before=START, days=90)
    assert built == _vector("statements", "valid")
    for days in (0, 401, True, 1.5):
        with pytest.raises(ControlError):
            build_statement(name=NAME, referee_key="a" * 64, agent="a", key_sha256="b" * 64,
                            not_before=START, days=days)
    with pytest.raises(ControlError):
        build_statement(name=NAME, referee_key="a" * 64, agent="a", key_sha256="b" * 64,
                        not_before=datetime(2026, 11, 16))                 # no time zone


def test_a_value_cannot_introduce_a_line():
    """The injection the review asked about: a field value carrying a line break."""
    good = _vector("statements", "valid")
    for field in (b"agent: support-bot", b"name: " + NAME.encode()):
        injected = good.replace(field, field + b"\nreferee_key: " + b"f" * 64)
        with pytest.raises(ControlError):
            parse_statement(injected)
        with pytest.raises(verifier._Refused):
            verifier.read_statement(injected)
    for junk in (None, "text", 7, good.decode()):
        with pytest.raises(ControlError):
            parse_statement(junk)
    with pytest.raises(ControlError):
        parse_statement(good + b" " * 2000)


# ---- the record key ----------------------------------------------------------------

def test_record_key_is_a_parameter_and_ai4_proof_is_never_control():
    assert check_record_key("ai4.control") == DEFAULT_RECORD
    assert check_record_key("acme.agent.control") == "acme.agent.control"
    for bad in ("ai4.proof", "ai4.proof.sha256", "ai4.proof.v2", "ai4.control.sha256", "control", "AI4.control",
                "ai4..control", "ai4.control ", "a.b.c.d.e.f", "x" * 40 + "." + "y" * 40, "", None, 7):
        with pytest.raises(ControlError):
            check_record_key(bad)
    manifest, statement = _vector("manifests", "valid"), _vector("statements", "valid")
    digest = hashlib.sha256(manifest).hexdigest()
    custom = make_binding(manifest=manifest, statement=statement, record_sha256=digest, record="acme.control")
    assert record_view(custom)["record"] == "acme.control"
    with pytest.raises(ControlError):
        make_binding(manifest=manifest, statement=statement, record_sha256=digest, record="ai4.proof")
    # The verifier refuses a record that says its control came from ai4.proof.
    view = record_view(custom)
    assert well_formed_control(view, CLAIM)
    for record in ("ai4.proof", "ai4.proof.sha256", "ai4.control.sha256"):
        assert not well_formed_control({**view, "record": record}, CLAIM)


def test_binding_checks_the_whole_chain():
    manifest, statement = _vector("manifests", "valid"), _vector("statements", "valid")
    digest = hashlib.sha256(manifest).hexdigest()
    binding = make_binding(manifest=manifest, statement=statement, record_sha256=digest)
    assert binding.manifest_sha256 == digest and binding.statement_sha256 == hashlib.sha256(statement).hexdigest()
    assert parse_binding(binding.to_mapping()) == binding
    assert record_view(binding) == {
        "scheme": "uns-control-record", "record": "ai4.control", "record_read_by": "operator",
        "manifest_sha256": digest, "statement_sha256": binding.statement_sha256,
        "agent_key_id": VECTORS["agent_key_id"], "expires_at": "2027-02-14T00:00:00Z"}
    with pytest.raises(ControlError):          # the operator's reading does not match the manifest
        make_binding(manifest=manifest, statement=statement, record_sha256="0" * 64)
    with pytest.raises(ControlError):          # the manifest points at a different statement
        make_binding(manifest=_vector("manifests", "manifest-for-other-statement"), statement=statement,
                     record_sha256=hashlib.sha256(_vector("manifests", "manifest-for-other-statement")).hexdigest())
    for bad in (digest.upper(), digest[:-1], None):
        with pytest.raises(ControlError):
            make_binding(manifest=manifest, statement=statement, record_sha256=bad)
    stored = binding.to_mapping()
    for change in ({"statement": stored["statement"] + "\n"}, {"manifest": stored["manifest"][:-2]},
                   {"record": "ai4.proof"}, {"extra": 1}, {"manifest": 7}):
        with pytest.raises(ControlError):
            parse_binding({**stored, **change})
    keys = [VECTORS["key_sha256"], VECTORS["other_key_sha256"]]
    referee = VECTORS["referee_public_key_hex"]
    assert bound_key(binding, name=NAME, agent="support-bot", key_hashes=keys, referee_key=referee) == keys[0]
    for wrong in (dict(name="another-agent.ai4"), dict(agent="billing-bot"),
                  dict(referee_key=VECTORS["other_referee_public_key_hex"]),
                  dict(key_hashes=[VECTORS["other_key_sha256"]]), dict(key_hashes=[])):
        with pytest.raises(ControlError):
            bound_key(binding, **{**dict(name=NAME, agent="support-bot", key_hashes=keys, referee_key=referee),
                                  **wrong})


# ---- the key file and the operator tool ----------------------------------------------

def _manifest_for(statement: bytes) -> bytes:
    return json.dumps({
        "schema_version": "ai4.proof-manifest.v1", "subject": {"name": NAME},
        "issued_at": "2026-11-16T00:00:00Z", "issuer": {"type": "uns-name", "name": NAME},
        "artifact": {"uri": "https://proof.example/control/example-agent-ai4.txt",
                     "sha256": hashlib.sha256(statement).hexdigest(), "media_type": "text/plain"},
    }, indent=2).encode("ascii")


def _key_file(tmp_path, referee_key, *, now=None, days=90):
    """A key file with two keys for agent-a and one for agent-b, and control bound to agent-a's first key."""
    path = tmp_path / "keys.json"
    key_a, entry_a = add_key(path, tenant="one", principal="agent-a")
    key_a2, entry_a2 = add_key(path, tenant="one", principal="agent-a")
    key_b, _entry_b = add_key(path, tenant="one", principal="agent-b")
    set_identity(path, principal="agent-a", scheme="ai4-name", id=NAME)
    statement = control_statement(path, principal="agent-a", key_id=entry_a.key_id,
                                  referee_key=referee_key, days=days, now=now)
    manifest = _manifest_for(statement)
    (tmp_path / "statement.txt").write_bytes(statement)
    (tmp_path / "manifest.json").write_bytes(manifest)
    return SimpleNamespace(path=path, key_a=key_a, key_a2=key_a2, key_b=key_b, entry_a=entry_a,
                           entry_a2=entry_a2, statement=statement, manifest=manifest,
                           digest=hashlib.sha256(manifest).hexdigest(),
                           files=dict(manifest_path=tmp_path / "manifest.json",
                                      statement_path=tmp_path / "statement.txt"))


def test_control_set_writes_a_version_3_file(tmp_path, capsys):
    referee = "a" * 64
    kit = _key_file(tmp_path, referee)
    assert json.loads(kit.path.read_text())["version"] == 2
    binding = set_control(kit.path, principal="agent-a", record_sha256=kit.digest, referee_key=referee, **kit.files)
    data = json.loads(kit.path.read_text())
    assert data["version"] == 3 and set(data["controls"]) == {"agent-a"}
    assert data["controls"]["agent-a"] == binding.to_mapping()
    assert load_key_file(kit.path).control_bindings() == {"agent-a": binding.to_mapping()}
    assert access_settings({"AI4_AUTHORITY_KEYS_FILE": str(kit.path)}, "one")["controls"] == {
        "agent-a": binding.to_mapping()}
    # A later key change keeps the control.
    add_key(kit.path, tenant="one", principal="agent-b")
    assert json.loads(kit.path.read_text())["version"] == 3
    assert authority_keys.main(["list", "--file", str(kit.path)]) == 0
    assert "control   agent-a  ai4.control" in capsys.readouterr().out
    # Clearing it returns the file to version 2.
    assert clear_control(kit.path, principal="agent-a") == binding
    assert json.loads(kit.path.read_text())["version"] == 2
    with pytest.raises(KeyFileError):
        clear_control(kit.path, principal="agent-a")


def test_control_set_refusals(tmp_path):
    referee = "a" * 64
    kit = _key_file(tmp_path, referee)
    good = dict(principal="agent-a", record_sha256=kit.digest, referee_key=referee, **kit.files)
    before = kit.path.read_bytes()

    def refused(**changes):
        with pytest.raises(KeyFileError):
            set_control(kit.path, **{**good, **changes})
        assert kit.path.read_bytes() == before                  # a refusal changes nothing

    refused(principal="agent-b")                                # no ai4-name claim
    refused(principal="nobody")
    refused(record_sha256="0" * 64)                             # not what the operator read
    refused(referee_key="b" * 64)                               # a statement made for another referee
    refused(record="ai4.proof")
    refused(now=START - timedelta(days=400))                    # window not open
    refused(now=datetime.now(timezone.utc) + timedelta(days=91))  # window closed
    refused(manifest_path=tmp_path / "missing.json")
    big = tmp_path / "big.json"
    big.write_bytes(b" " * 5000)
    refused(manifest_path=big)
    other = tmp_path / "other.txt"                              # a statement for agent-a's OTHER key
    other.write_bytes(control_statement(kit.path, principal="agent-a", key_id=kit.entry_a2.key_id,
                                        referee_key=referee))
    refused(statement_path=other)                               # the manifest does not point at it
    with pytest.raises(KeyFileError):                           # a statement needs an ai4-name claim
        control_statement(kit.path, principal="agent-b", key_id="0" * 12, referee_key=referee)
    with pytest.raises(KeyFileError):
        control_statement(kit.path, principal="agent-a", key_id="0" * 12, referee_key=referee)
    with pytest.raises(KeyFileError):
        control_statement(kit.path, principal="agent-a", key_id=kit.entry_a.key_id, referee_key="nope")


def test_key_and_claim_changes_cannot_orphan_a_control(tmp_path):
    referee = "a" * 64
    kit = _key_file(tmp_path, referee)
    set_control(kit.path, principal="agent-a", record_sha256=kit.digest, referee_key=referee, **kit.files)
    with pytest.raises(KeyFileError, match="control-clear"):    # the bound key
        remove_key(kit.path, kit.entry_a.key_id)
    with pytest.raises(KeyFileError, match="control-clear"):
        clear_identity(kit.path, principal="agent-a")
    with pytest.raises(KeyFileError, match="control-clear"):
        set_identity(kit.path, principal="agent-a", scheme="ai4-name", id="another-agent.ai4")
    with pytest.raises(KeyFileError, match="control-clear"):
        set_identity(kit.path, principal="agent-a", scheme="external:acme", id="x")
    set_identity(kit.path, principal="agent-a", scheme="ai4-name", id=NAME, evidence_sha256="e" * 64)  # same name
    remove_key(kit.path, kit.entry_a2.key_id)                   # the agent's other key may go
    assert load_key_file(kit.path).controls


def test_a_hand_edited_key_file_is_refused(tmp_path):
    referee = "a" * 64
    kit = _key_file(tmp_path, referee)
    set_control(kit.path, principal="agent-a", record_sha256=kit.digest, referee_key=referee, **kit.files)
    good = json.loads(kit.path.read_text())
    assert parse_key_file(good).controls

    def refused(edit):
        data = copy.deepcopy(good)
        edit(data)
        with pytest.raises(KeyFileError):
            parse_key_file(data)

    refused(lambda d: d.update(version=2))                                       # controls in a version 2 file
    refused(lambda d: d.pop("controls"))                                         # version 3 without them
    refused(lambda d: d.update(controls={}))
    refused(lambda d: d["controls"].update({"agent-b": d["controls"]["agent-a"]}))   # no ai4-name claim
    refused(lambda d: d["controls"]["agent-a"].update(record="ai4.proof"))
    refused(lambda d: d["controls"]["agent-a"].update(statement=d["controls"]["agent-a"]["statement"].replace(
        "agent: agent-a", "agent: agent-b")))                                    # breaks the manifest link
    refused(lambda d: d["identities"]["agent-a"].update(id="another-agent.ai4"))  # claim no longer the name
    refused(lambda d: d["keys"].pop(0))                                          # the bound key is gone
    refused(lambda d: d["controls"]["agent-a"].update(extra=1))


def test_command_line(tmp_path, capsys):
    referee = "a" * 64
    kit = _key_file(tmp_path, referee)
    out = tmp_path / "cli-statement.txt"
    assert authority_keys.main(["control-statement", "--file", str(kit.path), "--principal", "agent-a",
                                "--key-id", kit.entry_a.key_id, "--referee-key", referee,
                                "--out", str(out)]) == 0
    assert "Nothing else changed" in capsys.readouterr().out
    parse_statement(out.read_bytes())
    assert authority_keys.main(["control-statement", "--file", str(kit.path), "--principal", "agent-a",
                                "--key-id", kit.entry_a.key_id, "--referee-key", referee,
                                "--out", str(out)]) == 2                          # never overwrites
    capsys.readouterr()
    args = ["control-set", "--file", str(kit.path), "--principal", "agent-a",
            "--manifest", str(kit.files["manifest_path"]), "--statement", str(kit.files["statement_path"]),
            "--referee-key", referee]
    assert authority_keys.main(args + ["--record-sha256", "0" * 64]) == 2
    assert "error:" in capsys.readouterr().err
    assert authority_keys.main(args + ["--record-sha256", kit.digest]) == 0
    said = capsys.readouterr().out
    assert "YOUR reading" in said and "read no chain" in said and "new record" in said
    assert authority_keys.main(["control-clear", "--file", str(kit.path), "--principal", "agent-a"]) == 0


# ---- what the referee signs ----------------------------------------------------------

def _report():
    return SimpleNamespace(
        mode="evaluate_only", outcome_kind="constraint", decision="accept", schema_version="0.1.0",
        versions=SimpleNamespace(evaluator_id="v0.1-regex", runtime_version="0.7.0"))


@dataclass
class _MeterResult:
    status: str
    receipt_id: str


class _Meter:
    def submit(self, record):
        return _MeterResult("RECORDED", "receipt-" + record["event_id"])


def _setup(tmp_path, *, now=INSIDE, signing_key=None, name="checks", **overrides):
    signing_key = signing_key or Ed25519PrivateKey.generate()
    referee = public_hex(signing_key.public_key())
    statement = build_statement(name=NAME, referee_key=referee, agent="agent-a", key_sha256=hash_key(KEY_A),
                                not_before=START, days=90)
    manifest = _manifest_for(statement)
    binding = make_binding(manifest=manifest, statement=statement,
                           record_sha256=hashlib.sha256(manifest).hexdigest())
    base = dict(
        tenant="one", principal="", api_key="", db_path=str(tmp_path / f"{name}.sqlite"),
        signing_key=signing_key, policy=default_policy(), meter=_Meter(), evaluator=lambda text: _report(),
        key_hashes={hash_key(KEY_A): "agent-a", hash_key(KEY_A2): "agent-a", hash_key(KEY_B): "agent-b"},
        identities={"agent-a": dict(CLAIM)}, controls={"agent-a": binding.to_mapping()}, now=lambda: now,
    )
    base.update(overrides)
    return SimpleNamespace(cfg=AssessmentConfig(**base), referee=referee, statement=statement,
                           manifest=manifest, binding=binding)


def test_control_is_signed_only_for_the_bound_key(tmp_path):
    kit = _setup(tmp_path)
    store = AssessmentStore(kit.cfg)
    ask = lambda rid, agent, key: store.assess(  # noqa: E731
        rid, "run_tests", {}, principal=agent, key_sha256=hash_key(key) if key else None)["assessment"]
    bound = ask("req-nc-0001", "agent-a", KEY_A)
    assert bound["body"]["schema"] == SCHEMA == "ai4.authority.assessment.v0.5"
    assert bound["body"]["control"] == record_view(kit.binding)
    assert bound["body"]["identity"] == CLAIM                      # the claim itself is unchanged
    assert verify_assessment(bound, kit.referee).valid
    assert verifier.verify_control(bound, kit.referee, kit.manifest, kit.statement).valid
    # The same agent with its other key, the other agent, and a caller that names no key: no control.
    assert ask("req-nc-0002", "agent-a", KEY_A2)["body"]["control"] is None
    assert ask("req-nc-0003", "agent-a", None)["body"]["control"] is None
    other = ask("req-nc-0004", "agent-b", KEY_B)
    assert other["body"]["control"] is None and other["body"]["identity"] is None
    # A key that is not the agent's is refused, never silently ignored.
    for wrong in (hash_key(KEY_B), "0" * 64):
        with pytest.raises(ValueError):
            store.assess("req-nc-0005", "run_tests", {}, principal="agent-a", key_sha256=wrong)
    # The settings object can be copied with a change, as the HTTP boundary tests do.
    import dataclasses
    copied = dataclasses.replace(kit.cfg, db_path=str(tmp_path / "copy.sqlite"))
    assert copied.controls == kit.cfg.controls and copied.bound_controls.keys() == {"agent-a"}
    # Asking again with the same request id returns the same signed record, whichever key asks.
    assert ask("req-nc-0001", "agent-a", KEY_A2) == bound
    # The stored key hash never appears in a record.
    assert hash_key(KEY_A) not in json.dumps(bound)


def test_expired_or_early_control_is_left_off_not_stopped(tmp_path):
    for name, moment, state in (("early", START - timedelta(seconds=1), "not_yet_valid"),
                                ("first", START, "active"),
                                ("last", START + timedelta(days=90, seconds=-1), "active"),
                                ("ended", START + timedelta(days=90), "expired")):
        kit = _setup(tmp_path, now=moment, name=name)
        store = AssessmentStore(kit.cfg)
        record = store.assess("req-win-0001", "run_tests", {}, principal="agent-a",
                              key_sha256=hash_key(KEY_A))["assessment"]
        assert store.control_status() == {"agent-a": state}
        assert (record["body"]["control"] is not None) is (state == "active"), name
        assert record["body"]["identity"] == CLAIM                 # identity is still carried
        assert verify_assessment(record, kit.referee).valid


def test_a_binding_that_does_not_match_stops_the_start(tmp_path):
    kit = _setup(tmp_path)
    good = kit.binding.to_mapping()

    def refused(**overrides):
        with pytest.raises(ValueError):
            _setup(tmp_path, name="bad", **overrides)

    refused(controls={"agent-a": good})                            # a statement made for another referee
    _setup(tmp_path, name="same", signing_key=kit.cfg.signing_key, controls={"agent-a": good})
    refused(identities={})                                         # no claim
    refused(identities={"agent-a": {"scheme": "external:acme", "id": "x"}})
    refused(identities={"agent-a": {"scheme": "ai4-name", "id": "another-agent.ai4"}})
    refused(key_hashes={hash_key(KEY_A2): "agent-a", hash_key(KEY_B): "agent-b"})   # the bound key is gone
    refused(controls={"agent-b": good})
    refused(controls={"agent-a": {**good, "record": "ai4.proof"}})
    refused(controls={"agent-a": {**good, "statement": good["statement"] + "\n"}})
    refused(controls=[good])
    # The one-key setup has no key registry, so it cannot carry control.
    with pytest.raises(ValueError):
        _setup(tmp_path, name="single", principal="agent-a", api_key="k" * 40, key_hashes={},
               identities={}, controls={"agent-a": good})


def test_http_route_binds_control_to_the_key_that_called(tmp_path):
    kit = _setup(tmp_path)
    client = TestClient(create_authority_app(kit.cfg))

    def ask(key, rid):
        return client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}},
                           headers={"Authorization": "Bearer " + key, "Idempotency-Key": rid})

    bound = ask(KEY_A, "req-http-0001").json()["assessment"]
    assert bound["body"]["control"] == record_view(kit.binding)
    assert ask(KEY_A2, "req-http-0002").json()["assessment"]["body"]["control"] is None
    assert ask(KEY_B, "req-http-0003").json()["assessment"]["body"]["control"] is None
    assert ask("wrong-" + "x" * 40, "req-http-0004").status_code == 401
    # An existing expected-identity check is unaffected by control being present.
    result = verify_bound_assessment(bound, kit.referee, expected_tenant="one", expected_principal="agent-a",
                                     expected_identity=dict(CLAIM), now=INSIDE)
    assert result.usable and result.identity_bound is True


# ---- the independent check -----------------------------------------------------------

def _resign(kit, record, **body_changes):
    body = {**record["body"], **body_changes}
    return sign_record(RECORD_TYPE, body, kit.cfg.signing_key)


def test_verifier_refuses_every_mismatch(tmp_path):
    kit = _setup(tmp_path)
    record = AssessmentStore(kit.cfg).assess("req-ver-0001", "run_tests", {}, principal="agent-a",
                                             key_sha256=hash_key(KEY_A))["assessment"]
    check = lambda rec, m=kit.manifest, s=kit.statement, k=kit.referee: verifier.verify_control(rec, k, m, s)  # noqa: E731
    assert check(record).valid
    other_statement = build_statement(name=NAME, referee_key=kit.referee, agent="agent-a",
                                      key_sha256=hash_key(KEY_A2), not_before=START, days=90)
    assert not check(record, s=other_statement).valid
    assert not check(record, m=_manifest_for(other_statement)).valid
    assert not check(record, m=kit.manifest + b" ").valid
    assert not check(record, k="0" * 64).valid
    assert not check(record, m=None).valid and not check(record, s="text").valid
    control = record["body"]["control"]
    for change in ({"agent_key_id": "0" * 64}, {"expires_at": "2027-02-15T00:00:00Z"},
                   {"statement_sha256": "0" * 64}, {"manifest_sha256": "0" * 64}):
        assert not check(_resign(kit, record, control={**control, **change})).valid
    assert not check(_resign(kit, record, principal="agent-b")).valid
    assert not check(_resign(kit, record, control=None)).valid
    tampered = copy.deepcopy(record)
    tampered["body"]["control"]["expires_at"] = "2027-02-15T00:00:00Z"          # unsigned edit
    assert not check(tampered).valid
    for junk in (None, {}, [], "x"):
        assert not check(junk).valid


def test_record_shape_rules_for_control(tmp_path):
    kit = _setup(tmp_path)
    record = AssessmentStore(kit.cfg).assess("req-shape-0001", "run_tests", {}, principal="agent-a",
                                             key_sha256=hash_key(KEY_A))["assessment"]
    control = record["body"]["control"]
    ok = lambda **c: verify_assessment(_resign(kit, record, **c), kit.referee).valid  # noqa: E731
    assert ok() and ok(control=None) and ok(control=None, identity=None)
    assert not ok(identity=None)                                               # control needs an ai4-name claim
    assert not ok(identity={"scheme": "external:acme", "id": "x"})
    for bad in ({}, [], "x", 0, {**control, "extra": 1}, {k: v for k, v in control.items() if k != "record"},
                {**control, "scheme": "eip191"}, {**control, "record_read_by": "referee"},
                {**control, "record": "ai4.proof"}, {**control, "manifest_sha256": "A" * 64},
                {**control, "agent_key_id": 7}, {**control, "expires_at": "2027-02-30T00:00:00Z"},
                {**control, "expires_at": "1794787200"}):
        assert not ok(control=bad), bad


def test_command_line_always_prints_the_reader_step(tmp_path, capsys):
    kit = _setup(tmp_path)
    record = AssessmentStore(kit.cfg).assess("req-cli-0001", "run_tests", {}, principal="agent-a",
                                             key_sha256=hash_key(KEY_A))["assessment"]
    (tmp_path / "r.json").write_text(json.dumps(record))
    (tmp_path / "m.json").write_bytes(kit.manifest)
    (tmp_path / "s.txt").write_bytes(kit.statement)
    (tmp_path / "wrong.txt").write_bytes(kit.statement.replace(b"agent: agent-a", b"agent: agent-b"))
    base = ["--record", str(tmp_path / "r.json"), "--manifest", str(tmp_path / "m.json"), "--key", kit.referee]
    for statement, code, word in (("s.txt", 0, "MATCH"), ("wrong.txt", 1, "NO MATCH")):
        assert verifier.main(base + ["--statement", str(tmp_path / statement)]) == code
        out = capsys.readouterr().out
        assert out.startswith(word)
        assert "Confirm yourself, now" in out and "ai4.control.sha256" in out and NAME in out
        assert verifier.UNS_REGISTRY_POLYGON in out
        assert kit.binding.manifest_sha256 in out
        for limit in verifier.LIMITS:
            assert limit in out
    assert verifier.main(base + ["--statement", str(tmp_path / "missing.txt")]) == 2


def test_start_up_logs_a_control_outside_its_window(tmp_path, caplog):
    """The log line itself is written by create_from_environment; here: the status it reads."""
    kit = _setup(tmp_path, now=START + timedelta(days=200))
    app = create_authority_app(kit.cfg)
    assert app.state.control_status() == {"agent-a": "expired"}
    with caplog.at_level(logging.WARNING, logger="ai4.authority"):
        for agent, state in sorted(app.state.control_status().items()):
            if state != "active":
                logging.getLogger("ai4.authority").warning("name control for agent %s is %s", agent, state)
    assert "expired" in caplog.text


def test_real_start_with_name_control(tmp_path, monkeypatch, caplog, reviewed_private_packages):
    """Needs the real checker and meter packages; skipped where they are absent.

    The order an operator follows: start once, read the referee key, have the
    statement published and the record set, bind it, restart.
    """
    from gate_demo.authority_server import create_from_environment

    conf = tmp_path / "conf"
    conf.mkdir(mode=0o700)
    tenant_file = conf / "tenant.json"
    tenant_file.write_bytes((ROOT / "examples" / "tenants" / "acme-example.json").read_bytes())
    os.chmod(tenant_file, 0o600)
    keys_path = conf / "keys.json"
    key, entry = add_key(keys_path, tenant="acme-example", principal="support-bot")
    second, _e2 = add_key(keys_path, tenant="acme-example", principal="support-bot")
    set_identity(keys_path, principal="support-bot", scheme="ai4-name", id=NAME)
    state = tmp_path / "state"
    for name in list(os.environ):
        if name.startswith("AI4_AUTHORITY_"):
            monkeypatch.delenv(name)

    def point_at(folder):
        for name, value in {
            "AI4_AUTHORITY_TENANT_FILE": str(tenant_file), "AI4_AUTHORITY_KEYS_FILE": str(keys_path),
            "AI4_AUTHORITY_DB": str(folder / "a.sqlite"), "AI4_AUTHORITY_METER_DIR": str(folder / "meter"),
            "AI4_AUTHORITY_SIGNING_KEY_FILE": str(folder / "sign.key"),
            "AI4_AUTHORITY_METER_KEY_FILE": str(folder / "meter.key"),
        }.items():
            monkeypatch.setenv(name, value)

    def ask(client, api_key, rid):
        return client.post("/v1/evaluate", json={"tool": "lookup_order", "args": {"order_id": "A17"}},
                           headers={"Authorization": "Bearer " + api_key, "Idempotency-Key": rid}).json()

    point_at(state)
    first = TestClient(create_from_environment())
    referee = first.get("/v1/keys", headers={"Authorization": "Bearer " + key}).json()["public_key_hex"]
    assert ask(first, key, "req-real-nc-0001")["assessment"]["body"]["control"] is None

    statement = control_statement(keys_path, principal="support-bot", key_id=entry.key_id, referee_key=referee)
    manifest = _manifest_for(statement)
    (conf / "s.txt").write_bytes(statement)
    (conf / "m.json").write_bytes(manifest)
    binding = set_control(keys_path, principal="support-bot", manifest_path=conf / "m.json",
                          statement_path=conf / "s.txt", referee_key=referee,
                          record_sha256=hashlib.sha256(manifest).hexdigest())
    os.chmod(keys_path, 0o600)
    with caplog.at_level(logging.WARNING, logger="ai4.authority"):
        client = TestClient(create_from_environment())
    assert "name control" not in caplog.text                       # active: nothing to warn about
    bound = ask(client, key, "req-real-nc-0002")
    assert bound["assessment"]["body"]["control"] == record_view(binding)
    assert bound["execution_authorized"] is False and bound["metering_status"] == "recorded"
    assert verifier.verify_control(bound["assessment"], referee, manifest, statement).valid
    assert ask(client, second, "req-real-nc-0003")["assessment"]["body"]["control"] is None

    # The same key file on a fresh deployment has a different referee key: the start is refused
    # and nothing is left behind.
    fresh = tmp_path / "fresh"
    point_at(fresh)
    with pytest.raises(ValueError):
        create_from_environment()
    assert not fresh.exists()

    # A statement whose window has closed does not stop the start. It is logged and left off.
    past = datetime.now(timezone.utc) - timedelta(days=10)
    old = control_statement(keys_path, principal="support-bot", key_id=entry.key_id, referee_key=referee,
                            days=1, now=past)
    old_manifest = _manifest_for(old)
    (conf / "s.txt").write_bytes(old)
    (conf / "m.json").write_bytes(old_manifest)
    set_control(keys_path, principal="support-bot", manifest_path=conf / "m.json", statement_path=conf / "s.txt",
                referee_key=referee, record_sha256=hashlib.sha256(old_manifest).hexdigest(),
                now=past + timedelta(hours=1))
    os.chmod(keys_path, 0o600)
    point_at(state)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="ai4.authority"):
        late = TestClient(create_from_environment())
    assert "name control for agent support-bot is expired" in caplog.text
    record = ask(late, key, "req-real-nc-0004")["assessment"]
    assert record["body"]["control"] is None and record["body"]["identity"] == CLAIM


def test_encoded_international_names_are_refused_everywhere():
    """Review finding F2: the format has no internationalized names, so the xn-- shape is refused."""
    good = _vector("statements", "valid")
    manifest = _vector("manifests", "valid")
    for name in ("xn--e1afmkfd.ai4", "ab--cd.ai4", "XN--e1afmkfd.ai4", "a---b.ai4", "x---y.ai4", "a----b.ai4"):
        statement = good.replace(NAME.encode(), name.encode())
        with pytest.raises(ControlError):
            parse_statement(statement)
        with pytest.raises(verifier._Refused):
            verifier.read_statement(statement)
        changed = manifest.replace(NAME.encode(), name.encode())
        with pytest.raises(ControlError):               # a manifest for such a name is refused too
            manifest_artifact_sha256(changed, name)
        with pytest.raises(verifier._Refused):
            verifier.read_manifest(changed, name)
        with pytest.raises(ControlError):
            build_statement(name=name, referee_key="a" * 64, agent="a", key_sha256="b" * 64, not_before=START)
    for junk in (None, 7, "", "example-agent.eth"):
        with pytest.raises(ControlError):
            manifest_artifact_sha256(manifest, junk)
        with pytest.raises(verifier._Refused):
            verifier.read_manifest(manifest, junk)
    parse_statement(good.replace(NAME.encode(), b"a--b.ai4"))      # a double hyphen elsewhere is an ordinary name


def test_new_identity_claims_refuse_the_encoded_shape(tmp_path):
    """Review F2-r2, issuer half. The verifier is deliberately unchanged, so earlier records still verify."""
    from gate_demo.agent_identity import IdentityError, make_claim
    from gate_verify.authority import well_formed_identity

    for name in ("xn--e1afmkfd.ai4", "ab--cd.ai4", "a---b.ai4"):
        with pytest.raises(IdentityError, match="third and fourth places"):
            make_claim("ai4-name", name)
        assert well_formed_identity({"scheme": "ai4-name", "id": name})        # the older, looser shape
    assert make_claim("ai4-name", "a--b.ai4").id == "a--b.ai4"
    path = tmp_path / "keys.json"
    add_key(path, tenant="one", principal="agent-a")
    with pytest.raises(KeyFileError):
        set_identity(path, principal="agent-a", scheme="ai4-name", id="xn--e1afmkfd.ai4")
    assert "identities" not in json.loads(path.read_text())
    # A claim already stored in a key file is refused at load too, not only when it is set.
    stored = json.loads(path.read_text())
    stored.update(version=2, identities={"agent-a": {"scheme": "ai4-name", "id": "xn--e1afmkfd.ai4"}})
    with pytest.raises(KeyFileError, match="third and fourth places"):
        parse_key_file(stored)


def test_a_name_with_control_belongs_to_one_agent(tmp_path):
    """Review F4: one bound agent key per name, across agents, not only within one."""
    referee = "a" * 64
    kit = _key_file(tmp_path, referee)
    good = dict(principal="agent-a", record_sha256=kit.digest, referee_key=referee, **kit.files)
    # Two agents may claim the same name while neither has control (unchanged v0.4 behaviour).
    set_identity(kit.path, principal="agent-b", scheme="ai4-name", id=NAME)
    before = kit.path.read_bytes()
    with pytest.raises(KeyFileError, match="belongs to one agent"):            # set_control path
        set_control(kit.path, **good)
    assert kit.path.read_bytes() == before
    clear_identity(kit.path, principal="agent-b")
    set_control(kit.path, **good)
    before = kit.path.read_bytes()
    with pytest.raises(KeyFileError, match="belongs to one agent"):            # set_identity path
        set_identity(kit.path, principal="agent-b", scheme="ai4-name", id=NAME)
    assert kit.path.read_bytes() == before
    set_identity(kit.path, principal="agent-b", scheme="ai4-name", id="another-agent.ai4")   # another name is fine
    data = json.loads(kit.path.read_text())
    data["identities"]["agent-b"]["id"] = NAME                                 # load path: a hand-edited file
    with pytest.raises(KeyFileError, match="belongs to one agent"):
        parse_key_file(data)
