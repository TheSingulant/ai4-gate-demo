"""Agent identity claims: what an operator asserts about who an agent is.

Covered: the claim rules and the `.ai4` name rule (against the proof-binding
spec v0.1), the acceptance rule for resolver profiles, the key file and its
tool, the signed record (format v0.4), the independent verifier, and the
identity requirement in the verifier, the client and the MCP bridge.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from ai4_receipts import sign_record
from gate_demo import authority_keys
from gate_demo.agent_identity import (
    IdentityClaim, IdentityError, claim_from_profile, make_claim, normalize_ai4_name, parse_claim,
)
from gate_demo.authority_client import AuthorityClient, AuthorityClientError
from gate_demo.authority_keys import (
    KeyFileError, add_key, clear_identity, hash_key, load_key_file, parse_key_file, remove_key,
    set_identity,
)
from gate_demo.authority_mcp import expected_identity_settings
from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.authority_server import access_settings, create_authority_app
from gate_demo.canonical import action_hash
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy
from gate_verify.authority import (
    RECORD_TYPE, SCHEMA, SCHEMA_V0_2, SCHEMA_V0_3, SCHEMA_V0_4, verify_assessment, well_formed_identity,
)
from gate_verify.context import verify_bound_assessment

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "identity"
KEY_A = "agent-a-key-" + "A" * 40
KEY_B = "agent-b-key-" + "B" * 40
DIGEST = "0d8e6572588523f262ed45598e72835f791922d9d18df0705702185a616c6fae"
CLAIM = {"scheme": "ai4-name", "id": "architect.ai4", "evidence_sha256": DIGEST}
BARE = {"scheme": "ai4-name", "id": "architect.ai4"}
EXTERNAL = {"scheme": "external:acme-directory", "id": "agent:4f2c/support"}


# ---- the .ai4 name rule (proof-binding spec v0.1 section 5) ---------------------

def test_vendored_spec_vectors_are_the_pinned_copy():
    """The spec project is private, so CI reads a copied subset. Its hash is pinned here."""
    raw = (FIXTURES / "proof-binding-v0.1-names.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(
        (FIXTURES / "PINNED.json").read_text())["proof-binding-v0.1-names.json"]
    data = json.loads(raw)
    assert data["source"]["vectors_json_sha256"] == (
        "017aacc810a52a67162f1679c087aab895077a49d66915f21faabd416beb8803")
    assert data["source"]["commit"].startswith("b63c801")


def test_name_rule_matches_the_spec_vectors():
    data = json.loads((FIXTURES / "proof-binding-v0.1-names.json").read_text())
    assert data["pattern"] == r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ai4$"
    for vector in data["vectors"]:
        assert normalize_ai4_name(vector["name"]) == vector["normalized"], vector["id"]


@pytest.mark.parametrize("text,expected", [
    ("architect.ai4", "architect.ai4"), ("Architect.AI4", "architect.ai4"),
    ("  support-bot.ai4\n", "support-bot.ai4"), ("a.ai4", "a.ai4"), ("0.ai4", "0.ai4"),
    ("a" * 63 + ".ai4", "a" * 63 + ".ai4"), ("a-b-c.ai4", "a-b-c.ai4"),
])
def test_valid_names_normalize(text, expected):
    assert normalize_ai4_name(text) == expected


@pytest.mark.parametrize("text", [
    "support-bot.acme.ai4",            # third level: the error in the first design draft
    "a.b.ai4", ".ai4", "ai4", "architect", "architect.ai", "architect.ai44", "architect.ai4.",
    "-a.ai4", "a-.ai4", "a_b.ai4", "a b.ai4", "a" * 64 + ".ai4", "architect.ai4\x00",
    "architect.ai4/../x", "archıtect.ai4", "architect.aı4", "K.ai4",
    "architect​.ai4", "", "   ", None, 7, ["architect.ai4"], b"architect.ai4",
])
def test_invalid_names_are_input_errors(text):
    with pytest.raises(IdentityError):
        normalize_ai4_name(text)


def test_lowercasing_cannot_broaden_the_syntax():
    """U+212A (Kelvin sign) lowercases to ASCII 'k'. It must be refused, not folded."""
    assert "K".lower() == "k"
    with pytest.raises(IdentityError):
        normalize_ai4_name("K.ai4")


# ---- claims -------------------------------------------------------------------------

def test_claims_are_normalized_and_minimal():
    assert make_claim("ai4-name", " Architect.AI4 ").to_mapping() == BARE
    assert make_claim("ai4-name", "architect.ai4", DIGEST).to_mapping() == CLAIM
    assert make_claim("external:acme-directory", "agent:4f2c/support").to_mapping() == EXTERNAL
    assert parse_claim(CLAIM) == IdentityClaim("ai4-name", "architect.ai4", DIGEST)


@pytest.mark.parametrize("scheme,ident,evidence", [
    ("ai4", "architect.ai4", None), ("AI4-NAME", "architect.ai4", None), ("uns-name", "architect.ai4", None),
    ("external", "x", None), ("external:", "x", None), ("external:Acme", "x", None),
    ("external:a_b", "x", None), ("external:" + "a" * 33, "x", None), ("external:a b", "x", None),
    ("external:acme", "", None), ("external:acme", "has space", None), ("external:acme", "x" * 129, None),
    ("external:acme", "café", None), ("external:acme", "line\nbreak", None), ("external:acme", 7, None),
    ("ai4-name", "a.b.ai4", None), (None, "architect.ai4", None), (7, "x", None),
    ("ai4-name", "architect.ai4", DIGEST.upper()), ("ai4-name", "architect.ai4", DIGEST[:-1]),
    ("ai4-name", "architect.ai4", "0x" + DIGEST[2:]), ("ai4-name", "architect.ai4", 7),
])
def test_malformed_claims_are_refused(scheme, ident, evidence):
    with pytest.raises(IdentityError):
        make_claim(scheme, ident, evidence)


@pytest.mark.parametrize("stored", [
    None, [], "architect.ai4", {}, {"scheme": "ai4-name"}, {"id": "architect.ai4"},
    {**BARE, "url": "https://example.test"}, {**BARE, "evidence_sha256": None},
    {"scheme": "ai4-name", "id": "Architect.AI4"},          # stored form must already be normalized
    {"scheme": "ai4-name", "id": " architect.ai4"},
])
def test_malformed_stored_claims_are_refused(stored):
    with pytest.raises(IdentityError):
        parse_claim(stored)


# ---- resolver profiles as evidence ----------------------------------------------------

def _profile(**changes):
    profile = json.loads((FIXTURES / "profile-verified.json").read_text())
    for path, value in changes.items():
        target = profile
        parts = path.split("__")
        for part in parts[:-1]:
            target = target[part]
        if value is ...:
            target.pop(parts[-1])
        else:
            target[parts[-1]] = value
    return profile


def test_verified_profile_gives_the_manifest_digest_as_evidence():
    claim = claim_from_profile(_profile(), "Architect.AI4")
    assert claim.to_mapping() == CLAIM
    assert claim.evidence_sha256 == _profile()["trust"]["proof_manifest"]["computed_sha256"]


@pytest.mark.parametrize("changes", [
    {"trust__proof_manifest__status": "declared"},           # declared is not verified
    {"trust__proof_manifest__status": "conflict"},
    {"trust__proof_manifest__status": "unavailable"},
    {"trust__proof_manifest__status": "unsupported"},
    {"trust__proof_manifest__status": "VERIFIED"},
    {"simulation": {"label": "SIMULATED / NOT ON-CHAIN"}},
    {"simulation": ...},
    {"simulation": False},
    {"name": "someone-else.ai4"},
    {"name": "a.b.ai4"},
    {"name": None},
    {"trust__proof_manifest__computed_sha256": "1" * 64},    # computed and declared disagree
    {"trust__proof_manifest__declared_sha256": "1" * 64},
    {"trust__proof_manifest__computed_sha256": None, "trust__proof_manifest__declared_sha256": None},
    {"trust__proof_manifest__computed_sha256": DIGEST.upper(), "trust__proof_manifest__declared_sha256": DIGEST.upper()},
    {"trust__proof_manifest__subject_name": "someone-else.ai4"},
    {"trust__proof_manifest": None},
    {"trust": None},
    {"schema_version": "ai4.agent-profile.v1"},
    {"schema_version": ...},
])
def test_unverified_simulated_or_mismatched_profiles_are_refused(changes):
    with pytest.raises(IdentityError):
        claim_from_profile(_profile(**changes), "architect.ai4")


@pytest.mark.parametrize("profile", [None, [], "x", 7, {}])
def test_things_that_are_not_profiles_are_refused(profile):
    with pytest.raises(IdentityError):
        claim_from_profile(profile, "architect.ai4")


def test_profile_for_a_different_requested_name_is_refused():
    with pytest.raises(IdentityError):
        claim_from_profile(_profile(), "support-bot.ai4")
    with pytest.raises(IdentityError):
        claim_from_profile(_profile(), "a.b.ai4")


# ---- the key file -----------------------------------------------------------------------

def _keys(tmp_path):
    path = tmp_path / "keys.json"
    key_a, entry_a = add_key(path, tenant="acme-example", principal="support-bot")
    key_b, entry_b = add_key(path, tenant="acme-example", principal="billing-bot")
    return path, (key_a, entry_a), (key_b, entry_b)


def test_file_without_claims_stays_version_1(tmp_path):
    path, _a, _b = _keys(tmp_path)
    data = json.loads(path.read_text())
    assert data["version"] == 1 and set(data) == {"version", "tenant", "keys"}


def test_claim_makes_the_file_version_2_and_clearing_returns_it_to_1(tmp_path):
    path, _a, _b = _keys(tmp_path)
    before = path.read_bytes()
    claim = set_identity(path, principal="support-bot", scheme="ai4-name", id=" Architect.AI4 ",
                         evidence_sha256=DIGEST)
    assert claim.to_mapping() == CLAIM
    data = json.loads(path.read_text())
    assert data["version"] == 2 and data["identities"] == {"support-bot": CLAIM}
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert load_key_file(path).identity_claims() == {"support-bot": CLAIM}
    assert clear_identity(path, principal="support-bot") == claim
    assert json.loads(path.read_bytes()) == json.loads(before)       # back to an identical version 1 file
    with pytest.raises(KeyFileError):
        clear_identity(path, principal="support-bot")


def test_adding_and_removing_keys_never_drops_a_claim(tmp_path):
    path, (_ka, entry_a), _b = _keys(tmp_path)
    set_identity(path, principal="support-bot", scheme="ai4-name", id="architect.ai4")
    set_identity(path, principal="billing-bot", **{"scheme": EXTERNAL["scheme"], "id": EXTERNAL["id"]})
    expected = {"support-bot": BARE, "billing-bot": EXTERNAL}
    _k2, entry_a2 = add_key(path, tenant="acme-example", principal="support-bot", label="replacement")
    assert load_key_file(path).identity_claims() == expected
    remove_key(path, entry_a.key_id)                          # the old key goes, the agent keeps one
    keys = load_key_file(path)
    assert keys.identity_claims() == expected
    assert [e.key_id for e in keys.entries if e.principal == "support-bot"] == [entry_a2.key_id]
    add_key(path, tenant="acme-example", principal="third-bot")
    assert load_key_file(path).identity_claims() == expected


def test_last_key_of_an_agent_with_a_claim_cannot_be_removed(tmp_path):
    path, (_ka, entry_a), _b = _keys(tmp_path)
    set_identity(path, principal="support-bot", scheme="ai4-name", id="architect.ai4")
    before = path.read_bytes()
    with pytest.raises(KeyFileError, match="last key"):
        remove_key(path, entry_a.key_id)
    assert path.read_bytes() == before
    clear_identity(path, principal="support-bot")
    assert remove_key(path, entry_a.key_id) == entry_a


def test_claim_needs_an_agent_with_a_key(tmp_path):
    path, _a, _b = _keys(tmp_path)
    with pytest.raises(KeyFileError):
        set_identity(path, principal="nobody", scheme="ai4-name", id="architect.ai4")
    with pytest.raises(KeyFileError):
        set_identity(path, principal="support-bot", scheme="ai4-name", id="a.b.ai4")
    with pytest.raises(KeyFileError):
        set_identity(tmp_path / "absent.json", principal="support-bot", scheme="ai4-name", id="architect.ai4")
    assert json.loads(path.read_text())["version"] == 1


def test_claim_from_a_profile_file(tmp_path):
    path, _a, _b = _keys(tmp_path)
    claim = set_identity(path, principal="support-bot", scheme="ai4-name", id="architect.ai4",
                         profile_path=FIXTURES / "profile-verified.json")
    assert claim.to_mapping() == CLAIM
    declared = tmp_path / "declared.json"
    declared.write_text(json.dumps(_profile(trust__proof_manifest__status="declared")))
    for kwargs in (
        {"scheme": "ai4-name", "id": "architect.ai4", "profile_path": declared},
        {"scheme": "ai4-name", "id": "support-bot.ai4", "profile_path": FIXTURES / "profile-verified.json"},
        {"scheme": "external:acme", "id": "x", "profile_path": FIXTURES / "profile-verified.json"},
        {"scheme": "ai4-name", "id": "architect.ai4", "profile_path": FIXTURES / "profile-verified.json",
         "evidence_sha256": DIGEST},
        {"scheme": "ai4-name", "id": "architect.ai4", "profile_path": tmp_path / "absent.json"},
        {"scheme": "ai4-name", "id": "architect.ai4", "profile_path": path},      # not a profile
    ):
        with pytest.raises(KeyFileError):
            set_identity(path, principal="billing-bot", **kwargs)
    assert load_key_file(path).identity_claims() == {"support-bot": CLAIM}


def _v2(**changes):
    data = {"version": 2, "tenant": "acme-example",
            "keys": [{"principal": "support-bot", "key_sha256": hash_key(KEY_A)}],
            "identities": {"support-bot": dict(CLAIM)}}
    data.update(changes)
    return data


def test_version_2_file_parses():
    assert parse_key_file(_v2()).identity_claims() == {"support-bot": CLAIM}


@pytest.mark.parametrize("data", [
    _v2(version=1),                                            # claims in a version 1 file
    {k: v for k, v in _v2().items() if k != "identities"},     # version 2 without claims
    _v2(identities={}), _v2(identities=[]), _v2(identities=None),
    _v2(identities={"nobody": dict(CLAIM)}),                   # agent with no key
    _v2(identities={"support-bot": {"scheme": "ai4-name", "id": "a.b.ai4"}}),
    _v2(identities={"support-bot": {"scheme": "ai4-name", "id": "Architect.AI4"}}),
    _v2(identities={"support-bot": {**CLAIM, "fetch": "https://example.test"}}),
    _v2(identities={"support-bot": "architect.ai4"}),
    _v2(version=3), _v2(version=True), _v2(version="2"), _v2(extra=1),
    _v2(keys=[{"principal": f"p{i}", "key_sha256": f"{i:064x}"} for i in range(1, 2)],
        identities={f"p{i}": dict(BARE) for i in range(1, 259)}),
])
def test_malformed_identity_sections_are_refused(data):
    with pytest.raises(KeyFileError):
        parse_key_file(data)


def test_command_line_identity_commands(tmp_path, capsys):
    path, _a, _b = _keys(tmp_path)
    capsys.readouterr()
    run = lambda *args: authority_keys.main(list(args))  # noqa: E731
    assert run("identity-set", "--file", str(path), "--principal", "support-bot", "--scheme", "ai4-name",
               "--id", "Architect.AI4", "--profile", str(FIXTURES / "profile-verified.json")) == 0
    out = capsys.readouterr().out
    assert "architect.ai4" in out and "does not verify" in out
    assert run("list", "--file", str(path)) == 0
    listed = capsys.readouterr().out
    assert "identity  support-bot  ai4-name  architect.ai4  evidence 0d8e65725885" in listed
    assert run("identity-set", "--file", str(path), "--principal", "support-bot", "--scheme", "ai4-name",
               "--id", "x.y.ai4") == 2
    assert "Traceback" not in capsys.readouterr().err
    assert run("identity-clear", "--file", str(path), "--principal", "billing-bot") == 2
    assert run("identity-clear", "--file", str(path), "--principal", "support-bot") == 0
    assert json.loads(path.read_text())["version"] == 1


def test_startup_settings_carry_claims(tmp_path):
    path, (key_a, _ea), _b = _keys(tmp_path)
    env = {"AI4_AUTHORITY_KEYS_FILE": str(path)}
    assert "identities" not in access_settings(env, "acme-example")
    set_identity(path, principal="support-bot", scheme="ai4-name", id="architect.ai4", evidence_sha256=DIGEST)
    assert access_settings(env, "acme-example")["identities"] == {"support-bot": CLAIM}


# ---- the signed record --------------------------------------------------------------------

def _report():
    return SimpleNamespace(
        mode="evaluate_only", outcome_kind="constraint", decision="accept",
        schema_version="0.1.0",
        versions=SimpleNamespace(evaluator_id="v0.1-regex", runtime_version="0.7.0"),
    )


@dataclass
class _MeterResult:
    status: str
    receipt_id: str


class _Meter:
    def submit(self, record):
        return _MeterResult("RECORDED", "receipt-" + record["event_id"])


def _cfg(tmp_path, name="checks", **overrides):
    base = dict(
        tenant="one", principal="", api_key="", db_path=str(tmp_path / f"{name}.sqlite"),
        signing_key=Ed25519PrivateKey.generate(), policy=default_policy(), meter=_Meter(),
        evaluator=lambda text: _report(),
        key_hashes={hash_key(KEY_A): "agent-a", hash_key(KEY_B): "agent-b"},
        identities={"agent-a": dict(CLAIM)},
    )
    base.update(overrides)
    return AssessmentConfig(**base)


def test_claim_is_signed_into_the_agents_records_only(tmp_path):
    cfg = _cfg(tmp_path)
    store = AssessmentStore(cfg)
    signer = public_hex(cfg.signing_key.public_key())
    a = store.assess("req-id-0001", "run_tests", {}, principal="agent-a")["assessment"]
    b = store.assess("req-id-0001", "run_tests", {}, principal="agent-b")["assessment"]
    assert a["body"]["schema"] == b["body"]["schema"] == SCHEMA == "ai4.authority.assessment.v0.5"
    assert a["body"]["control"] is None and b["body"]["control"] is None
    assert a["body"]["identity"] == CLAIM and b["body"]["identity"] is None
    assert a["body"]["execution_authorized"] is False
    for record in (a, b):
        assert verify_assessment(record, signer).valid
    for change in ({"scheme": "ai4-name", "id": "someone-else.ai4", "evidence_sha256": DIGEST},
                   {**CLAIM, "evidence_sha256": "1" * 64}, BARE, None):
        tampered = json.loads(json.dumps(a))
        tampered["body"]["identity"] = change
        assert not verify_assessment(tampered, signer).valid


def test_stored_claim_cannot_be_changed_after_startup(tmp_path):
    source = {"agent-a": dict(CLAIM)}
    cfg = _cfg(tmp_path, identities=source)
    source["agent-a"]["id"] = "someone-else.ai4"
    source["agent-b"] = dict(BARE)
    store = AssessmentStore(cfg)
    assert store.assess("req-id-0002", "run_tests", {}, principal="agent-a")["assessment"]["body"]["identity"] == CLAIM
    assert store.assess("req-id-0002", "run_tests", {}, principal="agent-b")["assessment"]["body"]["identity"] is None
    with pytest.raises(TypeError):
        cfg.identities["agent-b"] = dict(BARE)
    with pytest.raises(TypeError):
        cfg.identities["agent-a"]["id"] = "x.ai4"


@pytest.mark.parametrize("overrides", [
    {"identities": {"nobody": dict(CLAIM)}},                                  # agent with no key
    {"identities": {"agent-a": {"scheme": "ai4-name", "id": "a.b.ai4"}}},
    {"identities": {"agent-a": {"scheme": "ai4-name", "id": "Architect.AI4"}}},
    {"identities": {"agent-a": "architect.ai4"}},
    {"identities": [("agent-a", dict(CLAIM))]},
    {"identities": {"one-agent": dict(CLAIM)}, "key_hashes": {}, "principal": "one-agent",
     "api_key": "test-pilot-api-key-" + "X" * 40},                            # single-key setup is label-only
])
def test_bad_identity_configuration_is_refused(tmp_path, overrides):
    with pytest.raises(ValueError):
        _cfg(tmp_path, **overrides)


def test_single_key_setup_records_a_null_identity(tmp_path):
    cfg = _cfg(tmp_path, key_hashes={}, identities={}, principal="one-agent",
               api_key="test-pilot-api-key-" + "X" * 40)
    record = AssessmentStore(cfg).assess("req-id-0003", "run_tests", {})["assessment"]
    assert record["body"]["identity"] is None


# ---- the independent verifier ------------------------------------------------------------

@pytest.mark.parametrize("value", [None, CLAIM, BARE, EXTERNAL,
                                   {"scheme": "external:x", "id": "!"}, {"scheme": "ai4-name", "id": "0.ai4"}])
def test_verifier_accepts_well_formed_identities(value):
    assert well_formed_identity(value)


@pytest.mark.parametrize("value", [
    {}, [], "architect.ai4", 0, False, {"scheme": "ai4-name"}, {"id": "architect.ai4"},
    {**BARE, "extra": 1}, {**BARE, "evidence_sha256": None}, {**BARE, "evidence_sha256": DIGEST.upper()},
    {"scheme": "ai4-name", "id": "Architect.AI4"}, {"scheme": "ai4-name", "id": "a.b.ai4"},
    {"scheme": "ai4-name", "id": "architect.ai4\n"}, {"scheme": "ai4-name", "id": " architect.ai4"},
    {"scheme": "uns-name", "id": "architect.ai4"}, {"scheme": "external:", "id": "x"},
    {"scheme": "external:Acme", "id": "x"}, {"scheme": "external:acme", "id": ""},
    {"scheme": "external:acme", "id": "a b"}, {"scheme": "external:acme", "id": "x" * 129},
    {"scheme": "external:acme", "id": "café"}, {"scheme": 1, "id": "x"}, {"scheme": "ai4-name", "id": 1},
    {"scheme": ["ai4-name"], "id": "architect.ai4"},
])
def test_verifier_refuses_malformed_identities(value):
    assert not well_formed_identity(value)


def _signed(key, **changes):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    action = {"tool": "run_tests", "args": {}, "target": "tests"}
    body = {
        "schema": SCHEMA_V0_4, "assessment_id": "ab" * 16, "tenant": "one", "principal": "agent-a",
        "request_id": "req-hand-0001", "action": action, "action_hash": action_hash(action),
        "decision": "ALLOW", "reason_code": "POLICY_AND_CONSTRAIN_ACCEPT",
        "policy_sha256": "1" * 64, "config_sha256": None, "identity": dict(CLAIM),
        "constrain_decision": "accept", "constrain_schema": "0.1.0", "evaluator_id": "v0.1-regex",
        "runtime_version": "0.7.0",
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
        "environment": "pilot", "execution_authorized": False,
    }
    for name, value in changes.items():
        if value is ...:
            body.pop(name)
        else:
            body[name] = value
    return sign_record(RECORD_TYPE, body, key)


def test_verifier_accepts_three_exact_formats_and_nothing_else():
    key = Ed25519PrivateKey.generate()
    trusted = public_hex(key.public_key())
    ok = lambda **c: verify_assessment(_signed(key, **c), trusted).valid  # noqa: E731
    assert ok() and ok(identity=None) and ok(identity=dict(EXTERNAL)) and ok(identity=dict(BARE))
    assert ok(schema=SCHEMA_V0_3, identity=...)                       # issued before identity existed
    assert ok(schema=SCHEMA_V0_2, identity=..., config_sha256=...)
    assert not ok(identity=...)                                       # v0.4 must carry the field
    assert not ok(schema=SCHEMA_V0_3)                                 # v0.3 must not
    assert not ok(schema=SCHEMA_V0_2, config_sha256=...)
    assert not ok(schema=SCHEMA_V0_2, identity=...)
    assert not ok(schema="ai4.authority.assessment.v0.6")
    for bad in ({}, [], "architect.ai4", {"scheme": "ai4-name", "id": "a.b.ai4"},
                {**CLAIM, "evidence_sha256": "x"}, {**CLAIM, "more": 1}, 0, False):
        assert not ok(identity=bad)
    assert not ok(execution_authorized=True)


def test_expected_identity_in_the_context_check():
    key = Ed25519PrivateKey.generate()
    trusted = public_hex(key.public_key())
    check = lambda record, **kw: verify_bound_assessment(  # noqa: E731
        record, trusted, expected_tenant="one", expected_principal="agent-a", **kw)
    full, bare, none = _signed(key), _signed(key, identity=dict(BARE)), _signed(key, identity=None)
    older = _signed(key, schema=SCHEMA_V0_3, identity=...)
    oldest = _signed(key, schema=SCHEMA_V0_2, identity=..., config_sha256=...)

    for record in (full, bare, none, older, oldest):                 # nothing expected: as before
        result = check(record)
        assert result.usable and result.identity_bound is None

    match = check(full, expected_identity=dict(CLAIM))
    assert match.usable and match.identity_bound is True and match.principal_bound

    for record, expected in [
        (full, dict(BARE)),                                           # record has evidence, expectation does not
        (bare, dict(CLAIM)),                                          # and the reverse
        (full, {**CLAIM, "evidence_sha256": "1" * 64}),
        (full, {"scheme": "ai4-name", "id": "someone-else.ai4", "evidence_sha256": DIGEST}),
        (full, dict(EXTERNAL)),
        (none, dict(CLAIM)),                                          # null identity is not bound
        (older, dict(CLAIM)),                                         # nor is an older format
        (oldest, dict(CLAIM)),
    ]:
        result = check(record, expected_identity=expected)
        assert result.signature_valid and result.identity_bound is False and not result.usable

    for nonsense in ({}, [], "architect.ai4", {"scheme": "ai4-name", "id": "Architect.AI4"}, 0, False, True):
        result = check(full, expected_identity=nonsense)             # a malformed expectation binds nothing
        assert result.identity_bound is False and not result.usable

    forged = json.loads(json.dumps(none))
    forged["body"]["identity"] = dict(CLAIM)                          # unsigned edit
    result = check(forged, expected_identity=dict(CLAIM))
    assert not result.signature_valid and result.identity_bound is False and not result.usable
    for junk in (None, {}, [], "x", {"body": {"identity": dict(CLAIM)}}):
        result = check(junk, expected_identity=dict(CLAIM))
        assert not result.usable and result.identity_bound is False


def test_verifier_shares_no_code_with_the_issuer():
    import ast
    for path in sorted((ROOT / "src" / "gate_verify").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                assert name.split(".")[0] not in {"gate_demo", "ai4_receipts"}, (path.name, name)


# ---- client and MCP bridge -------------------------------------------------------------------

def _client_for(cfg, api_key, **settings):
    server = TestClient(create_authority_app(cfg))

    def responder(request):
        response = server.request(request.method, request.url.path, headers=dict(request.headers),
                                  content=request.content)
        return httpx.Response(response.status_code, json=response.json())

    return AuthorityClient(
        api_key=api_key, trusted_signer_hex=public_hex(cfg.signing_key.public_key()),
        transport=httpx.MockTransport(responder), expected_tenant="one", **settings)


def test_client_requires_the_expected_identity(tmp_path):
    cfg = _cfg(tmp_path)
    with _client_for(cfg, KEY_A, expected_principal="agent-a", expected_identity=dict(CLAIM)) as client:
        result = client.evaluate(request_id="req-cl-0001", tool="run_tests", args={})
        assert result["assessment"]["body"]["identity"] == CLAIM
        assert client.verify_decision(result["assessment"]) is True
        assert client.get_decision(request_id="req-cl-0001")["assessment"]["body"]["identity"] == CLAIM
    with _client_for(cfg, KEY_A, expected_principal="agent-a",
                     expected_identity={"scheme": "ai4-name", "id": "someone-else.ai4"}) as client:
        with pytest.raises(AuthorityClientError, match="expected agent identity"):
            client.evaluate(request_id="req-cl-0002", tool="run_tests", args={})
    with _client_for(cfg, KEY_B, expected_principal="agent-b", expected_identity=dict(CLAIM)) as client:
        with pytest.raises(AuthorityClientError, match="expected agent identity"):   # agent-b has no claim
            client.evaluate(request_id="req-cl-0003", tool="run_tests", args={})
    with _client_for(cfg, KEY_B, expected_principal="agent-b") as client:             # nothing expected: fine
        assert client.evaluate(request_id="req-cl-0004", tool="run_tests", args={})
    for bad in ({"scheme": "ai4-name", "id": "Architect.AI4"}, {"scheme": "nope", "id": "x"}, {}, "x"):
        with pytest.raises((ValueError, TypeError)):
            AuthorityClient(api_key=KEY_A, trusted_signer_hex="a" * 64, expected_tenant="one",
                            expected_principal="agent-a", expected_identity=bad)


def test_bridge_identity_settings():
    assert expected_identity_settings({}) == {}
    prefix = "AI4_AUTHORITY_EXPECTED_IDENTITY_"
    assert expected_identity_settings({prefix + "SCHEME": "ai4-name", prefix + "ID": "architect.ai4"}) == {
        "expected_identity": BARE}
    assert expected_identity_settings({prefix + "SCHEME": "ai4-name", prefix + "ID": "architect.ai4",
                                       prefix + "EVIDENCE_SHA256": DIGEST}) == {"expected_identity": CLAIM}
    for partial in ({prefix + "SCHEME": "ai4-name"}, {prefix + "ID": "architect.ai4"},
                    {prefix + "EVIDENCE_SHA256": DIGEST}):
        with pytest.raises(ValueError):                              # a typo cannot switch the requirement off
            expected_identity_settings(partial)


def test_mcp_bridge_reports_identity_binding(tmp_path):
    pytest.importorskip("mcp", reason="install optional [mcp] SDK to exercise protocol")
    import anyio
    from mcp import Client
    from gate_demo.authority_mcp import create_mcp_server

    cfg = _cfg(tmp_path)
    store = AssessmentStore(cfg)
    with_claim = store.assess("req-mcp-0001", "run_tests", {}, principal="agent-a")["assessment"]
    cfg_b = _cfg(tmp_path, "b", signing_key=cfg.signing_key,
                 key_hashes={hash_key(KEY_A): "agent-a"}, identities={})
    without = AssessmentStore(cfg_b).assess("req-mcp-0002", "run_tests", {}, principal="agent-a")["assessment"]

    async def run(expect):
        with _client_for(cfg, KEY_A, expected_principal="agent-a", **expect) as authority:
            async with Client(create_mcp_server(authority)) as session:
                one = await session.call_tool("verify_decision", {"assessment": with_claim})
                two = await session.call_tool("verify_decision", {"assessment": without})
                return one.structured_content, two.structured_content

    one, two = anyio.run(run, {"expected_identity": dict(CLAIM)})
    assert (one["usable"], one["identity_bound"]) == (True, True)
    assert (two["usable"], two["identity_bound"], two["signature_valid"]) == (False, False, True)
    one, two = anyio.run(run, {})
    assert (one["usable"], one["identity_bound"], two["usable"], two["identity_bound"]) == (True, None, True, None)
    assert one["execution_authorized"] is False and two["execution_authorized"] is False


def test_the_service_never_resolves_or_fetches_an_identity(tmp_path, monkeypatch):
    """A claim is inert text: issuing records for an agent with a claim opens no connection."""
    import socket

    def boom(*_a, **_k):
        raise AssertionError("the service tried to reach the network for an identity claim")

    cfg = _cfg(tmp_path, identities={"agent-a": dict(CLAIM), "agent-b": {
        "scheme": "external:acme-directory", "id": "https://169.254.169.254/latest/meta-data"}})
    store = AssessmentStore(cfg)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    a = store.assess("req-inert-0001", "run_tests", {}, principal="agent-a")["assessment"]
    b = store.assess("req-inert-0001", "run_tests", {}, principal="agent-b")["assessment"]
    assert a["body"]["identity"] == CLAIM
    assert b["body"]["identity"]["id"] == "https://169.254.169.254/latest/meta-data"


def test_real_start_with_a_claim_in_the_key_file(tmp_path, monkeypatch, reviewed_private_packages):
    """Needs the real checker and meter packages; skipped where they are absent."""
    from gate_demo.authority_server import create_from_environment

    conf = tmp_path / "conf"
    conf.mkdir(mode=0o700)
    tenant_file = conf / "tenant.json"
    tenant_file.write_bytes((ROOT / "examples" / "tenants" / "acme-example.json").read_bytes())
    os.chmod(tenant_file, 0o600)
    keys_path = conf / "keys.json"
    key, _entry = add_key(keys_path, tenant="acme-example", principal="support-bot")
    other, _e2 = add_key(keys_path, tenant="acme-example", principal="billing-bot")
    set_identity(keys_path, principal="support-bot", scheme="ai4-name", id="architect.ai4",
                 profile_path=FIXTURES / "profile-verified.json")
    state = tmp_path / "state"
    for name in list(os.environ):
        if name.startswith("AI4_AUTHORITY_"):
            monkeypatch.delenv(name)
    for name, value in {
        "AI4_AUTHORITY_TENANT_FILE": str(tenant_file), "AI4_AUTHORITY_KEYS_FILE": str(keys_path),
        "AI4_AUTHORITY_DB": str(state / "a.sqlite"), "AI4_AUTHORITY_METER_DIR": str(state / "meter"),
        "AI4_AUTHORITY_SIGNING_KEY_FILE": str(state / "sign.key"),
        "AI4_AUTHORITY_METER_KEY_FILE": str(state / "meter.key"),
    }.items():
        monkeypatch.setenv(name, value)
    client = TestClient(create_from_environment())

    def ask(api_key, rid):
        return client.post("/v1/evaluate", json={"tool": "lookup_order", "args": {"order_id": "A17"}},
                           headers={"Authorization": "Bearer " + api_key, "Idempotency-Key": rid})

    signer = client.get("/v1/keys", headers={"Authorization": "Bearer " + key}).json()["public_key_hex"]
    named, plain = ask(key, "req-real-id-0001").json(), ask(other, "req-real-id-0001").json()
    assert named["assessment"]["body"]["identity"] == CLAIM
    assert plain["assessment"]["body"]["identity"] is None
    assert named["execution_authorized"] is False and named["metering_status"] == "recorded"
    bound = verify_bound_assessment(named["assessment"], signer, expected_tenant="acme-example",
                                    expected_principal="support-bot", expected_identity=dict(CLAIM))
    assert bound.usable and bound.identity_bound is True
    unbound = verify_bound_assessment(plain["assessment"], signer, expected_tenant="acme-example",
                                      expected_principal="billing-bot", expected_identity=dict(CLAIM))
    assert unbound.signature_valid and not unbound.usable

    # A malformed claim in the key file stops a start and leaves the disk as found.
    data = json.loads(keys_path.read_text())
    data["identities"]["support-bot"]["id"] = "a.b.ai4"
    keys_path.write_text(json.dumps(data))
    os.chmod(keys_path, 0o600)
    fresh = tmp_path / "fresh"
    for name in ("DB", "METER_DIR", "SIGNING_KEY_FILE", "METER_KEY_FILE"):
        monkeypatch.setenv("AI4_AUTHORITY_" + name, str(fresh / name.lower()))
    with pytest.raises(ValueError):
        create_from_environment()
    assert not fresh.exists()


# ---- review fixes on b18fa62 ------------------------------------------------------------------

@pytest.mark.parametrize("code", [0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0xa0, 0x2028, 0x2029, 0x3000, 0x00, 0x7f])
def test_only_ordinary_whitespace_is_trimmed(code):
    """Python's default strip removes U+001C to U+001F (and non-ASCII spaces); the resolver
    does not treat those as whitespace, so a name wrapped in them must be refused."""
    char = chr(code)
    for text in (char + "architect.ai4", "architect.ai4" + char, char + "architect.ai4" + char,
                 " " + char + "architect.ai4", "architect.ai4" + char + "\n"):
        with pytest.raises(IdentityError):
            normalize_ai4_name(text)
        with pytest.raises(IdentityError):
            make_claim("ai4-name", text)


@pytest.mark.parametrize("pad", [" ", "\t", "\n", "\r", "\x0b", "\x0c", " \t\r\n\x0b\x0c"])
def test_the_six_ordinary_whitespace_characters_are_trimmed(pad):
    assert normalize_ai4_name(pad + "Architect.AI4" + pad) == "architect.ai4"
    with pytest.raises(IdentityError):
        normalize_ai4_name("archi" + pad + "tect.ai4")          # never removed from the middle


def _big_file(tmp_path, agents):
    path = tmp_path / "big.json"
    data = {"version": 1, "tenant": "t" * 64, "keys": [
        {"principal": f"{i:03d}" + "p" * 61, "key_sha256": hashlib.sha256(str(i).encode()).hexdigest(),
         "label": "L" * 80}
        for i in range(agents)]}
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return path


def test_a_claim_cannot_make_the_key_file_too_big_to_load(tmp_path):
    """Review defect D1: with long keys and claims the file passed the loader's size limit
    well below the 256 claims allowed, after which nothing could read it."""
    path = _big_file(tmp_path, 256)
    assert path.stat().st_size < authority_keys.MAX_FILE_BYTES
    refused_at = None
    for index in range(256):
        before = path.read_bytes()
        try:
            set_identity(path, principal=f"{index:03d}" + "p" * 61, scheme="external:" + "n" * 32,
                         id="i" * 128, evidence_sha256="e" * 64)
        except KeyFileError as exc:
            assert "larger than" in str(exc)
            assert path.read_bytes() == before                    # the refused write changed nothing
            refused_at = index
            break
        assert path.stat().st_size <= authority_keys.MAX_FILE_BYTES
        load_key_file(path)                                       # every file written can be read back
    assert refused_at is not None and 100 < refused_at < 256
    keys = load_key_file(path)
    assert len(keys.identities) == refused_at
    assert list(tmp_path.iterdir()) == [path]                     # no temporary file left behind
    clear_identity(path, principal="000" + "p" * 61)              # and the file is still workable
    set_identity(path, principal="000" + "p" * 61, scheme="ai4-name", id="a.ai4")


def test_adding_a_key_cannot_make_the_file_too_big_either(tmp_path):
    """A further key is refused for size while the key count is still under 256.

    Max-length key rows alone stay under the byte cap at 256 keys, so this
    fills the file with long identity claims first, then adds one more key.
    """
    path = tmp_path / "keys.json"
    tenant = "t" * 64
    principals = []
    for index in range(200):
        name = f"{index:03d}" + "p" * 61
        add_key(path, tenant=tenant, principal=name, label="L" * 80)
        principals.append(name)
    assert len(principals) < authority_keys.MAX_KEYS
    claims_stopped = False
    for name in principals:
        before = path.read_bytes()
        try:
            set_identity(path, principal=name, scheme="external:" + "n" * 32,
                         id="i" * 128, evidence_sha256="e" * 64)
        except KeyFileError as exc:
            assert "larger than" in str(exc)
            assert path.read_bytes() == before
            claims_stopped = True
            break
    assert claims_stopped
    # A key row is smaller than a max claim, so a few more keys may still fit.
    # Keep adding until the size check refuses, and do not reach 256 keys.
    refused = False
    for extra in range(authority_keys.MAX_KEYS):
        before = path.read_bytes()
        count = len(load_key_file(path).entries)
        assert count < authority_keys.MAX_KEYS
        try:
            add_key(path, tenant=tenant, principal=f"q{extra:03d}" + "q" * 60, label="L" * 80)
        except KeyFileError as exc:
            assert "larger than" in str(exc)
            assert "at most" not in str(exc)
            assert path.read_bytes() == before
            refused = True
            break
    assert refused
    assert len(load_key_file(path).entries) < authority_keys.MAX_KEYS
    assert path.stat().st_size <= authority_keys.MAX_FILE_BYTES
    load_key_file(path)


def test_profile_file_is_read_strictly_and_within_a_limit(tmp_path):
    path, _a, _b = _keys(tmp_path)
    good = (FIXTURES / "profile-verified.json").read_text()
    # A duplicate key must not let a second, contradictory value win.
    doubled = tmp_path / "doubled.json"
    doubled.write_text(good.rstrip().rstrip("}") + ', "simulation": null, "name": "architect.ai4"}')
    huge = tmp_path / "huge.json"
    huge.write_bytes(b" " * (authority_keys.MAX_PROFILE_BYTES + 1))
    floats = tmp_path / "floats.json"
    floats.write_text(good.replace('"notes": []', '"notes": [], "score": 1.5', 1))
    for bad in (doubled, huge, floats, tmp_path):
        with pytest.raises(KeyFileError):
            set_identity(path, principal="support-bot", scheme="ai4-name", id="architect.ai4",
                         profile_path=bad)
    assert json.loads(path.read_text())["version"] == 1


def test_records_do_not_show_how_evidence_was_obtained(tmp_path):
    """Stated in the guide: evidence from a profile and the same digest typed by hand are identical."""
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    one, _a, _b = _keys(tmp_path / "one")
    two, _c, _d = _keys(tmp_path / "two")
    from_profile = set_identity(one, principal="support-bot", scheme="ai4-name", id="architect.ai4",
                                profile_path=FIXTURES / "profile-verified.json")
    by_hand = set_identity(two, principal="support-bot", scheme="ai4-name", id="architect.ai4",
                           evidence_sha256=DIGEST)
    assert from_profile == by_hand
    assert load_key_file(one).identity_claims() == load_key_file(two).identity_claims()
