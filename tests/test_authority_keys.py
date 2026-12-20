"""Several agents on one Authority API service, each with its own hashed key.

Proven here: the service holds only key hashes; each key acts as exactly one
agent; one agent cannot read, replay or see the usage of another; removing a
key shuts it out at restart; and the one-key mode behaves as before.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo import authority_keys
from gate_demo.authority_keys import (
    KeyEntry, KeyFile, KeyFileError, add_key, hash_key, load_key_file,
    parse_key_file, remove_key, save_key_file,
)
from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.authority_server import (
    access_settings, create_authority_app, require_operator_only,
)
from gate_demo.policy import default_policy
from gate_demo.tenant_config import load_tenant_file
from gate_verify.context import verify_bound_assessment

ROOT = Path(__file__).resolve().parents[1]
ACME = ROOT / "examples" / "tenants" / "acme-example.json"
KEY_A = "agent-a-key-" + "A" * 40
KEY_B = "agent-b-key-" + "B" * 40
KEY_A2 = "agent-a-second-key-" + "C" * 40
SINGLE = "test-pilot-api-key-" + "X" * 40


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
    def __init__(self):
        self.events = []

    def submit(self, record):
        self.events.append(record)
        return _MeterResult("RECORDED", "receipt-" + record["event_id"])


def _cfg(tmp_path, **overrides):
    base = dict(
        tenant="one", principal="", api_key="", db_path=str(tmp_path / "checks.sqlite"),
        signing_key=Ed25519PrivateKey.generate(), policy=default_policy(), meter=_Meter(),
        evaluator=lambda text: _report(),
        key_hashes={hash_key(KEY_A): "agent-a", hash_key(KEY_B): "agent-b", hash_key(KEY_A2): "agent-a"},
    )
    base.update(overrides)
    return AssessmentConfig(**base)


def _headers(key, rid=None):
    headers = {"Authorization": "Bearer " + key}
    if rid:
        headers["Idempotency-Key"] = rid
    return headers


@pytest.fixture
def service(tmp_path):
    cfg = _cfg(tmp_path)
    return cfg, TestClient(create_authority_app(cfg))


def _evaluate(client, key, rid, tool="run_tests", args=None):
    return client.post("/v1/evaluate", json={"tool": tool, "args": args or {}}, headers=_headers(key, rid))


# ---- who a key is ------------------------------------------------------------

def test_each_key_acts_as_its_own_agent(service):
    cfg, client = service
    signer = cfg.signing_key.public_key().public_bytes_raw().hex()
    for key, agent in ((KEY_A, "agent-a"), (KEY_B, "agent-b"), (KEY_A2, "agent-a")):
        response = _evaluate(client, key, f"req-{agent}-{key[:9]}-01")
        assert response.status_code == 200
        record = response.json()["assessment"]
        assert record["body"]["principal"] == agent
        assert record["body"]["execution_authorized"] is False
        assert verify_bound_assessment(record, signer, expected_tenant="one", expected_principal=agent).usable
        other = "agent-b" if agent == "agent-a" else "agent-a"
        assert not verify_bound_assessment(record, signer, expected_tenant="one", expected_principal=other).usable


@pytest.mark.parametrize("header", [
    None, "", "Bearer ", "Bearer short", "Basic " + KEY_A, "bearer " + KEY_A,
    "Bearer " + KEY_A + "x", "Bearer " + KEY_A[:-1], "Bearer " + hash_key(KEY_A),
    "Bearer " + "z" * 600, "Bearer " + SINGLE,
])
def test_unknown_or_malformed_credentials_are_refused(service, header):
    _cfg_, client = service
    headers = {} if header is None else {"Authorization": header}
    for method, path in (("get", "/v1/keys"), ("get", "/v1/usage"), ("get", "/v1/decisions/req-none-0001")):
        assert getattr(client, method)(path, headers=headers).status_code == 401
    response = client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}},
                           headers={**headers, "Idempotency-Key": "req-none-0001"})
    assert response.status_code == 401


def test_the_stored_hash_is_not_a_key(tmp_path):
    store = AssessmentStore(_cfg(tmp_path))
    assert store.principal_for("Bearer " + KEY_A) == "agent-a"
    assert store.principal_for("Bearer " + hash_key(KEY_A)) is None
    assert store.principals() == ("agent-a", "agent-b")
    assert KEY_A not in repr(store.cfg) and KEY_B not in repr(store.cfg)


# ---- agents are separated -------------------------------------------------------

def test_one_agent_cannot_read_anothers_decisions_or_evidence(service):
    _cfg_, client = service
    assert _evaluate(client, KEY_A, "req-shared-0001").status_code == 200
    assert client.get("/v1/decisions/req-shared-0001", headers=_headers(KEY_A)).status_code == 200
    assert client.get("/v1/decisions/req-shared-0001", headers=_headers(KEY_A2)).status_code == 200
    assert client.get("/v1/decisions/req-shared-0001", headers=_headers(KEY_B)).status_code == 404
    assert client.get("/v1/decisions/req-shared-0001/metering", headers=_headers(KEY_B)).status_code == 404


def test_same_request_id_is_independent_per_agent(service):
    cfg, client = service
    first = _evaluate(client, KEY_A, "req-shared-0002", "read_file", {"path": "a.txt"})
    second = _evaluate(client, KEY_B, "req-shared-0002", "read_file", {"path": "b.txt"})
    assert first.status_code == second.status_code == 200
    a, b = first.json(), second.json()
    assert a["assessment"]["body"]["assessment_id"] != b["assessment"]["body"]["assessment_id"]
    assert a["metering_receipt_id"] != b["metering_receipt_id"]
    assert len({event["event_id"] for event in cfg.meter.events}) == 2
    # Each agent's own retry is still idempotent, and still conflicts on change.
    assert _evaluate(client, KEY_A, "req-shared-0002", "read_file", {"path": "a.txt"}).json() == a
    assert _evaluate(client, KEY_A2, "req-shared-0002", "read_file", {"path": "a.txt"}).json() == a
    assert _evaluate(client, KEY_A, "req-shared-0002", "read_file", {"path": "z.txt"}).status_code == 409
    assert len(cfg.meter.events) == 2


def test_verify_route_is_bound_to_the_calling_agent(service):
    _cfg_, client = service
    record = _evaluate(client, KEY_A, "req-verify-0001").json()["assessment"]
    own = client.post("/v1/verify", json={"assessment": record}, headers=_headers(KEY_A)).json()
    other = client.post("/v1/verify", json={"assessment": record}, headers=_headers(KEY_B)).json()
    assert own["usable"] is True and own["principal_bound"] is True
    assert other["usable"] is False and other["principal_bound"] is False
    assert own["execution_authorized"] is False and other["execution_authorized"] is False


def test_usage_is_per_agent_and_the_overview_is_not_on_http(service):
    cfg, client = service
    for index in range(3):
        _evaluate(client, KEY_A, f"req-usage-a-{index:03d}")
    _evaluate(client, KEY_A2, "req-usage-a-9000")
    _evaluate(client, KEY_B, "req-usage-b-0001")
    a = client.get("/v1/usage", headers=_headers(KEY_A)).json()
    b = client.get("/v1/usage", headers=_headers(KEY_B)).json()
    assert (a["tenant"], a["principal"], a["authority_checks"], a["verified_checks"]) == ("one", "agent-a", 4, 4)
    assert (b["tenant"], b["principal"], b["authority_checks"], b["verified_checks"]) == ("one", "agent-b", 1, 1)
    assert "by_principal" not in a and "agent-b" not in json.dumps(a)
    for path in ("/v1/usage/overview", "/v1/usage/all", "/v1/principals"):
        assert client.get(path, headers=_headers(KEY_A)).status_code == 404


def test_operator_overview_counts_every_agent(tmp_path):
    cfg = _cfg(tmp_path)
    store = AssessmentStore(cfg)
    assert store.usage_overview()["by_principal"] == {
        "agent-a": {"authority_checks": 0, "key_active": True},
        "agent-b": {"authority_checks": 0, "key_active": True}}
    store.assess("req-over-0001", "run_tests", {}, principal="agent-a")
    store.assess("req-over-0002", "run_tests", {}, principal="agent-a")
    store.assess("req-over-0001", "run_tests", {}, principal="agent-b")
    overview = store.usage_overview()
    assert overview["authority_checks"] == 3 and overview["execution_authorized"] is False
    assert overview["by_principal"]["agent-a"]["authority_checks"] == 2
    # Restart with agent-b's key removed: its history is still counted.
    store.db.close()
    later = AssessmentStore(_cfg(tmp_path, signing_key=cfg.signing_key,
                                 key_hashes={hash_key(KEY_A): "agent-a"}))
    assert later.principal_for("Bearer " + KEY_B) is None
    assert later.usage_overview()["by_principal"]["agent-b"] == {"authority_checks": 1, "key_active": False}
    assert later.usage_overview()["authority_checks"] == 3


def test_store_requires_a_known_agent_when_a_registry_is_used(tmp_path):
    store = AssessmentStore(_cfg(tmp_path))
    with pytest.raises(ValueError):
        store.assess("req-none-0001", "run_tests", {})
    with pytest.raises(ValueError):
        store.assess("req-none-0001", "run_tests", {}, principal="agent-z")
    with pytest.raises(ValueError):
        store.stats()
    with pytest.raises(ValueError):
        store.get("req-none-0001", principal="agent-z")


def test_removed_key_is_shut_out_after_restart_and_the_other_key_still_works(tmp_path):
    cfg = _cfg(tmp_path)
    client = TestClient(create_authority_app(cfg))
    assert _evaluate(client, KEY_A, "req-rot-0001").status_code == 200
    rotated = _cfg(tmp_path, signing_key=cfg.signing_key,
                   key_hashes={hash_key(KEY_A2): "agent-a", hash_key(KEY_B): "agent-b"})
    client = TestClient(create_authority_app(rotated))
    assert _evaluate(client, KEY_A, "req-rot-0002").status_code == 401
    assert _evaluate(client, KEY_A2, "req-rot-0002").status_code == 200
    assert client.get("/v1/decisions/req-rot-0001", headers=_headers(KEY_A2)).status_code == 200


# ---- configuration rules -----------------------------------------------------------

def test_one_key_mode_is_unchanged(tmp_path):
    cfg = _cfg(tmp_path, principal="one-agent", api_key=SINGLE, key_hashes={})
    store = AssessmentStore(cfg)
    assert store.principals() == ("one-agent",)
    assert store.principal_for("Bearer " + SINGLE) == "one-agent" and store.authenticate("Bearer " + SINGLE)
    assert store.principal_for("Bearer " + KEY_A) is None
    record = store.assess("req-single-0001", "run_tests", {})["assessment"]
    assert record["body"]["principal"] == "one-agent"
    assert store.stats()["authority_checks"] == 1 and store.get("req-single-0001") is not None
    with pytest.raises(ValueError):
        store.assess("req-single-0002", "run_tests", {}, principal="someone-else")


@pytest.mark.parametrize("overrides", [
    {"api_key": SINGLE},                                   # registry plus a second way in
    {"principal": "one-agent"},
    {"key_hashes": {"A" * 64: "agent-a"}},                 # not lowercase hex
    {"key_hashes": {"ab": "agent-a"}},
    {"key_hashes": {hash_key(KEY_A): "bad name"}},
    {"key_hashes": {hash_key(KEY_A): ""}},
    {"key_hashes": {f"{i:064x}": "agent-a" for i in range(257)}},
    {"key_hashes": {}, "api_key": "", "principal": ""},    # no way in at all
    {"key_hashes": {}, "api_key": "short", "principal": "one-agent"},
])
def test_bad_access_configuration_is_refused(tmp_path, overrides):
    with pytest.raises(ValueError):
        _cfg(tmp_path, **overrides)


def test_registry_cannot_be_changed_after_startup(tmp_path):
    source = {hash_key(KEY_A): "agent-a"}
    cfg = _cfg(tmp_path, key_hashes=source)
    source[hash_key(KEY_B)] = "agent-b"
    assert AssessmentStore(cfg).principal_for("Bearer " + KEY_B) is None
    with pytest.raises(TypeError):
        cfg.key_hashes[hash_key(KEY_B)] = "agent-b"


# ---- the key file and its tool ---------------------------------------------------

def test_add_list_remove_round_trip(tmp_path, capsys):
    path = tmp_path / "keys.json"
    key_a, entry_a = add_key(path, tenant="acme-example", principal="support-bot", label="first")
    key_b, entry_b = add_key(path, tenant="acme-example", principal="billing-bot")
    assert len(key_a) >= 43 and key_a != key_b
    text = path.read_text(encoding="ascii")
    assert key_a not in text and key_b not in text            # only hashes on disk
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    keys = load_key_file(path)
    assert keys.key_hashes() == {hash_key(key_a): "support-bot", hash_key(key_b): "billing-bot"}
    assert keys.principals() == ("billing-bot", "support-bot")
    assert remove_key(path, entry_a.key_id) == entry_a
    assert load_key_file(path).key_hashes() == {hash_key(key_b): "billing-bot"}
    with pytest.raises(KeyFileError):
        remove_key(path, entry_a.key_id)
    with pytest.raises(KeyFileError):
        add_key(path, tenant="someone-else", principal="support-bot")
    with pytest.raises(KeyFileError):
        add_key(path, tenant="acme-example", principal="bad name")
    assert authority_keys.main(["list", "--file", str(path)]) == 0
    listed = capsys.readouterr().out
    assert entry_b.key_id in listed and "billing-bot" in listed and key_b not in listed


def test_command_line_prints_the_key_once_and_reports_errors(tmp_path, capsys):
    path = tmp_path / "keys.json"
    assert authority_keys.main(["add", "--file", str(path), "--tenant", "acme-example",
                                "--principal", "support-bot", "--label", "cli"]) == 0
    out = capsys.readouterr().out
    key = out.strip().splitlines()[-1]
    assert load_key_file(path).key_hashes() == {hash_key(key): "support-bot"}
    assert authority_keys.main(["remove", "--file", str(path), "--key-id", "000000000000"]) == 2
    assert "error" in capsys.readouterr().err
    key_id = hash_key(key)[:12]
    assert authority_keys.main(["remove", "--file", str(path), "--key-id", key_id]) == 0
    assert load_key_file(path, allow_empty=True).entries == ()
    with pytest.raises(KeyFileError):          # a service will not start on an empty file
        load_key_file(path)


def _good():
    return {"version": 1, "tenant": "acme-example",
            "keys": [{"principal": "support-bot", "key_sha256": hash_key(KEY_A), "label": "x"}]}


def _bad_files():
    def m(fn):
        data = _good()
        fn(data)
        return data
    entry = lambda d: d["keys"][0]  # noqa: E731
    return {
        "not object": [],
        "missing key": m(lambda d: d.pop("tenant")),
        "extra key": m(lambda d: d.update(admin=True)),
        "version": m(lambda d: d.update(version=2)),
        "bool version": m(lambda d: d.update(version=True)),
        "bad tenant": m(lambda d: d.update(tenant="a/b")),
        "keys not list": m(lambda d: d.update(keys={})),
        "empty": m(lambda d: d.update(keys=[])),
        "too many": m(lambda d: d.update(keys=[
            {"principal": "p", "key_sha256": f"{i:064x}"} for i in range(257)])),
        "entry not object": m(lambda d: d["keys"].append("x")),
        "entry extra": m(lambda d: entry(d).update(api_key=KEY_A)),
        "entry missing hash": m(lambda d: entry(d).pop("key_sha256")),
        "bad principal": m(lambda d: entry(d).update(principal="*")),
        "upper hash": m(lambda d: entry(d).update(key_sha256=hash_key(KEY_A).upper())),
        "short hash": m(lambda d: entry(d).update(key_sha256="abc")),
        "raw key instead of hash": m(lambda d: entry(d).update(key_sha256=KEY_A)),
        "long label": m(lambda d: entry(d).update(label="x" * 81)),
        "control label": m(lambda d: entry(d).update(label="a\nb")),
        "duplicate key": m(lambda d: d["keys"].append(dict(entry(d), principal="other"))),
        "id collision": m(lambda d: d["keys"].append(
            {"principal": "other", "key_sha256": hash_key(KEY_A)[:12] + "0" * 52})),
    }


@pytest.mark.parametrize("name", sorted(_bad_files()))
def test_malformed_key_file_is_refused(name):
    with pytest.raises(KeyFileError):
        parse_key_file(_bad_files()[name])


@pytest.mark.parametrize("raw", [b"", b"{", b'{"version":1,"version":1}', b'{"version":1.0}', b"\xff"])
def test_key_file_must_be_strict_json(tmp_path, raw):
    path = tmp_path / "k.json"
    path.write_bytes(raw)
    with pytest.raises(KeyFileError):
        load_key_file(path)
    with pytest.raises(KeyFileError):
        load_key_file(tmp_path / "absent.json")


def test_save_refuses_to_write_a_file_it_would_not_load(tmp_path):
    path = tmp_path / "k.json"
    with pytest.raises(KeyFileError):
        save_key_file(path, KeyFile("acme-example", (KeyEntry("support-bot", "nothex", ""),)))
    assert not path.exists() and list(tmp_path.iterdir()) == []


# ---- startup selection ---------------------------------------------------------------

def _write_keys(tmp_path, tenant="acme-example"):
    path = tmp_path / "keys.json"
    key, _entry = add_key(path, tenant=tenant, principal="support-bot")
    return path, key


def test_startup_with_one_key_is_as_before():
    assert access_settings({"AI4_AUTHORITY_API_KEY": SINGLE}, "pilot") == {
        "api_key": SINGLE, "principal": "pilot-agent"}
    assert access_settings({"AI4_AUTHORITY_API_KEY": SINGLE, "AI4_AUTHORITY_PRINCIPAL": "bot"},
                           "pilot")["principal"] == "bot"
    with pytest.raises(KeyError):               # neither a key nor a key file
        access_settings({}, "pilot")


def test_startup_with_a_key_file(tmp_path):
    path, key = _write_keys(tmp_path)
    settings = access_settings({"AI4_AUTHORITY_KEYS_FILE": str(path)}, "acme-example")
    assert settings == {"api_key": "", "principal": "", "key_hashes": {hash_key(key): "support-bot"}}
    acme = load_tenant_file(ACME)
    cfg = _cfg(tmp_path, tenant=acme.tenant, policy=acme.policy, build_action=acme.build_action, **{
        k: v for k, v in settings.items() if k == "key_hashes"})
    client = TestClient(create_authority_app(cfg))
    response = _evaluate(client, key, "req-acme-0001", "lookup_order", {"order_id": "A17"})
    assert response.status_code == 200
    body = response.json()["assessment"]["body"]
    assert (body["tenant"], body["principal"], body["decision"]) == ("acme-example", "support-bot", "ALLOW")


def test_startup_refuses_ambiguous_or_unsafe_key_settings(tmp_path):
    path, _key = _write_keys(tmp_path)
    env = {"AI4_AUTHORITY_KEYS_FILE": str(path)}
    with pytest.raises(ValueError):             # two ways in
        access_settings({**env, "AI4_AUTHORITY_API_KEY": SINGLE}, "acme-example")
    with pytest.raises(ValueError):
        access_settings({**env, "AI4_AUTHORITY_PRINCIPAL": "bot"}, "acme-example")
    with pytest.raises(ValueError):             # another customer's key file
        access_settings(env, "pilot")
    with pytest.raises(ValueError):
        access_settings({"AI4_AUTHORITY_KEYS_FILE": "keys.json"}, "acme-example")
    with pytest.raises(ValueError):
        access_settings({"AI4_AUTHORITY_KEYS_FILE": str(tmp_path / "absent.json")}, "acme-example")
    os.chmod(path, 0o664)                       # someone else on the host could add a key
    with pytest.raises(ValueError):
        access_settings(env, "acme-example")
    os.chmod(path, 0o602)
    with pytest.raises(ValueError):
        require_operator_only(str(path))
    os.chmod(path, 0o640)
    require_operator_only(str(path))


def test_real_startup_checks_configuration_before_creating_anything(tmp_path, monkeypatch, reviewed_private_packages):
    """Needs the real checker and meter packages; skipped where they are absent."""
    from gate_demo.authority_server import create_from_environment

    state = tmp_path / "state"
    tenant_file = tmp_path / "tenant.json"
    tenant_file.write_bytes(ACME.read_bytes())
    os.chmod(tenant_file, 0o600)
    keys_path, key = _write_keys(tmp_path)
    for name in list(os.environ):
        if name.startswith("AI4_AUTHORITY_"):
            monkeypatch.delenv(name)
    env = {
        "AI4_AUTHORITY_DB": str(state / "a.sqlite"), "AI4_AUTHORITY_METER_DIR": str(state / "meter"),
        "AI4_AUTHORITY_SIGNING_KEY_FILE": str(state / "sign.key"),
        "AI4_AUTHORITY_METER_KEY_FILE": str(state / "meter.key"),
        "AI4_AUTHORITY_TENANT_FILE": str(tenant_file), "AI4_AUTHORITY_KEYS_FILE": str(keys_path),
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    def refused(change):
        with monkeypatch.context() as patch:
            change(patch)
            with pytest.raises((ValueError, KeyError)):
                create_from_environment()
        assert not state.exists()               # no keys, database or ledger left behind

    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    refused(lambda p: p.setenv("AI4_AUTHORITY_TENANT_FILE", str(broken)))
    refused(lambda p: p.setenv("AI4_AUTHORITY_KEYS_FILE", str(broken)))
    refused(lambda p: p.setenv("AI4_AUTHORITY_API_KEY", SINGLE))
    refused(lambda p: p.delenv("AI4_AUTHORITY_KEYS_FILE"))
    os.chmod(tenant_file, 0o666)
    refused(lambda p: None)
    os.chmod(tenant_file, 0o600)

    client = TestClient(create_from_environment())
    response = _evaluate(client, key, "req-real-0001", "refund_payment",
                         {"order_id": "A17", "amount_minor": "4200", "currency": "EUR"})
    assert response.status_code == 200
    body = response.json()
    assert body["execution_authorized"] is False and body["metering_status"] == "recorded"
    signed = body["assessment"]["body"]
    assert (signed["tenant"], signed["principal"], signed["decision"]) == ("acme-example", "support-bot", "DENY")
    assert _evaluate(client, SINGLE, "req-real-0002").status_code == 401
