"""A3: customer file fingerprint in the signed record, customer tools through
the client and MCP bridge, owner-checked configuration files, metering bound
to the authenticated agent, key tool hardening.
"""
from __future__ import annotations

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
from gate_demo.authority_client import AuthorityClient, AuthorityClientError
from gate_demo.authority_keys import KeyFileError, add_key, hash_key, load_key_file, remove_key
from gate_demo.authority_mcp import customer_tools
from gate_demo.authority_pilot import (
    AssessmentConfig, AssessmentStore, MeteringUnavailable, check_access_settings,
)
from gate_demo.authority_server import (
    _port, access_settings, create_authority_app, read_operator_file, tenant_settings,
)
from gate_demo.canonical import action_hash
from gate_demo.keys import public_hex
from gate_demo.policy import default_policy
from gate_demo.tenant_config import load_tenant_file
from gate_demo.tools import ToolError
from gate_verify.authority import RECORD_TYPE, SCHEMA, SCHEMA_V0_2, SCHEMA_V0_3, SCHEMA_V0_4, verify_assessment
from gate_verify.context import verify_bound_assessment

ROOT = Path(__file__).resolve().parents[1]
ACME = ROOT / "examples" / "tenants" / "acme-example.json"
DEMO = ROOT / "examples" / "tenants" / "demo.json"
KEY = "test-pilot-api-key-" + "X" * 40
KEY_A = "agent-a-key-" + "A" * 40
KEY_B = "agent-b-key-" + "B" * 40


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
        self.fail = False

    def submit(self, record):
        if self.fail:
            raise OSError("simulated meter outage")
        self.events.append(record)
        return _MeterResult("RECORDED", "receipt-" + record["event_id"])


def _cfg(tmp_path, name="checks", **overrides):
    base = dict(
        tenant="pilot", principal="pilot-agent", api_key=KEY,
        db_path=str(tmp_path / f"{name}.sqlite"), signing_key=Ed25519PrivateKey.generate(),
        policy=default_policy(), meter=_Meter(), evaluator=lambda text: _report(),
    )
    base.update(overrides)
    return AssessmentConfig(**base)


def _acme_cfg(tmp_path, name="acme", **overrides):
    acme = load_tenant_file(ACME)
    settings = dict(tenant=acme.tenant, principal="support-bot", policy=acme.policy,
                    build_action=acme.build_action, config_sha256=acme.config_sha256)
    settings.update(overrides)
    return acme, _cfg(tmp_path, name, **settings)


# ---- the fingerprint in the signed record ------------------------------------

def test_built_in_demo_records_carry_a_null_fingerprint(tmp_path):
    cfg = _cfg(tmp_path)
    record = AssessmentStore(cfg).assess("req-demo-0001", "run_tests", {})["assessment"]
    assert record["body"]["schema"] == SCHEMA == "ai4.authority.assessment.v0.5"
    assert record["body"]["config_sha256"] is None and record["body"]["identity"] is None
    assert record["body"]["control"] is None
    assert verify_assessment(record, public_hex(cfg.signing_key.public_key())).valid


def test_customer_file_fingerprint_is_signed_into_every_record(tmp_path):
    acme, cfg = _acme_cfg(tmp_path)
    store = AssessmentStore(cfg)
    signer = public_hex(cfg.signing_key.public_key())
    for index, (tool, args) in enumerate([
            ("lookup_order", {"order_id": "A17"}),
            ("delete_account", {"customer_id": "C9"})]):
        record = store.assess(f"req-acme-{index:04d}", tool, args)["assessment"]
        assert record["body"]["config_sha256"] == acme.config_sha256
        assert verify_assessment(record, signer).valid
        tampered = json.loads(json.dumps(record))
        tampered["body"]["config_sha256"] = "0" * 64
        assert not verify_assessment(tampered, signer).valid


def test_fingerprint_covers_tools_not_only_policy(tmp_path):
    """Two files with the same policy but a different tool declaration differ."""
    data = json.loads(ACME.read_text(encoding="utf-8"))
    data["tools"][0]["target"] = "elsewhere/{order_id}"
    other = tmp_path / "other.json"
    other.write_text(json.dumps(data), encoding="utf-8")
    acme, changed = load_tenant_file(ACME), load_tenant_file(other)
    first = AssessmentStore(_cfg(tmp_path, "one", policy=acme.policy))
    second = AssessmentStore(_cfg(tmp_path, "two", policy=changed.policy))
    assert first.policy_hash == second.policy_hash
    assert acme.config_sha256 != changed.config_sha256


@pytest.mark.parametrize("bad", ["0" * 63, "A" * 64, "", 7])
def test_service_refuses_a_malformed_fingerprint_setting(tmp_path, bad):
    with pytest.raises(ValueError):
        _cfg(tmp_path, config_sha256=bad)


def _signed_body(key, **changes):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    action = {"tool": "run_tests", "args": {}, "target": "tests"}
    body = {
        "schema": SCHEMA_V0_3, "assessment_id": "ab" * 16, "tenant": "pilot", "principal": "pilot-agent",
        "request_id": "req-hand-0001", "action": action, "action_hash": action_hash(action),
        "decision": "ALLOW", "reason_code": "POLICY_AND_CONSTRAIN_ACCEPT",
        "policy_sha256": "1" * 64, "config_sha256": None, "constrain_decision": "accept",
        "constrain_schema": "0.1.0", "evaluator_id": "v0.1-regex", "runtime_version": "0.7.0",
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


def test_verifier_accepts_both_formats_and_nothing_in_between():
    key = Ed25519PrivateKey.generate()
    trusted = public_hex(key.public_key())
    ok = lambda **c: verify_assessment(_signed_body(key, **c), trusted).valid  # noqa: E731
    assert ok()
    assert ok(config_sha256="c" * 64)
    assert ok(schema=SCHEMA_V0_2, config_sha256=...)            # records issued before v0.3
    assert not ok(schema=SCHEMA_V0_2)                           # v0.2 with the new field
    assert not ok(config_sha256=...)                            # v0.3 without it
    assert not ok(schema=SCHEMA_V0_4)                           # v0.4 needs its identity field
    assert ok(schema=SCHEMA_V0_4, identity=None)
    assert not ok(identity=None)                                # v0.3 with a v0.4 field
    assert not ok(schema=SCHEMA, identity=None)                 # v0.5 needs its control field
    assert ok(schema=SCHEMA, identity=None, control=None)
    assert not ok(schema=SCHEMA_V0_4, identity=None, control=None)   # v0.4 with a v0.5 field
    assert not ok(schema="ai4.authority.assessment.v0.6")
    assert not ok(schema="ai4.authority.assessment.v0.1", config_sha256=...)
    assert not ok(schema=None)
    assert not ok(schema=["ai4.authority.assessment.v0.3"])
    for bad in ("C" * 64, "c" * 63, "", 0, False, [], {}):
        assert not ok(config_sha256=bad)
    assert not ok(execution_authorized=True)


def test_v0_2_record_stays_usable_in_context_checks():
    key = Ed25519PrivateKey.generate()
    record = _signed_body(key, schema=SCHEMA_V0_2, config_sha256=...)
    result = verify_bound_assessment(record, public_hex(key.public_key()),
                                     expected_tenant="pilot", expected_principal="pilot-agent")
    assert result.usable


# ---- the client and the MCP bridge with a customer's own tools ------------------

def _client_for(cfg, api_key=KEY, **settings):
    server = TestClient(create_authority_app(cfg))

    def responder(request):
        response = server.request(request.method, request.url.path, headers=dict(request.headers),
                                  content=request.content)
        return httpx.Response(response.status_code, json=response.json())

    return AuthorityClient(
        api_key=api_key, trusted_signer_hex=public_hex(cfg.signing_key.public_key()),
        transport=httpx.MockTransport(responder), **settings)


REFUND = {"order_id": "A17", "amount_minor": "4200", "currency": "USD"}


def test_client_with_customer_file_judges_customer_tools(tmp_path):
    acme, cfg = _acme_cfg(tmp_path)
    settings = customer_tools({"AI4_AUTHORITY_TENANT_FILE": str(ACME)}, "acme-example")
    assert settings["expected_config_sha256"] == acme.config_sha256
    with _client_for(cfg, expected_tenant="acme-example", expected_principal="support-bot",
                     **settings) as client:
        result = client.evaluate(request_id="req-client-0001", tool="refund_payment", args=REFUND)
        body = result["assessment"]["body"]
        assert (body["decision"], body["action"]["target"]) == ("REQUIRE_APPROVAL", "USD")
        assert body["config_sha256"] == acme.config_sha256 and result["execution_authorized"] is False
        with pytest.raises(ToolError):                 # demo tools do not exist for this customer
            client.evaluate(request_id="req-client-0002", tool="run_tests", args={})


def test_client_without_customer_file_still_refuses_customer_tools(tmp_path):
    _acme, cfg = _acme_cfg(tmp_path)
    assert customer_tools({}, "acme-example") == {}
    with _client_for(cfg, expected_tenant="acme-example", expected_principal="support-bot") as client:
        with pytest.raises(ToolError):
            client.evaluate(request_id="req-client-0003", tool="refund_payment", args=REFUND)


def test_client_refuses_a_record_issued_under_another_file_or_the_demo(tmp_path):
    acme = load_tenant_file(ACME)
    pinned = dict(expected_tenant="acme-example", expected_principal="support-bot",
                  build_action=acme.build_action, expected_config_sha256=acme.config_sha256)
    # The service runs the same tools and policy but reports a different file.
    _a, other = _acme_cfg(tmp_path, "other", config_sha256="d" * 64)
    _b, none = _acme_cfg(tmp_path, "none", config_sha256=None)
    for cfg in (other, none):
        with _client_for(cfg, **pinned) as client:
            with pytest.raises(AuthorityClientError):
                client.evaluate(request_id="req-client-0004", tool="refund_payment", args=REFUND)
    # A client that pins nothing accepts either, as before.
    with _client_for(other, expected_tenant="acme-example", expected_principal="support-bot",
                     build_action=acme.build_action) as client:
        assert client.evaluate(request_id="req-client-0005", tool="refund_payment", args=REFUND)
    with pytest.raises(ValueError):
        AuthorityClient(api_key=KEY, trusted_signer_hex="a" * 64, expected_tenant="t",
                        expected_principal="p", expected_config_sha256="XYZ")


def test_bridge_settings_refuse_a_wrong_or_relative_customer_file(tmp_path):
    with pytest.raises(ValueError):
        customer_tools({"AI4_AUTHORITY_TENANT_FILE": str(ACME)}, "pilot")
    with pytest.raises(ValueError):
        customer_tools({"AI4_AUTHORITY_TENANT_FILE": "examples/tenants/acme-example.json"}, "acme-example")
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError):
        customer_tools({"AI4_AUTHORITY_TENANT_FILE": str(broken)}, "acme-example")


def test_mcp_bridge_judges_customer_tools(tmp_path):
    pytest.importorskip("mcp", reason="install optional [mcp] SDK to exercise protocol")
    import anyio
    from mcp import Client
    from gate_demo.authority_mcp import create_mcp_server

    acme, cfg = _acme_cfg(tmp_path)
    settings = customer_tools({"AI4_AUTHORITY_TENANT_FILE": str(ACME)}, "acme-example")

    async def run():
        with _client_for(cfg, expected_tenant="acme-example", expected_principal="support-bot",
                         **settings) as authority:
            async with Client(create_mcp_server(authority)) as session:
                good = await session.call_tool("evaluate_action", {
                    "request_id": "req-mcp-0001", "tool": "refund_payment", "args": REFUND})
                bad = await session.call_tool("evaluate_action", {
                    "request_id": "req-mcp-0002", "tool": "run_tests", "args": {}})
                return good.structured_content, bad.structured_content

    good, bad = anyio.run(run)
    assert good["status"] == "assessed" and good["decision"] == "REQUIRE_APPROVAL"
    assert good["execution_authorized"] is False
    assert good["assessment"]["body"]["config_sha256"] == acme.config_sha256
    assert bad["status"] == "unavailable" and bad["decision"] == "DENY"
    assert bad["execution_authorized"] is False


def test_startup_settings_carry_the_fingerprint():
    settings = tenant_settings({"AI4_AUTHORITY_TENANT_FILE": str(ACME)})
    assert settings["config_sha256"] == load_tenant_file(ACME).config_sha256
    assert "config_sha256" not in tenant_settings({})


# ---- configuration files must belong to the operator -----------------------------

def _private_copy(tmp_path, source=ACME, name="tenant.json"):
    path = tmp_path / name
    path.write_bytes(source.read_bytes())
    os.chmod(path, 0o600)
    return path


def test_operator_file_is_read_when_safe(tmp_path):
    path = _private_copy(tmp_path)
    assert read_operator_file(str(path), 1 << 20) == ACME.read_bytes()
    os.chmod(path, 0o644)                                # readable by others is fine
    assert read_operator_file(str(path), 1 << 20) == ACME.read_bytes()
    strict = tenant_settings({"AI4_AUTHORITY_TENANT_FILE": str(path)}, operator_files_only=True)
    assert strict["tenant"] == "acme-example"


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o666, 0o660])
def test_operator_file_writable_by_others_is_refused(tmp_path, mode):
    path = _private_copy(tmp_path)
    os.chmod(path, mode)
    with pytest.raises(ValueError):
        read_operator_file(str(path), 1 << 20)
    with pytest.raises(ValueError):
        tenant_settings({"AI4_AUTHORITY_TENANT_FILE": str(path)}, operator_files_only=True)


@pytest.mark.parametrize("mode", [0o770, 0o707, 0o777, 0o1777])
def test_operator_file_in_a_folder_others_can_write_is_refused(tmp_path, mode):
    folder = tmp_path / "conf"
    folder.mkdir()
    path = _private_copy(folder)
    os.chmod(folder, mode)
    try:
        with pytest.raises(ValueError):
            read_operator_file(str(path), 1 << 20)
    finally:
        os.chmod(folder, 0o700)
    assert read_operator_file(str(path), 1 << 20)


def test_operator_file_owned_by_another_account_is_refused(tmp_path, monkeypatch):
    path = _private_copy(tmp_path)
    if os.geteuid() == 0:
        os.chown(path, 12345, -1)                        # really owned by someone else
    else:
        monkeypatch.setattr(os, "geteuid", lambda: 4242)  # we are no longer its owner
    with pytest.raises(ValueError, match="owned by"):
        read_operator_file(str(path), 1 << 20)


def test_operator_folder_owned_by_another_account_is_refused(tmp_path, monkeypatch):
    folder = tmp_path / "conf"
    folder.mkdir(mode=0o700)
    path = _private_copy(folder)
    if os.geteuid() != 0:
        pytest.skip("needs root to hand a folder to another account")
    os.chown(folder, 12345, -1)
    with pytest.raises(ValueError, match="folder"):
        read_operator_file(str(path), 1 << 20)


def test_operator_file_checks_follow_links_and_reject_non_files(tmp_path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real = _private_copy(real_dir)
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert read_operator_file(str(link), 1 << 20)        # a link to a safe file in a safe folder
    os.chmod(real, 0o666)
    with pytest.raises(ValueError):                       # the target decides, not the link
        read_operator_file(str(link), 1 << 20)
    os.chmod(real, 0o600)
    os.chmod(real_dir, 0o777)
    try:
        with pytest.raises(ValueError):                   # the target's folder decides too
            read_operator_file(str(link), 1 << 20)
    finally:
        os.chmod(real_dir, 0o700)
    with pytest.raises(ValueError):
        read_operator_file(str(tmp_path), 1 << 20)        # a folder
    with pytest.raises(ValueError):
        read_operator_file(str(tmp_path / "absent.json"), 1 << 20)
    with pytest.raises(ValueError):
        read_operator_file(str(real), 10)                 # larger than the limit


def test_key_file_goes_through_the_same_check(tmp_path):
    path = tmp_path / "keys.json"
    key, _entry = add_key(path, tenant="acme-example", principal="support-bot")
    env = {"AI4_AUTHORITY_KEYS_FILE": str(path)}
    assert access_settings(env, "acme-example")["key_hashes"] == {hash_key(key): "support-bot"}
    os.chmod(tmp_path, 0o777)
    try:
        with pytest.raises(ValueError):
            access_settings(env, "acme-example")
    finally:
        os.chmod(tmp_path, 0o700)


# ---- settings are checked before anything is created ------------------------------

@pytest.mark.parametrize("settings", [
    ("pilot", "pilot-agent", "short", {}, None, "/abs/db.sqlite"),
    ("pilot", "bad name", KEY, {}, None, "/abs/db.sqlite"),
    ("bad/tenant", "pilot-agent", KEY, {}, None, "/abs/db.sqlite"),
    ("pilot", "pilot-agent", KEY, {}, None, ""),
    ("pilot", "pilot-agent", KEY, {}, None, ":memory:"),
    ("pilot", "pilot-agent", KEY, {}, "nothex", "/abs/db.sqlite"),
    ("pilot", "pilot-agent", KEY, {hash_key(KEY_A): "agent-a"}, None, "/abs/db.sqlite"),
    ("pilot", "", "", {}, None, "/abs/db.sqlite"),
    ("pilot", "", "", {"zz": "agent-a"}, None, "/abs/db.sqlite"),
    ("pilot", "", "", [("x", "y")], None, "/abs/db.sqlite"),
    ("pilot", None, KEY, {}, None, "/abs/db.sqlite"),
    ("pilot", "pilot-agent", KEY, {}, None, None),
])
def test_bad_settings_are_refused_by_the_shared_check(settings):
    with pytest.raises(ValueError):
        check_access_settings(*settings)


def test_good_settings_pass_the_shared_check():
    check_access_settings("pilot", "pilot-agent", KEY, {}, None, "/abs/db.sqlite")
    check_access_settings("pilot", "", "", {hash_key(KEY_A): "agent-a"}, "c" * 64, "/abs/db.sqlite")


@pytest.mark.parametrize("raw", ["", "0", "65536", "-1", "8777 ", "http", "８７７７", "1e3"])
def test_bad_port_is_refused(raw):
    with pytest.raises(ValueError):
        _port({"AI4_AUTHORITY_PORT": raw})


def test_port_defaults_and_parses():
    assert _port({}) == 8777 and _port({"AI4_AUTHORITY_PORT": "9000"}) == 9000


def test_real_one_key_startup_leaves_nothing_behind_on_bad_settings(tmp_path, monkeypatch, reviewed_private_packages):
    """Needs the real checker and meter packages; skipped where they are absent."""
    from gate_demo.authority_server import create_from_environment

    state = tmp_path / "state"
    for name in list(os.environ):
        if name.startswith("AI4_AUTHORITY_"):
            monkeypatch.delenv(name)
    good = {
        "AI4_AUTHORITY_API_KEY": KEY,
        "AI4_AUTHORITY_DB": str(state / "a.sqlite"), "AI4_AUTHORITY_METER_DIR": str(state / "meter"),
        "AI4_AUTHORITY_SIGNING_KEY_FILE": str(state / "sign.key"),
        "AI4_AUTHORITY_METER_KEY_FILE": str(state / "meter.key"),
    }
    for name, value in good.items():
        monkeypatch.setenv(name, value)
    for name, value in [
        ("AI4_AUTHORITY_API_KEY", "short"), ("AI4_AUTHORITY_PRINCIPAL", "bad name"),
        ("AI4_AUTHORITY_TENANT", "bad/tenant"), ("AI4_AUTHORITY_PORT", "http"),
        ("AI4_AUTHORITY_DB", "relative.sqlite"), ("AI4_AUTHORITY_DB", good["AI4_AUTHORITY_METER_DIR"]),
    ]:
        with monkeypatch.context() as patch:
            patch.setenv(name, value)
            with pytest.raises(ValueError):
                create_from_environment()
        assert not state.exists(), name
    app = create_from_environment()
    assert app.state.port == 8777 and state.exists()
    client = TestClient(app)
    response = client.post("/v1/evaluate", json={"tool": "run_tests", "args": {}},
                           headers={"Authorization": "Bearer " + KEY, "Idempotency-Key": "req-real-0001"})
    assert response.status_code == 200
    assert response.json()["assessment"]["body"]["config_sha256"] is None


# ---- metering is bound to the authenticated agent -----------------------------------

def _registry_cfg(tmp_path):
    return _cfg(tmp_path, principal="", api_key="",
                key_hashes={hash_key(KEY_A): "agent-a", hash_key(KEY_B): "agent-b"})


def test_meter_event_is_derived_from_the_authenticated_agent(tmp_path):
    cfg = _registry_cfg(tmp_path)
    store = AssessmentStore(cfg)
    a = store.assess("req-meter-0001", "run_tests", {}, principal="agent-a")
    b = store.assess("req-meter-0001", "run_tests", {}, principal="agent-b")
    assert a["metering_receipt_id"] != b["metering_receipt_id"]
    assert len({event["event_id"] for event in cfg.meter.events}) == 2


@pytest.mark.parametrize("field,value", [
    ("principal", "agent-b"), ("tenant", "someone-else"), ("request_id", "req-meter-9999")])
def test_pending_row_naming_someone_else_is_never_metered(tmp_path, field, value):
    cfg = _registry_cfg(tmp_path)
    store = AssessmentStore(cfg)
    cfg.meter.fail = True
    with pytest.raises(MeteringUnavailable):               # leaves a pending, unmetered row
        store.assess("req-meter-0002", "run_tests", {}, principal="agent-a")
    cfg.meter.fail = False
    text = store.db.execute(
        "SELECT response_json FROM assessments WHERE principal='agent-a' AND request_id='req-meter-0002'"
    ).fetchone()[0]
    stored = json.loads(text)
    stored["body"][field] = value                          # a damaged or swapped stored row
    store.db.execute(
        "UPDATE assessments SET response_json=? WHERE principal='agent-a' AND request_id='req-meter-0002'",
        (json.dumps(stored),))
    with pytest.raises(MeteringUnavailable):
        store.assess("req-meter-0002", "run_tests", {}, principal="agent-a")
    assert cfg.meter.events == []                          # nobody was charged
    assert store.get("req-meter-0002", principal="agent-a") is None


@pytest.mark.parametrize("text", ["[]", "{}", '{"body": 7}', '"x"'])
def test_pending_row_that_is_not_a_record_is_never_metered(tmp_path, text):
    cfg = _registry_cfg(tmp_path)
    store = AssessmentStore(cfg)
    cfg.meter.fail = True
    with pytest.raises(MeteringUnavailable):
        store.assess("req-meter-0003", "run_tests", {}, principal="agent-a")
    cfg.meter.fail = False
    store.db.execute("UPDATE assessments SET response_json=? WHERE request_id='req-meter-0003'", (text,))
    with pytest.raises(MeteringUnavailable):
        store.assess("req-meter-0003", "run_tests", {}, principal="agent-a")
    assert cfg.meter.events == []


def test_untouched_pending_row_is_metered_once_on_retry(tmp_path):
    cfg = _registry_cfg(tmp_path)
    store = AssessmentStore(cfg)
    cfg.meter.fail = True
    with pytest.raises(MeteringUnavailable):
        store.assess("req-meter-0004", "run_tests", {}, principal="agent-a")
    cfg.meter.fail = False
    first = store.assess("req-meter-0004", "run_tests", {}, principal="agent-a")
    again = store.assess("req-meter-0004", "run_tests", {}, principal="agent-a")
    assert first == again and len(cfg.meter.events) == 1


# ---- the key tool ------------------------------------------------------------------------

def test_key_tool_refuses_a_symlinked_key_file(tmp_path):
    real = tmp_path / "real.json"
    add_key(real, tenant="acme-example", principal="support-bot")
    before = real.read_bytes()
    link = tmp_path / "keys.json"
    link.symlink_to(real)
    with pytest.raises(KeyFileError):
        add_key(link, tenant="acme-example", principal="billing-bot")
    with pytest.raises(KeyFileError):
        remove_key(link, load_key_file(real).entries[0].key_id)
    assert link.is_symlink() and real.read_bytes() == before
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "nowhere.json")
    with pytest.raises(KeyFileError):
        add_key(dangling, tenant="acme-example", principal="support-bot")
    assert not (tmp_path / "nowhere.json").exists()


def test_key_tool_reports_a_missing_folder_plainly(tmp_path, capsys):
    target = tmp_path / "no-such-folder" / "keys.json"
    code = authority_keys.main(["add", "--file", str(target), "--tenant", "acme-example",
                                "--principal", "support-bot"])
    captured = capsys.readouterr()
    assert code == 2 and "folder" in captured.err and "Traceback" not in captured.err
    assert captured.out == "" and not target.parent.exists()
    assert authority_keys.main(["list", "--file", str(target)]) == 2
    assert authority_keys.main(["remove", "--file", str(target), "--key-id", "0" * 12]) == 2
    with pytest.raises(KeyFileError):
        add_key(tmp_path, tenant="acme-example", principal="support-bot")   # a folder, not a file


def test_key_tool_still_writes_owner_only(tmp_path):
    path = tmp_path / "keys.json"
    add_key(path, tenant="acme-example", principal="support-bot")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


# ---- the quickstart example ----------------------------------------------------------------

def test_quickstart_example_judges_a_customer_call(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "authority_customer_client", ROOT / "examples" / "authority_customer_client.py")
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)

    assert example.parse_args(["refund_payment", "order_id=A17", "currency=USD", "amount_minor=4200"]) == (
        "refund_payment", REFUND)
    assert example.parse_args(["lookup_order", "order_id=a=b"]) == ("lookup_order", {"order_id": "a=b"})
    for bad in ([], ["t", "novalue"], ["t", "=x"], ["t", "a=1", "a=2"]):
        with pytest.raises(SystemExit):
            example.parse_args(bad)

    acme, cfg = _acme_cfg(tmp_path)
    settings = customer_tools({"AI4_AUTHORITY_TENANT_FILE": str(ACME)}, "acme-example")
    with _client_for(cfg, expected_tenant="acme-example", expected_principal="support-bot",
                     **settings) as client:
        usd = example.judge(client, "refund_payment", REFUND, "req-quick-0001")
        eur = example.judge(client, "refund_payment", {**REFUND, "currency": "EUR"}, "req-quick-0002")
    assert (usd["decision"], usd["target"], usd["agent"]) == ("REQUIRE_APPROVAL", "USD", "support-bot")
    assert usd["customer_file_sha256"] == acme.config_sha256 and usd["execution_authorized"] is False
    assert (eur["decision"], eur["reason_code"]) == ("DENY", "POLICY_DENY")


# ---- review fixes: failed starts leave nothing, verify honours the pin, key file group ------

from gate_demo.authority_server import (  # noqa: E402
    _absent_roots, _remove_created, check_existing_state,
)
from gate_demo.keys import load_or_create  # noqa: E402


def _state_paths(root):
    return (str(root / "a.sqlite"), str(root / "meter"), str(root / "sign.key"), str(root / "meter.key"))


def test_existing_state_check_accepts_fresh_and_healthy_state(tmp_path):
    fresh = tmp_path / "not" / "yet" / "there"
    check_existing_state(*_state_paths(fresh))
    assert not (tmp_path / "not").exists()                 # the check creates nothing
    healthy = tmp_path / "healthy"
    healthy.mkdir()
    cfg = _cfg(tmp_path, db_path=str(healthy / "a.sqlite"))
    AssessmentStore(cfg).assess("req-state-0001", "run_tests", {})
    load_or_create(healthy / "sign.key")
    load_or_create(healthy / "meter.key")
    (healthy / "meter").mkdir()
    check_existing_state(*_state_paths(healthy))
    (healthy / "empty.sqlite").write_bytes(b"")           # SQLite treats an empty file as new
    check_existing_state(str(healthy / "empty.sqlite"), *_state_paths(healthy)[1:])


def _breakages():
    def db_is_folder(root):
        (root / "a.sqlite").mkdir(parents=True)
    def db_is_not_sqlite(root):
        root.mkdir(parents=True)
        (root / "a.sqlite").write_text("this is not a database, it is a text file")
    def db_is_dangling_link(root):
        root.mkdir(parents=True)
        (root / "a.sqlite").symlink_to(root / "nowhere")
    def meter_is_file(root):
        root.mkdir(parents=True)
        (root / "meter").write_text("x")
    def signing_key_corrupt(root):
        root.mkdir(parents=True)
        # Header split so the repository's no-committed-keys check does not see a key here.
        (root / "sign.key").write_text("-----BEGIN " + "PRIVATE KEY-----\nnope\n")
    def meter_key_corrupt(root):
        root.mkdir(parents=True)
        (root / "meter.key").write_bytes(b"\x00\x01\x02")
    def signing_key_is_folder(root):
        (root / "sign.key").mkdir(parents=True)
    def signing_key_wrong_type(root):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        root.mkdir(parents=True)
        (root / "sign.key").write_bytes(X25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    def parent_is_file(root):
        root.parent.mkdir(parents=True, exist_ok=True)
        root.write_text("a file where the state folder should be")
    return {f.__name__: f for f in (
        db_is_folder, db_is_not_sqlite, db_is_dangling_link, meter_is_file, signing_key_corrupt,
        meter_key_corrupt, signing_key_is_folder, signing_key_wrong_type, parent_is_file)}


def _snapshot(root):
    if not root.exists() and not root.is_symlink():
        return None
    if root.is_file() or root.is_symlink():
        return ("file", root.read_bytes() if root.is_file() else os.readlink(root))
    return sorted((str(p.relative_to(root)), p.is_dir(), p.read_bytes() if p.is_file() else None)
                  for p in root.rglob("*"))


@pytest.mark.parametrize("name", sorted(_breakages()))
def test_existing_state_check_refuses_unusable_state_and_changes_nothing(tmp_path, name):
    root = tmp_path / "state"
    _breakages()[name](root)
    before = _snapshot(root)
    with pytest.raises(ValueError):
        check_existing_state(*_state_paths(root))
    assert _snapshot(root) == before


def test_rollback_removes_only_what_was_absent(tmp_path):
    kept = tmp_path / "kept"
    kept.mkdir()
    (kept / "old.key").write_text("old")
    roots = _absent_roots([str(kept / "old.key"), str(kept / "new.key"),
                           str(tmp_path / "new" / "deep" / "a.sqlite"), str(tmp_path / "new" / "meter")])
    assert roots == [kept / "new.key", tmp_path / "new"]
    (kept / "new.key").write_text("new")
    (tmp_path / "new" / "deep").mkdir(parents=True)
    (tmp_path / "new" / "deep" / "a.sqlite").write_text("db")
    _remove_created(roots)
    assert (kept / "old.key").read_text() == "old"
    assert not (kept / "new.key").exists() and not (tmp_path / "new").exists()
    _remove_created(roots)                                 # nothing left: still no error
    assert _absent_roots([str(kept / "old.key")]) == []


def _real_env(monkeypatch, state, **extra):
    for name in list(os.environ):
        if name.startswith("AI4_AUTHORITY_"):
            monkeypatch.delenv(name)
    db, meter, sign, meter_key = _state_paths(state)
    env = {"AI4_AUTHORITY_DB": db, "AI4_AUTHORITY_METER_DIR": meter,
           "AI4_AUTHORITY_SIGNING_KEY_FILE": sign, "AI4_AUTHORITY_METER_KEY_FILE": meter_key, **extra}
    for name, value in env.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("setup", ["one-key", "key-file"])
@pytest.mark.parametrize("name", sorted(_breakages()))
def test_real_start_on_unusable_state_leaves_the_disk_as_found(tmp_path, monkeypatch, setup, name, reviewed_private_packages):
    """Needs the real checker and meter packages; skipped where they are absent."""
    from gate_demo.authority_server import create_from_environment

    state = tmp_path / "state"
    if setup == "one-key":
        _real_env(monkeypatch, state, AI4_AUTHORITY_API_KEY=KEY)
    else:
        conf = tmp_path / "conf"
        conf.mkdir(mode=0o700)
        tenant_file = _private_copy(conf)
        add_key(conf / "keys.json", tenant="acme-example", principal="support-bot")
        _real_env(monkeypatch, state, AI4_AUTHORITY_TENANT_FILE=str(tenant_file),
                  AI4_AUTHORITY_KEYS_FILE=str(conf / "keys.json"))
    _breakages()[name](state)
    before = _snapshot(state)
    with pytest.raises(ValueError):
        create_from_environment()
    assert _snapshot(state) == before                      # no key, ledger or database was added


def test_real_start_that_fails_late_removes_what_it_created(tmp_path, monkeypatch, reviewed_private_packages):
    """A failure after keys and ledger exist (here: the app factory) is rolled back."""
    from gate_demo import authority_server

    state = tmp_path / "state"
    _real_env(monkeypatch, state, AI4_AUTHORITY_API_KEY=KEY)

    def explode(_cfg_, **_settings):
        assert (state / "sign.key").exists() and (state / "meter").is_dir()
        raise RuntimeError("simulated late failure")

    with monkeypatch.context() as patch:
        patch.setattr(authority_server, "create_authority_app", explode)
        with pytest.raises(RuntimeError):
            authority_server.create_from_environment()
    assert not state.exists()

    # With state already present, a late failure removes nothing that was there.
    authority_server.create_from_environment()
    before = _snapshot(state)
    assert before
    with monkeypatch.context() as patch:
        patch.setattr(authority_server, "create_authority_app", explode)
        with pytest.raises(RuntimeError):
            authority_server.create_from_environment()
    after = dict((name, data) for name, _d, data in _snapshot(state))
    for name, _is_dir, data in before:
        if not name.endswith(("-wal", "-shm")):
            assert name in after
    assert (state / "sign.key").read_bytes() == dict((n, d) for n, _x, d in before)["sign.key"]


def test_verify_honours_a_pinned_customer_file(tmp_path):
    acme = load_tenant_file(ACME)
    _a, right = _acme_cfg(tmp_path, "right")
    _b, wrong = _acme_cfg(tmp_path, "wrong", signing_key=right.signing_key, config_sha256="d" * 64)
    _c, demo = _acme_cfg(tmp_path, "demo", signing_key=right.signing_key, config_sha256=None)
    records = {name: AssessmentStore(cfg).assess("req-verify-0001", "refund_payment", REFUND)["assessment"]
               for name, cfg in (("right", right), ("wrong", wrong), ("demo", demo))}
    base = dict(expected_tenant="acme-example", expected_principal="support-bot",
                build_action=acme.build_action)
    with _client_for(right, **base, expected_config_sha256=acme.config_sha256) as pinned:
        assert pinned.verify_decision(records["right"]) is True
        for name in ("wrong", "demo"):
            details = pinned.verify_decision_details(records[name])
            assert pinned.verify_decision(records[name]) is False
            assert details.signature_valid and details.principal_bound and not details.usable
            assert details.execution_authorized is False
        for junk in (None, {}, [], {"body": {"config_sha256": acme.config_sha256}}, "x"):
            assert pinned.verify_decision(junk) is False   # unverified input is never read as a match
    with _client_for(right, **base) as unpinned:           # no pin: behaviour as before
        assert all(unpinned.verify_decision(record) for record in records.values())


def test_mcp_verify_honours_a_pinned_customer_file(tmp_path):
    pytest.importorskip("mcp", reason="install optional [mcp] SDK to exercise protocol")
    import anyio
    from mcp import Client
    from gate_demo.authority_mcp import create_mcp_server

    acme, right = _acme_cfg(tmp_path, "right")
    _b, wrong = _acme_cfg(tmp_path, "wrong", signing_key=right.signing_key, config_sha256="d" * 64)
    good = AssessmentStore(right).assess("req-mcpv-0001", "refund_payment", REFUND)["assessment"]
    other = AssessmentStore(wrong).assess("req-mcpv-0001", "refund_payment", REFUND)["assessment"]
    settings = customer_tools({"AI4_AUTHORITY_TENANT_FILE": str(ACME)}, "acme-example")

    async def run():
        with _client_for(right, expected_tenant="acme-example", expected_principal="support-bot",
                         **settings) as authority:
            async with Client(create_mcp_server(authority)) as session:
                one = await session.call_tool("verify_decision", {"assessment": good})
                two = await session.call_tool("verify_decision", {"assessment": other})
                return one.structured_content, two.structured_content

    one, two = anyio.run(run)
    assert one["usable"] is True and two["usable"] is False
    assert two["signature_valid"] is True and two["execution_authorized"] is False


def test_key_tool_keeps_group_read_but_never_adds_more(tmp_path):
    path = tmp_path / "keys.json"
    add_key(path, tenant="acme-example", principal="support-bot")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600    # new file: owner only
    os.chmod(path, 0o640)                                  # operator opens it to the service's group
    add_key(path, tenant="acme-example", principal="billing-bot")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    remove_key(path, load_key_file(path).entries[0].key_id)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    os.chmod(path, 0o666)                                  # sloppy permissions are not carried over
    add_key(path, tenant="acme-example", principal="other-bot")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    os.chmod(path, 0o604)
    add_key(path, tenant="acme-example", principal="fourth-bot")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_key_tool_keeps_the_files_group(tmp_path):
    if os.geteuid() != 0:
        pytest.skip("needs root to give the file to another group")
    path = tmp_path / "keys.json"
    add_key(path, tenant="acme-example", principal="support-bot")
    os.chown(path, -1, 54321)
    os.chmod(path, 0o640)
    add_key(path, tenant="acme-example", principal="billing-bot")
    info = os.stat(path)
    assert (info.st_gid, stat.S_IMODE(info.st_mode), info.st_uid) == (54321, 0o640, 0)


def test_service_main_sets_a_private_umask(monkeypatch):
    import sys
    import types
    from gate_demo import authority_server

    seen = {}
    fake = types.SimpleNamespace(run=lambda app, host, port: seen.update(host=host, port=port, umask=os.umask(0o022)))
    monkeypatch.setitem(sys.modules, "uvicorn", fake)
    monkeypatch.setattr(authority_server, "create_from_environment",
                        lambda: types.SimpleNamespace(state=types.SimpleNamespace(port=8777)))
    previous = os.umask(0o022)
    try:
        authority_server.main()
    finally:
        os.umask(previous)
    assert seen == {"host": "127.0.0.1", "port": 8777, "umask": 0o077}


# ---- second review fix: rollback inside state that already existed ---------------------------

from gate_demo.authority_server import _remove_new_entries, _tree  # noqa: E402


def test_new_entries_inside_an_existing_folder_are_removed_and_old_ones_kept(tmp_path):
    meter = tmp_path / "meter"
    assert _tree(str(meter)) is None
    _remove_new_entries(str(meter), None)                  # absent before: nothing to do here
    (meter / "old" / "deep").mkdir(parents=True)
    (meter / "old" / "deep" / "kept.txt").write_text("kept")
    (meter / "ledger.jsonl").write_text("line\n")
    before = _tree(str(meter))
    snapshot = _snapshot(meter)
    (meter / "receipts" / "nested").mkdir(parents=True)
    (meter / "receipts" / "nested" / "r.json").write_text("{}")
    (meter / "old" / "added.txt").write_text("new")
    (meter / "link").symlink_to(meter / "old")
    _remove_new_entries(str(meter), before)
    assert _snapshot(meter) == snapshot
    _remove_new_entries(str(meter), before)                # idempotent
    assert _snapshot(meter) == snapshot
    link = tmp_path / "meter-link"
    link.symlink_to(meter)
    assert _tree(str(link)) is None                        # a linked folder is never cleaned


def _late_failure_states():
    def empty_meter_folder(root):
        (root / "meter").mkdir(parents=True)
    def meter_folder_with_content(root):
        (root / "meter" / "unrelated").mkdir(parents=True)
        (root / "meter" / "unrelated" / "note.txt").write_text("leave me")
    def empty_meter_and_empty_database(root):
        (root / "meter").mkdir(parents=True)
        (root / "a.sqlite").write_bytes(b"")
    def existing_keys_only(root):
        root.mkdir(parents=True)
        load_or_create(root / "sign.key")
        load_or_create(root / "meter.key")
    def nothing(root):
        pass
    def empty_state_folder(root):
        root.mkdir(parents=True)
    return {f.__name__: f for f in (
        empty_meter_folder, meter_folder_with_content, empty_meter_and_empty_database,
        existing_keys_only, nothing, empty_state_folder)}


def _modes(root):
    if not root.exists():
        return None
    return sorted((str(p.relative_to(root)), stat.S_IMODE(p.lstat().st_mode), p.lstat().st_uid)
                  for p in [root, *root.rglob("*")])


@pytest.mark.parametrize("setup", ["one-key", "key-file"])
@pytest.mark.parametrize("failure", ["app-factory", "corrupt-database-body"])
@pytest.mark.parametrize("name", sorted(_late_failure_states()))
def test_real_late_failure_leaves_pre_existing_state_exactly_as_found(
        tmp_path, monkeypatch, setup, failure, name, reviewed_private_packages):
    """Needs the real checker and meter packages; skipped where they are absent."""
    from gate_demo import authority_server

    state = tmp_path / "state"
    if setup == "one-key":
        _real_env(monkeypatch, state, AI4_AUTHORITY_API_KEY=KEY)
    else:
        conf = tmp_path / "conf"
        conf.mkdir(mode=0o700)
        tenant_file = _private_copy(conf)
        add_key(conf / "keys.json", tenant="acme-example", principal="support-bot")
        _real_env(monkeypatch, state, AI4_AUTHORITY_TENANT_FILE=str(tenant_file),
                  AI4_AUTHORITY_KEYS_FILE=str(conf / "keys.json"))
    _late_failure_states()[name](state)

    if failure == "corrupt-database-body":
        if (state / "a.sqlite").exists():
            pytest.skip("this state already defines the database file")
        state.mkdir(parents=True, exist_ok=True)
        # Passes the header check, then fails when SQLite actually opens it.
        (state / "a.sqlite").write_bytes(b"SQLite format 3\x00" + b"\xff" * 4096)
        expected = Exception
    else:
        def explode(_cfg_, **_settings):
            raise RuntimeError("simulated late failure")
        monkeypatch.setattr(authority_server, "create_authority_app", explode)
        expected = RuntimeError

    before, modes = _snapshot(state), _modes(state)
    with pytest.raises(expected):
        authority_server.create_from_environment()
    assert _snapshot(state) == before
    assert _modes(state) == modes


def test_a_fifo_at_a_configuration_path_is_refused_without_waiting(tmp_path):
    fifo = tmp_path / "tenant.json"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(ValueError, match="regular file"):
        read_operator_file(str(fifo), 1 << 20)


# ---- release label on the health endpoint -------------------------------------------------

from gate_demo.authority_server import release_id  # noqa: E402


def test_health_reports_the_release_label_when_set(tmp_path):
    cfg = _cfg(tmp_path)
    assert TestClient(create_authority_app(cfg)).get("/v1/health").json() == {
        "ok": True, "environment": "pilot", "execution_enabled": False, "release": None}
    labelled = TestClient(create_authority_app(_cfg(tmp_path, "b"), release="b061dcd"))
    body = labelled.get("/v1/health").json()                # no key needed, nothing else revealed
    assert body == {"ok": True, "environment": "pilot", "execution_enabled": False, "release": "b061dcd"}


def test_release_label_must_look_like_a_commit():
    assert release_id({}) is None
    assert release_id({"AI4_AUTHORITY_RELEASE": "b061dcd"}) == "b061dcd"
    assert release_id({"AI4_AUTHORITY_RELEASE": "b" * 64}) == "b" * 64
    for bad in ("", "b061dc", "B061DCD", "main", "b061dcd\n", "<script>", "b" * 65, "v1.0.0"):
        with pytest.raises(ValueError):
            release_id({"AI4_AUTHORITY_RELEASE": bad})
