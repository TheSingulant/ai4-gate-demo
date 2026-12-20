"""Per-customer files: declared tools and policy for the Authority API.

Two things are proven here. First, the shipped demo file reproduces the
built-in tools and default policy exactly (same actions, same action hashes,
same policy hash, same decisions), so moving the demo onto a file changes
nothing. Second, a customer file can only describe: malformed or adversarial
files are refused at load, and nothing in a file is executed.
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore, _policy_digest
from gate_demo.authority_server import create_authority_app, tenant_settings
from gate_demo.canonical import action_hash
from gate_demo.policy import default_policy
from gate_demo.tenant_config import (
    MAX_FILE_BYTES, MAX_PARAMS, MAX_TOOLS, TenantConfigError,
    load_tenant_file, parse_tenant_config,
)
from gate_demo.tools import TOOLS, ToolError, build_action
from gate_verify.authority import verify_assessment

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "tenants" / "demo.json"
ACME = ROOT / "examples" / "tenants" / "acme-example.json"
KEY = "test-pilot-api-key-" + "X" * 40

DEMO_CALLS = [
    ("read_file", {"path": "src/app.py"}),
    ("write_file", {"path": "src/app.py", "content": "x = 1\n"}),
    ("write_file", {"path": "README.md", "content": "hello"}),
    ("run_tests", {}),
    ("run_python", {"path": "scripts/run.py"}),
    ("run_python", {"path": "evil.py"}),
    ("git_commit", {"message": "work"}),
    ("git_push", {"remote": "origin", "branch": "main", "commit": "a" * 40}),
    ("git_push", {"remote": "fork", "branch": "main", "commit": "a" * 40}),
    ("send_message", {"to": "team@example.test", "body": "hi"}),
    ("send_message", {"to": "other@example.test", "body": "hi"}),
    # Values that would be dangerous if the template were a format string.
    ("read_file", {"path": "{path}{0}{__class__}"}),
    ("git_push", {"remote": "{branch}", "branch": "{remote.__class__}", "commit": "}{"}),
]


def acme_data() -> dict:
    return json.loads(ACME.read_text(encoding="utf-8"))


# ---- the demo file is the built-in demo, exactly ---------------------------

def test_demo_file_declares_the_same_tools_as_the_built_ins():
    demo = load_tenant_file(DEMO)
    assert list(demo.tools) == list(TOOLS)
    for name, tool in TOOLS.items():
        assert demo.tools[name].params == tuple(tool.params)
        assert demo.tools[name].description == tool.description


@pytest.mark.parametrize("tool,args", DEMO_CALLS)
def test_demo_file_builds_identical_actions_and_hashes(tool, args):
    demo = load_tenant_file(DEMO)
    built_in = build_action(tool, args)
    from_file = demo.build_action(tool, args)
    assert from_file == built_in
    assert action_hash(from_file) == action_hash(built_in)


def test_demo_file_policy_is_the_default_policy():
    demo = load_tenant_file(DEMO)
    assert _policy_digest(demo.policy) == _policy_digest(default_policy())
    for tool, args in DEMO_CALLS:
        action = build_action(tool, args)
        assert demo.policy.evaluate(action) == default_policy().evaluate(action)


@pytest.mark.parametrize("tool,args", [
    ("nope", {}), (None, {}), (7, {}), ("read_file", []), ("read_file", {}),
    ("read_file", {"path": "a", "extra": "b"}), ("read_file", {"path": 1}),
    ("run_tests", {"x": "y"}),
])
def test_demo_file_refuses_the_same_bad_requests(tool, args):
    demo = load_tenant_file(DEMO)
    with pytest.raises(ToolError) as built_in:
        build_action(tool, args)
    with pytest.raises(ToolError) as from_file:
        demo.build_action(tool, args)
    assert str(from_file.value) == str(built_in.value)


# ---- a customer's own tools --------------------------------------------------

def test_customer_file_declares_its_own_tools_and_policy():
    acme = load_tenant_file(ACME)
    assert acme.tenant == "acme-example"
    assert "read_file" not in acme.tools
    cases = [
        ("lookup_order", {"order_id": "A17"}, "orders/A17", "allow"),
        ("refund_payment", {"order_id": "A17", "amount_minor": "4200", "currency": "USD"}, "USD", "needs_approval"),
        ("refund_payment", {"order_id": "A17", "amount_minor": "4200", "currency": "EUR"}, "EUR", "deny"),
        ("email_customer", {"template": "order_shipped", "order_id": "A17"}, "order_shipped", "allow"),
        ("email_customer", {"template": "win_back", "order_id": "A17"}, "win_back", "needs_approval"),
        ("delete_account", {"customer_id": "C9"}, "customers/C9", "deny"),
    ]
    for tool, args, target, decision in cases:
        action = acme.build_action(tool, args)
        assert action == {"tool": tool, "args": args, "target": target}
        assert acme.policy.evaluate(action).decision == decision
    with pytest.raises(ToolError):
        acme.build_action("read_file", {"path": "x"})


def test_template_substitutes_text_only_and_only_once():
    data = acme_data()
    data["tools"][0]["target"] = "a/{order_id}/b/{order_id}"
    cfg = parse_tenant_config(data)
    hostile = "{order_id}{0}{__import__('os')}%s\x00"
    action = cfg.build_action("lookup_order", {"order_id": hostile})
    assert action["target"] == f"a/{hostile}/b/{hostile}"


def test_fingerprint_is_stable_and_changes_with_content():
    first = parse_tenant_config(acme_data())
    reordered = json.loads(json.dumps(acme_data(), sort_keys=True))
    assert parse_tenant_config(reordered).config_sha256 == first.config_sha256
    changed = acme_data()
    changed["policy"]["rules"][0]["decision"] = "deny"
    assert parse_tenant_config(changed).config_sha256 != first.config_sha256
    assert len(first.config_sha256) == 64


# ---- malformed and adversarial files are refused ----------------------------

def _mutations():
    def m(fn):
        data = acme_data()
        fn(data)
        return data
    tool0 = lambda d: d["tools"][0]  # noqa: E731
    return {
        "not an object": [],
        "missing key": m(lambda d: d.pop("policy")),
        "extra key": m(lambda d: d.update(run="rm -rf /")),
        "wrong version": m(lambda d: d.update(version=2)),
        "bool version": m(lambda d: d.update(version=True)),
        "bad tenant": m(lambda d: d.update(tenant="../etc")),
        "empty tenant": m(lambda d: d.update(tenant="")),
        "tools not list": m(lambda d: d.update(tools={})),
        "no tools": m(lambda d: d.update(tools=[])),
        "too many tools": m(lambda d: d.update(tools=[
            {"name": f"t{i}", "params": [], "target": "x"} for i in range(MAX_TOOLS + 1)])),
        "tool not object": m(lambda d: d["tools"].append("x")),
        "tool extra key": m(lambda d: tool0(d).update(run="os.system")),
        "tool bad name": m(lambda d: tool0(d).update(name="Lookup-Order")),
        "tool star name": m(lambda d: tool0(d).update(name="*")),
        "duplicate tool": m(lambda d: d["tools"].append(copy.deepcopy(tool0(d)))),
        "long description": m(lambda d: tool0(d).update(description="x" * 201)),
        "params not list": m(lambda d: tool0(d).update(params="order_id")),
        "too many params": m(lambda d: tool0(d).update(params=[f"p{i}" for i in range(MAX_PARAMS + 1)])),
        "bad param name": m(lambda d: tool0(d).update(params=["order id"])),
        "duplicate param": m(lambda d: tool0(d).update(params=["order_id", "order_id"])),
        "missing target": m(lambda d: tool0(d).pop("target")),
        "empty target": m(lambda d: tool0(d).update(target="")),
        "long target": m(lambda d: tool0(d).update(target="x" * 257)),
        "undeclared placeholder": m(lambda d: tool0(d).update(target="{customer}")),
        "attribute placeholder": m(lambda d: tool0(d).update(target="{order_id.__class__}")),
        "index placeholder": m(lambda d: tool0(d).update(target="{order_id[0]}")),
        "format spec": m(lambda d: tool0(d).update(target="{order_id!r}")),
        "positional placeholder": m(lambda d: tool0(d).update(target="{0}")),
        "empty placeholder": m(lambda d: tool0(d).update(target="{}")),
        "stray open brace": m(lambda d: tool0(d).update(target="a{b")),
        "stray close brace": m(lambda d: tool0(d).update(target="a}b")),
        "escaped braces": m(lambda d: tool0(d).update(target="{{order_id}}")),
        "policy not object": m(lambda d: d.update(policy=[])),
        "policy bad version": m(lambda d: d["policy"].update(version=2)),
        "policy bad default": m(lambda d: d["policy"].update(default="maybe")),
        "policy unknown key": m(lambda d: d["policy"].update(exec="x")),
        "rule unknown tool": m(lambda d: d["policy"]["rules"][0].update(tool="read_file")),
        "rule unknown arg": m(lambda d: d["policy"]["rules"][0].update(args={"nope": "x"})),
        "rule non-text arg": m(lambda d: d["policy"]["rules"][0].update(args={"order_id": 1})),
        "rule bad decision": m(lambda d: d["policy"]["rules"][0].update(decision="ALLOW")),
    }


@pytest.mark.parametrize("name", sorted(_mutations()))
def test_malformed_customer_file_is_refused(name):
    with pytest.raises(TenantConfigError):
        parse_tenant_config(_mutations()[name])


def test_star_rule_is_allowed_and_checked():
    data = acme_data()
    data["policy"]["rules"].insert(0, {"tool": "*", "target": "customers/*", "decision": "deny"})
    cfg = parse_tenant_config(data)
    assert cfg.policy.evaluate(cfg.build_action("delete_account", {"customer_id": "C9"})).rule_index == 0


@pytest.mark.parametrize("raw", [
    b"", b"not json", b'{"version":1,"version":1}', b'{"version":1.0}', b"\xff\xfe",
    b'{"version":NaN}',
])
def test_file_must_be_strict_json(tmp_path, raw):
    path = tmp_path / "t.json"
    path.write_bytes(raw)
    with pytest.raises(TenantConfigError):
        load_tenant_file(path)


def test_duplicate_key_cannot_smuggle_a_second_policy(tmp_path):
    text = ACME.read_text(encoding="utf-8").rstrip().rstrip("}")
    text += ', "policy": {"version": 1, "default": "allow", "rules": []}}'
    path = tmp_path / "t.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(TenantConfigError):
        load_tenant_file(path)


def test_oversized_and_missing_files_are_refused(tmp_path):
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_FILE_BYTES + 1))
    with pytest.raises(TenantConfigError):
        load_tenant_file(big)
    with pytest.raises(TenantConfigError):
        load_tenant_file(tmp_path / "absent.json")
    with pytest.raises(TenantConfigError):
        load_tenant_file(tmp_path)


def test_loading_a_file_runs_nothing(tmp_path, monkeypatch):
    """A file full of things that look executable is inert data or refused."""
    import builtins
    import os
    import subprocess

    def boom(*_a, **_k):
        raise AssertionError("a customer file caused execution")

    data = acme_data()
    data["tools"][0]["description"] = "__import__('os').system('id')"
    data["policy"]["rules"][1]["reason"] = "{0.__class__.__mro__} $(id) `id`"
    path = tmp_path / "t.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    opened: list[str] = []
    real_open = builtins.open

    def spy_open(file, *a, **k):
        opened.append(str(file))
        return real_open(file, *a, **k)

    monkeypatch.setattr(os, "system", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(builtins, "eval", boom)
    monkeypatch.setattr(builtins, "exec", boom)
    monkeypatch.setattr(builtins, "open", spy_open)
    cfg = load_tenant_file(path)
    cfg.build_action("lookup_order", {"order_id": "/etc/passwd"})
    assert [p for p in opened if p != str(path)] == []
    assert not hasattr(cfg.tools["lookup_order"], "run")


# ---- through the service ------------------------------------------------------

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


def _cfg(tmp_path, name, **overrides):
    base = dict(
        tenant="pilot", principal="pilot-agent", api_key=KEY,
        db_path=str(tmp_path / f"{name}.sqlite"), signing_key=Ed25519PrivateKey.generate(),
        policy=default_policy(), meter=_Meter(), evaluator=lambda text: _report(),
    )
    base.update(overrides)
    return AssessmentConfig(**base)


def test_service_on_demo_file_signs_the_same_content_as_the_built_in_service(tmp_path):
    demo = load_tenant_file(DEMO)
    built_in = AssessmentStore(_cfg(tmp_path, "a"))
    from_file = AssessmentStore(_cfg(
        tmp_path, "b", tenant=demo.tenant, policy=demo.policy, build_action=demo.build_action))
    assert from_file.policy_hash == built_in.policy_hash
    same = ("schema", "tenant", "principal", "request_id", "action", "action_hash",
            "decision", "reason_code", "policy_sha256", "constrain_decision",
            "execution_authorized")
    seen = set()
    for index, (tool, args) in enumerate(DEMO_CALLS):
        rid = f"req-demo-{index:04d}"
        one = built_in.assess(rid, tool, args)["assessment"]["body"]
        two = from_file.assess(rid, tool, args)["assessment"]["body"]
        assert set(one) == set(two)
        for field in same:
            assert two[field] == one[field], field
        seen.add(one["decision"])
    assert len(seen) >= 3  # the comparison covered allow, refuse and needs-a-person


def test_service_on_customer_file_judges_customer_tools(tmp_path):
    acme = load_tenant_file(ACME)
    signing = Ed25519PrivateKey.generate()
    cfg = _cfg(tmp_path, "acme", tenant=acme.tenant, principal="support-bot", policy=acme.policy,
               build_action=acme.build_action, signing_key=signing)
    client = TestClient(create_authority_app(cfg))

    def post(rid, tool, args):
        return client.post("/v1/evaluate", json={"tool": tool, "args": args},
                           headers={"Authorization": "Bearer " + KEY, "Idempotency-Key": rid})

    ok = post("req-acme-0001", "refund_payment",
              {"order_id": "A17", "amount_minor": "4200", "currency": "USD"})
    assert ok.status_code == 200
    body = ok.json()
    assert body["execution_authorized"] is False
    assessment = body["assessment"]
    assert verify_assessment(assessment, signing.public_key().public_bytes_raw().hex()).valid
    signed = assessment["body"]
    assert signed["tenant"] == "acme-example"
    assert signed["action"]["tool"] == "refund_payment"
    assert signed["action"]["target"] == "USD"
    assert signed["execution_authorized"] is False

    # The built-in demo tools do not exist for this customer.
    assert post("req-acme-0002", "read_file", {"path": "x"}).status_code == 422
    assert post("req-acme-0003", "refund_payment", {"order_id": "A17"}).status_code == 422


# ---- how the service picks its configuration at startup ---------------------

def test_startup_without_a_customer_file_is_the_built_in_demo():
    settings = tenant_settings({})
    assert settings["tenant"] == "pilot" and "build_action" not in settings
    assert _policy_digest(settings["policy"]) == _policy_digest(default_policy())
    assert tenant_settings({"AI4_AUTHORITY_TENANT": "one"})["tenant"] == "one"


def test_startup_with_a_customer_file_uses_it():
    settings = tenant_settings({"AI4_AUTHORITY_TENANT_FILE": str(ACME)})
    assert settings["tenant"] == "acme-example"
    assert settings["build_action"]("lookup_order", {"order_id": "A1"})["target"] == "orders/A1"
    same = tenant_settings({"AI4_AUTHORITY_TENANT_FILE": str(ACME), "AI4_AUTHORITY_TENANT": "acme-example"})
    assert same["tenant"] == "acme-example"


def test_startup_refuses_bad_customer_file_settings(tmp_path):
    with pytest.raises(ValueError):
        tenant_settings({"AI4_AUTHORITY_TENANT_FILE": "examples/tenants/demo.json"})
    with pytest.raises(ValueError):
        tenant_settings({"AI4_AUTHORITY_TENANT_FILE": str(ACME), "AI4_AUTHORITY_TENANT": "pilot"})
    with pytest.raises(TenantConfigError):
        tenant_settings({"AI4_AUTHORITY_TENANT_FILE": str(tmp_path / "absent.json")})
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    with pytest.raises(TenantConfigError):  # no silent fallback to the demo
        tenant_settings({"AI4_AUTHORITY_TENANT_FILE": str(broken)})
