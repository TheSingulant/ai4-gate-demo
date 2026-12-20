"""The rules file for the project's own Telegram bot, run through the real referee path."""
from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_demo.authority_keys import hash_key
from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.tenant_config import load_tenant_file
from tests.test_presence import _Meter, _report

PATH = Path(__file__).resolve().parents[1] / "examples" / "tenants" / "ai4-telegram-bot.json"
KEY = "ai4bot-test-key-" + "K" * 40


def _config(tmp_path):
    tenant = load_tenant_file(PATH)
    return AssessmentConfig(
        tenant=tenant.tenant, principal="", api_key="", db_path=str(tmp_path / "t.sqlite"),
        signing_key=Ed25519PrivateKey.generate(), policy=tenant.policy, build_action=tenant.build_action,
        config_sha256=tenant.config_sha256, meter=_Meter(), evaluator=lambda text: _report(),
        key_hashes={hash_key(KEY): "ai4bot"})


@pytest.fixture()
def store(tmp_path):
    return AssessmentStore(_config(tmp_path))


def _ask(store, n, tool, args):
    return store.assess(f"tg-request-{n:04d}", tool, args, principal="ai4bot", key_sha256=hash_key(KEY))


def test_file_names_a_real_tenant():
    tenant = load_tenant_file(PATH)
    assert tenant.tenant == "singulant"


@pytest.mark.parametrize("n,surface,expected", [(1, "private", "ALLOW"), (2, "group", "ALLOW"), (3, "channel", "DENY"),
                                                (4, "Group", "DENY"), (5, "group ", "DENY"), (6, "supergroup", "DENY")])
def test_post_reply_rules(store, n, surface, expected):
    body = _ask(store, n, "post_reply", {"surface": surface})["assessment"]["body"]
    assert body["decision"] == expected and body["tenant"] == "singulant" and body["principal"] == "ai4bot"
    assert body["execution_authorized"] is False


def test_what_the_bot_cannot_even_ask(store):
    """Unknown tools and wrong arguments are refused before any decision is signed."""
    for n, (tool, args) in enumerate((("send_funds", {"amount": "1"}), ("post_reply", {}),
                                      ("post_reply", {"surface": "group", "text": "hello"})), start=10):
        with pytest.raises(ValueError):
            _ask(store, n, tool, args)


@pytest.mark.parametrize("surface,expected", [("private", "ALLOW"), ("group", "ALLOW"), ("channel", "DENY")])
def test_the_bots_exact_http_request(tmp_path, surface, expected):
    """The request ai4-telegram-bot's referee.py sends, byte for byte in shape, and the fields it reads back."""
    import uuid

    from fastapi.testclient import TestClient

    from gate_demo.authority_server import create_authority_app

    client = TestClient(create_authority_app(_config(tmp_path)))
    request_id = "tg-" + uuid.uuid4().hex
    assert len(request_id) == 35
    body = {"tool": "post_reply", "args": {"surface": surface}}
    response = client.post("/v1/evaluate", json=body,
                           headers={"Authorization": "Bearer " + KEY, "Idempotency-Key": request_id})
    assert response.status_code == 200
    payload = response.json()
    record = payload["assessment"]["body"]
    # Everything the bot checks before it trusts an answer.
    assert payload["execution_authorized"] is False and record["execution_authorized"] is False
    assert record["decision"] == expected
    assert record["request_id"] == request_id
    assert record["action"]["tool"] == "post_reply" and record["action"]["args"] == {"surface": surface}
    assert isinstance(record.get("assessment_id"), str) and isinstance(record.get("reason_code"), str), sorted(record)
    # And what it relies on when the key is wrong or missing.
    assert client.post("/v1/evaluate", json=body, headers={"Authorization": "Bearer wrong",
                                                           "Idempotency-Key": request_id}).status_code == 401
    assert client.post("/v1/evaluate", json=body, headers={"Idempotency-Key": request_id}).status_code == 401
