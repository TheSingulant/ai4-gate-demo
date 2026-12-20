"""stats() shape: malformed class never has by_decision; integrity_warnings is capped.

Follow-up to the review of #20. Read only: stats() never rewrites rows.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo.authority_pilot import USAGE_WARNINGS_LIMIT, AssessmentConfig, AssessmentStore
from gate_demo.authority_server import create_authority_app
from gate_demo.policy import default_policy

LEGACY = json.loads((Path(__file__).resolve().parent / "vectors" / "legacy-pre19-assessment-rows.json").read_text())
API_KEY = "usage-summary-api-key-" + "S" * 40
DECISIONS = ("ALLOW", "DENY", "REVISE", "REQUIRE_APPROVAL")


class Meter:
    def submit(self, record):
        return SimpleNamespace(status="RECORDED", receipt_id="receipt-" + record["event_id"])


def _cfg(tmp_path):
    return AssessmentConfig(
        tenant="pilot", principal="agent-1", api_key=API_KEY,
        db_path=str(tmp_path / "checks.sqlite"), signing_key=Ed25519PrivateKey.generate(),
        policy=default_policy(), meter=Meter(),
        evaluator=lambda _text: SimpleNamespace(
            mode="evaluate_only", outcome_kind="constraint", decision="accept", schema_version="0.1.0",
            versions=SimpleNamespace(evaluator_id="test-engine", runtime_version="t"),
        ),
    )


def _insert(store, request_id, text, receipt="receipt-x"):
    store.db.execute("INSERT INTO assessments VALUES (?,?,?,?,?,?)",
                     ("pilot", "agent-1", request_id, "0" * 64, text, receipt))


def _snapshot(store):
    return hashlib.sha256(json.dumps(store.db.execute(
        "SELECT * FROM assessments ORDER BY request_id").fetchall()).encode()).hexdigest()

LEGACY_ISSUE = "legacy pre-v1 row; signature not verified"
NOT_JSON = "stored response is not valid JSON"


def _legacy_text():
    return LEGACY["rows"][0]["response_json"]


def test_limit_is_fifty():
    assert USAGE_WARNINGS_LIMIT == 50


def test_malformed_has_no_by_decision_when_count_is_zero(tmp_path):
    store = AssessmentStore(_cfg(tmp_path))
    store.assess("summary-request-0001", "run_tests", {})
    classes = store.stats()["by_record_class"]
    assert classes["malformed"] == {"count": 0}
    for name in ("signed_record_v1_verified", "signed_record_v1_unverified", "legacy_v0_1_unverified"):
        assert set(classes[name]) == {"count", "by_decision"}
        assert set(classes[name]["by_decision"]) == set(DECISIONS)


def test_malformed_has_no_by_decision_when_count_is_positive(tmp_path):
    store = AssessmentStore(_cfg(tmp_path))
    store.assess("summary-request-0001", "run_tests", {})
    _insert(store, "bad-not-json", "{not json")
    _insert(store, "bad-unknown-format", json.dumps({"hello": "world"}))
    classes = store.stats()["by_record_class"]
    assert classes["malformed"] == {"count": 2}
    assert classes["signed_record_v1_verified"]["count"] == 1
    assert set(classes["signed_record_v1_unverified"]) == {"count", "by_decision"}


def test_empty_store_summary(tmp_path):
    stats = AssessmentStore(_cfg(tmp_path)).stats()
    assert stats["integrity_warnings"] == []
    assert stats["integrity_warnings_summary"] == {
        "total": 0, "listed": 0, "limit": USAGE_WARNINGS_LIMIT, "truncated": False,
        "by_record_class": {}, "by_issue": {},
    }
    assert stats["by_record_class"]["malformed"] == {"count": 0}


@pytest.mark.parametrize("n", [1, USAGE_WARNINGS_LIMIT - 1, USAGE_WARNINGS_LIMIT])
def test_at_or_below_cap_lists_every_warning(tmp_path, n):
    store = AssessmentStore(_cfg(tmp_path))
    for i in range(n):
        _insert(store, f"legacy-{i:04d}", _legacy_text())
    stats = store.stats()
    assert len(stats["integrity_warnings"]) == n
    assert stats["integrity_warnings_summary"] == {
        "total": n, "listed": n, "limit": USAGE_WARNINGS_LIMIT, "truncated": False,
        "by_record_class": {"legacy_v0_1_unverified": n}, "by_issue": {LEGACY_ISSUE: n},
    }
    assert stats["authority_checks"] == n == stats["billable_basis_checks"]


def test_above_cap_truncates_list_but_summary_counts_everything(tmp_path):
    store = AssessmentStore(_cfg(tmp_path))
    store.assess("summary-request-0001", "run_tests", {})
    legacy_n, bad_n = 40, 35
    for i in range(legacy_n):
        _insert(store, f"legacy-{i:04d}", _legacy_text())
    for i in range(bad_n):
        _insert(store, f"bad-{i:04d}", "{not json")
    before = _snapshot(store)
    stats = store.stats()
    assert _snapshot(store) == before
    total = legacy_n + bad_n
    warnings = stats["integrity_warnings"]
    assert len(warnings) == USAGE_WARNINGS_LIMIT
    # Deterministic: the first entries in request_id order ("bad-" sorts before "legacy-").
    expected_ids = sorted([f"legacy-{i:04d}" for i in range(legacy_n)] + [f"bad-{i:04d}" for i in range(bad_n)])
    assert [w["request_id"] for w in warnings] == expected_ids[:USAGE_WARNINGS_LIMIT]
    assert stats["integrity_warnings_summary"] == {
        "total": total, "listed": USAGE_WARNINGS_LIMIT, "limit": USAGE_WARNINGS_LIMIT, "truncated": True,
        "by_record_class": {"legacy_v0_1_unverified": legacy_n, "malformed": bad_n},
        "by_issue": {LEGACY_ISSUE: legacy_n, NOT_JSON: bad_n},
    }
    # Every row is still counted; the cap affects only the warning list.
    assert stats["authority_checks"] == total + 1 == stats["billable_basis_checks"]
    assert stats["unverified_checks"] == total
    assert stats["by_record_class"]["malformed"] == {"count": bad_n}
    assert stats["by_record_class"]["legacy_v0_1_unverified"]["count"] == legacy_n
    assert store.stats() == stats


def test_usage_endpoint_returns_summary_and_cap(tmp_path):
    cfg = _cfg(tmp_path)
    seed = AssessmentStore(cfg)
    for i in range(USAGE_WARNINGS_LIMIT + 7):
        _insert(seed, f"legacy-{i:04d}", _legacy_text())
    seed.db.close()
    client = TestClient(create_authority_app(cfg))
    response = client.get("/v1/usage", headers={"Authorization": f"Bearer {API_KEY}"})
    assert response.status_code == 200
    body = response.json()
    usage = body.get("usage", body)
    assert len(usage["integrity_warnings"]) == USAGE_WARNINGS_LIMIT
    assert usage["integrity_warnings_summary"]["total"] == USAGE_WARNINGS_LIMIT + 7
    assert usage["integrity_warnings_summary"]["truncated"] is True
    assert usage["by_record_class"]["malformed"] == {"count": 0}
    assert "execution_authorized" not in usage or usage["execution_authorized"] is False
