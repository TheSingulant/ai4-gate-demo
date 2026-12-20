"""Usage totals over a pilot database that holds rows written before #19.

The legacy rows in tests/vectors/legacy-pre19-assessment-rows.json were
produced by the real AssessmentStore at 561a21d (main before #19), with a
TEST-ONLY key. Before this fix, stats() raised KeyError('body') on them.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from ai4_receipts import sign_record
from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.authority_server import create_authority_app
from gate_demo.policy import default_policy

LEGACY = json.loads((Path(__file__).resolve().parent / "vectors" / "legacy-pre19-assessment-rows.json").read_text())
API_KEY = "legacy-usage-api-key-" + "L" * 40
DECISIONS = ("ALLOW", "DENY", "REVISE", "REQUIRE_APPROVAL")


class Meter:
    def submit(self, record):
        return SimpleNamespace(status="RECORDED", receipt_id="receipt-" + record["event_id"])


def _cfg(tmp_path, outcome="accept", key=None):
    return AssessmentConfig(
        tenant="pilot", principal="agent-1", api_key=API_KEY,
        db_path=str(tmp_path / "checks.sqlite"), signing_key=key or Ed25519PrivateKey.generate(),
        policy=default_policy(), meter=Meter(),
        evaluator=lambda _text: SimpleNamespace(
            mode="evaluate_only", outcome_kind="constraint", decision=outcome, schema_version="0.1.0",
            versions=SimpleNamespace(evaluator_id="test-engine", runtime_version="t"),
        ),
    )


def _insert(store, request_id, text, receipt="receipt-x"):
    store.db.execute("INSERT INTO assessments VALUES (?,?,?,?,?,?)",
                     ("pilot", "agent-1", request_id, "0" * 64, text, receipt))


def _insert_legacy(store):
    for row in LEGACY["rows"]:
        store.db.execute("INSERT INTO assessments VALUES (?,?,?,?,?,?)", (
            row["tenant"], row["principal"], row["request_id"], row["request_sha256"],
            row["response_json"], row["metering_receipt_id"]))


def _snapshot(store):
    return hashlib.sha256(json.dumps(store.db.execute(
        "SELECT * FROM assessments ORDER BY request_id").fetchall()).encode()).hexdigest()


def _legacy_decisions():
    out = {d: 0 for d in DECISIONS}
    for row in LEGACY["rows"]:
        out[json.loads(row["response_json"])["decision"]] += 1
    return out


def test_fixture_is_genuinely_pre19():
    for row in LEGACY["rows"]:
        stored = json.loads(row["response_json"])
        assert "body" not in stored and stored["schema"] == "ai4.authority.assessment.v0.1"
        assert stored["execution_authorized"] is False and "signature" in stored
    assert len(LEGACY["rows"]) == 4


def test_legacy_only_database_no_longer_crashes_and_counts_everything(tmp_path):
    store = AssessmentStore(_cfg(tmp_path))
    _insert_legacy(store)
    before = _snapshot(store)
    stats = store.stats()
    assert stats["authority_checks"] == 4
    assert stats["by_decision"] == _legacy_decisions()
    assert stats["legacy_records_present"] is True
    assert stats["verified_checks"] == 0 and stats["unverified_checks"] == 4
    legacy = stats["by_record_class"]["legacy_v0_1_unverified"]
    assert legacy["count"] == 4 and legacy["by_decision"] == _legacy_decisions()
    assert {w["request_id"] for w in stats["integrity_warnings"]} == {r["request_id"] for r in LEGACY["rows"]}
    assert all(w["record_class"] == "legacy_v0_1_unverified" for w in stats["integrity_warnings"])
    assert stats["billed_usd_cents"] == "0" and stats["billable_basis_checks"] == 4
    assert _snapshot(store) == before  # read only: no migration, no rewrite


def test_mixed_database_totals_are_the_sum_of_legacy_and_new(tmp_path):
    store = AssessmentStore(_cfg(tmp_path))
    _insert_legacy(store)
    for i in range(3):
        store.assess(f"post19-request-{i:04d}", "run_tests", {})
    before = _snapshot(store)
    stats = store.stats()
    legacy, new = _legacy_decisions(), {d: 0 for d in DECISIONS}
    new["ALLOW"] = 3
    assert stats["authority_checks"] == 4 + 3 == stats["billable_basis_checks"]
    assert stats["by_decision"] == {d: legacy[d] + new[d] for d in DECISIONS}
    classes = stats["by_record_class"]
    assert classes["signed_record_v1_verified"]["count"] == 3
    assert classes["signed_record_v1_verified"]["by_decision"] == new
    assert classes["legacy_v0_1_unverified"]["count"] == 4
    assert stats["verified_checks"] == 3 and stats["unverified_checks"] == 4
    assert sum(c["count"] for c in classes.values()) == stats["authority_checks"]
    # Legacy rows are flagged, never presented as verified.
    assert len(stats["integrity_warnings"]) == 4
    assert _snapshot(store) == before


def test_new_only_database_is_fully_verified_and_unflagged(tmp_path):
    store = AssessmentStore(_cfg(tmp_path, outcome="refuse"))
    store.assess("post19-request-0001", "run_tests", {})
    stats = store.stats()
    assert stats["authority_checks"] == 1 == stats["verified_checks"]
    assert stats["by_decision"]["DENY"] == 1
    assert stats["legacy_records_present"] is False and stats["integrity_warnings"] == []


def test_malformed_and_unverifiable_rows_are_counted_and_flagged_not_dropped(tmp_path):
    store = AssessmentStore(_cfg(tmp_path))
    store.assess("post19-request-0001", "run_tests", {})
    good = json.loads(store.db.execute("SELECT response_json FROM assessments").fetchone()[0])
    legacy = json.loads(LEGACY["rows"][0]["response_json"])
    _insert(store, "bad-not-json", "{not json")
    _insert(store, "bad-not-object", "[1, 2]")
    _insert(store, "bad-v1-no-decision", json.dumps(dict(good, body={k: v for k, v in good["body"].items() if k != "decision"})))
    _insert(store, "bad-legacy-decision", json.dumps(dict(legacy, decision="MAYBE")))
    _insert(store, "bad-unknown-format", json.dumps({"hello": "world"}))
    # A well-formed v1 record that does not verify under this store's key.
    foreign = sign_record("ai4.authority.assessment", good["body"], Ed25519PrivateKey.generate())
    _insert(store, "bad-foreign-signer", json.dumps(foreign))
    # A v1 record whose body was edited after signing.
    tampered = dict(good, body=dict(good["body"], decision="DENY"))
    _insert(store, "bad-tampered-body", json.dumps(tampered))
    stats = store.stats()
    classes = stats["by_record_class"]
    assert stats["authority_checks"] == 8
    assert classes["signed_record_v1_verified"]["count"] == 1
    assert classes["signed_record_v1_unverified"]["count"] == 2
    assert classes["malformed"]["count"] == 5
    assert sum(c["count"] for c in classes.values()) == 8
    flagged = {w["request_id"]: w["record_class"] for w in stats["integrity_warnings"]}
    assert flagged == {
        "bad-not-json": "malformed", "bad-not-object": "malformed", "bad-v1-no-decision": "malformed",
        "bad-legacy-decision": "malformed", "bad-unknown-format": "malformed",
        "bad-foreign-signer": "signed_record_v1_unverified", "bad-tampered-body": "signed_record_v1_unverified",
    }
    assert stats["verified_checks"] == 1 and stats["unverified_checks"] == 7


def test_usage_endpoint_serves_a_legacy_database(tmp_path):
    cfg = _cfg(tmp_path)
    seed = AssessmentStore(cfg)
    _insert_legacy(seed)
    seed.db.close()
    client = TestClient(create_authority_app(cfg))
    response = client.get("/v1/usage", headers={"Authorization": "Bearer " + API_KEY})
    assert response.status_code == 200
    body = response.json()
    assert body["authority_checks"] == 4 and body["legacy_records_present"] is True
