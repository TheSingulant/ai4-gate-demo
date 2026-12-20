"""Four-wall signal gate. simulated beacon, demonstration only.

No network. Keys and the user-id salt are generated in the test.
"""

from __future__ import annotations

import ast
import copy
import json
import secrets
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from ai4_receipts import canonical_bytes, record_id, sha256_hex, sign_record
from gate_demo.authority_keys import hash_key, load_key_file, new_api_key
from gate_demo.authority_pilot import MAX_KEY_CHARS as PILOT_MAX
from gate_demo.authority_pilot import MIN_KEY_CHARS as PILOT_MIN
from gate_demo.clock import ManualClock
from gate_demo.keys import public_hex
from gate_demo.signal_gate import (
    ABSENT_USER_HASH,
    AUTH_TYPE,
    DEFAULT_TENANT_PATH,
    PUBLIC_LABEL,
    SIMULATED_KIND,
    SignalGate,
    SignalGateError,
    authorization_problem,
    decision_input_view,
    hash_user_id,
    issue_authorization,
    signal_request,
)
from gate_demo.signal_http import (
    MAX_KEY_CHARS,
    MIN_KEY_CHARS,
    PhoneApp,
    SignalAppClient,
    create_signal_gate_app,
)
from gate_demo.tenant_config import load_tenant_file, parse_tenant_config
from gate_verify.signal_chain import GENESIS, verify_decision_chain

ROOT = Path(__file__).resolve().parents[1]
APP = "phone-listener"
AUDITOR = "signal-auditor"
USER = "user-7f3a"
RECIPIENT = "ad-network.example"
GRANT = [{"identifier_type": "beacon_id", "recipient": RECIPIENT}]


def world(**gate_kwargs):
    clock = gate_kwargs.pop("clock", None) or ManualClock()
    consent = Ed25519PrivateKey.generate()
    report = Ed25519PrivateKey.generate()
    salt = secrets.token_bytes(32)
    tenant = gate_kwargs.pop("tenant", None) or load_tenant_file(DEFAULT_TENANT_PATH)
    gate = SignalGate(
        tenant=tenant, consent_public_key=consent.public_key(), report_key=report,
        user_id_salt=salt, clock=clock, **gate_kwargs,
    )
    api_key = new_api_key()
    auditor_key = new_api_key()
    return SimpleNamespace(
        clock=clock, consent=consent, report=report, salt=salt, tenant=tenant, gate=gate,
        api_key=api_key, auditor_key=auditor_key,
        app=create_signal_gate_app(
            gate,
            {hash_key(api_key): APP, hash_key(auditor_key): AUDITOR},
            auditors={AUDITOR},
        ),
    )


def authorization(box, **overrides):
    now = box.clock()
    fields = {
        "user_id": USER, "app_id": APP, "purpose": "ad_matching",
        "not_before": now - 60, "expires_at": now + 3600, "exports": [dict(GRANT[0])],
    }
    fields.update(overrides)
    return issue_authorization(box.consent, user_id_salt=box.salt, **fields)


def ask(box, *, purpose="ad_matching", authorization_record=None, export=None, user_id=USER,
        app_id=APP, beacon_id="sim-beacon-1001", principal=APP, timestamp=None):
    request = signal_request(
        beacon_id=beacon_id, timestamp=box.clock() if timestamp is None else timestamp,
        claimed_purpose=purpose, app_id=app_id, user_id=user_id,
        authorization=authorization_record, export=export,
    )
    return box.gate.decide(principal, request), request


def _export(identifier_type="beacon_id", recipient=RECIPIENT):
    return {"identifier_type": identifier_type, "recipient": recipient}


def _chain_ok(box):
    verdict = verify_decision_chain(
        box.gate.reports(), public_hex(box.report.public_key()), expected_tip=box.gate.chain_tip(),
    )
    assert verdict.valid, verdict.detail


def test_allowed_path_records_a_simulated_note_and_does_not_execute():
    box = world()
    auth = authorization(box)
    result, request = ask(box, authorization_record=auth, export=_export())
    assert result["outcome"] == "allow"
    assert result["reason"] == "ALLOWED"
    assert result["checks_passed"] == ["authorize", "scope", "gate", "prove"]
    assert result["walls"] == {name: "allow" for name in ("authorize", "scope", "gate", "prove")}
    assert result["execution_authorized"] is False
    assert result["simulated_export_recorded"] is True
    assert result["dropped"] is False
    assert result["label"] == PUBLIC_LABEL
    assert result["recipient"] == RECIPIENT
    notes = box.gate.simulated_notes()
    assert len(notes) == 1
    assert notes[0]["network"] is False and notes[0]["execution_authorized"] is False
    assert notes[0]["identifier"] == "sim-beacon-1001" and notes[0]["identifier_type"] == "beacon_id"
    assert box.gate.processing()[0]["user_id_hash"] == hash_user_id(box.salt, USER)
    view = decision_input_view(
        app_id=APP, user_id_hash=hash_user_id(box.salt, USER), beacon=request["beacon"],
        authorization_sha256=record_id(auth), export=_export(),
    )
    assert result["report"]["body"]["input_sha256"] == sha256_hex(canonical_bytes(view))
    assert result["report"]["body"]["policy_id"] == box.tenant.tenant
    assert result["report"]["body"]["policy_sha256"] == box.tenant.config_sha256
    assert result["report"]["body"]["decided_at"] == box.clock()
    assert result["report"]["body"]["authorization_sha256"] == record_id(auth)
    assert result["report"]["body"]["prev_sha256"] == GENESIS
    assert USER not in json.dumps(result)
    assert box.salt.hex() not in json.dumps(result)
    _chain_ok(box)


def test_detect_permission_does_not_record_an_export():
    box = world()
    result, _request = ask(box, authorization_record=authorization(box), export=None)
    assert result["outcome"] == "allow"
    assert result["simulated_export_recorded"] is False
    assert result["recipient"] is None
    assert box.gate.simulated_notes() == []
    assert len(box.gate.processing()) == 1


def test_missing_authorization_drops_the_signal():
    box = world()
    result, _request = ask(box, authorization_record=None, export=_export())
    assert result["outcome"] == "refuse" and result["reason"] == "MISSING_AUTHORIZATION"
    assert result["report"]["body"]["authorization_sha256"] is None
    assert result["dropped"] is True and result["simulated_export_recorded"] is False
    assert "authorize" not in result["checks_passed"] and "scope" not in result["checks_passed"]
    assert box.gate.simulated_notes() == [] and box.gate.processing() == []
    _chain_ok(box)


def test_expired_authorization_drops_the_signal():
    box = world()
    now = box.clock()
    auth = authorization(box, not_before=now - 120, expires_at=now)
    result, _request = ask(box, authorization_record=auth, export=_export())
    assert result["reason"] == "AUTHORIZATION_EXPIRED"
    assert box.gate.simulated_notes() == []


def test_authorization_not_yet_valid_drops_the_signal():
    box = world()
    now = box.clock()
    auth = authorization(box, not_before=now + 10, expires_at=now + 100)
    result, _request = ask(box, authorization_record=auth, export=_export())
    assert result["reason"] == "AUTHORIZATION_NOT_YET_VALID"
    assert box.gate.simulated_notes() == []


def test_wrong_app_drops_the_signal():
    box = world()
    auth = authorization(box, app_id="other-app")
    result, _request = ask(box, authorization_record=auth, export=_export())
    assert result["reason"] == "WRONG_APP"
    assert result["walls"]["authorize"] == "refuse"
    assert box.gate.simulated_notes() == []


def test_wrong_purpose_drops_the_signal():
    box = world()
    auth = authorization(box, purpose="ad_matching")
    result, _request = ask(box, purpose="cross_device_link", authorization_record=auth, export=_export())
    assert result["reason"] == "WRONG_PURPOSE"
    assert box.gate.simulated_notes() == []


def test_wrong_user_drops_the_signal():
    box = world()
    auth = authorization(box, user_id="user-other")
    result, _request = ask(box, authorization_record=auth, export=_export())
    assert result["reason"] == "WRONG_USER"
    assert USER not in json.dumps(box.gate.reports())
    assert "user-other" not in json.dumps(box.gate.reports())


def test_recipient_out_of_scope():
    box = world()
    auth = authorization(box, exports=[])
    result, _request = ask(box, authorization_record=auth, export=_export(recipient="other-network.example"))
    assert result["outcome"] == "refuse" and result["reason"] == "RECIPIENT_OUT_OF_SCOPE"
    assert result["walls"]["authorize"] == "allow" and result["walls"]["scope"] == "refuse"
    assert result["checks_passed"] == ["authorize", "gate", "prove"]
    assert result["recipient"] == "other-network.example"
    assert result["simulated_export_recorded"] is False
    assert box.gate.simulated_notes() == []


def test_named_grant_still_does_not_cover_a_different_recipient():
    box = world()
    result, _request = ask(
        box, authorization_record=authorization(box), export=_export(recipient="other-network.example"),
    )
    assert result["reason"] == "RECIPIENT_OUT_OF_SCOPE"
    assert box.gate.simulated_notes() == []


def test_identifier_type_out_of_scope():
    box = world()
    result, _request = ask(box, authorization_record=authorization(box), export=_export("device_id"))
    assert result["reason"] == "IDENTIFIER_OUT_OF_SCOPE"
    assert box.gate.simulated_notes() == []


def test_policy_denies_an_unknown_purpose():
    box = world()
    auth = authorization(box, purpose="survey")
    result, _request = ask(box, purpose="survey", authorization_record=auth, export=None)
    assert result["reason"] == "PURPOSE_NOT_IN_POLICY"
    assert box.gate.processing() == []


def test_policy_deny_overrides_a_signed_export_grant():
    raw = json.loads(DEFAULT_TENANT_PATH.read_text(encoding="utf-8"))
    raw["policy"]["rules"] = [
        rule for rule in raw["policy"]["rules"]
        if not (rule["tool"] == "export_identifier" and rule["decision"] == "allow")
    ]
    box = world(tenant=parse_tenant_config(raw))
    result, _request = ask(box, authorization_record=authorization(box), export=_export())
    assert result["reason"] == "EXPORT_DENIED_BY_POLICY"
    assert result["walls"]["authorize"] == "allow" and result["walls"]["scope"] == "refuse"
    assert box.gate.simulated_notes() == []


def test_needs_approval_is_refused():
    raw = json.loads(DEFAULT_TENANT_PATH.read_text(encoding="utf-8"))
    for rule in raw["policy"]["rules"]:
        if rule["tool"] == "detect_signal" and rule.get("target") == "ad_matching":
            rule["decision"] = "needs_approval"
    box = world(tenant=parse_tenant_config(raw))
    result, _request = ask(box, authorization_record=authorization(box), export=None)
    assert result["reason"] == "PURPOSE_NOT_IN_POLICY"
    assert box.gate.processing() == []


def test_invalid_signature_drops_the_signal():
    box = world()
    auth = authorization(box)
    auth["body"]["purpose"] = "cross_device_link"
    result, _request = ask(box, authorization_record=auth, export=_export())
    assert result["reason"] == "AUTHORIZATION_SIGNATURE_INVALID"
    assert box.gate.simulated_notes() == []


def test_authorization_that_claims_execution_is_refused():
    box = world()
    body = authorization(box)["body"]
    body = {**body, "execution_authorized": True}
    signed = sign_record(AUTH_TYPE, body, box.consent)
    result, _request = ask(box, authorization_record=signed, export=_export())
    assert result["reason"] == "AUTHORIZATION_MALFORMED"
    assert result["execution_authorized"] is False
    assert box.gate.simulated_notes() == []


def test_non_simulated_kind_is_dropped():
    box = world()
    request = signal_request(
        beacon_id="sim-beacon-1001", timestamp=box.clock(), claimed_purpose="ad_matching",
        app_id=APP, user_id=USER, authorization=authorization(box), export=_export(),
    )
    request["beacon"]["kind"] = "live-audio"
    result = box.gate.decide(APP, request)
    assert result["reason"] == "NOT_SIMULATED"
    assert result["label"] == PUBLIC_LABEL
    assert box.gate.simulated_notes() == []


def test_app_credential_mismatch_is_a_gate_refusal():
    box = world()
    result, _request = ask(
        box, authorization_record=authorization(box), export=_export(),
        app_id="other-app", principal=APP,
    )
    assert result["reason"] == "APP_CREDENTIAL_MISMATCH"
    assert result["walls"]["gate"] == "refuse"
    assert box.gate.simulated_notes() == []


def test_reports_are_hash_chained_and_the_verifier_rejects_tampering():
    box = world()
    ask(box, authorization_record=authorization(box), export=None, beacon_id="sim-beacon-1")
    ask(box, authorization_record=None, export=_export(), beacon_id="sim-beacon-2")
    ask(box, authorization_record=authorization(box), export=_export(recipient="other-network.example"),
        beacon_id="sim-beacon-3")
    reports = box.gate.reports()
    assert reports[0]["body"]["prev_sha256"] == GENESIS
    assert reports[1]["body"]["prev_sha256"] == record_id(reports[0])
    assert reports[2]["body"]["prev_sha256"] == record_id(reports[1])
    assert [item["body"]["seq"] for item in reports] == [0, 1, 2]
    key = public_hex(box.report.public_key())
    tip = box.gate.chain_tip()
    _chain_ok(box)

    edited = copy.deepcopy(reports)
    edited[1]["body"]["reason"] = "ALLOWED"
    edit = verify_decision_chain(edited, key, expected_tip=tip)
    assert not edit.valid and edit.fault == "edit"

    deleted = [reports[0], reports[2]]
    deletion = verify_decision_chain(deleted, key, expected_tip=tip)
    assert deletion.fault == "deletion"

    reordered = [reports[0], reports[2], reports[1]]
    reorder = verify_decision_chain(reordered, key, expected_tip=tip)
    assert reorder.fault == "reorder"

    tail = reports[:2]
    assert verify_decision_chain(tail, key, expected_tip=tip).fault == "deletion"
    assert verify_decision_chain(tail, key).valid


def test_returned_report_is_a_copy_the_caller_cannot_store_back():
    box = world()
    result, _request = ask(box, authorization_record=authorization(box), export=_export())
    result["report"]["body"]["outcome"] = "refuse"
    assert box.gate.reports()[0]["body"]["outcome"] == "allow"
    _chain_ok(box)


def test_app_bypass_cannot_record_a_simulated_export():
    box = world()
    assert "record_simulated" not in PhoneApp.__dict__
    assert "export" not in PhoneApp.__dict__
    before = box.gate.chain_tip()
    try:
        box.gate.simulated_export.record_simulated(b"not-the-gate-capability", {
            "identifier_type": "beacon_id",
            "recipient": RECIPIENT,
            "identifier": "sim-beacon-1001",
            "user_id": USER,
        })
    except SignalGateError as exc:
        assert exc.code == "APP_BYPASS"
    else:
        raise AssertionError("bypass was accepted")
    assert box.gate.simulated_notes() == []
    body = box.gate.reports()[-1]["body"]
    assert body["reason"] == "APP_BYPASS"
    assert "gate" not in body["checks_passed"]
    assert body["simulated_export_recorded"] is False
    assert body["execution_authorized"] is False
    assert body["user_id_hash"] == ABSENT_USER_HASH
    assert USER not in json.dumps(box.gate.reports())
    assert box.gate.chain_tip() != before
    _chain_ok(box)


def test_http_has_no_export_route_and_the_app_cannot_edit_reports():
    box = world()
    paths = {getattr(route, "path", "") for route in box.app.routes}
    assert "/v1/signals/export" not in paths
    assert not any("export" in path for path in paths)
    with TestClient(box.app) as http:
        phone = PhoneApp(SignalAppClient(http, box.api_key))
        allowed = phone.on_simulated_beacon(signal_request(
            beacon_id="sim-beacon-1001", timestamp=box.clock(), claimed_purpose="ad_matching",
            app_id=APP, user_id=USER, authorization=authorization(box), export=_export(),
        ))
        assert allowed["status_code"] == 200
        assert allowed["body"]["execution_authorized"] is False
        assert allowed["headers"]["cache-control"] == "no-store"
        assert allowed["headers"]["x-ai4-environment"] == "pilot"
        assert USER not in json.dumps(allowed["body"])
        blocked = http.post(
            "/v1/signals/export",
            headers={"Authorization": "Bearer " + box.api_key},
            json={"recipient": RECIPIENT, "user_id": USER},
        )
        assert blocked.status_code == 404
        assert blocked.json()["execution_authorized"] is False
        assert len(box.gate.simulated_notes()) == 1
        app_tip = http.get("/v1/signals/tip", headers={"Authorization": "Bearer " + box.api_key})
        assert app_tip.status_code == 403
        assert app_tip.json()["execution_authorized"] is False
        tip = http.get("/v1/signals/tip", headers={"Authorization": "Bearer " + box.auditor_key}).json()
        for method in ("post", "put", "delete", "patch"):
            response = http.request(
                method,
                "/v1/signals/reports",
                headers={"Authorization": "Bearer " + box.api_key, "content-type": "application/json"},
                content=b'{"reports":[],"user_id":"user-7f3a"}',
            )
            assert response.status_code in (404, 405)
        again = http.get("/v1/signals/tip", headers={"Authorization": "Bearer " + box.auditor_key}).json()
        assert again == tip
        missing = http.post("/v1/signals/decide", json={"user_id": USER})
        assert missing.status_code == 401
        assert missing.json()["execution_authorized"] is False
    assert USER not in json.dumps(box.gate.reports())
    _chain_ok(box)


def test_oversized_body_is_refused_by_the_shared_boundary():
    box = world()
    with TestClient(box.app) as http:
        response = http.post(
            "/v1/signals/decide",
            headers={"Authorization": "Bearer " + box.api_key},
            content=b"{" + b"x" * 20_000,
        )
    assert response.status_code == 413
    assert box.gate.reports() == []


def test_hashed_key_file_round_trip(tmp_path):
    box = world()
    raw = new_api_key()
    path = tmp_path / "keys.json"
    path.write_text(json.dumps({
        "version": 1, "tenant": "signal-demo",
        "keys": [{"principal": APP, "key_sha256": hash_key(raw), "label": "throwaway test key"}],
    }), encoding="utf-8")
    loaded = load_key_file(path)
    assert loaded.tenant == box.tenant.tenant
    auditor = new_api_key()
    hashes = dict(loaded.key_hashes())
    hashes[hash_key(auditor)] = AUDITOR
    app = create_signal_gate_app(box.gate, hashes, auditors={AUDITOR})
    body = signal_request(
        beacon_id="sim-beacon-1001", timestamp=box.clock(), claimed_purpose="ad_matching",
        app_id=APP, user_id=USER, authorization=None, export=None,
    )
    with TestClient(app) as http:
        ok = http.post("/v1/signals/decide", headers={"Authorization": "Bearer " + raw}, json=body)
        bad = http.post("/v1/signals/decide", headers={"Authorization": "Bearer " + new_api_key()}, json=body)
    assert ok.status_code == 200 and ok.json()["reason"] == "MISSING_AUTHORIZATION"
    assert bad.status_code == 401
    assert (MIN_KEY_CHARS, MAX_KEY_CHARS) == (PILOT_MIN, PILOT_MAX)


def test_unreadable_request_is_a_decision_and_stores_no_user_id():
    box = world()
    result = box.gate.decide_bytes(APP, b"{not json")
    assert result["reason"] == "MALFORMED_REQUEST"
    assert result["user_id_hash"] == ABSENT_USER_HASH
    assert result["execution_authorized"] is False
    _chain_ok(box)


def test_signal_demo_and_verifier_cli(tmp_path):
    completed = subprocess.run(
        [sys.executable, "-m", "gate_demo.signal_demo", "--out", str(tmp_path)],
        cwd=ROOT, check=False, capture_output=True, text=True,
    )
    assert completed.returncode == 0, completed.stderr + completed.stdout
    assert PUBLIC_LABEL in completed.stdout
    assert "SIGNAL DEMO OK" in completed.stdout
    for reason in (
        "MISSING_AUTHORIZATION", "AUTHORIZATION_EXPIRED", "WRONG_APP", "WRONG_PURPOSE",
        "RECIPIENT_OUT_OF_SCOPE", "APP_BYPASS",
    ):
        assert reason in completed.stdout
    assert "user-7f3a" not in completed.stdout
    blob = "".join(path.read_text(encoding="utf-8") for path in tmp_path.iterdir())
    assert "user-7f3a" not in blob
    keys = json.loads((tmp_path / "public-keys.json").read_text(encoding="utf-8"))
    chain = json.loads((tmp_path / "chain.json").read_text(encoding="utf-8"))
    checked = subprocess.run(
        [sys.executable, "-m", "gate_verify.signal_chain", str(tmp_path / "chain.json"),
         "--trusted-key", keys["report_signer_public_key_hex"], "--tip", chain["tip"]],
        cwd=ROOT, check=False, capture_output=True, text=True,
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert "VALID" in checked.stdout and PUBLIC_LABEL in checked.stdout
    tampered = tmp_path / "tampered.json"
    chain["reports"][0]["body"]["outcome"] = "refuse"
    tampered.write_text(json.dumps(chain), encoding="utf-8")
    rejected = subprocess.run(
        [sys.executable, "-m", "gate_verify.signal_chain", str(tampered),
         "--trusted-key", keys["report_signer_public_key_hex"], "--tip", chain["tip"]],
        cwd=ROOT, check=False, capture_output=True, text=True,
    )
    assert rejected.returncode == 1
    assert "edit" in rejected.stdout


def test_signal_sources_do_not_import_network_clients_or_enable_execution():
    banned = {"urllib", "httpx", "requests", "socket", "aiohttp"}
    files = [
        ROOT / "src" / "gate_demo" / "signal_gate.py",
        ROOT / "src" / "gate_demo" / "signal_http.py",
        ROOT / "src" / "gate_demo" / "signal_demo.py",
        ROOT / "src" / "gate_verify" / "signal_chain.py",
    ]
    needle = "compli" + "ance"
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert "\u2014" not in text and "\u2013" not in text
        assert needle not in text.lower()
        assert "execution_authorized=True" not in text
        assert '["execution_authorized"] = True' not in text
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                roots = {(node.module or "").split(".")[0]}
            else:
                continue
            assert roots.isdisjoint(banned), path.name
    assert SIMULATED_KIND == "simulated_ultrasonic_tv_beacon"


def _bad_type_body(box, case: str) -> dict:
    body = signal_request(
        beacon_id="sim-beacon-1001", timestamp=box.clock(), claimed_purpose="ad_matching",
        app_id=APP, user_id=USER, authorization=None, export=_export(),
    )
    if case == "app_id_int":
        body["app_id"] = 5
    elif case == "user_id_null":
        body["user_id"] = None
    elif case == "user_id_list":
        body["user_id"] = [1]
    elif case == "beacon_id_int":
        body["beacon"]["beacon_id"] = 7
    elif case == "purpose_null":
        body["beacon"]["claimed_purpose"] = None
    elif case == "identifier_type_int":
        body["export"]["identifier_type"] = 1
    else:
        raise AssertionError(case)
    return body


@pytest.mark.parametrize("case", [
    "app_id_int",
    "user_id_null",
    "user_id_list",
    "beacon_id_int",
    "purpose_null",
    "identifier_type_int",
])
def test_wrong_type_field_is_a_recorded_malformed_request(case):
    box = world()
    with TestClient(box.app) as http:
        response = http.post(
            "/v1/signals/decide",
            headers={"Authorization": "Bearer " + box.api_key},
            json=_bad_type_body(box, case),
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["reason"] == "MALFORMED_REQUEST"
    assert body["outcome"] == "refuse"
    assert body["execution_authorized"] is False
    assert body["report"]["body"]["reason"] == "MALFORMED_REQUEST"
    assert box.gate.chain_head()["count"] == 1
    assert box.gate.simulated_notes() == []


def test_authorization_problem_type_checks_before_matching():
    body = authorization(world())["body"]
    for field, value in (("app_id", 5), ("purpose", None), ("user_id_hash", 1)):
        broken = {**body, field: value}
        assert authorization_problem(broken) is not None
    broken_grant = {**body, "exports": [{"identifier_type": 1, "recipient": RECIPIENT}]}
    assert authorization_problem(broken_grant) == "exports"
    broken_recipient = {**body, "exports": [{"identifier_type": "beacon_id", "recipient": None}]}
    assert authorization_problem(broken_recipient) == "exports"


def test_full_chain_requires_an_auditor_credential():
    """Two apps decide. Neither can list the chain. The auditor can see both reports."""
    clock = ManualClock()
    consent = Ed25519PrivateKey.generate()
    report = Ed25519PrivateKey.generate()
    salt = secrets.token_bytes(32)
    gate = SignalGate(
        tenant=load_tenant_file(DEFAULT_TENANT_PATH), consent_public_key=consent.public_key(),
        report_key=report, user_id_salt=salt, clock=clock,
    )
    key_a, key_b, key_auditor = new_api_key(), new_api_key(), new_api_key()
    http_app = create_signal_gate_app(
        gate,
        {hash_key(key_a): "app-one", hash_key(key_b): "app-two", hash_key(key_auditor): AUDITOR},
        auditors={AUDITOR},
    )

    def post(http, key, app_id):
        return http.post(
            "/v1/signals/decide",
            headers={"Authorization": "Bearer " + key},
            json=signal_request(
                beacon_id="sim-beacon-" + app_id, timestamp=clock(), claimed_purpose="ad_matching",
                app_id=app_id, user_id=USER, authorization=None, export=None,
            ),
        )

    with TestClient(http_app) as http:
        first = post(http, key_a, "app-one")
        second = post(http, key_b, "app-two")
        assert first.status_code == 200 and second.status_code == 200
        assert first.json()["report"]["body"]["seq"] == 0
        assert second.json()["report"]["body"]["seq"] == 1
        for key in (key_a, key_b):
            listed = http.get("/v1/signals/reports", headers={"Authorization": "Bearer " + key})
            tipped = http.get("/v1/signals/tip", headers={"Authorization": "Bearer " + key})
            assert listed.status_code == 403 and tipped.status_code == 403
            assert listed.json()["execution_authorized"] is False
        chain = http.get("/v1/signals/reports", headers={"Authorization": "Bearer " + key_auditor})
        tip = http.get("/v1/signals/tip", headers={"Authorization": "Bearer " + key_auditor})
    assert chain.status_code == 200 and tip.status_code == 200
    reports = chain.json()["reports"]
    assert [item["body"]["seq"] for item in reports] == [0, 1]
    assert chain.json()["count"] == 2 and tip.json()["count"] == 2
    assert tip.json()["tip"] == chain.json()["tip"] == gate.chain_tip()
    assert USER not in json.dumps(reports)


def test_chain_length_limit_refuses_without_appending():
    box = world(max_reports=2)
    first, _request = ask(box, authorization_record=authorization(box), export=_export(), beacon_id="sim-beacon-1")
    second, _request = ask(box, authorization_record=None, export=None, beacon_id="sim-beacon-2")
    assert first["outcome"] == "allow" and second["reason"] == "MISSING_AUTHORIZATION"
    assert box.gate.chain_head()["count"] == 2
    notes = len(box.gate.simulated_notes())
    third, _request = ask(box, authorization_record=authorization(box), export=_export(), beacon_id="sim-beacon-3")
    assert third["reason"] == "CHAIN_FULL"
    assert third["outcome"] == "refuse"
    assert third["report"] is None
    assert third["execution_authorized"] is False
    assert box.gate.chain_head()["count"] == 2
    assert len(box.gate.simulated_notes()) == notes


def test_tip_count_does_not_copy_reports():
    box = world()
    ask(box, authorization_record=None, export=None)

    def explode():
        raise AssertionError("the tip route copied the chain")

    box.gate.reports = explode
    with TestClient(box.app) as http:
        response = http.get("/v1/signals/tip", headers={"Authorization": "Bearer " + box.auditor_key})
    assert response.status_code == 200
    assert response.json()["count"] == 1
    assert response.json()["tip"] == box.gate.chain_tip()


def test_customer_file_loads_through_the_tenant_parser():
    tenant = load_tenant_file(DEFAULT_TENANT_PATH)
    assert tenant.tenant == "signal-demo"
    assert set(tenant.tools) == {"detect_signal", "export_identifier"}
    assert len(tenant.config_sha256) == 64
