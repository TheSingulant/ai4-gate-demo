"""Scripted signal-gate demonstration. simulated beacon, demonstration only.

No audio is decoded. The third-party handoff is an in-memory stub. Nothing is
transmitted. The raw user id is not written to the output directory.
"""

from __future__ import annotations

import argparse
import copy
import json
import secrets
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from gate_demo.authority_keys import hash_key, new_api_key
from gate_demo.clock import ManualClock
from gate_demo.keys import public_hex
from gate_demo.signal_gate import (
    PUBLIC_LABEL,
    SIMULATED_KIND,
    SignalGate,
    SignalGateError,
    DEFAULT_TENANT_PATH,
    issue_authorization,
    signal_request,
)
from gate_demo.signal_http import PhoneApp, SignalAppClient, create_signal_gate_app
from gate_demo.tenant_config import load_tenant_file
from gate_verify.signal_chain import verify_decision_chain

APP_ID = "phone-listener"
USER_ID = "user-7f3a"
OTHER_APP = "other-app"
OTHER_USER = "user-other"
BEACON_ID = "sim-beacon-1001"
RECIPIENT = "ad-network.example"
OTHER_RECIPIENT = "other-network.example"


def _export(identifier_type: str = "beacon_id", recipient: str = RECIPIENT) -> dict[str, str]:
    return {"identifier_type": identifier_type, "recipient": recipient}


def run(out_dir: Path) -> list[str]:
    """Run the demonstration and write verifier inputs under ``out_dir``.

    Returns the lines printed for a person watching the script. Raises if a
    path does not behave as this demonstration requires.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    clock = ManualClock()
    now = clock()
    salt = secrets.token_bytes(32)
    consent = Ed25519PrivateKey.generate()
    report_key = Ed25519PrivateKey.generate()
    tenant = load_tenant_file(DEFAULT_TENANT_PATH)
    gate = SignalGate(
        tenant=tenant, consent_public_key=consent.public_key(), report_key=report_key,
        user_id_salt=salt, clock=clock,
    )
    api_key = new_api_key()
    auditor_key = new_api_key()
    app = create_signal_gate_app(
        gate,
        {hash_key(api_key): APP_ID, hash_key(auditor_key): "signal-auditor"},
        auditors={"signal-auditor"},
    )
    lines = [
        PUBLIC_LABEL,
        f"kind={SIMULATED_KIND} audio_decoding=false network_export=false execution_authorized=false",
        f"policy_id={tenant.tenant} policy_sha256={tenant.config_sha256}",
    ]

    def auth_for(**overrides: Any) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "user_id": USER_ID, "app_id": APP_ID, "purpose": "ad_matching",
            "not_before": now - 60, "expires_at": now + 3600,
            "exports": [_export()],
        }
        fields.update(overrides)
        return issue_authorization(consent, user_id_salt=salt, **fields)

    def ask(purpose: str, authorization: dict[str, Any] | None, export: dict[str, str] | None,
            *, user_id: str = USER_ID, app_id: str = APP_ID, beacon_id: str = BEACON_ID) -> dict[str, Any]:
        body = phone.on_simulated_beacon(signal_request(
            beacon_id=beacon_id, timestamp=now, claimed_purpose=purpose, app_id=app_id,
            user_id=user_id, authorization=authorization, export=export,
        ))
        if body["status_code"] != 200:
            raise RuntimeError(f"decision HTTP {body['status_code']}")
        result = body["body"]
        if result["execution_authorized"] is not False or result["label"] != PUBLIC_LABEL:
            raise RuntimeError("decision was not marked as a non-executing demonstration")
        return result

    with TestClient(app) as http:
        phone = PhoneApp(SignalAppClient(http, api_key))
        granted = auth_for()
        detect_only = ask("ad_matching", granted, None, beacon_id="sim-beacon-1000")
        full = ask("ad_matching", granted, _export())
        missing = ask("ad_matching", None, _export(), beacon_id="sim-beacon-1002")
        expired = ask("ad_matching", auth_for(not_before=now - 120, expires_at=now), _export(),
                      beacon_id="sim-beacon-1003")
        wrong_app = ask("ad_matching", auth_for(app_id=OTHER_APP), _export(), beacon_id="sim-beacon-1004")
        wrong_purpose = ask("cross_device_link", granted, _export(), beacon_id="sim-beacon-1005")
        out_of_scope = ask("ad_matching", granted, _export(recipient=OTHER_RECIPIENT), beacon_id="sim-beacon-1006")

    steps = [
        ("detect only", detect_only),
        ("authorized processing", full),
        ("missing authorization", missing),
        ("expired authorization", expired),
        ("wrong app", wrong_app),
        ("wrong purpose", wrong_purpose),
        ("recipient out of scope", out_of_scope),
    ]
    for name, result in steps:
        lines.append(
            f"{name}: outcome={result['outcome']} reason={result['reason']} "
            f"checks_passed={','.join(result['checks_passed'])} "
            f"simulated_export_recorded={str(result['simulated_export_recorded']).lower()} "
            f"execution_authorized=false"
        )

    if detect_only["outcome"] != "allow" or detect_only["simulated_export_recorded"] is not False:
        raise RuntimeError("detect permission recorded a simulated export")
    if full["outcome"] != "allow" or full["simulated_export_recorded"] is not True:
        raise RuntimeError("authorized path did not record a simulated export")
    if full["checks_passed"] != ["authorize", "scope", "gate", "prove"]:
        raise RuntimeError("authorized path did not pass every wall")
    expected = (
        (missing, "MISSING_AUTHORIZATION"),
        (expired, "AUTHORIZATION_EXPIRED"),
        (wrong_app, "WRONG_APP"),
        (wrong_purpose, "WRONG_PURPOSE"),
        (out_of_scope, "RECIPIENT_OUT_OF_SCOPE"),
    )
    for result, reason in expected:
        if result["outcome"] != "refuse" or result["reason"] != reason or result["simulated_export_recorded"]:
            raise RuntimeError(f"expected refuse {reason}")
    notes = gate.simulated_notes()
    if len(notes) != 1 or notes[0]["network"] is not False or notes[0]["execution_authorized"] is not False:
        raise RuntimeError("simulated export stub did not stay non-executing")
    if notes[0]["recipient"] != RECIPIENT or notes[0]["identifier"] != BEACON_ID:
        raise RuntimeError("simulated export note does not match the authorized beacon")

    chain = gate.reports()
    tip = gate.chain_tip()
    verdict = verify_decision_chain(chain, public_hex(report_key.public_key()), expected_tip=tip)
    if not verdict.valid:
        raise RuntimeError(f"chain refused: {verdict.detail}")

    edited = copy.deepcopy(chain)
    edited[0]["body"]["outcome"] = "refuse" if edited[0]["body"]["outcome"] == "allow" else "allow"
    edit = verify_decision_chain(edited, public_hex(report_key.public_key()), expected_tip=tip)
    deleted = chain[:1] + chain[2:]
    deletion = verify_decision_chain(deleted, public_hex(report_key.public_key()), expected_tip=tip)
    reordered = [chain[0], chain[2], chain[1], *chain[3:]]
    reorder = verify_decision_chain(reordered, public_hex(report_key.public_key()), expected_tip=tip)
    lines.append(f"verifier edit={edit.fault} deletion={deletion.fault} reorder={reorder.fault}")
    if (edit.fault, deletion.fault, reorder.fault) != ("edit", "deletion", "reorder"):
        raise RuntimeError("verifier did not report edit, deletion, and reorder")

    before = len(gate.simulated_notes())
    try:
        gate.simulated_export.record_simulated(b"not-the-gate-capability", {
            "identifier_type": "beacon_id", "recipient": RECIPIENT, "identifier": BEACON_ID,
            "user_id": USER_ID,
        })
    except SignalGateError as exc:
        if exc.code != "APP_BYPASS":
            raise
    else:
        raise RuntimeError("app bypass was accepted")
    if len(gate.simulated_notes()) != before:
        raise RuntimeError("app bypass recorded a simulated export")
    bypass = gate.reports()[-1]["body"]
    if bypass["reason"] != "APP_BYPASS" or "gate" in bypass["checks_passed"] or bypass["execution_authorized"] is not False:
        raise RuntimeError("bypass report is wrong")
    lines.append("app bypass: outcome=refuse reason=APP_BYPASS simulated_export_recorded=false execution_authorized=false")

    report_hex = public_hex(report_key.public_key())
    consent_hex = public_hex(consent.public_key())
    (out_dir / "public-keys.json").write_text(json.dumps({
        "label": PUBLIC_LABEL,
        "report_signer_public_key_hex": report_hex,
        "consent_public_key_hex": consent_hex,
        "execution_authorized": False,
    }, indent=2) + "\n", encoding="utf-8")
    (out_dir / "chain.json").write_text(json.dumps({
        "label": PUBLIC_LABEL, "reports": gate.reports(), "tip": gate.chain_tip(),
    }, indent=2) + "\n", encoding="utf-8")
    (out_dir / "transcript.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    blob = "\n".join(path.read_text(encoding="utf-8") for path in out_dir.iterdir() if path.is_file())
    if USER_ID in blob or OTHER_USER in blob or salt.hex() in blob:
        raise RuntimeError("output contains a raw user id or the salt")
    lines.append("SIGNAL DEMO OK")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=PUBLIC_LABEL)
    parser.add_argument("--out", default="demo-output/signal", help="directory for the chain and transcript")
    args = parser.parse_args(argv)
    try:
        for line in run(Path(args.out)):
            print(line)
    except (OSError, RuntimeError, SignalGateError, ValueError) as exc:
        print(f"error: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
