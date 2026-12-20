"""Scripted name-first demonstration. Sample data only; no chain is read.

One run that follows a fictional name, ``example-agent.ai4``, through what a
name carries: the documents it points at, a challenge answered through its
referee, a request checked against its owner's rules, the signed record, and
an independent check of that record. Then four things that are refused.

What is real in this run: the referee code path, the signing, the record
formats and the independent verifier (``gate_verify``).

What is a stand-in, and labeled as one in every artifact:

- the name's record. No record exists on any chain. The "record value" is
  what an operator would have read; nothing here read anything;
- the constraint checker, which here accepts every proposal, so the
  decisions shown come from the owner's rules alone;
- the meter, which is an in-memory list.

Nothing is executed, sent or published. Every record says
``execution_authorized: false``.

    python -m gate_demo.name_demo --out DIR
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import html
import json
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_demo.authority_keys import hash_key, new_api_key
from gate_demo.authority_pilot import AssessmentConfig, AssessmentStore
from gate_demo.keys import public_hex
from gate_demo.name_control import DEFAULT_RECORD, build_statement, make_binding
from gate_demo.tenant_config import load_tenant_file
from gate_verify.authority import verify_assessment
from gate_verify.name_control import verify_control
from gate_verify.presence import verify_presence

LABEL = "Demonstration on sample data. No chain is read. Nothing here is permission to act."
NAME = "example-agent.ai4"
AGENT = "support-bot"
STRANGER = "https://shop.example"
TENANT_PATH = Path(__file__).resolve().parent / "data" / "tenants" / "acme-example.json"   # packaged copy
START = datetime(2026, 11, 16, tzinfo=timezone.utc)
SAMPLE_CHECKER = "sample-stand-in-accepts-every-proposal"
OK_LINE = "NAME DEMO OK (sample data; no chain read; nothing executed)"


class _Clock:
    def __init__(self, moment: datetime) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment

    def advance(self, **delta: int) -> None:
        self.moment += timedelta(**delta)


@dataclass
class _Receipt:
    status: str
    receipt_id: str


class _SampleMeter:
    """An in-memory stand-in for the usage meter. It records counts; it bills nothing."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def submit(self, event: dict[str, Any]) -> _Receipt:
        self.events.append(event)
        return _Receipt("RECORDED", "sample-receipt-" + event["event_id"][:16])


def _sample_checker(_proposal: str) -> Any:
    return SimpleNamespace(
        mode="evaluate_only", outcome_kind="constraint", decision="accept", schema_version="0.1.0",
        versions=SimpleNamespace(evaluator_id=SAMPLE_CHECKER, runtime_version="sample"))


def _manifest(statement: bytes) -> bytes:
    return (json.dumps({
        "schema_version": "ai4.proof-manifest.v1",
        "subject": {"name": NAME},
        "issued_at": "2026-11-16T00:00:00Z",
        "issuer": {"type": "uns-name", "name": NAME},
        "artifact": {"uri": "https://proof.example/control/example-agent-ai4.txt",
                     "sha256": hashlib.sha256(statement).hexdigest(), "media_type": "text/plain"},
        "metadata": {"note": "sample data for a demonstration; not published anywhere"},
    }, indent=2) + "\n").encode("ascii")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(out: Path) -> dict[str, Any]:
    """Run the whole demonstration, write every artifact under ``out`` and return the summary."""
    out.mkdir(parents=True, exist_ok=False)
    # The referee's own working files live in a scratch folder that is removed
    # at the end. Nothing from it is copied into ``out``.
    with tempfile.TemporaryDirectory(prefix="ai4-name-demo-") as scratch:
        return _run(out, Path(scratch))


def _run(out: Path, scratch: Path) -> dict[str, Any]:
    files: dict[str, bytes] = {}

    def keep(name: str, value: Any) -> Any:
        raw = value if isinstance(value, bytes) else (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
        files[name] = raw
        (out / name).write_bytes(raw)
        return value

    # ---- setup: a referee for one customer, one agent with two keys -------------------
    signing_key = Ed25519PrivateKey.generate()
    referee = public_hex(signing_key.public_key())
    bound_key, second_key = new_api_key(), new_api_key()
    tenant = load_tenant_file(TENANT_PATH)
    clock, meter = _Clock(START + timedelta(days=4, hours=12)), _SampleMeter()

    # ---- step 1 and 2: the name and what it points at ---------------------------------
    statement = build_statement(name=NAME, referee_key=referee, agent=AGENT,
                                key_sha256=hash_key(bound_key), not_before=START, days=90)
    manifest = _manifest(statement)
    record_value = _sha(manifest)
    binding = make_binding(manifest=manifest, statement=statement, record_sha256=record_value)
    keep("control-statement.txt", statement)
    keep("control-manifest.json", manifest)
    keep("01-name.json", {
        "label": LABEL, "name": NAME, "chain": "eip155:137",
        "record_key": DEFAULT_RECORD, "record_value_key": DEFAULT_RECORD + ".sha256",
        "sample_record_value": record_value,
        "sample_data": "No record exists on any chain for this name. The value above is what an operator "
                       "would have read from the name; in this run nothing was read.",
    })
    keep("02-what-it-points-at.json", {
        "label": LABEL, "manifest_file": "control-manifest.json", "manifest_sha256": record_value,
        "statement_file": "control-statement.txt", "statement_sha256": binding.statement_sha256,
        "plain_words": "The name's record holds the manifest's fingerprint. The manifest holds the "
                       "statement's fingerprint. The statement names one referee key and one agent key.",
    })

    def referee_for(db: str = "referee.sqlite", **overrides: Any) -> AssessmentStore:
        settings = dict(
            tenant=tenant.tenant, principal="", api_key="", db_path=str(scratch / db), signing_key=signing_key,
            policy=tenant.policy, build_action=tenant.build_action, config_sha256=tenant.config_sha256,
            meter=meter, evaluator=_sample_checker, now=clock,
            key_hashes={hash_key(bound_key): AGENT, hash_key(second_key): AGENT},
            identities={AGENT: {"scheme": "ai4-name", "id": NAME}},
            controls={AGENT: binding.to_mapping()})
        settings.update(overrides)
        return AssessmentStore(AssessmentConfig(**settings))

    store = referee_for()

    # ---- step 3: a challenge, answered through the referee ----------------------------
    challenge = hashlib.sha256(b"sample challenge chosen by the sample stranger").hexdigest()
    keep("03-challenge.json", {"label": LABEL, "from": STRANGER, "challenge": challenge,
                               "sample_data": "A real stranger picks 32 fresh random bytes each time."})
    presence = store.presence(challenge, STRANGER, principal=AGENT, key_sha256=hash_key(bound_key))["presence"]
    keep("03-presence-record.json", presence)
    seen = verify_presence(presence, referee, expected_challenge=challenge, expected_audience=STRANGER,
                           now=clock(), manifest=manifest, statement=statement)
    keep("03-presence-check.json", {
        "label": LABEL, "matches": seen.valid, "errors": list(seen.errors), "agent": seen.principal,
        "identity": seen.identity, "name_control_matches": seen.control_matches,
        "reader_step": seen.reader_step, "limits": list(seen.limits), "execution_authorized": False,
    })

    # ---- step 4 and 5: the agent asks to act; the owner's rules decide; a record --------
    asks = (("allowed", "lookup_order", {"order_id": "A17"}),
            ("needs-a-person", "refund_payment", {"order_id": "A17", "amount_minor": "2500", "currency": "USD"}),
            ("denied", "delete_account", {"customer_id": "C9"}))
    decisions: dict[str, Any] = {}
    for index, (slug, tool, args) in enumerate(asks, start=1):
        answer = store.assess(f"demo-request-{index:04d}", tool, args, principal=AGENT,
                              key_sha256=hash_key(bound_key))
        decisions[slug] = answer["assessment"]
        keep(f"05-record-{slug}.json", answer["assessment"])
    keep("04-requests.json", {
        "label": LABEL, "agent": AGENT, "name": NAME,
        "sample_data": "The constraint checker in this run is a stand-in that accepts every proposal, so "
                       "these decisions come from the owner's rules alone. The meter is an in-memory list.",
        "requests": [{"tool": tool, "args": args, "decision": decisions[slug]["body"]["decision"],
                      "reason_code": decisions[slug]["body"]["reason_code"],
                      "record_file": f"05-record-{slug}.json"} for slug, tool, args in asks],
    })

    # ---- step 6: a stranger checks the record -----------------------------------------
    record = decisions["allowed"]
    record_ok = verify_assessment(record, referee)
    control_ok = verify_control(record, referee, manifest, statement)
    keep("06-stranger-check.json", {
        "label": LABEL, "record_file": "05-record-allowed.json", "pinned_referee_key": referee,
        "record_valid": record_ok.valid, "record_errors": list(record_ok.errors),
        "result": "MATCH" if control_ok.valid else "NO MATCH", "errors": list(control_ok.errors),
        "reader_step": control_ok.reader_step, "limits": list(control_ok.limits),
        "sample_data": "In this run the reader's step cannot be done: no record exists on any chain.",
        "execution_authorized": False,
    })

    # ---- step 7: what is refused ------------------------------------------------------
    refusals: list[dict[str, Any]] = []

    other_key_record = store.assess("demo-request-0101", "lookup_order", {"order_id": "A17"}, principal=AGENT,
                                    key_sha256=hash_key(second_key))["assessment"]
    check = verify_control(other_key_record, referee, manifest, statement)
    refusals.append({"case": "The agent's other key", "what_happened": "The same agent asked with a key the "
                     "statement does not name. The referee signed a record with no name control.",
                     "record_has_control": other_key_record["body"]["control"] is not None,
                     "result": "MATCH" if check.valid else "NO MATCH", "errors": list(check.errors)})

    clock.advance(days=90)
    late_record = store.assess("demo-request-0102", "lookup_order", {"order_id": "A17"}, principal=AGENT,
                               key_sha256=hash_key(bound_key))["assessment"]
    check = verify_control(late_record, referee, manifest, statement)
    refusals.append({"case": "An expired statement", "what_happened": "The same request, 90 days later. The "
                     "statement's window has closed, so the referee left name control off.",
                     "record_has_control": late_record["body"]["control"] is not None,
                     "result": "MATCH" if check.valid else "NO MATCH", "errors": list(check.errors)})
    clock.advance(days=-90)

    other_referee_key = Ed25519PrivateKey.generate()
    try:
        referee_for("other-referee.sqlite", signing_key=other_referee_key)
        started = True
    except ValueError as exc:
        started, reason = False, str(exc)
    wrong_pin = verify_control(record, public_hex(other_referee_key.public_key()), manifest, statement)
    refusals.append({"case": "Another referee", "what_happened": "A different referee was given the same "
                     "statement. It refused to start, because the statement names another referee's key. "
                     "And the genuine record does not check under the other referee's key.",
                     "other_referee_started": started, "start_refusal": None if started else reason,
                     "result": "MATCH" if wrong_pin.valid else "NO MATCH", "errors": list(wrong_pin.errors)})

    changed = copy.deepcopy(record)
    changed["body"]["principal"] = "another-bot"
    check = verify_control(changed, referee, manifest, statement)
    refusals.append({"case": "A changed record", "what_happened": "One field of the signed record was edited "
                     "after signing.", "record_valid": verify_assessment(changed, referee).valid,
                     "result": "MATCH" if check.valid else "NO MATCH", "errors": list(check.errors)})
    keep("07-refused.json", {"label": LABEL, "refused": refusals})

    summary = {
        "label": LABEL, "name": NAME, "agent": AGENT, "referee_public_key_hex": referee,
        "steps": {
            "presence_matches": bool(seen.valid and seen.control_matches),
            "decisions": {slug: decisions[slug]["body"]["decision"] for slug, _t, _a in asks},
            "record_valid": bool(record_ok.valid), "stranger_check": "MATCH" if control_ok.valid else "NO MATCH",
            "refused": [item["case"] for item in refusals if item["result"] == "NO MATCH"],
        },
        "stand_ins": ["the name's record (nothing on any chain)", "the constraint checker (accepts everything)",
                      "the meter (an in-memory list)"],
        "meter_events": len(meter.events), "execution_authorized": False,
    }
    summary["ok"] = bool(
        summary["steps"]["presence_matches"] and summary["steps"]["record_valid"]
        and summary["steps"]["stranger_check"] == "MATCH" and len(summary["steps"]["refused"]) == 4
        and not started and not other_key_record["body"]["control"] and not late_record["body"]["control"]
        and summary["steps"]["decisions"] == {"allowed": "ALLOW", "needs-a-person": "REQUIRE_APPROVAL",
                                              "denied": "DENY"})
    keep("index.html", _page(summary, files, refusals).encode("utf-8"))
    summary["files"] = {name: _sha(raw) for name, raw in sorted(files.items())}
    (out / "result.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return summary


INTRO = ("AI4 gives an AI agent a name, and asks a referee to judge each thing the agent asks to do. "
         "The referee checks each request against the owner's rules and signs a record of its decision. "
         "This page follows one made-up name through that, step by step.")
CLOCK_NOTE = ("Every date and time on this page comes from a fixed sample clock, so the records here read as "
              "expired if you check them later. A real record is checked against the current time.")
PLAIN_DECISION = {"ALLOW": "Allowed", "REQUIRE_APPROVAL": "Needs a person", "DENY": "Denied"}


def _data(title: str, text: str) -> str:
    """Raw data, folded away under a plain-words summary. No script is involved."""
    return (f"<details>\n<summary>Show the data: {html.escape(title)}</summary>\n"
            f"<pre>{html.escape(text)}</pre>\n</details>\n")


def _points(items: list[str]) -> str:
    return "<ul>\n" + "".join(f"<li>{html.escape(item)}</li>\n" for item in items) + "</ul>\n"


def _page(summary: dict[str, Any], files: dict[str, bytes], refusals: list[dict[str, Any]]) -> str:
    """A static page of the run. No script, no outside resource, no link that leaves the page."""
    def text(name: str) -> str:
        return files[name].decode("utf-8")

    def tag(value: str) -> str:
        return html.escape(value)

    name_file = json.loads(text("01-name.json"))
    statement = dict(line.split(": ", 1) for line in text("control-statement.txt").splitlines()[2:9])
    challenge = json.loads(text("03-challenge.json"))
    presence = json.loads(text("03-presence-record.json"))["body"]
    presence_check = json.loads(text("03-presence-check.json"))
    requests = json.loads(text("04-requests.json"))["requests"]
    record = json.loads(text("05-record-allowed.json"))["body"]
    check = json.loads(text("06-stranger-check.json"))
    fingerprint = name_file["sample_record_value"]

    request_rows = "".join(
        f"<tr><td data-label=\"The agent asked to\">{tag(item['tool'])}</td>"
        f"<td data-label=\"The owner's rules said\"><strong>{tag(PLAIN_DECISION[item['decision']])}</strong></td>"
        f"<td data-label=\"Record\">{tag(item['record_file'])}</td></tr>\n" for item in requests)
    refused_rows = "".join(
        f"<tr><td data-label=\"Case\">{tag(item['case'])}</td>"
        f"<td data-label=\"What happened\">{tag(item['what_happened'])}</td>"
        f"<td data-label=\"Result\"><strong>{tag(item['result'])}</strong></td>"
        f"<td data-label=\"Why\">{tag('; '.join(item['errors']))}</td></tr>\n" for item in refusals)
    limits = "".join(f"<li>{tag(limit)}</li>\n" for limit in check["limits"])

    steps = [
        ("1. A name (sample data)",
         "This name is made up. It stands for a .ai4 name whose holder has set one record on it.",
         _points([f"The name: {name_file['name']}", f"The record the holder would set: {name_file['record_value_key']}",
                  f"Its value, a fingerprint of one small file: {fingerprint}",
                  "In this run no record exists on any chain. Nothing was read."])
         + _data("01-name.json", text("01-name.json"))),
        ("2. What it points at (sample data)",
         "The fingerprint leads to a small file called a manifest, and the manifest leads to a ten-line statement. "
         "The statement is where the holder says which agent may carry the name.",
         _points([f"Name: {statement['name']}", f"Agent allowed to carry it: {statement['agent']}",
                  f"Only under this referee's key: {statement['referee_key']}",
                  f"From {statement['not_before']} until {statement['expires_at']}"])
         + _data("control-statement.txt", text("control-statement.txt"))
         + _data("control-manifest.json", text("control-manifest.json"))),
        ("3. A challenge (sample data)",
         "A stranger wants a fresh sign that this name's referee is answering, so it sends a random number. The agent's "
         "referee signs a short answer that carries the name. The check shows the documents match. It does not "
         "show the agent itself holds any key, or that the agent is the party on the other end of the connection.",
         _points([f"The stranger ({challenge['from']}) sent: {challenge['challenge']}",
                  f"The referee's answer is good for 60 seconds: {presence['issued_at']} to {presence['expires_at']}",
                  f"It names the agent {presence['principal']} and the name {presence['identity']['id']}",
                  "Checked against the challenge and the documents from step 2: "
                  + ("match" if presence_check["matches"] else "no match")])
         + _data("03-challenge.json", text("03-challenge.json"))
         + _data("03-presence-record.json", text("03-presence-record.json"))
         + _data("03-presence-check.json", text("03-presence-check.json"))),
        ("4. It asks to act (sample data)",
         "The agent asks for three things. Its owner's rules decide each one. "
         "The constraint checker in this run is a stand-in that accepts everything, so these answers come from "
         "the rules alone.",
         "<table>\n<tr><th>The agent asked to</th><th>The owner's rules said</th><th>Record</th></tr>\n"
         + request_rows + "</table>\n" + _data("04-requests.json", text("04-requests.json"))),
        ("5. The record (sample data)",
         "Each decision is a signed record that carries the name. A record is evidence of what was decided. "
         "It is never permission to act, and a record that says no is just as genuine as one that says yes.",
         _points([f"Decision: {PLAIN_DECISION[record['decision']]} ({record['action']['tool']})",
                  f"Agent: {record['principal']}, carrying {record['identity']['id']}",
                  f"Signed at {record['issued_at']}, good until {record['expires_at']}",
                  "Permission to act: none. Every record says execution_authorized false."])
         + _data("05-record-allowed.json", text("05-record-allowed.json"))),
        ("6. A stranger checks (sample data)",
         "With only the record, the manifest, the statement and the referee's public key, a separate checker "
         "reports whether they agree, and what it cannot show.",
         f"<p><strong>{tag(check['result'])}</strong>: the record, the manifest and the statement agree.</p>\n"
         "<p>One step is always left to the reader, because this check reads no chain: look the name up yourself "
         f"and confirm its record holds {tag(fingerprint)}. In this run that step cannot be done, because no "
         "record exists on any chain.</p>\n"
         f"<h3>What this check does not show</h3>\n<ul>\n{limits}</ul>\n"
         + _data("06-stranger-check.json", text("06-stranger-check.json"))),
        ("7. What is refused (sample data)", "Four attempts that do not match.",
         "<table>\n<tr><th>Case</th><th>What happened</th><th>Result</th><th>Why</th></tr>\n"
         + refused_rows + "</table>\n" + _data("07-refused.json", text("07-refused.json"))),
    ]
    body = "".join(f"<section>\n<h2>{tag(title)}</h2>\n<p>{tag(words)}</p>\n{extra}</section>\n"
                   for title, words, extra in steps)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI4 name demonstration (sample data)</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }}
p, li, td, th, summary {{ overflow-wrap: anywhere; }}
.label {{ border: 2px solid; padding: .75rem 1rem; font-weight: 600; }}
pre {{ overflow-x: auto; padding: .75rem; border: 1px solid; font-size: .85rem; white-space: pre-wrap; word-break: break-all; }}
details {{ margin: .5rem 0; }}
summary {{ cursor: pointer; }}
table {{ border-collapse: collapse; width: 100%; }}
td, th {{ border: 1px solid; padding: .4rem; text-align: left; vertical-align: top; }}
@media (max-width: 40rem) {{
  table, tbody, tr, td {{ display: block; width: auto; }}
  th {{ display: none; }}
  tr {{ border: 1px solid; margin-bottom: .75rem; }}
  td {{ border: 0; border-bottom: 1px dotted; }}
  td::before {{ content: attr(data-label) ": "; font-weight: 600; }}
}}
</style>
</head>
<body>
<h1>What a .ai4 name carries</h1>
<p class="label">{tag(LABEL)}</p>
<p>{tag(INTRO)}</p>
<p>Name: <code>{tag(summary['name'])}</code> (made up). Agent: <code>{tag(summary['agent'])}</code>.
Stand-ins in this run: {tag('; '.join(summary['stand_ins']))}.</p>
<p>{tag(CLOCK_NOTE)}</p>
{body}<p class="label">{tag(LABEL)}</p>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m gate_demo.name_demo", description=__doc__.split("\n")[0])
    parser.add_argument("--out", required=True, help="folder to create; must not exist")
    args = parser.parse_args(argv)
    try:
        summary = run(Path(args.out))
    except FileExistsError:
        print("error: the output folder already exists", flush=True)
        return 2
    for name in ("presence_matches", "decisions", "record_valid", "stranger_check", "refused"):
        print(f"{name}: {json.dumps(summary['steps'][name])}")
    print(LABEL)
    if not summary["ok"]:
        print("NAME DEMO FAILED")
        return 1
    print(OK_LINE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
