"""The scripted name demonstration: it runs, it labels everything as sample data, and it leaks nothing."""
from __future__ import annotations

import hashlib
import html
import json
import re

from gate_demo import name_demo
from gate_demo.name_demo import LABEL, NAME, OK_LINE, main, run
from gate_verify.authority import verify_assessment
from gate_verify.name_control import verify_control

BANNED = ("neuron", "vector", "entropy", "flux", "architect", "sentience", "continuity", "horizon")


def test_run_produces_checked_artifacts(tmp_path):
    out = tmp_path / "demo"
    summary = run(out)
    assert summary["ok"] is True and summary["execution_authorized"] is False
    assert summary["steps"]["decisions"] == {"allowed": "ALLOW", "needs-a-person": "REQUIRE_APPROVAL",
                                             "denied": "DENY"}
    assert summary["steps"]["stranger_check"] == "MATCH" and len(summary["steps"]["refused"]) == 4
    for name, digest in summary["files"].items():                    # the listed fingerprints are the files
        assert hashlib.sha256((out / name).read_bytes()).hexdigest() == digest
    assert set(summary["files"]) | {"result.json"} == {p.name for p in out.iterdir()}
    # A reader can redo the check from the files alone.
    referee = summary["referee_public_key_hex"]
    manifest, statement = (out / "control-manifest.json").read_bytes(), (out / "control-statement.txt").read_bytes()
    for slug in ("allowed", "needs-a-person", "denied"):
        record = json.loads((out / f"05-record-{slug}.json").read_text())
        assert verify_assessment(record, referee).valid and record["body"]["execution_authorized"] is False
        assert verify_control(record, referee, manifest, statement).valid
        assert record["body"]["evaluator_id"] in (None, name_demo.SAMPLE_CHECKER)
    refused = json.loads((out / "07-refused.json").read_text())["refused"]
    assert [item["result"] for item in refused] == ["NO MATCH"] * 4
    assert refused[2]["other_referee_started"] is False


def test_every_artifact_is_labeled_and_clean(tmp_path):
    out = tmp_path / "demo"
    summary = run(out)
    for path in out.iterdir():
        text = path.read_text(encoding="utf-8")
        lowered = text.lower()
        assert chr(0x2014) not in text and chr(0x2013) not in text, path.name
        for word in BANNED:
            assert word not in lowered, (path.name, word)
        assert not re.search(r"ai4\.proof(?!-manifest\.v1)", text) and "sk_" not in text   # the record key, not the schema name
        if path.suffix == ".json" and not path.name.startswith(("05-", "03-presence-record", "control-")):
            assert json.loads(text)["label"] == LABEL, path.name
    # Signed records carry no label field, so the page and the step files around them do.
    page = (out / "index.html").read_text()
    assert page.count('<p class="label">' + LABEL) == 2 and page.count("(sample data)") >= 7
    assert "<script" not in page and "http://" not in page and 'href="' not in page and "src=" not in page
    assert re.search(r"does not show the agent\s+itself holds any key", page)
    for word in ("verified", "proven", "guarantee", "insur", "certif", "trusted"):
        assert word not in page.lower(), word
    assert NAME in page and "made up" in page
    assert summary["stand_ins"] and all(html.escape(s) in page for s in summary["stand_ins"])


def test_page_reads_in_plain_words_first(tmp_path):
    """Trial findings, 2026-11-20: say what AI4 is, show the challenge, summarize before the data."""
    out = tmp_path / "demo"
    summary = run(out)
    page = (out / "index.html").read_text()
    assert name_demo.INTRO in html.unescape(page) and name_demo.CLOCK_NOTE in page
    assert page.index(html.escape(name_demo.INTRO)) < page.index("<section>")
    challenge = json.loads((out / "03-challenge.json").read_text())["challenge"]
    assert f"sent: {challenge}" in page                              # the challenge is shown in step 3
    assert "good for 60 seconds" in page and "03-presence-record.json" in page
    for label in ("Allowed", "Needs a person", "Denied"):
        assert f"<strong>{label}</strong>" in page
    # Every block of raw data is folded under a summary, and each section says something before it.
    assert page.count("<pre>") == page.count("<details>") == 10
    for section in page.split("<section>")[1:]:
        assert section.index("<p>") < section.index("<details>")
    # The reader's step is described, not issued as an order that cannot be carried out.
    # The checker's own wording stays, word for word, in the folded data.
    visible = re.sub(r"<details>.*?</details>", "", page, flags=re.S)
    assert "Confirm yourself, now" not in visible and "that step cannot be done" in visible
    assert "Confirm yourself, now" in page
    assert summary["files"] and "confirm its record holds " + json.loads(
        (out / "01-name.json").read_text())["sample_record_value"] in page
    # Phones: long strings wrap and tables stack, without any script.
    assert "overflow-wrap: anywhere" in page and "@media (max-width: 40rem)" in page
    assert page.count('data-label="') == 3 * 3 + 4 * 4 and "<script" not in page


def test_sample_rules_ship_inside_the_package():
    """Trial finding: the demonstrations failed from an installed wheel, which has no examples folder."""
    from pathlib import Path

    from gate_demo import signal_gate
    from gate_demo.data import TENANTS, sample_tenant
    root = Path(name_demo.__file__).resolve().parents[2]
    packaged = sorted(p.name for p in TENANTS.glob("*.json"))
    assert packaged == ["acme-example.json", "signal-beacon.json"]
    for name in packaged:
        assert sample_tenant(name).read_bytes() == (root / "examples" / "tenants" / name).read_bytes(), name
    package = Path(name_demo.__file__).resolve().parent
    assert name_demo.TENANT_PATH == sample_tenant("acme-example.json") and package in name_demo.TENANT_PATH.parents
    assert signal_gate.DEFAULT_TENANT_PATH == sample_tenant("signal-beacon.json")
    assert '"data/tenants/*.json"' in (root / "pyproject.toml").read_text()


def test_no_key_material_in_the_output(tmp_path, monkeypatch):
    made = []
    real = name_demo.new_api_key

    def remember():
        made.append(real())
        return made[-1]

    monkeypatch.setattr(name_demo, "new_api_key", remember)
    out = tmp_path / "demo"
    run(out)
    assert len(made) == 2
    everything = b"".join(p.read_bytes() for p in out.iterdir()).decode("utf-8")
    for key in made:
        assert key not in everything
        assert hashlib.sha256(key.encode()).hexdigest() not in everything
    assert not list(out.glob("*.sqlite*")) and not list(out.glob("*.pem"))


def test_cli(tmp_path, capsys):
    out = tmp_path / "demo"
    assert main(["--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert OK_LINE in printed and LABEL in printed
    assert main(["--out", str(out)]) == 2                            # never overwrites an earlier run
    assert "already exists" in capsys.readouterr().out
