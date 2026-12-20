"""Classify persisted JUnit outcomes without turning absent evidence into PASS."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


spec = importlib.util.spec_from_file_location(
    "authority_ci_evidence", Path(__file__).resolve().parents[1] / "scripts/authority-ci-evidence.py",
)
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


def test_missing_and_empty_results_are_not_completed(tmp_path):
    path = tmp_path / "junit.xml"
    assert evidence.junit_summary(path)["status"] == "missing"
    path.write_text("<testsuites><testsuite/></testsuites>")
    summary = evidence.junit_summary(path)
    assert summary["status"] == "empty"
    assert sum(summary["counts"].values()) == 0


def test_mixed_results_keep_failures_errors_and_real_skips_distinct(tmp_path):
    path = tmp_path / "junit.xml"
    path.write_text('''<testsuites><testsuite>
      <testcase classname="tests.test_offline" name="passed"/>
      <testcase classname="tests.test_offline" name="failed"><failure/></testcase>
      <testcase classname="tests.test_offline" name="error"><error/></testcase>
      <testcase classname="tests.test_offline" name="skipped"><skipped/></testcase>
      <testcase classname="tests.test_authority_real_integration" name="real"><skipped/></testcase>
    </testsuite></testsuites>''')
    summary = evidence.junit_summary(path)
    assert summary["status"] == "failed"
    assert summary["counts"] == {"passed": 1, "failed": 1, "error": 1, "skipped": 2}
    assert summary["real_integration"] == {"passed": 0, "failed": 0, "error": 0, "skipped": 1}
    assert "tests.test_authority_real_integration::real" in summary["skipped_test_ids"]


def test_malformed_xml_does_not_create_completed_evidence(tmp_path):
    path = tmp_path / "junit.xml"
    path.write_text("<testsuites>")
    with pytest.raises(evidence.ET.ParseError):
        evidence.junit_summary(path)


def test_metadata_distinguishes_tested_merge_from_reviewed_head_without_dumping_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_COMMIT_SHA", "a" * 40)
    monkeypatch.setenv("PYTEST_STEP_OUTCOME", "failure")
    monkeypatch.setenv("UNRELATED_SECRET", "must-not-appear-in-artifacts")
    monkeypatch.setattr(evidence.subprocess, "run", lambda *a, **kw: SimpleNamespace(stdout="b" * 40))
    monkeypatch.setattr(evidence.importlib.metadata, "distributions", lambda: [])
    (tmp_path / "junit.xml").write_text('''<testsuite>
      <testcase classname="tests.test_offline" name="ok"/>
      <testcase classname="tests.test_authority_real_integration" name="real"><skipped/></testcase>
    </testsuite>''')
    evidence.write_evidence(tmp_path)
    raw = (tmp_path / "metadata.json").read_text()
    metadata = json.loads(raw)
    assert metadata["tested_checkout_sha"] == "b" * 40
    assert metadata["reviewed_head_sha"] == "a" * 40
    assert metadata["pytest_step_outcome"] == "failure"
    assert metadata["workflow_conclusion_not_asserted"] is True
    assert metadata["tests"]["status"] == "observed"
    assert metadata["tests"]["real_integration"]["passed"] == 0
    assert metadata["tests"]["real_integration"]["skipped"] == 1
    assert metadata["execution_authorized"] is False
    assert "must-not-appear-in-artifacts" not in raw
    assert "UNRELATED_SECRET" not in raw
