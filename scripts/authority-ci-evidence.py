"""Write bounded, explicitly offline CI provenance and JUnit outcome metadata."""
from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import xml.etree.ElementTree as ET


def junit_summary(path: Path) -> dict:
    if not path.exists():
        return {"status": "missing", "counts": None, "real_integration": None}
    root = ET.parse(path).getroot()
    counts = {"passed": 0, "failed": 0, "error": 0, "skipped": 0}
    real = {key: 0 for key in counts}
    skipped = []
    for case in root.iter("testcase"):
        outcome = next((name for name, child in (
            ("error", "error"), ("failed", "failure"), ("skipped", "skipped"),
        ) if case.find(child) is not None), "passed")
        counts[outcome] += 1
        identity = case.get("classname", "") + "::" + case.get("name", "")
        if case.get("classname", "") == "tests.test_authority_real_integration":
            real[outcome] += 1
        if outcome == "skipped":
            skipped.append(identity)
    # Explicitly distinguish empty collection and test failures from passing tests.
    status = "failed" if counts["failed"] or counts["error"] else (
        "observed" if sum(counts.values()) else "empty"
    )
    return {"status": status, "counts": counts, "skipped_test_ids": skipped,
            "real_integration": real}


def write_evidence(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True,
                            text=True, check=True)
    metadata = {
        "schema": "ai4.authority.offline_ci_evidence.v1",
        "execution_authorized": False,
        "suite_scope": "offline_contract_tests",
        "real_integration_requested": os.getenv("AI4_AUTHORITY_REAL_INTEGRATION") == "1",
        "reviewed_head_sha": os.getenv("SOURCE_COMMIT_SHA") or None,
        "tested_checkout_sha": result.stdout.strip(),
        "run_id": os.getenv("GITHUB_RUN_ID") or None,
        "run_attempt": os.getenv("GITHUB_RUN_ATTEMPT") or None,
        "pytest_step_outcome": os.getenv("PYTEST_STEP_OUTCOME") or "not_recorded",
        "workflow_conclusion_not_asserted": True,
        "python": sys.version,
        "platform": platform.platform(),
        "sqlite": sqlite3.sqlite_version,
        "tests": junit_summary(directory / "junit.xml"),
        "limitations": [
            "Offline CI is not real private-package integration validation.",
            "A pull-request checkout may be a synthetic merge commit; both SHAs are recorded.",
            "This evidence does not authorize execution, merge, deployment, or a pilot.",
        ],
    }
    (directory / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    # No full environment dump, credentials, receipt bodies or raw request data.
    versions = sorted({
        f"{dist.metadata['Name']}=={dist.version}"
        for dist in importlib.metadata.distributions() if dist.metadata.get("Name")
    })
    (directory / "dependencies.txt").write_text("\n".join(versions) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("ci-evidence"))
    args = parser.parse_args()
    write_evidence(args.directory)
