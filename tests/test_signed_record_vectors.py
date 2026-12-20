"""The independent verifier must agree with the published ai4-receipts vectors.

gate_verify shares no code with the signing package. These vectors are the
contract between them.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from gate_verify.signed_record import verify_signed_record, verify_signed_record_json

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "packages" / "ai4-receipts" / "vectors" / "v1.json").read_text()
)
TRUSTED = VECTORS["keys"]["trusted"]["public_key_hex"]
ACCEPT = VECTORS["accepted_types_for_invalid_cases"][0]


def test_verifier_does_not_import_the_signing_side():
    source = (Path(__file__).resolve().parents[1] / "src" / "gate_verify" / "signed_record.py").read_text()
    imports = [ln for ln in source.splitlines() if ln.startswith(("import ", "from "))]
    assert not any("ai4_receipts" in ln or "gate_demo" in ln for ln in imports)


@pytest.mark.parametrize("case", VECTORS["valid"], ids=lambda c: c["name"])
def test_valid_vectors(case):
    result = verify_signed_record(case["record"], TRUSTED, case["type"])
    assert result.valid and result.code == "OK" and result.body == case["record"]["body"]
    again = verify_signed_record_json(json.dumps(case["record"], ensure_ascii=False), TRUSTED, case["type"])
    assert again.valid


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda c: c["name"])
def test_invalid_vectors(case):
    result = verify_signed_record(case["record"], TRUSTED, ACCEPT)
    assert not result.valid and result.body is None
    assert result.code == case["expect"], case["name"]


@pytest.mark.parametrize("case", VECTORS["invalid_json_text"], ids=lambda c: c["name"])
def test_invalid_json_text(case):
    result = verify_signed_record_json(case["text"], TRUSTED, ACCEPT)
    assert not result.valid and result.code == case["expect"], case["name"]


@pytest.mark.parametrize("junk", [None, 1, "x", [], {"ai4_record": "1"}, {"type": {}}])
def test_junk_is_refused_not_raised(junk):
    assert verify_signed_record(junk, TRUSTED, ACCEPT).valid is False


def test_caller_errors_raise():
    with pytest.raises(ValueError):
        verify_signed_record({}, "zz", ACCEPT)
    with pytest.raises(ValueError):
        verify_signed_record({}, TRUSTED, "Not.A.Type\n")
