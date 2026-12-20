"""Shared name-control vectors: reproducible, and every record's signature is as stated.

TEST-ONLY keys and fictional names. Fixtures only: no record exists on any chain.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ai4_receipts import RecordError, verify_record

PATH = Path(__file__).resolve().parents[1] / "vectors" / "name-control-v1.json"
VECTORS = json.loads(PATH.read_text())


def test_name_control_vector_file_is_reproducible():
    import make_name_control_vectors

    assert make_name_control_vectors.render() == PATH.read_text()


def test_vector_ids_are_unique():
    for group in ("statements", "manifests", "records"):
        ids = [case["id"] for case in VECTORS[group]]
        assert len(ids) == len(set(ids)), group


@pytest.mark.parametrize("case", VECTORS["records"], ids=lambda case: case["id"])
def test_record_signatures(case):
    trusted = Ed25519PublicKey.from_public_bytes(bytes.fromhex(case["trusted_key_hex"]))
    if case["id"] == "other-referee":
        with pytest.raises(RecordError):
            verify_record(case["record"], trusted_keys=trusted, expected_type="ai4.authority.assessment")
    else:
        body = verify_record(case["record"], trusted_keys=trusted, expected_type="ai4.authority.assessment")
        assert body["execution_authorized"] is False
