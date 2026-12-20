"""Every published vector must behave as stated, and the file must be reproducible."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ai4_receipts import (
    RecordError, canonical_bytes, key_id, signing_input, verify_record, verify_record_json,
)

VECTORS = json.loads((Path(__file__).resolve().parents[1] / "vectors" / "v1.json").read_text())
TRUSTED = Ed25519PublicKey.from_public_bytes(bytes.fromhex(VECTORS["keys"]["trusted"]["public_key_hex"]))
ACCEPT = VECTORS["accepted_types_for_invalid_cases"]


def test_vector_file_is_reproducible():
    import make_vectors

    on_disk = (Path(__file__).resolve().parents[1] / "vectors" / "v1.json").read_text()
    assert make_vectors.render() == on_disk


def test_published_key_ids_match_keys():
    for entry in VECTORS["keys"].values():
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(entry["public_key_hex"]))
        assert key_id(key) == entry["key_id"]


@pytest.mark.parametrize("case", VECTORS["valid"], ids=lambda c: c["name"])
def test_valid_vectors_verify(case):
    record = case["record"]
    body = verify_record(record, trusted_keys=TRUSTED, expected_type=case["type"])
    assert body == record["body"]
    assert canonical_bytes(body).decode("utf-8") == case["canonical_body_utf8"]
    assert signing_input(case["type"], body) == base64.b64decode(case["signing_input_b64"])
    assert signing_input(case["type"], body).startswith(b"AI4-SIGNED-RECORD-v1\n" + case["type"].encode() + b"\n")
    # Survives a JSON round trip in any key order.
    text = json.dumps(record, ensure_ascii=False)
    assert verify_record_json(text, trusted_keys=[TRUSTED], expected_type=[case["type"]]) == body


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda c: c["name"])
def test_invalid_vectors_are_refused_with_the_stated_code(case):
    with pytest.raises(RecordError) as exc:
        verify_record(case["record"], trusted_keys=TRUSTED, expected_type=ACCEPT)
    assert exc.value.code == case["expect"], case["name"]


@pytest.mark.parametrize("case", VECTORS["invalid_json_text"], ids=lambda c: c["name"])
def test_invalid_json_text_is_refused(case):
    with pytest.raises(RecordError) as exc:
        verify_record_json(case["text"], trusted_keys=TRUSTED, expected_type=ACCEPT)
    assert exc.value.code == case["expect"], case["name"]
