"""Behaviour not covered by the fixed vectors."""

from __future__ import annotations

import base64
import copy
import random

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ai4_receipts import (
    CanonicalError, RecordError, canonical_bytes, key_id, loads_strict, record_id,
    sign_record, verify_record,
)

T = "ai4.test.note"


def test_round_trip_and_key_selection():
    a, b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    record = sign_record(T, {"x": 1}, b)
    keys = [a.public_key(), b.public_key()]
    assert verify_record(record, trusted_keys=keys, expected_type=T) == {"x": 1}
    assert verify_record(record, trusted_keys={"anything": b.public_key()}, expected_type=T) == {"x": 1}


def test_mapping_labels_are_never_trusted_as_key_ids():
    """A caller cannot be tricked by a mislabelled key table."""
    signer, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    record = sign_record(T, {"x": 1}, signer)
    lying_table = {record["signer_key_id"]: other.public_key()}
    with pytest.raises(RecordError) as exc:
        verify_record(record, trusted_keys=lying_table, expected_type=T)
    assert exc.value.code == "UNTRUSTED_SIGNER"


def test_record_never_supplies_its_own_trust():
    key = Ed25519PrivateKey.generate()
    record = sign_record(T, {"x": 1}, key)
    with pytest.raises(TypeError):
        verify_record(record, trusted_keys=[], expected_type=T)
    with pytest.raises(TypeError):
        verify_record(record, trusted_keys=key.public_key(), expected_type=[])


def test_expected_type_is_mandatory_and_enforced():
    key = Ed25519PrivateKey.generate()
    record = sign_record("ai4.meter.usage", {"x": 1}, key)
    with pytest.raises(TypeError):
        verify_record(record, trusted_keys=key.public_key())  # type: ignore[call-arg]
    with pytest.raises(RecordError) as exc:
        verify_record(record, trusted_keys=key.public_key(), expected_type="ai4.gate.receipt")
    assert exc.value.code == "TYPE_MISMATCH"


def test_every_single_bit_flip_in_the_signature_is_refused():
    key = Ed25519PrivateKey.generate()
    record = sign_record(T, {"x": 1}, key)
    raw = bytearray(base64.b64decode(record["signature_b64"]))
    for index in range(len(raw)):
        tampered = copy.deepcopy(record)
        flipped = bytearray(raw)
        flipped[index] ^= 0x01
        tampered["signature_b64"] = base64.b64encode(bytes(flipped)).decode()
        with pytest.raises(RecordError) as exc:
            verify_record(tampered, trusted_keys=key.public_key(), expected_type=T)
        assert exc.value.code == "SIGNATURE_INVALID"


def test_non_canonical_base64_is_refused():
    key = Ed25519PrivateKey.generate()
    record = sign_record(T, {"x": 1}, key)
    sig = record["signature_b64"]
    assert sig.endswith("==")
    # Change the last data character so its unused low bits are set.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    last = sig[-3]
    alt = alphabet[alphabet.index(last) | 0x0F]
    if alt == last:
        alt = alphabet[alphabet.index(last) ^ 0x01]
    record["signature_b64"] = sig[:-3] + alt + "=="
    with pytest.raises(RecordError) as exc:
        verify_record(record, trusted_keys=key.public_key(), expected_type=T)
    assert exc.value.code in {"MALFORMED", "SIGNATURE_INVALID"}


@pytest.mark.parametrize("bad_type", ["", "ai4", "Ai4.x", "ai4..x", "ai4.x\ny", "ai4.x y", "ai4.test.note\n", "ai4.test.note\r\n", "\nai4.test.note", ".ai4.x", "a." + "b" * 200, 7, None])
def test_bad_type_names_cannot_be_signed(bad_type):
    with pytest.raises(RecordError):
        sign_record(bad_type, {}, Ed25519PrivateKey.generate())


@pytest.mark.parametrize("bad_body", [None, [], "x", 1, {"a": 1.5}, {"a": float("nan")}, {1: "a"}, {"ké": 1},
                                      {"a": 2**53}, {"a": "\ud800"}, {"a": (1, 2)}, {"a": b"bytes"}])
def test_bodies_outside_the_profile_cannot_be_signed(bad_body):
    with pytest.raises(RecordError) as exc:
        sign_record(T, bad_body, Ed25519PrivateKey.generate())
    assert exc.value.code == "MALFORMED"


def test_depth_limit():
    body: dict = {}
    cursor = body
    for _ in range(70):
        cursor["a"] = {}
        cursor = cursor["a"]
    with pytest.raises(RecordError):
        sign_record(T, body, Ed25519PrivateKey.generate())
    with pytest.raises(CanonicalError):
        loads_strict("[" * 100000 + "]" * 100000)


def test_record_id_is_stable_and_binds_the_signature():
    key = Ed25519PrivateKey.generate()
    record = sign_record(T, {"b": 1, "a": 2}, key)
    reordered = {k: record[k] for k in reversed(list(record))}
    assert record_id(record) == record_id(reordered)
    other = sign_record(T, {"b": 1, "a": 3}, key)
    assert record_id(record) != record_id(other)


def test_key_id_matches_existing_components():
    """Same rule as gate_demo.keys.key_id and singulant_proof key_fingerprint."""
    import hashlib

    from cryptography.hazmat.primitives import serialization

    key = Ed25519PrivateKey.generate().public_key()
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert key_id(key) == hashlib.sha256(raw).hexdigest()


def _random_value(rng: random.Random, depth: int = 0):
    kinds = ["int", "str", "bool", "none"] + (["list", "dict"] if depth < 4 else [])
    kind = rng.choice(kinds)
    if kind == "int":
        return rng.choice([0, 1, -1, 2**53 - 1, -(2**53 - 1), rng.randint(-10**9, 10**9)])
    if kind == "str":
        pool = "abc XYZ 09 \"\\/\b\f\n\r\t\u0000\u001f\u007f\u0080é  中﻿\U0001F600\U0010FFFF"
        return "".join(rng.choice(pool) for _ in range(rng.randint(0, 12)))
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "none":
        return None
    if kind == "list":
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    keys = "".join(chr(c) for c in range(0x20, 0x7F))
    return {
        "".join(rng.choice(keys) for _ in range(rng.randint(0, 6))): _random_value(rng, depth + 1)
        for _ in range(rng.randint(0, 5))
    }


def test_canonical_bytes_equal_rfc8785_inside_the_profile():
    from conftest import require_for_crosscheck

    rfc8785 = require_for_crosscheck("rfc8785")
    rng = random.Random(8785)
    for _ in range(4000):
        value = _random_value(rng)
        assert canonical_bytes(value) == rfc8785.dumps(value)


def test_canonical_bytes_equal_the_gate_implementation():
    """This package lives beside the Gate for now; its bytes must not drift from it."""
    from conftest import require_for_crosscheck

    gate_bytes = require_for_crosscheck("gate_demo.canonical").canonical_bytes
    rng = random.Random(53)
    for _ in range(2000):
        value = _random_value(rng)
        assert canonical_bytes(value) == gate_bytes(value)


def test_parse_then_canonicalize_is_idempotent():
    rng = random.Random(1)
    for _ in range(1000):
        value = _random_value(rng)
        once = canonical_bytes(value)
        assert canonical_bytes(loads_strict(once)) == once


# --- review of a67c19a: D1 and D2 ------------------------------------------------


@pytest.mark.parametrize("field,suffix", [("type", "\n"), ("body_sha256", "\n"), ("signer_key_id", "\n"), ("signature_b64", "\n")])
def test_trailing_newline_is_refused_in_every_string_field(field, suffix):
    """D1: patterns are matched against the whole string."""
    key = Ed25519PrivateKey.generate()
    record = sign_record(T, {"x": 1}, key)
    record[field] = record[field] + suffix
    with pytest.raises(RecordError) as exc:
        verify_record(record, trusted_keys=key.public_key(), expected_type=T)
    assert exc.value.code == "MALFORMED"


def test_type_with_trailing_newline_is_not_an_accepted_expected_type():
    key = Ed25519PrivateKey.generate()
    record = sign_record(T, {"x": 1}, key)
    with pytest.raises(RecordError):
        verify_record(record, trusted_keys=key.public_key(), expected_type=T + "\n")


def _nested(levels: int) -> dict:
    body: dict = {}
    cursor = body
    for _ in range(levels):
        cursor["a"] = {}
        cursor = cursor["a"]
    return body


def test_depth_limit_is_the_same_on_every_path():
    """D2: a body is accepted or refused identically however it is reached."""
    import json

    from ai4_receipts import verify_record_json
    from ai4_receipts.canonical import MAX_DEPTH

    key = Ed25519PrivateKey.generate()

    at_limit = sign_record(T, _nested(MAX_DEPTH), key)
    assert verify_record(at_limit, trusted_keys=key.public_key(), expected_type=T) == at_limit["body"]
    assert verify_record_json(json.dumps(at_limit), trusted_keys=key.public_key(), expected_type=T) == at_limit["body"]
    assert len(record_id(at_limit)) == 64

    with pytest.raises(RecordError):
        sign_record(T, _nested(MAX_DEPTH + 1), key)
    too_deep = dict(at_limit, body=_nested(MAX_DEPTH + 1))
    with pytest.raises(RecordError) as exc:
        verify_record(too_deep, trusted_keys=key.public_key(), expected_type=T)
    assert exc.value.code == "MALFORMED"
    with pytest.raises(RecordError) as exc:
        verify_record_json(json.dumps(too_deep), trusted_keys=key.public_key(), expected_type=T)
    assert exc.value.code == "MALFORMED"
    with pytest.raises(RecordError):
        record_id(too_deep)
