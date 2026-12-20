"""Group P: strict Ed25519 key and signature vectors."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from gate_verify.ed25519_strict import (
    clear_validation_memo,
    strict_ed25519_verify,
    validate_ed25519_public_key,
)

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "tests" / "vectors" / "ed25519-key-validation.json").read_text())
L = 2**252 + 27742317777372353535851937790883648493


def test_p01_p02_small_order_encodings():
    canonical = [item for item in VECTORS["keys"] if item["canonical"]]
    noncanonical = [item for item in VECTORS["keys"] if not item["canonical"]]
    assert len(canonical) == 8 and len(noncanonical) == 6
    for item in canonical:
        assert validate_ed25519_public_key(bytes.fromhex(item["hex"])).code == "DLG_KEY_SMALL_ORDER"
    sign = [item for item in noncanonical if item["expect"] == "DLG_KEY_NONCANONICAL_SIGN"]
    high = [item for item in noncanonical if item["expect"] == "DLG_KEY_NONCANONICAL_Y"]
    assert len(sign) == 2 and len(high) == 4
    for item in noncanonical:
        assert validate_ed25519_public_key(bytes.fromhex(item["hex"])).code == item["expect"]


def test_p03_p04_mixed_and_off_curve():
    by_name = {item["name"]: item for item in VECTORS["other"]}
    assert validate_ed25519_public_key(bytes.fromhex(by_name["mixed-order"]["hex"])).code == "DLG_KEY_NOT_PRIME_ORDER"
    assert validate_ed25519_public_key(bytes.fromhex(by_name["off-curve"]["hex"])).code == "DLG_KEY_NOT_ON_CURVE"


def test_p05_lengths():
    for raw in (b"", b"\x00" * 31, b"\x00" * 33):
        assert validate_ed25519_public_key(raw).code == "DLG_KEY_LENGTH"


def test_p06_honest_and_known_good_keys():
    by_name = {item["name"]: item for item in VECTORS["other"]}
    for name in ("basepoint", "rfc8032-test1"):
        outcome = validate_ed25519_public_key(bytes.fromhex(by_name[name]["hex"]))
        assert outcome.ok and outcome.canonical_bytes == bytes.fromhex(by_name[name]["hex"])
    prefix = VECTORS["honest"]["seed_prefix"].encode("ascii")
    clear_validation_memo()
    for index in range(VECTORS["honest"]["count"]):
        seed = hashlib.sha256(prefix + str(index).encode("ascii")).digest()
        # The spec writes sha256(b"ai4-test-only:honest:%d" % i), which is this formatting.
        seed = hashlib.sha256(b"ai4-test-only:honest:%d" % index).digest()
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        assert validate_ed25519_public_key(public).ok
    del prefix


def test_p07_rfc8032_test1_signature():
    public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = bytes.fromhex(VECTORS["rfc8032_test1_signature"])
    assert strict_ed25519_verify(public, b"", signature) is True


def test_p08_p09_speccheck_cases():
    row = []
    for case in VECTORS["signatures"]:
        public = bytes.fromhex(case["public_key"])
        signature = bytes.fromhex(case["signature"])
        message = bytes.fromhex(case["message_hex"])
        assert strict_ed25519_verify(public, message, signature) is False
        if case["expect_reason"] == "S>=L":
            assert int.from_bytes(signature[32:], "little") >= L
            assert validate_ed25519_public_key(public).ok
        else:
            assert validate_ed25519_public_key(public).code == case["expect_reason"]
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            row.append("V")
            assert case["pyca_reference"] is True
        except Exception:
            row.append("X")
            assert case["pyca_reference"] is False
    assert " ".join(row) == "V V V V X X X X X X X V"
    assert VECTORS["pyca_row"] == "V V V V X X X X X X X V"


def test_p10_library_forgery_canaries():
    message = VECTORS["source"]["library_forgery_message"].encode("ascii")
    identity = bytes.fromhex("01" + "00" * 31)
    for item in VECTORS["keys"]:
        public = bytes.fromhex(item["hex"])
        for label, point in (("R=A,S=0", public), ("R=I,S=0", identity)):
            signature = point + (b"\x00" * 32)
            try:
                Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
                observed = True
            except Exception:
                observed = False
            assert observed is item["library_forgery"][label]
            assert strict_ed25519_verify(public, message, signature) is False


def test_p11_noncanonical_r_and_s_range():
    public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = bytearray(bytes.fromhex(VECTORS["rfc8032_test1_signature"]))
    bad_r = bytes.fromhex("ed" + "ff" * 30 + "7f")
    assert strict_ed25519_verify(public, b"", bad_r + bytes(signature[32:])) is False
    s_eq_l = L.to_bytes(32, "little")
    assert strict_ed25519_verify(public, b"", bytes(signature[:32]) + s_eq_l) is False
    assert strict_ed25519_verify(public, b"", bytes(signature[:32]) + (b"\xff" * 32)) is False


def test_p12_validation_memo_is_exact_bytes():
    raw = bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666")
    clear_validation_memo()
    first = validate_ed25519_public_key(raw)
    second = validate_ed25519_public_key(raw)
    assert first is second and first.ok
    flipped = bytearray(raw)
    flipped[0] ^= 0x01
    other = validate_ed25519_public_key(bytes(flipped))
    assert other is not first


def test_p13_verify_copies_mutable_inputs():
    seed = hashlib.sha256(b"ai4-test-only:copy-once").digest()
    private = Ed25519PrivateKey.from_private_bytes(seed)
    public = bytearray(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    message = bytearray(b"copy-once")
    signature = bytearray(private.sign(bytes(message)))
    assert strict_ed25519_verify(public, message, signature) is True
    public[0] ^= 0x01
    message[0] ^= 0x01
    signature[0] ^= 0x01
    assert strict_ed25519_verify(public, message, signature) is False
