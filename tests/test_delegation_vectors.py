"""Group Y: golden vectors."""

from __future__ import annotations

import json
from pathlib import Path

from gate_verify.delegation_common import (
    APPROVAL_PREFIX,
    CREDENTIAL_PREFIX,
    PROOF_PREFIX,
    REGISTRY_PREFIX,
    REVOCATION_PREFIX,
    action_hash,
    derive_action,
    sha256_prefixed,
)
from gate_verify.delegation_credential import (
    load_principal_registry,
    verify_credential,
    verify_registry_approval,
    verify_revocation_snapshot,
)
from gate_verify.delegation_proof import verify_request_proof
from gate_verify.verify import canonical
from tests.delegation_fixtures import (
    NOW,
    approval_document,
    baseline_registry,
    build_world,
    context,
    credential_bytes,
    credential_document,
    proof_bytes,
    proof_document,
    public_key,
    registry_bytes,
    registry_digest,
    snapshot_bytes,
    snapshot_document,
)

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "tests" / "vectors" / "delegation-v0.1.json").read_text())


def _pack(document, prefix):
    body = {key: value for key, value in document.items() if key != "signature"}
    return sha256_prefixed(prefix, canonical(body)), canonical(document).hex(), sha256_prefixed(prefix, canonical(document))


def test_y01_to_y06_byte_exact():
    cred = credential_document()
    body_sha, canonical_hex, _full = _pack(cred, CREDENTIAL_PREFIX)
    assert canonical_hex == VECTORS["credential"]["canonical_hex"]
    assert body_sha == VECTORS["credential"]["body_sha256"]
    loaded = load_principal_registry(
        registry_bytes(baseline_registry()),
        forbidden_keys=frozenset({public_key("authority"), public_key("meter"), public_key("approval")}),
    )
    verified = verify_credential(credential_bytes(cred), registry=loaded, ctx=context(), now=NOW)
    assert verified.value.credential_sha256 == body_sha
    for name, prefix in (("read_file", PROOF_PREFIX), ("git_push", PROOF_PREFIX)):
        stored = VECTORS["proofs"][name]
        document = stored["document"]
        assert canonical(document).hex() == stored["canonical_hex"]
    snap = snapshot_document()
    body_sha, canonical_hex, full = _pack(snap, REVOCATION_PREFIX)
    assert body_sha == VECTORS["snapshot"]["body_sha256"]
    assert full == VECTORS["snapshot"]["full_sha256"]
    checked = verify_revocation_snapshot(snapshot_bytes(snap), registry=loaded, ctx=context(), now=NOW)
    assert checked.value.snapshot_sha256 == full
    assert registry_digest(baseline_registry()) == VECTORS["registry"]["registry_sha256"]
    genesis = approval_document(
        action="registry_change", store_id="a" * 32, previous="0" * 64,
        new=registry_digest(baseline_registry()), version=1, clears=None,
        approved_at="2026-10-28T19:00:00Z", reason="genesis",
    )
    approval = verify_registry_approval(
        canonical(genesis), approval_public_key=public_key("approval"), store_id="a" * 32, ctx=context(),
    )
    assert approval.value.approval_sha256 == VECTORS["approvals"]["genesis"]["full_sha256"]
    for tool, spec in VECTORS["actions"].items():
        derived = derive_action(tool, spec["args"])
        assert action_hash(derived.value) == spec["action_hash"]
        assert canonical(derived.value.as_dict()).hex() == spec["canonical_hex"]


def test_y07_one_byte_rejects():
    loaded = load_principal_registry(
        registry_bytes(baseline_registry()),
        forbidden_keys=frozenset({public_key("authority"), public_key("meter"), public_key("approval")}),
    )
    raw = bytearray(credential_bytes(credential_document()))
    raw[-3] ^= 0x01
    result = verify_credential(bytes(raw), registry=loaded, ctx=context(), now=NOW)
    assert result.code in {"DLG_CRED_MALFORMED", "DLG_CRED_BAD_SIGNATURE"}


def test_y08_history_head(tmp_path):
    world = build_world(tmp_path, ingest=False)
    assert world.state.view().history_head == VECTORS["history"]["init"]
    assert world.gate.ingest_revocation(snapshot_bytes(snapshot_document()), NOW).ok
    assert world.state.view().history_head == VECTORS["history"]["after_ingest_sequence_5"]
    world.gate._evidence_id_source = lambda _n=16: VECTORS["history"]["evidence_id"]
    proof = proof_bytes(VECTORS["proofs"]["read_file"]["document"])
    decision = world.gate.check(
        credential_bytes(credential_document()),
        proof,
        tool="read_file",
        args={"path": "README.md"},
        request_id=VECTORS["history"]["request_id"],
        now=NOW,
    )
    assert decision.permitted
    assert world.state.view().history_head == VECTORS["history"]["after_accept"]
