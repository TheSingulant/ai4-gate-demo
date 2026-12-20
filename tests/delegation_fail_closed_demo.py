"""Reproducible fail-closed demo for Delegation v0.1 increment D1.

Run: python tests/delegation_fail_closed_demo.py

Prints one line per case: name, permitted, external code, internal code, step.
Test-only keys. No network. execution_authorized stays false.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from gate_verify.delegation_common import CREDENTIAL_PREFIX
from gate_verify.delegation_credential import load_principal_registry
from gate_verify.ed25519_strict import strict_ed25519_verify
from tests.delegation_fixtures import (
    ACTIVATED,
    NOW,
    build_world,
    credential_bytes,
    credential_document,
    decision_codes,
    epoch,
    format_timestamp,
    fresh_proof,
    proof_bytes,
    public_key,
    registry_bytes,
    registry_document,
    registry_key,
    resign,
    snapshot_bytes,
    snapshot_document,
)


def _line(name: str, permitted: bool, external: str | None, internal: str | None, step: str | None) -> str:
    return (
        f"{name}: permitted={permitted} external={external} "
        f"internal={internal} step={step} execution_authorized=false"
    )


def run_cases() -> list[str]:
    """Exercise the fail-closed decisions a reviewer asked to see."""
    lines: list[str] = []
    issued = epoch("2026-10-28T20:00:00Z")
    with tempfile.TemporaryDirectory() as tmp:
        world = build_world(Path(tmp))
        gate = world.gate
        cred = credential_bytes(world.credential)
        args = {"path": "README.md"}
        proof = proof_bytes(world.proof)

        malformed = gate.check(b"{", proof, tool="read_file", args=args, request_id="request-baseline-0001", now=NOW)
        ext, internal, step = decision_codes(gate, malformed)
        assert internal == "DLG_CRED_MALFORMED" and ext == "DELEGATION_REJECTED"
        lines.append(_line("malformed_credential", False, ext, internal, step))

        refreshed = snapshot_document(
            sequence=6, issued_at=format_timestamp(issued), next_update=format_timestamp(issued + 3600),
        )
        assert gate.ingest_revocation(snapshot_bytes(refreshed), NOW).ok
        short = credential_document(
            credential_id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01",
            issued_at=format_timestamp(issued),
            not_before=format_timestamp(issued),
            expires_at=format_timestamp(issued + 120),
        )
        expired_now = issued + 120
        expired = gate.check(
            credential_bytes(short),
            fresh_proof(short, nonce="ab" * 16, request_id="request-expired-00001", now=expired_now),
            tool="read_file", args=args, request_id="request-expired-00001", now=expired_now,
        )
        ext, internal, step = decision_codes(gate, expired)
        assert internal == "DLG_CRED_EXPIRED" and ext == "DELEGATION_REJECTED"
        lines.append(_line("expired_credential", False, ext, internal, step))

        bound = gate.check(
            cred,
            fresh_proof(world.credential, nonce="11" * 16, request_id="request-replayid-0001", now=expired_now),
            tool="read_file", args=args, request_id="request-replayid-0001", now=expired_now,
        )
        assert bound.permitted, decision_codes(gate, bound)
        other = credential_document(
            credential_id=world.credential["credential_id"],
            scopes=[{"tool": "read_file", "args": {"path": {"eq": "OTHER.md"}}}],
        )
        conflict = gate.check(
            credential_bytes(other),
            fresh_proof(
                other, nonce="cd" * 16, request_id="request-conflict-0001",
                now=expired_now, args={"path": "OTHER.md"},
            ),
            tool="read_file", args={"path": "OTHER.md"}, request_id="request-conflict-0001", now=expired_now,
        )
        ext, internal, step = decision_codes(gate, conflict)
        assert internal == "DLG_CREDENTIAL_ID_CONFLICT" and ext == "DELEGATION_REJECTED"
        lines.append(_line("replayed_credential_id", False, ext, internal, step))

        replay = gate.check(
            cred,
            fresh_proof(world.credential, nonce="11" * 16, request_id="request-replayid-0001", now=expired_now),
            tool="read_file", args=args, request_id="request-replayid-0001", now=expired_now,
        )
        ext, internal, step = decision_codes(gate, replay)
        assert internal == "DLG_REPLAYED" and ext == "DELEGATION_REJECTED"
        lines.append(_line("replayed_proof", False, ext, internal, step))

        later = expired_now + 10
        revoking = snapshot_document(
            sequence=7,
            revoked=[world.credential["credential_id"]],
            issued_at=format_timestamp(later),
            next_update=format_timestamp(issued + 3600),
        )
        assert gate.ingest_revocation(snapshot_bytes(revoking), later).ok
        revoked = gate.check(
            cred,
            fresh_proof(world.credential, nonce="22" * 16, request_id="request-revoked-00001", now=later),
            tool="read_file", args=args, request_id="request-revoked-00001", now=later,
        )
        ext, internal, step = decision_codes(gate, revoked)
        assert internal == "DLG_REVOKED" and ext == "DELEGATION_REJECTED"
        lines.append(_line("revoked_credential", False, ext, internal, step))

        bad = gate.check(
            resign(dict(world.credential), "meter", CREDENTIAL_PREFIX),
            fresh_proof(world.credential, nonce="33" * 16, request_id="request-badsig-000001", now=later),
            tool="read_file", args=args, request_id="request-badsig-000001", now=later,
        )
        ext, internal, step = decision_codes(gate, bad)
        assert internal == "DLG_CRED_BAD_SIGNATURE" and ext == "DELEGATION_REJECTED"
        lines.append(_line("invalid_signature", False, ext, internal, step))

        foreign = load_principal_registry(
            registry_bytes(registry_document([
                registry_key("principal-epoch-2", epoch_number=2, activated_at=ACTIVATED),
            ])),
            forbidden_keys=frozenset({public_key("authority"), public_key("meter"), public_key("approval")}),
        )
        gate.registry = foreign
        mismatch = gate.check(
            cred,
            fresh_proof(world.credential, nonce="44" * 16, request_id="request-mismatch-001", now=later),
            tool="read_file", args=args, request_id="request-mismatch-001", now=later,
        )
        ext, internal, step = decision_codes(gate, mismatch)
        assert internal == "DLG_REGISTRY_CHANGED" and ext == "DELEGATION_UNAVAILABLE"
        lines.append(_line("registry_digest_mismatch", False, ext, internal, step))
        gate.registry = world.registry

        rolled = gate.check(
            cred,
            fresh_proof(world.credential, nonce="55" * 16, request_id="request-rollback-001", now=NOW),
            tool="read_file", args=args, request_id="request-rollback-001", now=NOW,
        )
        ext, internal, step = decision_codes(gate, rolled)
        assert internal == "DLG_CLOCK_ROLLBACK" and ext == "DELEGATION_UNAVAILABLE"
        lines.append(_line("clock_rollback", False, ext, internal, step))

        clash = snapshot_document(
            sequence=7,
            revoked=[],
            issued_at=format_timestamp(later),
            next_update=format_timestamp(issued + 3600),
        )
        equiv = gate.ingest_revocation(snapshot_bytes(clash), later + 5)
        assert equiv.code == "DLG_REVOCATION_EQUIVOCATION", equiv.code
        assert gate.state.view().latch == "revocation_equivocation"
        latched = gate.check(
            cred,
            fresh_proof(world.credential, nonce="66" * 16, request_id="request-latched-00001", now=later + 5),
            tool="read_file", args=args, request_id="request-latched-00001", now=later + 5,
        )
        ext, internal, step = decision_codes(gate, latched)
        assert internal == "DLG_STATE_LATCHED" and ext == "DELEGATION_UNAVAILABLE"
        lines.append(_line("equivocation_latched", False, ext, internal, step))
        assert strict_ed25519_verify(public_key("principal-epoch-1"), b"not-the-message", b"\x00" * 64) is False
    return lines


def main() -> None:
    for line in run_cases():
        print(line)


if __name__ == "__main__":
    main()
