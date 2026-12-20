"""Reference authorizer: the five required behaviours plus the edges around them."""

import pytest

from gate_demo.authorizers.base import AuthorizerError
from gate_demo.tools import build_action
from gate_verify.verify import verify_receipt

SHA = "b" * 40
PUSH = build_action("git_push", {"remote": "origin", "branch": "main", "commit": SHA})


def approved(authorizer, ttl=300):
    proposal = authorizer.propose(PUSH)
    assert proposal.decision == "needs_approval"
    authorizer.approve(proposal.proposal_id, proposal.action_hash, ttl)
    return proposal


def test_approve_then_execute_is_allowed(authorizer, signer_hex, approver_hex):
    proposal = approved(authorizer)
    decision = authorizer.authorize_execution(proposal.proposal_id, PUSH)
    assert decision.allowed and decision.reason == "APPROVED"
    receipt = decision.receipt
    assert receipt["decision"] == "allowed" and receipt["action"] == PUSH
    assert receipt["approval"]["action_hash"] == receipt["action_hash"] == proposal.action_hash
    result = verify_receipt(receipt, signer_hex, approver_hex)
    assert result.valid and "approver signature valid" in result.notes


@pytest.mark.parametrize("field,value", [("commit", "c" * 40), ("remote", "mirror"), ("branch", "release")])
def test_mutated_action_is_refused(authorizer, signer_hex, field, value):
    proposal = approved(authorizer)
    mutated = build_action("git_push", {**PUSH["args"], field: value})
    decision = authorizer.authorize_execution(proposal.proposal_id, mutated)
    assert not decision.allowed and decision.reason == "ACTION_MISMATCH"
    assert decision.receipt["approved_action_hash"] == proposal.action_hash != decision.receipt["action_hash"]
    assert verify_receipt(decision.receipt, signer_hex).valid
    # The refusal did not burn the approval: the exact approved action still runs once.
    assert authorizer.authorize_execution(proposal.proposal_id, PUSH).allowed


def test_replay_is_refused(authorizer, signer_hex):
    proposal = approved(authorizer)
    assert authorizer.authorize_execution(proposal.proposal_id, PUSH).allowed
    replay = authorizer.authorize_execution(proposal.proposal_id, PUSH)
    assert not replay.allowed and replay.reason == "ALREADY_CONSUMED"
    assert verify_receipt(replay.receipt, signer_hex).valid


def test_auto_allowed_action_is_also_one_time(authorizer):
    read = build_action("read_file", {"path": "README.md"})
    proposal = authorizer.propose(read)
    assert proposal.decision == "auto_allow"
    assert authorizer.authorize_execution(proposal.proposal_id, read).reason == "POLICY_ALLOW"
    assert authorizer.authorize_execution(proposal.proposal_id, read).reason == "ALREADY_CONSUMED"


def test_expired_approval_is_refused(authorizer, clock, signer_hex):
    proposal = approved(authorizer, ttl=60)
    clock.advance(60)
    decision = authorizer.authorize_execution(proposal.proposal_id, PUSH)
    assert not decision.allowed and decision.reason == "APPROVAL_EXPIRED"
    assert verify_receipt(decision.receipt, signer_hex).valid


def test_expired_auto_allow_proposal_is_refused(authorizer, clock):
    read = build_action("read_file", {"path": "README.md"})
    proposal = authorizer.propose(read)
    clock.advance(601)
    assert authorizer.authorize_execution(proposal.proposal_id, read).reason == "PROPOSAL_EXPIRED"


def test_unapproved_action_is_refused(authorizer):
    proposal = authorizer.propose(PUSH)
    assert authorizer.authorize_execution(proposal.proposal_id, PUSH).reason == "NOT_APPROVED"


def test_denied_action_gets_refusal_receipt_at_propose_and_execute(authorizer, signer_hex):
    mirror = build_action("git_push", {"remote": "mirror", "branch": "main", "commit": SHA})
    proposal = authorizer.propose(mirror)
    assert proposal.decision == "deny" and proposal.receipt["reason"] == "POLICY_DENY"
    assert verify_receipt(proposal.receipt, signer_hex).valid
    assert authorizer.authorize_execution(proposal.proposal_id, mirror).reason == "POLICY_DENY"
    with pytest.raises(AuthorizerError):
        authorizer.approve(proposal.proposal_id, proposal.action_hash)


def test_unknown_proposal_is_refused(authorizer):
    assert authorizer.authorize_execution("0" * 32, PUSH).reason == "UNKNOWN_PROPOSAL"


def test_approve_requires_the_exact_hash_once_and_a_sane_ttl(authorizer):
    proposal = authorizer.propose(PUSH)
    with pytest.raises(AuthorizerError) as exc:
        authorizer.approve(proposal.proposal_id, "0" * 64)
    assert exc.value.code == "ACTION_MISMATCH"
    for ttl in (0, 3601, True):
        with pytest.raises(AuthorizerError):
            authorizer.approve(proposal.proposal_id, proposal.action_hash, ttl)
    authorizer.approve(proposal.proposal_id, proposal.action_hash)
    with pytest.raises(AuthorizerError) as exc:
        authorizer.approve(proposal.proposal_id, proposal.action_hash)
    assert exc.value.code == "ALREADY_APPROVED"


def test_forged_approval_signature_is_refused(authorizer):
    proposal = approved(authorizer)
    authorizer.tamper_approval_signature_for_tests(proposal.proposal_id)
    decision = authorizer.authorize_execution(proposal.proposal_id, PUSH)
    assert decision.reason == "APPROVAL_SIGNATURE_INVALID" and not decision.allowed
