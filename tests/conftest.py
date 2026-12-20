import pytest

from gate_demo.authorizers.reference import ReferenceAuthorizer
from gate_demo.clock import ManualClock
from gate_demo.gate import Gate
from gate_demo.workspace import Workspace


@pytest.fixture
def clock():
    return ManualClock()


@pytest.fixture
def authorizer(clock):
    return ReferenceAuthorizer(clock=clock)


@pytest.fixture
def workspace(tmp_path):
    ws = Workspace.create(base_dir=tmp_path)
    yield ws
    ws.cleanup()


@pytest.fixture
def gate(authorizer, workspace):
    return Gate(authorizer, workspace)


@pytest.fixture
def signer_hex(authorizer):
    return authorizer.public_keys()["receipt_signer"]["public_key_hex"]


@pytest.fixture
def approver_hex(authorizer):
    return authorizer.public_keys()["approvers"][0]["public_key_hex"]


@pytest.fixture
def reviewed_private_packages():
    """For tests that start the real service.

    Skips where the two private packages are not installed (public CI). Where
    they are installed but are not the reviewed versions, the service would
    rightly refuse to start: skip with that reason, or fail outright when the
    run was declared a real-integration run.
    """
    import os

    pytest.importorskip("singulant_proof.metering.ledger")
    pytest.importorskip("ai4.constrain")
    from gate_demo.pinned_deps import DependencyPinError, verify_pinned_dependencies

    try:
        verify_pinned_dependencies()
    except DependencyPinError as exc:
        if os.environ.get("AI4_AUTHORITY_REAL_INTEGRATION") == "1":
            pytest.fail(f"real-integration run on unreviewed private packages: {exc}")
        pytest.skip(f"installed private packages are not the reviewed versions: {exc}")
