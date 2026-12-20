"""Groups A-H (stateless parts) and N: component separation."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from gate_verify.delegation_common import (
    CREDENTIAL_PREFIX,
    DelegationContext,
    Err,
    Ok,
    derive_action,
)
from gate_verify.delegation_credential import (
    VerifiedCredential,
    load_principal_registry,
    verify_credential,
)
from gate_verify.delegation_proof import VerifiedProof, verify_request_proof
from gate_verify.ed25519_strict import validate_ed25519_public_key
from tests.delegation_fixtures import (
    ACTIVATED,
    NOW,
    READ_SCOPE,
    WRITE_SCOPE,
    context,
    credential_bytes,
    credential_document,
    fresh_proof,
    proof_bytes,
    proof_document,
    public_key,
    registry_bytes,
    registry_document,
    registry_key,
    resign,
)

ROOT = Path(__file__).resolve().parents[1]
L = 2**252 + 27742317777372353535851937790883648493


def _registry():
    document = registry_document([registry_key("principal-epoch-1", epoch_number=1)])
    forbidden = frozenset({public_key("authority"), public_key("meter"), public_key("approval")})
    return load_principal_registry(registry_bytes(document), forbidden_keys=forbidden), context()


def _verify(document, now=NOW, ctx=None, registry=None):
    loaded, default_ctx = _registry()
    return verify_credential(
        credential_bytes(document) if isinstance(document, dict) else document,
        registry=registry or loaded,
        ctx=ctx or default_ctx,
        now=now,
    )


def test_a01_missing_and_empty_credential():
    loaded, ctx = _registry()
    for raw in (None, b""):
        result = verify_credential(raw, registry=loaded, ctx=ctx, now=NOW)
        assert isinstance(result, Err) and result.code == "DLG_CRED_MISSING" and result.step == "A1"


def test_a02_malformed_json_depth_duplicate_and_float():
    loaded, ctx = _registry()
    samples = [
        b"{",
        b"\xef\xbb\xbf{}",
        b'{"a": 1, "a": 2}',
        b'{"schema": 1.5}',
        b'{"a": ' + b'{"a": ' * 70 + b"1" + b"}" * 70,
    ]
    for raw in samples:
        result = verify_credential(raw, registry=loaded, ctx=ctx, now=NOW)
        assert isinstance(result, Err) and result.code == "DLG_CRED_MALFORMED"


def test_a03_execution_authorized_true_and_wrong_schema():
    document = credential_document()
    document["execution_authorized"] = True
    document.pop("signature")
    result = _verify(resign(document, "principal-epoch-1", CREDENTIAL_PREFIX))
    assert isinstance(result, Err) and result.code == "DLG_CRED_MALFORMED"
    document = credential_document()
    document["schema"] = "ai4.authority.delegation.v9"
    result = _verify(resign({k: v for k, v in document.items() if k != "signature"}, "principal-epoch-1", CREDENTIAL_PREFIX))
    assert isinstance(result, Err) and result.code == "DLG_CRED_MALFORMED"


def test_a04_unsupported_alg():
    document = credential_document(alg="Ed25519ph")
    result = _verify(document)
    assert isinstance(result, Err) and result.code == "DLG_CRED_UNSUPPORTED_ALG" and result.step == "A3"


def test_b06_s_plus_l_rejected_by_explicit_check():
    document = credential_document()
    import base64
    raw = base64.b64decode(document["signature"])
    s_value = int.from_bytes(raw[32:], "little") + L
    malleated = raw[:32] + s_value.to_bytes(32, "little")
    document["signature"] = base64.b64encode(malleated).decode("ascii")
    result = _verify(document)
    assert isinstance(result, Err) and result.code == "DLG_CRED_BAD_SIGNATURE" and result.step == "A9"


def test_c03_small_order_registry_key_refuses_load():
    from gate_verify.delegation_common import DelegationError
    key = registry_key("principal-epoch-1", epoch_number=1)
    key["public_key"] = "01" + "00" * 31
    key["principal_key_id"] = __import__("hashlib").sha256(bytes.fromhex(key["public_key"])).hexdigest()
    with pytest.raises(DelegationError) as exc:
        load_principal_registry(registry_bytes(registry_document([key])))
    assert exc.value.code == "DLG_KEY_SMALL_ORDER"


def test_c04_small_order_agent_never_reaches_proof():
    document = credential_document()
    document["subject"] = dict(document["subject"])
    document["subject"]["agent_public_key"] = "01" + "00" * 31
    document["subject"]["agent_key_id"] = __import__("hashlib").sha256(bytes.fromhex("01" + "00" * 31)).hexdigest()
    result = _verify(resign(document, "principal-epoch-1", CREDENTIAL_PREFIX))
    assert isinstance(result, Err) and result.code == "DLG_KEY_SMALL_ORDER" and result.step == "A5"
    loaded, ctx = _registry()
    proof = verify_request_proof(b"{}", credential=object(), action=object(), request_id="request-baseline-0001", ctx=ctx, now=NOW)
    assert isinstance(proof, Err)


def test_cross_principal_before_unknown_key():
    document = credential_document(tenant="other", principal="bob")
    result = _verify(document)
    assert isinstance(result, Err) and result.code == "DLG_CRED_CROSS_PRINCIPAL" and result.step == "A6"


def test_unknown_principal_key_and_bad_audience_and_window():
    document = credential_document()
    document["issuer"] = dict(document["issuer"])
    document["issuer"]["principal_key_id"] = "ab" * 32
    result = _verify(resign(document, "principal-epoch-1", CREDENTIAL_PREFIX))
    assert isinstance(result, Err) and result.code == "DLG_CRED_UNKNOWN_PRINCIPAL_KEY"
    document = credential_document(audience="ai4-authority-pilot/acme/other")
    result = _verify(document)
    assert isinstance(result, Err) and result.code == "DLG_CRED_WRONG_AUDIENCE" and result.step == "A10"
    assert result.partial and result.partial["credential_id"]
    early = _verify(credential_document(), now=NOW - 10_000)
    assert isinstance(early, Err) and early.code == "DLG_CRED_NOT_YET_VALID"
    late = _verify(credential_document(), now=NOW + 10_000)
    assert isinstance(late, Err) and late.code == "DLG_CRED_EXPIRED"


def test_forbidden_agent_key():
    document = credential_document(agent_role="authority")
    result = _verify(document)
    assert isinstance(result, Err) and result.code == "DLG_CRED_AGENT_KEY_FORBIDDEN"


def test_scope_grammar_rejections():
    bad_scopes = [
        [],
        [READ_SCOPE] * 17,
        [{"tool": "read_file", "args": {"path": {"eq": "README.md"}}, "target": "README.md"}],
        [{"tool": "read_file", "args": {"path": {"glob": "README.md"}}}],
        [{"tool": "read_file", "args": {"path": {"eq": "../x"}}}],
        [{"tool": "read_file", "args": {"path": {"eq": "a*"}}}],
        [{"tool": "git_push", "args": {"remote": {"eq": "origin"}, "branch": {"eq": "main"}}}],
        [{"tool": "git_push", "args": {"remote": {"eq": "origin"}, "branch": {"eq": "main"}, "commit": {"eq": "0123456789abcdef0123456789abcdef01234567"}, "force": {"eq": "true"}}}],
        [{"tool": "send_message", "args": {}}],
        [{"tool": "run_python", "args": {}}],
        [{"tool": "read_file", "args": {"mode": {"eq": "r"}, "path": {"eq": "README.md"}}}],
        [WRITE_SCOPE, READ_SCOPE],  # unsorted: canonical order is checked
    ]
    for scopes in bad_scopes:
        document = credential_document(scopes=scopes if scopes != [WRITE_SCOPE, READ_SCOPE] else [WRITE_SCOPE, READ_SCOPE])
        if scopes == [WRITE_SCOPE, READ_SCOPE]:
            # credential_document sorts scopes, so force the unsorted order after signing input is rebuilt unsorted.
            document = credential_document()
            document["scopes"] = [WRITE_SCOPE, READ_SCOPE]
            if __import__("gate_verify").verify.canonical(WRITE_SCOPE) < __import__("gate_verify").verify.canonical(READ_SCOPE):
                document["scopes"] = [READ_SCOPE, WRITE_SCOPE]
            raw = resign(document, "principal-epoch-1", CREDENTIAL_PREFIX)
        else:
            raw = resign(credential_document(scopes=scopes or [READ_SCOPE]) if scopes else credential_document(), "principal-epoch-1", CREDENTIAL_PREFIX)
            if not scopes:
                body = credential_document()
                body["scopes"] = []
                raw = resign(body, "principal-epoch-1", CREDENTIAL_PREFIX)
        result = _verify(raw)
        assert isinstance(result, Err) and result.code == "DLG_CRED_SCOPE_MALFORMED", scopes


def test_h_scope_match_and_action_mismatch():
    from gate_verify.delegation_credential import match_scope
    result = _verify(credential_document())
    assert isinstance(result, Ok)
    derived = derive_action("run_tests", {})
    assert isinstance(derived, Ok)
    matched = match_scope(result.value, derived.value)
    assert isinstance(matched, Err) and matched.code == "DLG_SCOPE_NOT_PERMITTED"
    wrong_case = derive_action("read_file", {"path": "readme.md"})
    assert isinstance(wrong_case, Ok)
    assert isinstance(match_scope(result.value, wrong_case.value), Err)


def test_action_derivation_errors():
    assert derive_action("rm", {}).code == "DLG_ACTION_UNKNOWN_TOOL"
    assert derive_action("read_file", {"path": "README.md", "approved": "yes"}).code == "DLG_ACTION_ARGS_INVALID"
    assert derive_action("read_file", {"path": 1}).code == "DLG_ACTION_ARGS_INVALID"
    assert derive_action("read_file", {"path": None}).code == "DLG_ACTION_ARGS_INVALID"
    assert derive_action("read_file", {"path": "../secret"}).code == "DLG_ACTION_ARG_GRAMMAR"
    assert derive_action("git_push", {"remote": "upstream", "branch": "main", "commit": "0123456789abcdef0123456789abcdef01234567"}).code == "DLG_ACTION_ARG_GRAMMAR"
    for branch in ("+main", "main:other", "a..b", "main.lock", ".hidden", "main/"):
        result = derive_action("git_push", {"remote": "origin", "branch": branch, "commit": "0123456789abcdef0123456789abcdef01234567"})
        assert result.code == "DLG_ACTION_ARG_GRAMMAR", branch
    for path in ("./src/x.py", "src//x.py", "src/x.py/", ".git/config", "src/../x", "/etc/x", "src\\x"):
        assert derive_action("read_file", {"path": path}).code == "DLG_ACTION_ARG_GRAMMAR", path


def test_n01_stateless_modules_have_no_io_imports():
    forbidden = {"sqlite3", "os", "time", "random", "secrets", "socket", "urllib", "http", "gate_demo", "requests"}
    modules = [
        "delegation_credential.py",
        "delegation_proof.py",
        "delegation_common.py",
        "ed25519_strict.py",
    ]
    for name in modules:
        tree = ast.parse((ROOT / "src" / "gate_verify" / name).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                imported = [(node.module or "").split(".")[0]]
            else:
                imported = []
            assert not (set(imported) & forbidden), (name, imported)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "now":
                raise AssertionError(name + " calls datetime.now")


def test_n02_n03_deterministic_without_io(monkeypatch):
    loaded, ctx = _registry()
    document = credential_document()
    raw = credential_bytes(document)
    first = verify_credential(raw, registry=loaded, ctx=ctx, now=NOW)
    second = verify_credential(raw, registry=loaded, ctx=ctx, now=NOW)
    assert isinstance(first, Ok) and first.value == second.value
    proof_raw = proof_bytes(proof_document(document, issued_at="2026-10-28T20:01:00Z"))
    derived = derive_action("read_file", {"path": "README.md"})
    assert isinstance(derived, Ok)
    monkeypatch.setattr("sqlite3.connect", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("io")))
    monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("io")))
    import time
    monkeypatch.setattr(time, "time", lambda: (_ for _ in ()).throw(RuntimeError("clock")))
    again = verify_credential(raw, registry=loaded, ctx=ctx, now=NOW)
    proved = verify_request_proof(
        proof_raw, credential=again.value, action=derived.value,
        request_id="request-baseline-0001", ctx=ctx, now=NOW,
    )
    assert isinstance(again, Ok) and isinstance(proved, Ok)


def test_n04_verified_objects_have_no_public_constructor():
    with pytest.raises(TypeError):
        VerifiedCredential(
            credential_id="ab" * 16, credential_sha256="cd" * 32, principal_key_id="ef" * 32,
            principal_epoch=1, agent_public_key=b"\x00" * 32, agent_key_id="11" * 32,
            scopes=(), not_before=0, expires_at=1,
        )
    with pytest.raises(TypeError):
        VerifiedProof(
            nonce="22" * 16, agent_key_id="11" * 32, issued_at=0, credential_id="ab" * 16,
            credential_sha256="cd" * 32, action_hash="ee" * 32, request_id="request-baseline-0001",
        )


def test_n05_gate_demo_does_not_import_delegation():
    root = ROOT / "src" / "gate_demo"
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            assert not any("delegation" in name or name.endswith("ed25519_strict") for name in names), path


def test_validate_rejects_noncanonical_agent_material():
    assert validate_ed25519_public_key(bytes.fromhex("02" + "00" * 31)).code == "DLG_KEY_NOT_ON_CURVE"
    assert isinstance(DelegationContext(tenant="acme", principal="alice", audience="ai4-authority-pilot/acme/alice", skew_seconds=0), DelegationContext)
    with pytest.raises(ValueError):
        DelegationContext(tenant="acme", principal="alice", audience="ai4-authority-pilot/acme/alice", skew_seconds=31)
    with pytest.raises(ValueError):
        DelegationContext.from_mapping({
            "tenant": "acme", "principal": "alice", "audience": "ai4-authority-pilot/acme/alice", "t_back": 30,
        })
