"""Loopback-only, authenticated read-only Authority API pilot.

This does not expose the demo's /execute or /approve routes. No tool calls.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import stat
from datetime import timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from gate_demo.authority_pilot import (
    AssessmentConfig, AssessmentStore, MeteringUnavailable, PresenceLimited, RequestConflict,
    REQUEST_ID, check_access_settings, real_constrain,
)
from gate_demo.keys import load_or_create
from gate_demo.authority_http import AuthorityHTTPBoundary
from gate_demo.pinned_deps import verify_pinned_dependencies
from gate_demo.policy import default_policy
from gate_demo.tenant_config import MAX_FILE_BYTES as TENANT_FILE_BYTES, load_tenant_file, parse_tenant_bytes
from gate_demo.authority_keys import MAX_FILE_BYTES as KEY_FILE_BYTES, parse_key_bytes
from gate_demo.tools import ToolError
from gate_verify.context import verify_bound_assessment


class EvaluateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: str = Field(min_length=1, max_length=64)
    args: dict[str, str] = Field(default_factory=dict)


class PresenceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge: str = Field(min_length=64, max_length=64)
    audience: str = Field(min_length=1, max_length=300)


class VerifyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assessment: dict


_RELEASE = re.compile(r"[0-9a-f]{7,64}")


def release_id(environ) -> str | None:
    """The deployed commit, if the operator recorded one in ``AI4_AUTHORITY_RELEASE``.

    Public on the health endpoint so anyone can see which reviewed commit is
    running. It is a label the operator sets, not proof: it must look like a
    commit id (7 to 64 lowercase hex characters) or startup stops.
    """
    value = environ.get("AI4_AUTHORITY_RELEASE")
    if value is None:
        return None
    if not _RELEASE.fullmatch(value):
        raise ValueError("AI4_AUTHORITY_RELEASE must be 7 to 64 lowercase hex characters")
    return value


def create_authority_app(cfg: AssessmentConfig, *, release: str | None = None) -> FastAPI:
    store = AssessmentStore(cfg)
    app = FastAPI(title="AI4 Authority Pilot (non-executing)", version="0.1.0",
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(AuthorityHTTPBoundary)
    app.state.control_status = store.control_status   # read once at start-up, for logging only

    @app.exception_handler(RequestValidationError)
    async def reject_invalid_request(_request: Request, _exc: RequestValidationError):
        # Do not serialize request validation errors: FastAPI can recursively
        # reflect adversarial nested inputs and fail with HTTP 500. A fixed
        # error avoids echoing hostile user content and keeps this boundary
        # non-executing. The request has not reached AssessmentStore.
        return JSONResponse(
            status_code=422,
            content={
                "detail": "invalid request body",
                "usable": False,
                "execution_authorized": False,
            },
        )

    def auth(authorization: str | None = Header(default=None)) -> str:
        """The authenticated agent. Every route below acts as this agent only."""
        principal = store.principal_for(authorization)
        if principal is None:
            raise HTTPException(status_code=401, detail="invalid or missing pilot credentials",
                                headers={"WWW-Authenticate": "Bearer"})
        return principal

    def auth_key(authorization: str | None = Header(default=None)) -> tuple[str, str | None]:
        """The authenticated agent and the stored hash of the key it used."""
        found = store.credential_for(authorization)
        if found is None:
            raise HTTPException(status_code=401, detail="invalid or missing pilot credentials",
                                headers={"WWW-Authenticate": "Bearer"})
        return found

    @app.get("/v1/health")
    def health() -> dict:
        return {"ok": True, "environment": "pilot", "execution_enabled": False, "release": release}

    @app.get("/v1/keys", dependencies=[Depends(auth)])
    def keys() -> dict:
        return store.public_key()

    @app.post("/v1/evaluate")
    def evaluate(body: EvaluateIn, idempotency_key: str | None = Header(default=None),
                 credential: tuple[str, str | None] = Depends(auth_key)) -> dict:
        principal, key_sha256 = credential
        try:
            return store.assess(idempotency_key or "", body.tool, body.args,
                                principal=principal, key_sha256=key_sha256)
        except RequestConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        except (ToolError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        except MeteringUnavailable:
            raise HTTPException(status_code=503, detail="metering unavailable; assessment not released") from None

    @app.post("/v1/presence")
    def presence(body: PresenceIn, credential: tuple[str, str | None] = Depends(auth_key)) -> dict:
        """Answer a stranger's challenge with a short-lived signed record. Not a decision."""
        principal, key_sha256 = credential
        try:
            return store.presence(body.challenge, body.audience, principal=principal, key_sha256=key_sha256)
        except PresenceLimited:
            raise HTTPException(status_code=429, detail="too many presence requests",
                                headers={"Retry-After": "60"}) from None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        except MeteringUnavailable:
            raise HTTPException(status_code=503, detail="metering unavailable; presence not released") from None

    @app.get("/v1/decisions/{request_id}")
    def decision(request_id: str, principal: str = Depends(auth)) -> dict:
        if not REQUEST_ID.fullmatch(request_id):
            raise HTTPException(status_code=404, detail="not found")
        result = store.get(request_id, principal=principal)
        if result is None:
            raise HTTPException(status_code=404, detail="not found")
        return result

    @app.get("/v1/decisions/{request_id}/metering")
    def metering(request_id: str, principal: str = Depends(auth)) -> dict:
        if not REQUEST_ID.fullmatch(request_id):
            raise HTTPException(status_code=404, detail="not found")
        try:
            result = store.metering_evidence(request_id, principal=principal)
        except MeteringUnavailable:
            raise HTTPException(status_code=503, detail="signed meter evidence unavailable") from None
        if result is None:
            raise HTTPException(status_code=404, detail="not found")
        return result

    @app.post("/v1/verify")
    def verify(body: VerifyIn, principal: str = Depends(auth)) -> dict:
        result = verify_bound_assessment(
            body.assessment, store.public_key()["public_key_hex"],
            expected_tenant=cfg.tenant, expected_principal=principal,
        )
        return {
            "valid": result.usable,
            "usable": result.usable,
            "signature_valid": result.signature_valid,
            "principal_bound": result.principal_bound,
            "assessment_current": result.assessment_current,
            "expired": result.expired,
            "not_yet_valid": result.not_yet_valid,
            "errors": [] if result.usable else ["assessment invalid, out of scope, or outside validity window"],
            "execution_authorized": False,
            "environment": "pilot",
        }

    @app.get("/v1/usage")
    def usage(principal: str = Depends(auth)) -> dict:
        # The calling agent's own usage only. Other agents are not visible.
        return store.stats(principal=principal)

    return app


def read_operator_file(path: str, limit: int) -> bytes:
    """Read a configuration file only if no other account could have changed it.

    The real location is resolved once. Its folder is opened and checked, and
    the file is then opened *inside that open folder* without following a
    link, so the file that is read is the one in the folder that was checked.
    Both must be owned by root or by this service's own account and must not
    be writable by group or others. The file is checked on its open
    descriptor before any byte is read.
    """
    trusted = {0, os.geteuid()}
    real = os.path.realpath(path)
    folder_fd = file_fd = -1
    try:
        try:
            folder_fd = os.open(os.path.dirname(real), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            folder = os.fstat(folder_fd)
            if folder.st_uid not in trusted or folder.st_mode & 0o022:
                raise ValueError(f"the folder holding {path} must be owned by root or the service "
                                 "account and not writable by group or others")
            # O_NONBLOCK: a FIFO placed at the path must be refused, not waited on.
            file_fd = os.open(os.path.basename(real),
                              os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                              dir_fd=folder_fd)
        except OSError as exc:
            raise ValueError(f"cannot open {path}: {exc.strerror or exc}") from None
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path} must be a regular file")
        if info.st_uid not in trusted:
            raise ValueError(f"{path} must be owned by root or the service account")
        if info.st_mode & 0o022:
            raise ValueError(f"{path} must not be writable by group or others")
        if info.st_size > limit:
            raise ValueError(f"{path} is larger than {limit} bytes")
        chunks, remaining = [], limit + 1
        while remaining > 0:
            chunk = os.read(file_fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        for fd in (file_fd, folder_fd):
            if fd >= 0:
                os.close(fd)


def require_operator_only(path: str) -> None:
    """Refuse a configuration file that another account on the host could change."""
    read_operator_file(path, 1 << 20)


def tenant_settings(environ, *, operator_files_only: bool = False) -> dict:
    """Tenant name, policy and tool set for this service, from the environment.

    Without ``AI4_AUTHORITY_TENANT_FILE``: the built-in demo tools and default
    policy. With it: the customer file names the tenant, its tools and its
    policy, and its fingerprint is signed into every assessment. A malformed
    file stops startup; there is no fallback to the demo.

    ``operator_files_only`` (always on for the real service) also refuses a
    file another account on the host could have changed.
    """
    tenant_file = environ.get("AI4_AUTHORITY_TENANT_FILE")
    named = environ.get("AI4_AUTHORITY_TENANT")
    if tenant_file is None:
        return {"tenant": named if named is not None else "pilot", "policy": default_policy()}
    if not Path(tenant_file).is_absolute():
        raise ValueError("AI4_AUTHORITY_TENANT_FILE must be an absolute path")
    if operator_files_only:
        tenant = parse_tenant_bytes(read_operator_file(tenant_file, TENANT_FILE_BYTES))
    else:
        tenant = load_tenant_file(tenant_file)
    if named is not None and named != tenant.tenant:
        raise ValueError("AI4_AUTHORITY_TENANT does not match the customer file")
    return {"tenant": tenant.tenant, "policy": tenant.policy, "build_action": tenant.build_action,
            "config_sha256": tenant.config_sha256}


def access_settings(environ, tenant: str) -> dict:
    """Who may call this service: one key and one agent, or a key file.

    ``AI4_AUTHORITY_KEYS_FILE`` (hashed keys for several agents) and the
    single ``AI4_AUTHORITY_API_KEY`` are alternatives. Setting both, or
    neither, stops startup, so there is never a second way in. The key file
    is read only if no other account on the host could have changed it.
    """
    keys_file = environ.get("AI4_AUTHORITY_KEYS_FILE")
    if keys_file is None:
        return {"api_key": environ["AI4_AUTHORITY_API_KEY"],
                "principal": environ.get("AI4_AUTHORITY_PRINCIPAL", "pilot-agent")}
    if "AI4_AUTHORITY_API_KEY" in environ or "AI4_AUTHORITY_PRINCIPAL" in environ:
        raise ValueError("with AI4_AUTHORITY_KEYS_FILE, do not set AI4_AUTHORITY_API_KEY or AI4_AUTHORITY_PRINCIPAL")
    if not Path(keys_file).is_absolute():
        raise ValueError("AI4_AUTHORITY_KEYS_FILE must be an absolute path")
    keys = parse_key_bytes(read_operator_file(keys_file, KEY_FILE_BYTES))
    if keys.tenant != tenant:
        raise ValueError("the key file belongs to a different tenant")
    access = {"api_key": "", "principal": "", "key_hashes": keys.key_hashes()}
    if keys.identities:
        access["identities"] = keys.identity_claims()
    if keys.controls:
        access["controls"] = keys.control_bindings()
    return access


def create_from_environment() -> FastAPI:
    """Refuse to start without explicit separate durable stores and credentials."""
    # The checker and the meter must be the exact reviewed versions. This runs
    # before either package is imported, so none of their code has run when a
    # wrong version is refused, and before anything is created.
    verify_pinned_dependencies()

    from singulant_proof.metering.ledger import Ledger

    # Import at startup, rather than first action: no silent replacement with mock.
    from ai4.constrain import evaluate as _real_evaluate
    assert callable(_real_evaluate)

    # Every setting is read and checked before anything is created on disk, so
    # a bad customer file, key file, key, name or path leaves no signing key,
    # database or ledger behind. This holds for the one-key setup too.
    tenant = tenant_settings(os.environ, operator_files_only=True)
    access = access_settings(os.environ, tenant["tenant"])
    db_path = os.environ["AI4_AUTHORITY_DB"]
    meter_dir = os.environ["AI4_AUTHORITY_METER_DIR"]
    signing_file = os.environ["AI4_AUTHORITY_SIGNING_KEY_FILE"]
    meter_key_file = os.environ["AI4_AUTHORITY_METER_KEY_FILE"]
    if not all(Path(p).is_absolute() for p in (db_path, meter_dir, signing_file, meter_key_file)):
        raise ValueError("all authority/meter paths must be absolute")
    if len({str(Path(p).resolve()) for p in (db_path, meter_dir, signing_file, meter_key_file)}) != 4:
        raise ValueError("authority and metering paths must be distinct")
    check_access_settings(tenant["tenant"], access["principal"], access["api_key"],
                          access.get("key_hashes", {}), tenant.get("config_sha256"), db_path)
    port = _port(os.environ)
    release = release_id(os.environ)
    check_existing_state(db_path, meter_dir, signing_file, meter_key_file)

    # Anything this start creates is removed again if the start fails, so a
    # failed start leaves the disk exactly as it found it.
    created = _absent_roots((db_path, db_path + "-wal", db_path + "-shm", db_path + "-journal",
                             meter_dir, signing_file, meter_key_file))
    meter_before = _tree(meter_dir)        # None unless the meter folder already exists
    empty_database = os.path.isfile(db_path) and os.path.getsize(db_path) == 0
    try:
        signing_key = load_or_create(signing_file)
        meter = Ledger(meter_dir, load_or_create(meter_key_file),
                       timedelta(days=30), acknowledge=lambda _receipt: None)
        cfg = AssessmentConfig(
            db_path=db_path, signing_key=signing_key,
            meter=meter, evaluator=real_constrain, **tenant, **access,
        )
        app = create_authority_app(cfg, release=release)
        # A binding outside its time window does not stop the start: that
        # agent's records simply carry no control. Say so, once, at start.
        for agent, state in sorted(app.state.control_status().items()):
            if state != "active":
                logging.getLogger("ai4.authority").warning(
                    "name control for agent %s is %s; its records carry identity without control",
                    agent, state)
    except BaseException:
        _remove_created(created)
        _remove_new_entries(meter_dir, meter_before)
        if empty_database:
            _truncate(db_path)             # it was an empty file before this start
        raise
    app.state.port = port
    return app


_SQLITE_HEADER = b"SQLite format 3\x00"


def check_existing_state(db_path: str, meter_dir: str, signing_file: str, meter_key_file: str) -> None:
    """Refuse to start on state that is already there but unusable.

    Run before anything is created: an existing database must be a SQLite
    file, an existing meter location must be a folder, and existing key files
    must load as Ed25519 keys. Nothing is written or changed here.
    """
    database = Path(db_path)
    if database.exists() or database.is_symlink():
        if not database.is_file():
            raise ValueError("AI4_AUTHORITY_DB exists but is not a regular file")
        with open(database, "rb") as handle:
            head = handle.read(len(_SQLITE_HEADER))
        if head and head != _SQLITE_HEADER:
            raise ValueError("AI4_AUTHORITY_DB exists but is not a SQLite database")
    meter = Path(meter_dir)
    if (meter.exists() or meter.is_symlink()) and not meter.is_dir():
        raise ValueError("AI4_AUTHORITY_METER_DIR exists but is not a folder")
    for name, key_file in (("AI4_AUTHORITY_SIGNING_KEY_FILE", signing_file),
                           ("AI4_AUTHORITY_METER_KEY_FILE", meter_key_file)):
        key_path = Path(key_file)
        if key_path.exists() or key_path.is_symlink():
            try:
                if not key_path.is_file():
                    raise ValueError("not a regular file")
                load_or_create(key_path)          # exists, so this only loads
            except Exception:
                raise ValueError(f"{name} exists but is not a usable Ed25519 key file") from None
    for name, target in (("AI4_AUTHORITY_DB", database), ("AI4_AUTHORITY_SIGNING_KEY_FILE", Path(signing_file)),
                         ("AI4_AUTHORITY_METER_KEY_FILE", Path(meter_key_file)), ("AI4_AUTHORITY_METER_DIR", meter)):
        ancestor = target.parent
        while not ancestor.exists():
            ancestor = ancestor.parent
        if not ancestor.is_dir():
            raise ValueError(f"{name}: {ancestor} is in the way and is not a folder")


def _absent_roots(paths) -> list[Path]:
    """For each path that does not exist yet, the topmost missing folder or file."""
    roots: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.exists() or path.is_symlink():
            continue
        while not path.parent.exists() and path.parent != path:
            path = path.parent
        if path not in roots:
            roots.append(path)
    return roots


def _tree(folder: str) -> set[str] | None:
    """Every entry inside an existing folder (relative paths), or None if it is absent."""
    root = Path(folder)
    if not root.is_dir() or root.is_symlink():
        return None
    return {str(entry.relative_to(root)) for entry in root.rglob("*")}


def _remove_new_entries(folder: str, before: set[str] | None) -> None:
    """Inside a folder that existed before this start, remove only what the start added.

    The usage ledger creates sub-folders and files inside its folder even when
    the folder itself was already there. Existing entries are never touched.
    Best effort, never raises.
    """
    if before is None:
        return
    root = Path(folder)
    try:
        added = [entry for entry in root.rglob("*") if str(entry.relative_to(root)) not in before]
    except OSError:
        return
    for entry in sorted(added, key=lambda item: len(item.parts), reverse=True):   # deepest first
        try:
            if entry.is_dir() and not entry.is_symlink():
                entry.rmdir()
            else:
                entry.unlink()
        except OSError:
            pass


def _truncate(path: str) -> None:
    try:
        os.truncate(path, 0)
    except OSError:
        pass


def _remove_created(roots: list[Path]) -> None:
    """Remove only what was absent before this start. Best effort, never raises."""
    for root in roots:
        try:
            if root.is_dir() and not root.is_symlink():
                shutil.rmtree(root, ignore_errors=True)
            elif root.exists() or root.is_symlink():
                root.unlink()
        except OSError:
            pass


def _port(environ) -> int:
    raw = environ.get("AI4_AUTHORITY_PORT", "8777")
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= 65535:
        raise ValueError("AI4_AUTHORITY_PORT must be a port number")
    return int(raw)


def main() -> None:
    # Fixed loopback only. Never bind 0.0.0.0 or expose this pilot publicly.
    import uvicorn
    # The database, ledger and keys hold customer activity: create them
    # readable by the service account only, whatever the caller's umask.
    os.umask(0o077)
    app = create_from_environment()
    uvicorn.run(app, host="127.0.0.1", port=app.state.port)


if __name__ == "__main__":
    main()
