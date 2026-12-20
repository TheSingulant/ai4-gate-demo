"""FastAPI app: the gate API, the agent runner and the single-page UI."""

from __future__ import annotations

import threading
from importlib import resources
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from gate_demo.agent import Agent
from gate_demo.authorizers.base import AuthorizerError
from gate_demo.canonical import CanonicalError
from gate_demo.gate import Gate
from gate_demo.tools import ToolError
from gate_verify.verify import verify_receipt


class ProposeIn(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class ApproveIn(BaseModel):
    proposal_id: str
    action_hash: str
    ttl_seconds: int = 300


class DeclineIn(BaseModel):
    proposal_id: str


class ExecuteIn(BaseModel):
    proposal_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class VerifyIn(BaseModel):
    receipt: dict[str, Any]
    trusted_key_hex: str | None = None


def create_app(gate: Gate, planner_factory: Callable[[], Any] | None = None) -> FastAPI:
    app = FastAPI(title="AI⁴ Gate: Permission Before Action", version="0.2.0")
    agent_lock = threading.Lock()
    agent_state: dict[str, Any] = {"running": False}

    def bad(exc: Exception, status: int = 422) -> HTTPException:
        code = getattr(exc, "code", type(exc).__name__)
        detail: dict[str, Any] = {"code": code, "message": str(exc)}
        if isinstance(exc, AuthorizerError) and exc.backend_failure:
            # Fail closed: the backend could not decide, so the answer is no.
            status = 503
            detail.update(decision="deny", fail_closed=True, backend=exc.backend)
        return HTTPException(status_code=status, detail=detail)

    @app.middleware("http")
    async def label_responses(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        status = gate.status()
        response.headers["X-Gate-Backend"] = status["backend"]
        response.headers["X-Gate-Fallback"] = "true" if status["fallback"] else "false"
        return response

    @app.get("/status")
    def backend_status() -> dict[str, Any]:
        return gate.status()

    @app.post("/propose")
    def propose(body: ProposeIn) -> dict[str, Any]:
        try:
            return gate.propose(body.tool, body.args)
        except (ToolError, CanonicalError) as exc:
            raise bad(exc) from None
        except AuthorizerError as exc:
            raise bad(exc, 409) from None

    @app.post("/approve")
    def approve(body: ApproveIn) -> dict[str, Any]:
        try:
            return gate.approve(body.proposal_id, body.action_hash, body.ttl_seconds)
        except AuthorizerError as exc:
            raise bad(exc, 409) from None

    @app.post("/decline")
    def decline(body: DeclineIn) -> dict[str, Any]:
        try:
            gate.decline(body.proposal_id)
        except AuthorizerError as exc:
            raise bad(exc, 409) from None
        return {"declined": body.proposal_id, **gate.labels(body.proposal_id)}

    @app.post("/execute")
    def execute(body: ExecuteIn) -> dict[str, Any]:
        try:
            return gate.execute(body.proposal_id, body.tool, body.args)
        except (ToolError, CanonicalError) as exc:
            raise bad(exc) from None
        except AuthorizerError as exc:
            raise bad(exc, 409) from None

    @app.get("/proposals")
    def proposals() -> list[dict[str, Any]]:
        return list(gate.pending.values())

    @app.get("/receipts")
    def receipts() -> list[dict[str, Any]]:
        return list(gate.receipts)

    @app.get("/transcript")
    def transcript() -> dict[str, Any]:
        return {"events": list(gate.events), "agent_running": agent_state["running"], **gate.labels()}

    @app.get("/keys")
    def keys() -> dict[str, Any]:
        try:
            return {**gate.keys(), **gate.labels()}
        except AuthorizerError as exc:
            raise bad(exc, 409) from None

    @app.post("/verify")
    def verify(body: VerifyIn) -> dict[str, Any]:
        try:
            keys = gate.keys()
        except AuthorizerError as exc:
            raise bad(exc, 409) from None
        ring = {k["key_id"]: k["public_key_hex"] for k in [keys["receipt_signer"], *keys.get("receipt_signers", [])]}
        signer = body.trusted_key_hex or ring.get(body.receipt.get("signer_key_id"),
                                                  keys["receipt_signer"]["public_key_hex"])
        approvers = keys.get("approvers") or []
        try:
            result = verify_receipt(body.receipt, signer, approvers[0]["public_key_hex"] if approvers else None)
        except ValueError as exc:
            raise bad(exc) from None
        return {"valid": result.valid, "errors": result.errors, "notes": result.notes, "summary": result.summary,
                "receipt_authorizer": body.receipt.get("authorizer"), **gate.labels()}

    @app.post("/agent/run")
    def run_agent() -> dict[str, Any]:
        if planner_factory is None:
            raise HTTPException(status_code=404, detail={"code": "NO_AGENT", "message": "agent runner disabled"})
        with agent_lock:
            if agent_state["running"]:
                raise HTTPException(status_code=409, detail={"code": "BUSY", "message": "agent already running"})
            agent_state["running"] = True

        def work() -> None:
            try:
                Agent(gate, planner_factory(), approval_timeout=600).run()
            finally:
                agent_state["running"] = False

        threading.Thread(target=work, daemon=True).start()
        return {"started": True}

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return resources.files("gate_demo").joinpath("static/index.html").read_text(encoding="utf-8")

    return app
