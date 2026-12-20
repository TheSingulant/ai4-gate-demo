"""HTTP boundary for the signal gate. simulated beacon, demonstration only.

The app authenticates with a hashed key and may ask for a decision. There is
no route that records a simulated export. ``execution_authorized`` is false
on responses this app builds. The body limit is the Authority HTTP boundary.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Collection, Mapping
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from gate_demo.authority_http import AuthorityHTTPBoundary
from gate_demo.signal_gate import PUBLIC_LABEL, SignalGate

MIN_KEY_CHARS = 32
MAX_KEY_CHARS = 512


def lookup_principal(authorization: str | None, key_hashes: Mapping[str, str]) -> str | None:
    """The app whose hashed key matches ``authorization``, or None.

    Same comparison as the Authority key registry: every stored hash is
    checked, each in constant time.
    """
    if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
        return None
    try:
        presented = authorization[7:].encode("utf-8")
    except UnicodeEncodeError:
        return None
    if not MIN_KEY_CHARS <= len(presented) <= MAX_KEY_CHARS:
        return None
    digest = hashlib.sha256(presented).hexdigest().encode("ascii")
    found: str | None = None
    for stored, name in key_hashes.items():
        if hmac.compare_digest(digest, stored.encode("ascii")):
            found = name
    return found


class SignalAppClient:
    """What the phone app may do: present its key and ask for a decision."""

    def __init__(self, http: Any, api_key: str) -> None:
        self._http = http
        self._api_key = api_key

    def request_decision(self, body: dict[str, Any]) -> dict[str, Any]:
        response = self._http.post(
            "/v1/signals/decide",
            headers={"Authorization": "Bearer " + self._api_key},
            json=body,
        )
        return {
            "status_code": response.status_code,
            "body": response.json(),
            "headers": {key.lower(): value for key, value in response.headers.items()},
        }


class PhoneApp:
    """Simulated phone app. It can report a beacon to the gate and nothing else.

    simulated beacon, demonstration only.
    """

    def __init__(self, client: SignalAppClient) -> None:
        self._client = client

    def on_simulated_beacon(self, request: dict[str, Any]) -> dict[str, Any]:
        return self._client.request_decision(request)


def create_signal_gate_app(
    gate: SignalGate,
    key_hashes: Mapping[str, str],
    *,
    auditors: Collection[str],
) -> FastAPI:
    """App credential in, decision out. The export stub is not on a route.

    ``auditors`` are principals whose keys may read the full chain. App keys
    may ask for a decision. They may not list the chain. The chain is one
    sequence, so a per-app slice would break the previous-record links.
    """
    if not isinstance(key_hashes, Mapping) or not key_hashes:
        raise ValueError("at least one hashed app key is required")
    auditor_names = frozenset(auditors)
    if not auditor_names or not auditor_names <= set(key_hashes.values()):
        raise ValueError("name at least one auditor principal that has a key")
    frozen = tuple(key_hashes.items())
    app = FastAPI(
        title="AI4 signal gate (simulated beacon, demonstration only)",
        version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None,
    )
    app.add_middleware(AuthorityHTTPBoundary)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, dict) else {"detail": exc.detail}
        body = {**detail, "execution_authorized": False, "label": PUBLIC_LABEL}
        return JSONResponse(status_code=exc.status_code, content=body, headers=getattr(exc, "headers", None))

    def auth(authorization: str | None = Header(default=None)) -> str:
        principal = lookup_principal(authorization, dict(frozen))
        if principal is None:
            raise HTTPException(
                status_code=401, detail="invalid or missing credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return principal

    @app.get("/v1/signals/health")
    def health() -> dict[str, Any]:
        return {
            "ok": True,
            "label": PUBLIC_LABEL,
            "audio_decoding": False,
            "network_export": False,
            "execution_authorized": False,
            "execution_enabled": False,
        }

    @app.get("/v1/signals/keys", dependencies=[Depends(auth)])
    def keys() -> dict[str, Any]:
        return gate.public_keys()

    @app.post("/v1/signals/decide")
    async def decide(request: Request, principal: str = Depends(auth)) -> dict[str, Any]:
        return gate.decide_bytes(principal, await request.body())

    def require_auditor(principal: str = Depends(auth)) -> str:
        if principal not in auditor_names:
            raise HTTPException(
                status_code=403,
                detail="the full chain is readable only with an auditor credential",
            )
        return principal

    @app.get("/v1/signals/reports")
    def reports(_principal: str = Depends(require_auditor)) -> dict[str, Any]:
        stored = gate.reports()
        head = gate.chain_head()
        return {
            "reports": stored,
            "tip": head["tip"],
            "count": head["count"],
            "execution_authorized": False,
            "label": PUBLIC_LABEL,
        }

    @app.get("/v1/signals/tip")
    def tip(_principal: str = Depends(require_auditor)) -> dict[str, Any]:
        head = gate.chain_head()
        return {
            "tip": head["tip"],
            "count": head["count"],
            "execution_authorized": False,
            "label": PUBLIC_LABEL,
        }

    return app
