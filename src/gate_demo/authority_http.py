"""Bound Authority HTTP body accumulation before handing it to FastAPI."""
from __future__ import annotations

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_REQUEST_BODY_BYTES = 16_384


class AuthorityHTTPBoundary:
    """Keep accepted payloads bounded and apply non-cacheable pilot headers.

    An upstream ASGI server can deliver an arbitrarily large single chunk;
    this boundary limits what the application accumulates, not server buffers.
    Accepted requests retain their exact bytes and reach normal authentication.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (name, value) for name, value in message.get("headers", [])
                    if name.lower() not in (b"cache-control", b"x-ai4-environment")
                ]
                message = {**message, "headers": headers + [
                    (b"cache-control", b"no-store"),
                    (b"x-ai4-environment", b"pilot"),
                ]}
            await send(message)

        if scope["method"] not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send_with_headers)
            return

        # A byte buffer avoids retaining an unbounded list of empty/tiny chunks.
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                # Never assess a partial request after its client disconnects.
                return
            chunk = message.get("body", b"")
            if len(chunk) > MAX_REQUEST_BODY_BYTES - len(body):
                response = JSONResponse(status_code=413, content={"detail": "request too large"})
                await response(scope, receive, send_with_headers)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        payload = bytes(body)
        del body
        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": payload, "more_body": False}
            return await receive()

        await self.app(scope, replay, send_with_headers)
