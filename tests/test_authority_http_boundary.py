"""Offline byte-stream regression tests; no real evaluator or meter calls."""
from __future__ import annotations

import asyncio
import json
import sqlite3
from dataclasses import replace

import pytest

from gate_demo.authority_http import AuthorityHTTPBoundary
from gate_demo.authority_server import create_authority_app
from tests.test_authority_pilot import HEADERS, setup  # noqa: F401


def request(body=b"", *, more=False):
    return {"type": "http.request", "body": body, "more_body": more}


def invoke(app, messages, *, method="POST", path="/v1/evaluate", headers=()):
    """Fail on any extra receive: an oversized stream must not be drained."""
    responses = []
    reads = []

    async def receive():
        index = len(reads)
        assert index < len(messages), "unexpected receive after the provided stream"
        reads.append(index)
        return messages[index]

    async def send(message):
        responses.append(message)

    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1", "method": method, "scheme": "http",
        "path": path, "raw_path": path.encode(), "query_string": b"",
        "headers": list(headers), "server": ("test", 80), "client": ("test", 123),
    }
    asyncio.run(app(scope, receive, send))
    return responses, len(reads)


def response(messages):
    start = next(m for m in messages if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return start["status"], dict(start["headers"]), body


@pytest.mark.parametrize("size", [16_383, 16_384])
def test_exact_byte_boundary_preserves_payload(size):
    payload = b"x" * size
    seen = []

    async def downstream(scope, receive, send):
        message = await receive()
        seen.append(message["body"])
        assert message["more_body"] is False
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    messages, reads = invoke(AuthorityHTTPBoundary(downstream), [
        request(payload[:20], more=True), request(b"", more=True), request(payload[20:]),
    ])
    assert seen == [payload] and reads == 3
    assert response(messages) == (
        200, {b"cache-control": b"no-store", b"x-ai4-environment": b"pilot"}, b"ok",
    )


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
@pytest.mark.parametrize("chunks", [[b"x" * 16_385], [b"x" * 16_384, b"x"]])
@pytest.mark.parametrize("declared_length", [None, b"0", b"1", b"16384", b"999999999"])
def test_crossing_limit_stops_receive_and_never_calls_downstream(method, chunks, declared_length):
    async def downstream(*_args):
        pytest.fail("oversized body reached downstream")

    headers = [] if declared_length is None else [(b"content-length", declared_length)]
    # Every supplied chunk says more_body=True. Any attempt to drain the tail fails.
    messages, reads = invoke(AuthorityHTTPBoundary(downstream), [
        request(chunk, more=True) for chunk in chunks
    ], method=method, headers=headers)
    status, hdrs, body = response(messages)
    assert status == 413 and json.loads(body) == {"detail": "request too large"}
    assert hdrs[b"cache-control"] == b"no-store"
    assert hdrs[b"x-ai4-environment"] == b"pilot"
    assert reads == len(chunks)


def test_empty_chunks_do_not_corrupt_body_or_terminate_stream():
    seen = []

    async def downstream(scope, receive, send):
        seen.append((await receive())["body"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    messages, reads = invoke(AuthorityHTTPBoundary(downstream), [
        request(b"", more=True) for _ in range(1000)
    ] + [request(b"ok")])
    assert seen == [b"ok"] and reads == 1001
    assert response(messages)[0] == 200


def test_disconnect_before_complete_body_never_reaches_downstream():
    async def downstream(*_args):
        pytest.fail("disconnected request reached downstream")

    messages, reads = invoke(AuthorityHTTPBoundary(downstream), [
        request(b"partial", more=True), {"type": "http.disconnect"},
    ])
    assert messages == [] and reads == 2


def test_non_http_scope_is_passed_through():
    seen = []

    async def downstream(scope, receive, send):
        seen.append(scope)

    async def unused():
        pytest.fail("unexpected receive")

    asyncio.run(AuthorityHTTPBoundary(downstream)({"type": "lifespan"}, unused, unused))
    assert seen == [{"type": "lifespan"}]


def test_get_headers_are_non_cacheable_without_pre_read():
    async def downstream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [
            (b"cache-control", b"public"), (b"x-ai4-environment", b"wrong"),
            (b"content-type", b"application/json"),
        ]})
        await send({"type": "http.response.body", "body": b"{}"})

    messages, reads = invoke(AuthorityHTTPBoundary(downstream), [], method="GET")
    assert reads == 0
    assert response(messages)[1] == {
        b"content-type": b"application/json", b"cache-control": b"no-store",
        b"x-ai4-environment": b"pilot",
    }


def wire_headers(*, authorized=True):
    return [(name.lower().encode(), value.encode()) for name, value in HEADERS.items()
            if authorized or name != "Authorization"] + [(b"content-type", b"application/json")]


@pytest.mark.parametrize("authorized", [False, True])
def test_oversized_request_never_reaches_store_evaluator_or_meter(setup, monkeypatch, authorized):
    cfg, meter = setup
    calls = []
    cfg = replace(cfg, evaluator=lambda _: calls.append(True))
    app = create_authority_app(cfg)

    def no_assessment(*args, **kwargs):
        pytest.fail("oversized request reached assessment store")

    monkeypatch.setattr("gate_demo.authority_pilot.AssessmentStore.assess", no_assessment)
    messages, reads = invoke(app, [request(b"x" * 16_385, more=True)],
                             headers=wire_headers(authorized=authorized))
    assert response(messages)[0] == 413 and reads == 1
    assert calls == [] and meter.calls == 0
    with sqlite3.connect(cfg.db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM assessments").fetchone()[0] == 0


@pytest.mark.parametrize("size", [16_383, 16_384])
def test_valid_padded_json_at_limit_stays_signed_and_non_executing(setup, size):
    cfg, meter = setup
    app = create_authority_app(cfg)
    body = b'{"tool":"run_tests","args":{}}'
    body += b" " * (size - len(body))
    messages, _ = invoke(app, [request(body[:17], more=True), request(body[17:])],
                         headers=wire_headers())
    status, hdrs, raw = response(messages)
    result = json.loads(raw)
    assert status == 200 and meter.calls == 1
    assert result["execution_authorized"] is False
    assert result["assessment"]["body"]["execution_authorized"] is False
    assert hdrs[b"cache-control"] == b"no-store"


def test_valid_small_unauthenticated_body_still_returns_401(setup):
    cfg, meter = setup
    messages, _ = invoke(create_authority_app(cfg), [request(b'{"tool":"run_tests","args":{}}')],
                         headers=wire_headers(authorized=False))
    assert response(messages)[0] == 401 and meter.calls == 0


@pytest.mark.parametrize("payload", [b"", b"{invalid", b'{"tool":"run_tests","args":{"bad":"\xff"}}'])
def test_empty_malformed_and_invalid_utf8_remain_errors_without_metering(setup, payload):
    cfg, meter = setup
    messages, _ = invoke(create_authority_app(cfg), [request(payload)], headers=wire_headers())
    assert response(messages)[0] in (400, 422)
    assert meter.calls == 0


def test_multibyte_utf8_can_cross_chunk_boundary(setup):
    cfg, meter = setup
    # Valid UTF-8, invalid tool schema. It must reach normal 422 validation,
    # not be rejected because one transport chunk ends inside a character.
    body = '{"tool":"run_tests","args":{"bad":"é"}}'.encode()
    split = body.index(b"\xc3") + 1
    messages, _ = invoke(create_authority_app(cfg), [
        request(body[:split], more=True), request(body[split:]),
    ], headers=wire_headers())
    assert response(messages)[0] == 422 and meter.calls == 0


def test_limit_counts_utf8_bytes_not_characters():
    async def downstream(*_args):
        pytest.fail("oversized UTF-8 request reached downstream")

    payload = ("é" * 8193).encode("utf-8")
    assert len(payload.decode()) < 16_384 < len(payload)
    messages, reads = invoke(AuthorityHTTPBoundary(downstream), [request(payload, more=True)])
    assert response(messages)[0] == 413 and reads == 1


def test_boundary_can_serve_a_valid_request_after_oversized_and_disconnected_requests():
    seen = []

    async def downstream(scope, receive, send):
        seen.append((await receive())["body"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    boundary = AuthorityHTTPBoundary(downstream)
    assert response(invoke(boundary, [request(b"x" * 16_385)])[0])[0] == 413
    assert invoke(boundary, [request(b"partial", more=True), {"type": "http.disconnect"}])[0] == []
    assert response(invoke(boundary, [request(b"valid")])[0])[0] == 200
    assert seen == [b"valid"]


def test_interleaved_requests_do_not_share_buffers_or_rejection_state():
    delivered = {}
    replies = {}

    async def downstream(scope, receive, send):
        delivered[scope["path"]] = (await receive())["body"]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    boundary = AuthorityHTTPBoundary(downstream)

    async def run_one(path, chunks):
        calls = 0
        replies[path] = []

        async def receive():
            nonlocal calls
            await asyncio.sleep(0)  # Interleave requests on the same boundary.
            assert calls < len(chunks), "rejected stream was drained"
            result = request(chunks[calls], more=calls < len(chunks) - 1 or path == "/large")
            calls += 1
            return result

        async def send(message):
            replies[path].append(message)

        await boundary({"type": "http", "method": "POST", "path": path}, receive, send)

    async def run_all():
        await asyncio.gather(
            run_one("/first", [b"one-", b"body"]),
            run_one("/large", [b"x" * 16_384, b"x"]),
            run_one("/second", [b"other-", b"body"]),
        )

    asyncio.run(run_all())
    assert delivered == {"/first": b"one-body", "/second": b"other-body"}
    assert response(replies["/first"])[0] == response(replies["/second"])[0] == 200
    assert response(replies["/large"])[0] == 413
