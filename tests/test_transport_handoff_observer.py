"""Unit tests for the opt-in HTTPX transport handoff observer and audit close barrier."""

from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from starlette.responses import PlainTextResponse
from starlette.types import Message, Receive, Scope, Send

from tools.harness import _b15_handoff as handoff
from unifi_fabric import client as client_module
from unifi_fabric.lane import lane_scope


class _MemorySink:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write(self, line: str) -> None:
        self.lines.append(line)


class _UnreadStream(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b'{"cmd":"list-backups"}'


def _make_scope(
    *,
    scope_type: str = "http",
    method: str = "GET",
    path: str = "/mcp",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> Scope:
    return {
        "type": scope_type,
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers or [],
    }


async def _run_asgi(
    app: Any, scope: Scope, body: bytes = b""
) -> tuple[int | None, bytes, list[Message]]:
    sent: list[Message] = []
    body_sent = False

    async def receive() -> Message:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    await app(scope, receive, send)
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    payload = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, payload, sent


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/v1/hosts", False),
        ("/v1/sites/abc123/devices", False),
        ("/v1/hosts/", True),
        ("/v1//hosts", True),
        ("/v1/./hosts", True),
        ("/v1/../hosts", True),
        ("/v1/hosts%2fextra", True),
        ("/v1/hosts%2520space", True),
        ("/v1/hosts with space", True),
        ("v1/hosts", True),
    ],
)
def test_ambiguous_route_classification(path: str, expected: bool) -> None:
    assert handoff.ambiguous_route(path) is expected


def test_client_type_toggles_with_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(handoff.ENV, raising=False)
    assert client_module.upstream_client_type() is httpx.AsyncClient

    monkeypatch.setenv(handoff.ENV, "0")
    assert client_module.upstream_client_type() is httpx.AsyncClient

    monkeypatch.setenv(handoff.ENV, "1")
    assert client_module.upstream_client_type() is handoff.ObservedClient


def test_projection_clean_get_and_sweep_nonexistent() -> None:
    req = httpx.Request("GET", "https://api.ui.com/v1/hosts/sweep-nonexistent")
    with lane_scope("run-1/unit-1"):
        row = handoff._projection(req)
    assert len(row["id"]) == 32
    assert row["lane"] == "run-1/unit-1"
    assert row["method"] == "GET"
    assert row["path"] == "/v1/hosts/sweep-nonexistent"
    assert "body" not in row


def test_projection_redacts_secrets_and_invalid_method() -> None:
    # A lane or path that contains the request API key must be suppressed to None.
    secret_val = "example-test-value-redacted-12345"
    req = httpx.Request(
        "CUSTOM",
        f"https://api.ui.com/v1/hosts/{secret_val}",
        headers={"x-api-key": secret_val},
    )
    with lane_scope(f"run-1/{secret_val}"):
        row = handoff._projection(req)
    assert row["lane"] is None
    assert row["path"] is None
    assert row["method"] is None


def test_projection_recognizes_read_command_body_and_handles_unread_stream() -> None:
    cmd_path = "/v1/connector/consoles/abc123/proxy/network/api/s/default/cmd/backup"
    req = httpx.Request(
        "POST",
        f"https://api.ui.com{cmd_path}",
        headers={"content-type": "application/json"},
        content=b'{"cmd":"list-backups"}',
    )
    with lane_scope("run-1/unit-2"):
        row = handoff._projection(req)
    assert row["path"] == cmd_path
    assert row["body"] == {"cmd": "list-backups"}

    # An unread streaming body triggers RequestNotRead and yields no recognized body.
    unread = httpx.Request(
        "POST",
        f"https://api.ui.com{cmd_path}",
        headers={"content-type": "application/json"},
        stream=_UnreadStream(),
    )
    with lane_scope("run-1/unit-2"):
        row_unread = handoff._projection(unread)
    assert "body" not in row_unread


def test_completion_id_filter_decorates_httpx_records() -> None:
    token = handoff._ACTIVE.set({"id": "deadbeef" * 4})
    try:
        record = logging.LogRecord(
            name="httpx",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="HTTP Request: %s %s %s %s %s",
            args=("GET", "https://api.ui.com/v1/hosts", "HTTP/1.1", 200, "OK"),
            exc_info=None,
        )
        assert handoff._FILTER.filter(record) is True
        assert record.args == ("GET", "https://api.ui.com/v1/hosts", "HTTP/1.1", 200, "")
        assert str(record.msg).endswith(f"b15_id={'deadbeef' * 4}")

        unrelated = logging.LogRecord(
            name="httpx",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Other message",
            args=(),
            exc_info=None,
        )
        assert handoff._FILTER.filter(unrelated) is True
        assert unrelated.msg == "Other message"
    finally:
        handoff._ACTIVE.reset(token)


@pytest.mark.asyncio
async def test_observed_client_allows_safe_get_and_emits_attempt_and_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sink = _MemorySink()
    monkeypatch.setattr(handoff, "_SINK", sink)

    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"data": []}))
    async with handoff.ObservedClient(transport=transport) as client:
        with lane_scope("run-2/unit-1"):
            resp = await client.get("https://api.ui.com/v1/hosts")
    assert resp.status_code == 200
    assert len(sink.lines) == 2
    attempt = json.loads(sink.lines[0].removeprefix(handoff.PREFIX))
    outcome = json.loads(sink.lines[1].removeprefix(handoff.PREFIX))
    assert attempt["event"] == "attempt"
    assert attempt["status"] is None
    assert attempt["lane"] == "run-2/unit-1"
    assert outcome["event"] == "outcome"
    assert outcome["status"] == 200
    assert outcome["id"] == attempt["id"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "url", "headers", "lane"),
    [
        ("GET", "https://api.ui.com/v1/hosts", {}, None),
        ("GET", "http://api.ui.com/v1/hosts", {}, "run-3/unit-1"),
        ("GET", "https://other.example.com/v1/hosts", {}, "run-3/unit-1"),
        ("GET", "https://api.ui.com:8443/v1/hosts", {}, "run-3/unit-1"),
        ("GET", "https://api.ui.com/v1/hosts/", {}, "run-3/unit-1"),
        (
            "GET",
            "https://api.ui.com/v1/hosts",
            {"x-http-method-override": "DELETE"},
            "run-3/unit-1",
        ),
        ("GET", "https://api.ui.com/v1/hosts?_method=DELETE", {}, "run-3/unit-1"),
        ("DELETE", "https://api.ui.com/v1/hosts/abc", {}, "run-3/unit-1"),
        ("POST", "https://api.ui.com/v1/hosts", {}, "run-3/unit-1"),
    ],
)
async def test_observed_client_blocks_unsafe_or_unclassified_traffic(
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    url: str,
    headers: dict[str, str],
    lane: str | None,
) -> None:
    sink = _MemorySink()
    monkeypatch.setattr(handoff, "_SINK", sink)
    called = False

    def _fail_handler(req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200)

    transport = httpx.MockTransport(_fail_handler)
    async with handoff.ObservedClient(transport=transport) as client:
        with lane_scope(lane), pytest.raises(ValueError, match="refused unclassified or unsafe"):
            await client.request(method, url, headers=headers)

    assert called is False
    assert len(sink.lines) == 1
    blocked = json.loads(sink.lines[0].removeprefix(handoff.PREFIX))
    assert blocked["event"] == "blocked"


@pytest.mark.asyncio
async def test_observed_transport_rejects_missing_or_reused_active_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sink = _MemorySink()
    monkeypatch.setattr(handoff, "_SINK", sink)
    inner = httpx.MockTransport(lambda req: httpx.Response(200))
    observed = handoff._ObservedTransport(inner)
    req = httpx.Request("GET", "https://api.ui.com/v1/hosts")

    # _ACTIVE is None outside ObservedClient._send_single_request.
    with lane_scope("run-4/unit-1"), pytest.raises(ValueError, match="no unique HTTP completion"):
        await observed.handle_async_request(req)

    # _ACTIVE already populated also fails closed.
    token = handoff._ACTIVE.set({"id": "already-used"})
    try:
        with (
            lane_scope("run-4/unit-1"),
            pytest.raises(ValueError, match="no unique HTTP completion"),
        ):
            await observed.handle_async_request(req)
    finally:
        handoff._ACTIVE.reset(token)

    assert len(sink.lines) == 2


@pytest.mark.asyncio
async def test_audit_close_barrier_passthrough_auth_and_close_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sink = _MemorySink()
    monkeypatch.setattr(handoff, "_SINK", sink)
    monkeypatch.setattr(handoff, "_policy_audit_lost", False)

    seen_non_http: list[str] = []

    class _InnerApp:
        state = SimpleNamespace(marker="ok")

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] != "http":
                seen_non_http.append(scope["type"])
                return
            if scope["path"] == "/fail-post":
                await PlainTextResponse("err", status_code=500)(scope, receive, send)
                return
            await PlainTextResponse("ok", status_code=200)(scope, receive, send)

    audit_ok = True
    barrier = handoff.AuditCloseBarrier(
        _InnerApp(),
        ["token-primary", "token-secondary"],
        lambda: audit_ok,
    )
    # __getattr__ forwards to inner app.
    assert barrier.state.marker == "ok"

    # Non-HTTP scope bypasses barrier.
    await _run_asgi(barrier, _make_scope(scope_type="lifespan"))
    assert seen_non_http == ["lifespan"]

    # Normal POST 200 completes cleanly without marking incomplete.
    status, payload, _ = await _run_asgi(barrier, _make_scope(method="POST", path="/mcp"))
    assert status == 200
    assert payload == b"ok"
    assert barrier.incomplete is False

    close_hex = "a" * 32
    close_path = f"/b15-close/{close_hex}"

    # Missing, wrong, or duplicate authorization headers return 401.
    for hdrs in (
        [],
        [(b"authorization", b"Bearer wrong")],
        [
            (b"authorization", b"Bearer token-primary"),
            (b"authorization", b"Bearer token-secondary"),
        ],
    ):
        status, _, _ = await _run_asgi(
            barrier, _make_scope(method="HEAD", path=close_path, headers=hdrs)
        )
        assert status == 401

    # Valid secondary token closes cleanly and writes CLOSE_PREFIX + hex.
    status, _, _ = await _run_asgi(
        barrier,
        _make_scope(
            method="HEAD",
            path=close_path,
            headers=[(b"authorization", b"Bearer token-secondary")],
        ),
    )
    assert status == 204
    assert sink.lines == [handoff.CLOSE_PREFIX + close_hex]

    # When closing is True, incoming HTTP traffic gets 503.
    barrier.closing = True
    try:
        status, _, _ = await _run_asgi(barrier, _make_scope(method="GET", path="/mcp"))
        assert status == 503
    finally:
        barrier.closing = False

    # audit_available returning False triggers 503.
    audit_ok = False
    status, _, _ = await _run_asgi(
        barrier,
        _make_scope(
            method="HEAD",
            path=close_path,
            headers=[(b"authorization", b"Bearer token-primary")],
        ),
    )
    assert status == 503
    audit_ok = True

    # note_policy_audit_loss forces 503 on close.
    handoff.note_policy_audit_loss()
    status, _, _ = await _run_asgi(
        barrier,
        _make_scope(
            method="HEAD",
            path=close_path,
            headers=[(b"authorization", b"Bearer token-primary")],
        ),
    )
    assert status == 503
    monkeypatch.setattr(handoff, "_policy_audit_lost", False)

    # A non-200 POST marks incomplete=True and subsequent close returns 503.
    status, _, _ = await _run_asgi(barrier, _make_scope(method="POST", path="/fail-post"))
    assert status == 500
    assert barrier.incomplete is True
    status, _, _ = await _run_asgi(
        barrier,
        _make_scope(
            method="HEAD",
            path=close_path,
            headers=[(b"authorization", b"Bearer token-primary")],
        ),
    )
    assert status == 503


@pytest.mark.asyncio
async def test_audit_close_barrier_waits_for_in_flight_request_before_closing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sink = _MemorySink()
    monkeypatch.setattr(handoff, "_SINK", sink)
    monkeypatch.setattr(handoff, "_policy_audit_lost", False)

    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_app(scope: Scope, receive: Receive, send: Send) -> None:
        started.set()
        await release.wait()
        await PlainTextResponse("done", status_code=200)(scope, receive, send)

    barrier = handoff.AuditCloseBarrier(slow_app, "single-token", lambda: True)
    post_task = asyncio.create_task(_run_asgi(barrier, _make_scope(method="POST", path="/mcp")))
    await started.wait()

    close_hex = "b" * 32
    close_task = asyncio.create_task(
        _run_asgi(
            barrier,
            _make_scope(
                method="HEAD",
                path=f"/b15-close/{close_hex}",
                headers=[(b"authorization", b"Bearer single-token")],
            ),
        )
    )
    # Give close_task a turn to enter drained.wait() and flip closing=True.
    await asyncio.sleep(0)
    assert barrier.closing is True
    assert not close_task.done()

    release.set()
    post_status, _, _ = await post_task
    close_status, _, _ = await close_task
    assert post_status == 200
    assert close_status == 204
    assert sink.lines == [handoff.CLOSE_PREFIX + close_hex]
