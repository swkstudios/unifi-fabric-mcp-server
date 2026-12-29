"""Opt-in B15 evidence and fail-closed validation at the HTTPX transport handoff."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sys
from collections.abc import Callable, Sequence
from contextvars import ContextVar
from datetime import UTC, datetime
from hmac import compare_digest
from typing import Any
from uuid import uuid4

import httpx
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from unifi_fabric.audit import StderrSink, _safe_path
from unifi_fabric.lane import LANE_PATTERN, current_lane
from unifi_fabric.read_only import decoded_path, is_write_request
from unifi_fabric.read_post_routes import READ_COMMANDS, read_command, read_post_route
from unifi_fabric.route_secrets import request_path_secrets
from unifi_fabric.secret_scrub import configured_secrets, contains_secret

ENV = "UNIFI_B15_OBSERVE_HANDOFF"
PREFIX = "B15_HANDOFF "
CLOSE_PATH = "/b15-close/"
CLOSE_PREFIX = "B15_AUDIT_CLOSED "
_CLOSE = re.compile(r"/b15-close/([a-f0-9]{32})")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_ROUTE = re.compile(r"/[A-Za-z0-9/._:%~-]*")
_ACTIVE: ContextVar[dict | None] = ContextVar("b15_handoff", default=None)
_SINK = StderrSink()
_policy_audit_lost = False


def ambiguous_route(path: str) -> bool:
    """Reject path spellings a downstream router might interpret differently."""
    return any(
        not _ROUTE.fullmatch(candidate)
        or "//" in candidate
        or candidate.endswith("/")
        or any(part in {".", ".."} for part in candidate.split("/"))
        or candidate.count("/") != path.count("/")
        for candidate in (path, decoded_path(path))
    ) or "%" in decoded_path(path)


def _emit(event: str, fields: dict, status: int | None = None) -> None:
    stamp = datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    _SINK.write(PREFIX + json.dumps(dict(fields, event=event, at=stamp, status=status)))


def _projection(request: httpx.Request) -> dict:
    path = request.url.raw_path.partition(b"?")[0].decode("ascii")
    lane = current_lane()
    secrets = configured_secrets(extra=(request.headers.get("x-api-key", ""),))
    safe_lane = lane if lane and LANE_PATTERN.fullmatch(lane) else None
    if safe_lane and contains_secret(safe_lane, secrets):
        safe_lane = None
    method = request.method
    raw = request.url.raw_path.decode("ascii")
    decoded = decoded_path(path)
    # The sweep's fixed nonexistent selector is evidence-safe just like a synthetic ID.
    vocabulary_path = "/".join(
        "123456" if segment == "sweep-nonexistent" else segment for segment in decoded.split("/")
    )
    safe_path = (
        path
        if not contains_secret(raw, secrets)
        and not contains_secret(decoded, secrets)
        and _safe_path(vocabulary_path, secrets) == vocabulary_path
        and _ROUTE.fullmatch(path)
        and not request_path_secrets(method, path)
        and not request_path_secrets(method, decoded)
        else None
    )
    result: dict[str, str | dict[str, str] | None] = {
        "id": uuid4().hex,
        "lane": safe_lane,
        "method": method if method in _METHODS else None,
        "path": safe_path,
    }
    if method == "POST" and safe_path and read_post_route(method, path) is None:
        # Compare the complete serialized bytes with the exact source-proven body.
        # This also excludes duplicate keys, multipart overrides and alternate encodings.
        try:
            content = request.content
        except httpx.RequestNotRead:
            content = b""
        for command in READ_COMMANDS:
            if (
                request.headers.get("content-type") == "application/json"
                and content == json.dumps(command.body, separators=(",", ":")).encode("ascii")
                and read_command(method, path, command.body) == command
            ):
                result["body"] = command.body
                break
    return result


class _ObservedTransport(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        row = _projection(request)
        path = row["path"]
        if (
            not row["lane"]
            or not path
            or ambiguous_route(path)
            or request.url.scheme != "https"
            or request.url.host != "api.ui.com"
            or request.url.port is not None
            or any(
                header in request.headers
                for header in ("x-http-method", "x-http-method-override", "x-method-override")
            )
            or any(
                key.casefold() in {"_method", "x-http-method-override"}
                for key in request.url.params.keys()
            )
            or row["method"] not in {"GET", "POST"}
            or is_write_request(request.method, path, row.get("body"))
        ):
            _emit("blocked", row)
            raise ValueError("B15 handoff refused unclassified or unsafe traffic")
        active = _ACTIVE.get()
        if active is None or active:
            _emit("blocked", row)
            raise ValueError("B15 handoff has no unique HTTP completion context")
        active.update(row)
        _emit("attempt", row)
        status = None
        try:
            response = await self.inner.handle_async_request(request)
            status = response.status_code
            return response
        finally:
            _emit("outcome", row, status)


class _CompletionID(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        row = _ACTIVE.get()
        if row and str(record.msg).startswith("HTTP Request:"):
            if isinstance(record.args, tuple) and len(record.args) == 5:
                # Keep the native completion's method, route, protocol and status.
                # The upstream reason phrase is free text and is not evidence.
                record.args = (*record.args[:4], "")
            record.msg = f"{record.msg} b15_id={row['id']}"
        return True


_FILTER = _CompletionID()


class ObservedClient(httpx.AsyncClient):
    """HTTPX builds its actual Request before the transport wrapper validates it."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(trust_env=False, **kwargs)
        logger = logging.getLogger("httpx")
        logger.addFilter(_FILTER)

    def _transport_for_url(self, url: httpx.URL) -> httpx.AsyncBaseTransport:
        return _ObservedTransport(super()._transport_for_url(url))

    async def _send_single_request(self, request: httpx.Request) -> httpx.Response:
        token = _ACTIVE.set({})
        try:
            return await super()._send_single_request(request)
        finally:
            _ACTIVE.reset(token)


#: The class before any test replaced it: the client adds TCP keepalives to this one only.
STOCK_OBSERVED_CLIENT = ObservedClient


def note_policy_audit_loss() -> None:
    """Remember a policy stderr failure even if the stream later recovers."""
    global _policy_audit_lost
    _policy_audit_lost = True


class AuditCloseBarrier:
    """Drain the dedicated stateless JSON transport before sealing stderr."""

    def __init__(
        self, app: ASGIApp, bearer: str | Sequence[str], audit_available: Callable[[], bool]
    ) -> None:
        self.app = app
        tokens = [bearer] if isinstance(bearer, str) else list(bearer)
        self.authorizations = tuple(b"Bearer " + t.encode() for t in tokens if t)
        self.audit_available = audit_available
        self.active = 0
        self.drained = asyncio.Event()
        self.drained.set()
        self.closing = False
        self.incomplete = False

    def __getattr__(self, name: str) -> Any:
        # FastMCP reads the wrapped Starlette app's state before serving.
        return getattr(self.app, name)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        match = _CLOSE.fullmatch(scope["path"]) if scope["method"] == "HEAD" else None
        if self.closing:
            await Response(status_code=503)(scope, receive, send)
            return
        if match:
            headers = [value for name, value in scope["headers"] if name == b"authorization"]
            matched = False
            if len(headers) == 1:
                for expected in self.authorizations:
                    matched |= compare_digest(headers[0], expected)
            if not matched:
                await Response(status_code=401)(scope, receive, send)
                return
            self.closing = True
            try:
                await self.drained.wait()
                if self.incomplete or _policy_audit_lost or not self.audit_available():
                    await Response(status_code=503)(scope, receive, send)
                    return
                sys.stderr.flush()
                _SINK.write(CLOSE_PREFIX + match[1])
                await Response(status_code=204)(scope, receive, send)
            finally:
                self.closing = False
            return

        self.active += 1
        self.drained.clear()
        status = None
        complete = False

        async def track_response(message: Message) -> None:
            nonlocal status, complete
            await send(message)
            if message["type"] == "http.response.start":
                status = message["status"]
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                complete = True

        try:
            await self.app(scope, receive, track_response)
        finally:
            # A stateless MCP JSON POST waits for the tool response. If it ended
            # without that response, its SDK task's refusal evidence is uncertain.
            if scope["method"] == "POST" and (status != 200 or not complete):
                self.incomplete = True
            self.active -= 1
            if self.active == 0:
                self.drained.set()
