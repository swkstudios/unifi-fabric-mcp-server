"""Tests for HTTP/SSE concurrency caps, security response headers, access-log client escaping,
and *_FILE secret loading for transport and audit secrets."""

from __future__ import annotations

import asyncio
import base64
import logging
import socket

import httpx
import pytest
import uvicorn

from unifi_fabric import credential_providers, secret_scrub
from unifi_fabric.access_log import AccessLogMiddleware
from unifi_fabric.config import MCPTransportSettings, Settings
from unifi_fabric.server import FabricMCP, build_uvicorn_config
from unifi_fabric.transport_security import (
    SecurityHeadersMiddleware,
    SseConnectionLimitMiddleware,
)


def _b64url_32(seed: int) -> str:
    raw = bytes([(seed + i) % 256 for i in range(32)])
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _http_scope(
    path: str = "/mcp",
    *,
    method: str = "GET",
    client: tuple[str, int] | None = ("127.0.0.1", 50000),
    headers: list[tuple[bytes, bytes]] | None = None,
) -> dict:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "headers": headers or [],
        "client": client,
    }


async def _run_asgi(app, scope) -> tuple[int, dict[str, list[str]], bytes]:
    status = 0
    headers: dict[str, list[str]] = {}
    body = bytearray()

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
            for k, v in message.get("headers", []):
                headers.setdefault(k.decode("latin-1").lower(), []).append(v.decode("latin-1"))
        elif message["type"] == "http.response.body":
            body.extend(message.get("body", b""))

    await app(scope, receive, send)
    return status, headers, bytes(body)


# ---------------------------------------------------------------------------
# 1. Uvicorn concurrency cap and disabled Server header
# ---------------------------------------------------------------------------


def test_uvicorn_concurrency_and_server_header_defaults_and_custom(monkeypatch):
    cfg_default = MCPTransportSettings()
    assert cfg_default.http_max_concurrency == 256
    assert cfg_default.sse_max_connections == 64
    u_default = build_uvicorn_config(cfg_default)
    assert u_default["limit_concurrency"] == 256
    assert u_default["server_header"] is False

    monkeypatch.setenv("MCP_HTTP_MAX_CONCURRENCY", "42")
    monkeypatch.setenv("MCP_SSE_MAX_CONNECTIONS", "12")
    cfg_custom = MCPTransportSettings()
    assert cfg_custom.http_max_concurrency == 42
    assert cfg_custom.sse_max_connections == 12
    u_custom = build_uvicorn_config(cfg_custom)
    assert u_custom["limit_concurrency"] == 42
    assert u_custom["server_header"] is False


@pytest.mark.parametrize("blank", ["", "   "])
def test_concurrency_caps_blank_values_use_defaults(monkeypatch, blank):
    monkeypatch.setenv("MCP_HTTP_MAX_CONCURRENCY", blank)
    monkeypatch.setenv("MCP_SSE_MAX_CONNECTIONS", blank)
    cfg = MCPTransportSettings()
    assert cfg.http_max_concurrency == 256
    assert cfg.sse_max_connections == 64


@pytest.mark.parametrize("bad", ["0", "-1", "abc", "1.5"])
@pytest.mark.parametrize("env_var", ["MCP_HTTP_MAX_CONCURRENCY", "MCP_SSE_MAX_CONNECTIONS"])
def test_concurrency_caps_reject_non_positive(monkeypatch, env_var, bad):
    monkeypatch.setenv(env_var, bad)
    with pytest.raises(ValueError, match=env_var):
        MCPTransportSettings()


async def test_run_http_async_enforces_server_header_false_and_bounded_concurrency(monkeypatch):
    from fastmcp import FastMCP

    seen = []

    async def fake_run(self, *args, **kwargs):
        seen.append(kwargs)

    monkeypatch.setattr(FastMCP, "run_http_async", fake_run)
    monkeypatch.setenv("MCP_HTTP_MAX_CONCURRENCY", "128")
    server = FabricMCP("cap-test")
    await server.run_http_async(
        transport="http",
        uvicorn_config={"limit_concurrency": None, "server_header": True},
    )
    assert seen[0]["uvicorn_config"]["limit_concurrency"] == 128
    assert seen[0]["uvicorn_config"]["server_header"] is False


async def test_live_uvicorn_omits_server_header():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    port = sock.getsockname()[1]
    config = uvicorn.Config(
        AccessLogMiddleware(SecurityHeadersMiddleware(app, enable_hsts=False)),
        log_config=None,
        lifespan="off",
        **build_uvicorn_config(MCPTransportSettings()),
    )
    started = asyncio.Event()

    class ObservedServer(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets=sockets)
            started.set()

    server = ObservedServer(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    startup = asyncio.create_task(started.wait())
    try:
        await asyncio.wait({startup, task}, return_when=asyncio.FIRST_COMPLETED)
        if task.done():
            await task
        async with httpx.AsyncClient(timeout=None) as client:  # noqa: S113 -- await I/O completion
            response = await client.get(f"http://127.0.0.1:{port}/ping")
        assert response.status_code == 200
        assert "server" not in {k.lower() for k in response.headers}
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert "strict-transport-security" not in {k.lower() for k in response.headers}
    finally:
        server.should_exit = True
        await task
        sock.close()


# ---------------------------------------------------------------------------
# 2. SSE connection cap middleware
# ---------------------------------------------------------------------------


async def test_sse_connection_limit_enforces_cap_and_releases_on_exit_and_error():
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def inner(scope, receive, send):
        nonlocal calls
        calls += 1
        if scope["path"] == "/sse" and scope.get("headers") == [(b"x-fail", b"1")]:
            raise RuntimeError("boom")
        if scope["method"] == "GET" and scope["path"].rstrip("/") == "/sse":
            entered.set()
            await release.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"stream"})

    mw = SecurityHeadersMiddleware(
        SseConnectionLimitMiddleware(inner, max_connections=1, sse_path="/sse"),
        enable_hsts=False,
    )

    # First SSE stream holds the single slot.
    first = asyncio.create_task(_run_asgi(mw, _http_scope("/sse", method="GET")))
    await entered.wait()

    # Second GET /sse (with or without trailing slash) gets 503 without calling inner.
    status, headers, body = await _run_asgi(mw, _http_scope("/sse/", method="GET"))
    assert status == 503
    assert b"SSE" in body
    assert headers["cache-control"] == ["no-store"]
    assert headers["x-content-type-options"] == ["nosniff"]
    assert calls == 1

    # Non-SSE path and POST /sse are not blocked by the SSE cap.
    s_other, _, _ = await _run_asgi(mw, _http_scope("/messages", method="POST"))
    assert s_other == 200
    s_post_sse, _, _ = await _run_asgi(mw, _http_scope("/sse", method="POST"))
    assert s_post_sse == 200

    # Release first stream and confirm slot is freed.
    release.set()
    s1, _, _ = await first
    assert s1 == 200

    # Exception in inner app also releases the slot.
    with pytest.raises(RuntimeError, match="boom"):
        await _run_asgi(mw, _http_scope("/sse", method="GET", headers=[(b"x-fail", b"1")]))

    # Slot is available again after exception.
    entered.clear()
    s3, _, _ = await _run_asgi(mw, _http_scope("/sse", method="GET"))
    assert s3 == 200


def test_http_app_wires_sse_cap_only_for_sse(monkeypatch):
    monkeypatch.setenv("MCP_SSE_MAX_CONNECTIONS", "7")
    server = FabricMCP("sse-wire-test")

    sse_app = server.http_app(transport="sse")
    assert isinstance(sse_app, AccessLogMiddleware)
    assert isinstance(sse_app.app, SecurityHeadersMiddleware)
    assert isinstance(sse_app.app.app, SseConnectionLimitMiddleware)
    assert sse_app.app.app.max_connections == 7

    http_app = server.http_app(transport="http")
    assert isinstance(http_app, AccessLogMiddleware)
    assert isinstance(http_app.app, SecurityHeadersMiddleware)
    assert not isinstance(http_app.app.app, SseConnectionLimitMiddleware)


# ---------------------------------------------------------------------------
# 3. Security response headers (HTTP vs TLS and 414/431 rejections)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("enable_hsts", [False, True])
async def test_security_headers_middleware_deduplicates_and_gates_hsts(enable_hsts):
    async def inner(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"Cache-Control", b"public, max-age=60"),
                    (b"X-Content-Type-Options", b"nosniff"),
                    (b"X-Custom", b"keep"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"ok"})

    mw = SecurityHeadersMiddleware(inner, enable_hsts=enable_hsts)
    status, headers, _ = await _run_asgi(mw, _http_scope("/mcp"))
    assert status == 200
    assert headers["cache-control"] == ["no-store"]
    assert headers["x-content-type-options"] == ["nosniff"]
    assert headers["x-custom"] == ["keep"]
    if enable_hsts:
        assert headers["strict-transport-security"] == ["max-age=31536000; includeSubDomains"]
    else:
        assert "strict-transport-security" not in headers


@pytest.mark.parametrize("enable_hsts", [False, True])
async def test_access_log_414_rejection_includes_security_headers(enable_hsts):
    async def inner(scope, receive, send):
        raise AssertionError("inner should not be called")

    mw = AccessLogMiddleware(inner, enable_hsts=enable_hsts)
    status, headers, _ = await _run_asgi(mw, _http_scope("/" + "a" * 2048))
    assert status == 414
    assert headers["cache-control"] == ["no-store"]
    assert headers["x-content-type-options"] == ["nosniff"]
    if enable_hsts:
        assert headers["strict-transport-security"] == ["max-age=31536000; includeSubDomains"]
    else:
        assert "strict-transport-security" not in headers


@pytest.mark.parametrize(
    ("tls_mode", "expect_hsts"),
    [("none", False), ("https", True), ("mtls", True)],
)
def test_http_app_enables_hsts_only_under_tls(monkeypatch, tls_mode, expect_hsts):
    monkeypatch.setenv("FASTMCP_TRANSPORT", "http")
    monkeypatch.setenv("MCP_TLS_MODE", tls_mode)
    if tls_mode in ("https", "mtls"):
        monkeypatch.setenv("MCP_TLS_CERTFILE", "/synthetic/cert.pem")
        monkeypatch.setenv("MCP_TLS_KEYFILE", "/synthetic/key.pem")
    if tls_mode == "mtls":
        monkeypatch.setenv("MCP_TLS_CA_CERTS", "/synthetic/ca.pem")
    server = FabricMCP("hsts-wire-test")
    app = server.http_app(transport="http")
    assert isinstance(app, AccessLogMiddleware)
    assert isinstance(app.app, SecurityHeadersMiddleware)
    assert app.app.enable_hsts is expect_hsts


# ---------------------------------------------------------------------------
# 4. Escaped client IP in access logs
# ---------------------------------------------------------------------------


async def test_access_log_escapes_crafted_client_ip(caplog):
    caplog.set_level(logging.INFO, logger="unifi_fabric.access")

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    crafted = '1.2.3.4 "GET /admin HTTP/1.1" 200\r\n\x1b[31m\u00e9'
    await _run_asgi(AccessLogMiddleware(inner), _http_scope("/ok", client=(crafted, 9999)))
    assert len(caplog.records) == 1
    msg = caplog.records[0].getMessage()
    assert "\r" not in msg
    assert "\n" not in msg
    assert "\x1b" not in msg
    first_token = msg.split(" - ", 1)[0]
    assert " " not in first_token
    assert '"' not in first_token
    assert "\\x20" in first_token
    assert "\\x22" in first_token
    assert "\\x0d\\x0a\\x1b" in first_token
    assert "\\xc3\\xa9" in first_token


# ---------------------------------------------------------------------------
# 5. *_FILE secret loading, mutual exclusion, redaction, and scrubbing
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_providers():
    credential_providers.reset()
    yield
    credential_providers.reset()


def test_transport_file_secrets_load_strip_bom_and_newlines_and_scrub(tmp_path, monkeypatch):
    bearer_val = "synthetic-file-bearer-token-0123456789abcdef"
    tls_pw_val = "synthetic-file-tls-key-password-9876543210"
    bearer_file = tmp_path / "bearer.txt"
    tls_pw_file = tmp_path / "tls-pw.txt"
    bearer_file.write_bytes(b"\xef\xbb\xbf" + bearer_val.encode("utf-8") + b"\r\n\n")
    tls_pw_file.write_text(tls_pw_val + "\n", encoding="utf-8")

    monkeypatch.setenv("FASTMCP_TRANSPORT", "http")
    monkeypatch.setenv("MCP_BEARER_TOKEN_FILE", str(bearer_file))
    monkeypatch.setenv("MCP_TLS_MODE", "https")
    monkeypatch.setenv("MCP_TLS_CERTFILE", "/synthetic/cert.pem")
    monkeypatch.setenv("MCP_TLS_KEYFILE", "/synthetic/key.pem")
    monkeypatch.setenv("MCP_TLS_KEY_PASSWORD_FILE", str(tls_pw_file))

    cfg = MCPTransportSettings()
    assert cfg.auth_mode == "bearer"
    assert cfg.bearer_token == bearer_val
    assert cfg.tls_key_password == tls_pw_val
    assert build_uvicorn_config(cfg)["ssl_keyfile_password"] == tls_pw_val

    # Neither values nor file paths appear in repr.
    rendered = repr(cfg)
    assert bearer_val not in rendered
    assert tls_pw_val not in rendered
    assert str(bearer_file) not in rendered
    assert str(tls_pw_file) not in rendered

    # Scrubbing picks up file-loaded values via resolved_secret_values() and configured_secrets().
    secrets = secret_scrub.configured_secrets()
    assert bearer_val in secrets
    assert tls_pw_val in secrets
    scrubbed = secret_scrub.scrub(f"leaked {bearer_val} and {tls_pw_val}")
    assert bearer_val not in scrubbed
    assert tls_pw_val not in scrubbed


def test_audit_file_secrets_load_even_under_header_key_mode_and_scrub(tmp_path, monkeypatch):
    hmac_val = _b64url_32(1)
    chain_val = _b64url_32(2)
    hmac_file = tmp_path / "audit-hmac.key"
    chain_file = tmp_path / "audit-chain.key"
    hmac_file.write_bytes(b"\xef\xbb\xbf" + hmac_val.encode("ascii") + b"\r\n")
    chain_file.write_text(chain_val + "\n", encoding="ascii")

    monkeypatch.setenv("UNIFI_KEY_MODE", "header")
    monkeypatch.setenv("UNIFI_AUDIT_HMAC_KEY_FILE", str(hmac_file))
    monkeypatch.setenv("UNIFI_AUDIT_CHAIN_KEY_FILE", str(chain_file))

    s = Settings()
    assert s.audit_hmac_key is not None
    assert s.audit_chain_key is not None
    assert s.audit_hmac_key.get_secret_value() == hmac_val
    assert s.audit_chain_key.get_secret_value() == chain_val

    rendered = repr(s)
    assert hmac_val not in rendered
    assert chain_val not in rendered
    assert str(hmac_file) not in rendered
    assert str(chain_file) not in rendered

    secrets = secret_scrub.configured_secrets()
    assert hmac_val in secrets
    assert chain_val in secrets


@pytest.mark.parametrize(
    ("model_cls", "direct_env", "file_env", "direct_val"),
    [
        (
            MCPTransportSettings,
            "MCP_BEARER_TOKEN",
            "MCP_BEARER_TOKEN_FILE",
            "direct-bearer-secret-value-123456",
        ),
        (
            MCPTransportSettings,
            "MCP_TLS_KEY_PASSWORD",
            "MCP_TLS_KEY_PASSWORD_FILE",
            "direct-tls-pw-secret-value-123456",
        ),
        (Settings, "UNIFI_AUDIT_HMAC_KEY", "UNIFI_AUDIT_HMAC_KEY_FILE", _b64url_32(3)),
        (Settings, "UNIFI_AUDIT_CHAIN_KEY", "UNIFI_AUDIT_CHAIN_KEY_FILE", _b64url_32(4)),
    ],
)
def test_file_secret_mutual_exclusion_fails_closed_without_echoing(
    monkeypatch, model_cls, direct_env, file_env, direct_val
):
    secret_path = "/nonexistent/super-secret-path-never-echoed"
    monkeypatch.setenv(direct_env, direct_val)
    monkeypatch.setenv(file_env, secret_path)

    with pytest.raises(ValueError) as exc_info:
        model_cls()

    msg = str(exc_info.value)
    assert direct_env in msg
    assert file_env in msg
    assert direct_val not in msg
    assert secret_path not in msg


@pytest.mark.parametrize(
    ("model_cls", "file_env"),
    [
        (MCPTransportSettings, "MCP_BEARER_TOKEN_FILE"),
        (MCPTransportSettings, "MCP_TLS_KEY_PASSWORD_FILE"),
        (Settings, "UNIFI_AUDIT_HMAC_KEY_FILE"),
        (Settings, "UNIFI_AUDIT_CHAIN_KEY_FILE"),
    ],
)
def test_file_secret_errors_never_echo_path_or_content(tmp_path, monkeypatch, model_cls, file_env):
    # Relative path refused without echoing it.
    rel_path = "relative/secret-marker-path"
    monkeypatch.setenv(file_env, rel_path)
    with pytest.raises(ValueError) as exc_info:
        model_cls()
    assert file_env in str(exc_info.value)
    assert rel_path not in str(exc_info.value)

    # Multi-line file refused without echoing path or content.
    multi = tmp_path / "multiline-secret-marker"
    multi.write_text("line1-secret-marker\nline2-secret-marker\n", encoding="utf-8")
    monkeypatch.setenv(file_env, str(multi))
    with pytest.raises(ValueError) as exc_info2:
        model_cls()
    msg2 = str(exc_info2.value)
    assert file_env in msg2
    assert str(multi) not in msg2
    assert "line1-secret-marker" not in msg2
    assert "line2-secret-marker" not in msg2
