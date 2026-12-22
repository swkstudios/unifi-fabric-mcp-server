"""Focused unit tests for TLS, mTLS middleware, CORS, JWT, OAuth, and SSE transport security."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import signal
import ssl
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastmcp.exceptions import NotFoundError
from joserfc import jwt
from joserfc.jwk import RSAKey
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from starlette.responses import PlainTextResponse
from starlette.types import Message, Receive, Scope, Send

from unifi_fabric import tls
from unifi_fabric import transport_security as ts
from unifi_fabric.config import MCPTransportSettings


def _make_self_signed_pem(tmp_path: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tls-unit.example.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "server.crt"
    key_path = tmp_path / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _http_scope(
    *,
    scope_type: str = "http",
    method: str = "GET",
    path: str = "/mcp",
    headers: list[tuple[bytes, bytes]] | None = None,
    extensions: dict[str, Any] | None = None,
    user: Any = None,
) -> Scope:
    scope: dict[str, Any] = {
        "type": scope_type,
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers or [],
    }
    if extensions is not None:
        scope["extensions"] = extensions
    if user is not None:
        scope["user"] = user
    return scope


async def _call_asgi(
    app: Any,
    scope: Scope,
    messages: list[Message] | None = None,
) -> tuple[int | None, list[tuple[bytes, bytes]], bytes]:
    queue = list(
        messages
        if messages is not None
        else [{"type": "http.request", "body": b"", "more_body": False}]
    )
    sent: list[Message] = []

    async def receive() -> Message:
        if queue:
            return queue.pop(0)
        return {"type": "http.disconnect"}

    async def send(msg: Message) -> None:
        sent.append(msg)

    await app(scope, receive, send)
    start = next((m for m in sent if m["type"] == "http.response.start"), None)
    status = start["status"] if start else None
    headers = list(start.get("headers", [])) if start else []
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, headers, body


# --------------------------------------------------------------------------- tls.py


def test_extract_normalized_sans_returns_empty_for_non_san_extension_value() -> None:
    class _FakeExtensions:
        def get_extension_for_oid(self, _oid: Any) -> Any:
            return SimpleNamespace(value=object())

    fake_cert = SimpleNamespace(extensions=_FakeExtensions())
    assert tls._extract_normalized_sans(fake_cert) == ()  # type: ignore[arg-type]


def test_check_readable_file_error_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = str(tmp_path / "does-not-exist.pem")
    with pytest.raises(tls.TLSConfigError, match="file not found"):
        tls._check_readable_file(missing, "MCP_TLS_CERTFILE")

    with pytest.raises(tls.TLSConfigError, match="points to a directory"):
        tls._check_readable_file(str(tmp_path), "MCP_TLS_CERTFILE")

    # stat PermissionError for non-private cert mentions mode 0444/0644.
    real_stat = os.stat

    def _stat_perm(_path: str) -> Any:
        raise PermissionError("denied")

    monkeypatch.setattr(os, "stat", _stat_perm)
    with pytest.raises(tls.TLSConfigError, match="0444 or 0644"):
        tls._check_readable_file(
            str(tmp_path / "cert.pem"), "MCP_TLS_CERTFILE", is_private_key=False
        )

    # stat generic OSError.
    def _stat_oserr(_path: str) -> Any:
        raise OSError(5, "I/O error")

    monkeypatch.setattr(os, "stat", _stat_oserr)
    with pytest.raises(tls.TLSConfigError, match="cannot be accessed"):
        tls._check_readable_file(str(tmp_path / "cert.pem"), "MCP_TLS_CERTFILE")
    monkeypatch.setattr(os, "stat", real_stat)

    # open generic OSError after stat succeeds.
    sample = tmp_path / "readable.pem"
    sample.write_text("dummy")

    def _open_oserr(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError(5, "read error")

    monkeypatch.setattr("builtins.open", _open_oserr)
    with pytest.raises(tls.TLSConfigError, match="cannot be read"):
        tls._check_readable_file(str(sample), "MCP_TLS_CERTFILE")


def test_ssl_error_reason_variants() -> None:
    ssl_exc = ssl.SSLError("failed")
    ssl_exc.reason = "WRONG_VERSION_NUMBER"
    assert tls._ssl_error_reason(ssl_exc) == "WRONG_VERSION_NUMBER"
    assert tls._ssl_error_reason(OSError(2, "No such file")) == "No such file"
    assert tls._ssl_error_reason(ValueError("plain")) == "ValueError"


def test_build_ssl_context_cipher_alpn_ca_and_crl_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    cert_path, key_path = _make_self_signed_pem(tmp_path)
    bad_pem = tmp_path / "bad.pem"
    bad_pem.write_text("not valid pem data")

    https_settings = MCPTransportSettings(
        tls_mode="https",
        tls_certfile=str(cert_path),
        tls_keyfile=str(key_path),
    )

    # ALPN success path + ALPN NotImplementedError fallback.
    ctx = tls.build_ssl_context(https_settings, alpn_protocols=["http/1.1"])
    assert isinstance(ctx, ssl.SSLContext)

    real_ssl_ctx = ssl.SSLContext

    class _StubCtx:
        def __init__(self, _proto: int, *, fail_alpn: bool = False, fail_ciphers: bool = False):
            self.minimum_version = ssl.TLSVersion.TLSv1_2
            self.options = 0
            self._fail_alpn = fail_alpn
            self._fail_ciphers = fail_ciphers

        def set_ciphers(self, _ciphers: str) -> None:
            if self._fail_ciphers:
                raise ssl.SSLError("no ciphers")

        def set_alpn_protocols(self, _protocols: Any) -> None:
            if self._fail_alpn:
                raise NotImplementedError("no alpn")

        def load_cert_chain(self, **_kwargs: Any) -> None:
            pass

    monkeypatch.setattr(ssl, "SSLContext", lambda proto: _StubCtx(proto, fail_alpn=True))
    ctx2 = tls.build_ssl_context(https_settings, alpn_protocols=["http/1.1"])
    assert isinstance(ctx2, _StubCtx)

    monkeypatch.setattr(ssl, "SSLContext", lambda proto: _StubCtx(proto, fail_ciphers=True))
    with pytest.raises(tls.TLSConfigError, match="failed to configure TLS cipher suites"):
        tls.build_ssl_context(https_settings)
    monkeypatch.setattr(ssl, "SSLContext", real_ssl_ctx)

    # Invalid CA bundle raises TLSConfigError.
    bad_ca_settings = MCPTransportSettings(
        tls_mode="mtls",
        tls_certfile=str(cert_path),
        tls_keyfile=str(key_path),
        tls_ca_certs=str(bad_pem),
    )
    with pytest.raises(tls.TLSConfigError, match="failed to load client CA bundle"):
        tls.build_ssl_context(bad_ca_settings)

    # Valid CA bundle + invalid CRL raises TLSConfigError.
    bad_crl_settings = MCPTransportSettings(
        tls_mode="mtls",
        tls_certfile=str(cert_path),
        tls_keyfile=str(key_path),
        tls_ca_certs=str(cert_path),
        tls_crl_file=str(bad_pem),
    )
    with pytest.raises(tls.TLSConfigError, match="failed to load CRL file"):
        tls.build_ssl_context(bad_crl_settings)


def test_tls_context_manager_sighup_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    cert_path, key_path = _make_self_signed_pem(tmp_path)
    settings = MCPTransportSettings(
        tls_mode="https",
        tls_certfile=str(cert_path),
        tls_keyfile=str(key_path),
    )
    mgr = tls.TLSContextManager(settings)

    # Calling remove before install is a no-op.
    mgr.remove_sighup_handler()

    # Platform without SIGHUP returns False.
    monkeypatch.setattr(signal, "SIGHUP", None, raising=False)
    loop = asyncio.new_event_loop()
    try:
        assert mgr.install_sighup_handler(loop) is False
    finally:
        loop.close()
    monkeypatch.undo()
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")

    # Event loop raising NotImplementedError on add_signal_handler returns False.
    class _StubLoop:
        def add_signal_handler(self, *_args: Any) -> None:
            raise NotImplementedError("unsupported")

    assert mgr.install_sighup_handler(_StubLoop()) is False  # type: ignore[arg-type]

    # Restoring a prior non-default SIGHUP handler and handling remove errors cleanly.
    restored: list[tuple[int, Any]] = []
    custom_prior = lambda *_args: None  # noqa: E731

    class _FailingRemoveLoop:
        def is_closed(self) -> bool:
            return False

        def add_signal_handler(self, *_args: Any) -> None:
            pass

        def remove_signal_handler(self, *_args: Any) -> None:
            raise RuntimeError("already closed")

    monkeypatch.setattr(signal, "getsignal", lambda _sig: custom_prior)
    assert mgr.install_sighup_handler(_FailingRemoveLoop()) is True  # type: ignore[arg-type]
    mgr.remove_sighup_handler()

    class _GoodRemoveLoop:
        def is_closed(self) -> bool:
            return False

        def add_signal_handler(self, *_args: Any) -> None:
            pass

        def remove_signal_handler(self, *_args: Any) -> None:
            pass

    monkeypatch.setattr(signal, "signal", lambda sig, handler: restored.append((sig, handler)))
    assert mgr.install_sighup_handler(_GoodRemoveLoop()) is True  # type: ignore[arg-type]
    mgr.remove_sighup_handler()
    assert restored == [(signal.SIGHUP, custom_prior)]


def test_tls_info_http_protocol_plain_tcp_noop(monkeypatch: pytest.MonkeyPatch) -> None:
    proto = tls.TLSInfoHTTPProtocol.__new__(tls.TLSInfoHTTPProtocol)
    called: list[bool] = []
    monkeypatch.setattr(
        tls.AutoHTTPProtocol,
        "connection_made",
        lambda self, transport: called.append(True),
    )
    transport = SimpleNamespace(get_extra_info=lambda _k: None)
    proto.connection_made(transport)  # type: ignore[arg-type]
    assert called == [True]


@pytest.mark.asyncio
async def test_mtls_middleware_rejection_and_malformed_der_paths() -> None:
    async def ok_app(scope: Scope, receive: Receive, send: Send) -> None:
        await PlainTextResponse("ok")(scope, receive, send)

    # No audit callback + missing cert under cert_reqs="required" -> 403.
    mw_no_audit = tls.MTLSIdentityMiddleware(ok_app, cert_reqs="required", audit_reject=None)
    status, _, body = await _call_asgi(mw_no_audit, _http_scope())
    assert status == 403
    assert json.loads(body)["error"] == "mtls_identity_rejected"
    assert "verified client certificate is required" in json.loads(body)["error_description"]

    # Audit callback raising an exception does not break 403, and auth_mode context is restored.
    def _boom(_method: str, _path: str, _identity: Any) -> None:
        assert tls.current_auth_mode() == "mtls"
        raise RuntimeError("audit failure")

    mw_malformed = tls.MTLSIdentityMiddleware(
        ok_app, cert_reqs="optional", auth_mode="mtls", audit_reject=_boom
    )
    status2, _, body2 = await _call_asgi(
        mw_malformed,
        _http_scope(extensions={"tls": {"client_cert_der": b"not-valid-der"}}),
    )
    assert status2 == 403
    assert "could not be parsed" in json.loads(body2)["error_description"]
    assert tls.current_auth_mode() is None


# --------------------------------------------------------------------------- transport_security.py


@pytest.mark.asyncio
async def test_mcp_cors_middleware_duplicate_origin_preflight_and_non_preflight() -> None:
    async def ok_app(scope: Scope, receive: Receive, send: Send) -> None:
        await PlainTextResponse("inner")(scope, receive, send)

    mw = ts.MCPCORSMiddleware(ok_app, allowed=("https://app.example.test",))
    dup_origins = [
        (b"origin", b"https://app.example.test"),
        (b"origin", b"https://evil.example.test"),
    ]
    # Duplicate Origin on OPTIONS preflight returns 400.
    status, _, body = await _call_asgi(
        mw,
        _http_scope(
            method="OPTIONS",
            headers=[*dup_origins, (b"access-control-request-method", b"POST")],
        ),
    )
    assert status == 400
    assert b"Disallowed CORS origin" in body

    # Duplicate Origin on non-preflight GET bypasses CORS headers and hits inner app.
    status2, headers2, body2 = await _call_asgi(mw, _http_scope(method="GET", headers=dup_origins))
    assert status2 == 200
    assert body2 == b"inner"
    assert not any(k.lower() == b"access-control-allow-origin" for k, _ in headers2)


def test_jwt_helpers_and_header_validation_edge_cases() -> None:
    now = 1_700_000_000.0
    assert ts.jwt_time_claim_problem({"exp": now + 60, "nbf": "bad"}, now) is not None
    assert ts.jwt_time_claim_problem({"exp": now + 60, "iat": True}, now) is not None

    assert ts._key_type_for_algorithm("RS256") == "RSA"
    assert ts._key_type_for_algorithm("ES256") == "EC"
    assert ts._key_type_for_algorithm("EdDSA") == "OKP"
    with pytest.raises(ValueError, match="Unsupported asymmetric JWT algorithm"):
        ts._key_type_for_algorithm("HS256")

    assert ts._parse_scope_claim(None) == []
    assert ts._normalize_required_scopes("unifi.read unifi.write") == ["unifi.read", "unifi.write"]

    assert "JSON object" in (
        ts._header_problem(["not-dict"], algorithm="RS256", require_at_jwt_typ=False) or ""
    )
    assert "does not match configured" in (
        ts._header_problem({"alg": "ES256"}, algorithm="RS256", require_at_jwt_typ=False) or ""
    )
    assert "b64=false" in (
        ts._header_problem(
            {"alg": "RS256", "b64": False}, algorithm="RS256", require_at_jwt_typ=False
        )
        or ""
    )
    assert "typ header must be a string" in (
        ts._header_problem(
            {"alg": "RS256", "typ": 123}, algorithm="RS256", require_at_jwt_typ=False
        )
        or ""
    )
    assert "typ header is required" in (
        ts._header_problem({"alg": "RS256"}, algorithm="RS256", require_at_jwt_typ=True) or ""
    )
    assert "kid header must be a string" in (
        ts._header_problem({"alg": "RS256", "kid": 99}, algorithm="RS256", require_at_jwt_typ=False)
        or ""
    )


@pytest.mark.asyncio
async def test_strict_jwt_verifier_validation_jwks_cache_and_mtls_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="jwks_uri"):
        ts.StrictJWTVerifier(jwks_uri="")
    with pytest.raises(ValueError, match="Unsupported algorithm"):
        ts.StrictJWTVerifier(jwks_uri="https://idp.test/jwks", algorithm="HS256")
    with pytest.raises(ValueError, match="jwks_refresh_interval"):
        ts.StrictJWTVerifier(jwks_uri="https://idp.test/jwks", jwks_refresh_interval=-1)
    with pytest.raises(ValueError, match="jwks_cache_ttl"):
        ts.StrictJWTVerifier(jwks_uri="https://idp.test/jwks", jwks_cache_ttl=-1)
    with pytest.raises(ValueError, match="jwks_max_waiters"):
        ts.StrictJWTVerifier(jwks_uri="https://idp.test/jwks", jwks_max_waiters=0)

    key1 = RSAKey.generate_key(2048, parameters={"kid": "k1"})
    key2 = RSAKey.generate_key(2048, parameters={"kid": "k2"})

    verifier = ts.StrictJWTVerifier(
        jwks_uri="https://idp.test/jwks",
        issuer=None,
        audience=None,
        algorithm="RS256",
        required_scopes=["unifi.read", "unifi.admin"],
        require_mtls_binding=True,
    )
    try:
        # Issuer and audience edge cases.
        assert verifier._validate_issuer("anything") is True
        verifier.issuer = ["https://iss-a.test", "https://iss-b.test"]
        assert verifier._validate_issuer(123) is False
        assert verifier._validate_issuer("https://iss-b.test") is True
        assert verifier._validate_issuer("https://other.test") is False

        assert verifier._validate_audience("anything") is True
        verifier.audience = "mcp-aud"
        assert verifier._validate_audience(["other", "mcp-aud"]) is True
        assert verifier._validate_audience(42) is False

        # _parse_jwks error and skip paths.
        with pytest.raises(ValueError, match="'keys' list"):
            verifier._parse_jwks({"keys": "not-a-list"})
        by_kid, all_keys = verifier._parse_jwks(
            {
                "keys": [
                    "not-a-dict",
                    {"kty": "EC", "kid": "ec1"},
                    {"kty": "RSA", "kid": "broken", "n": "!!!", "e": "AQAB"},
                    key1.as_dict(private=False),
                    key2.as_dict(private=False),
                ]
            }
        )
        assert set(by_kid) == {"k1", "k2"}
        assert len(all_keys) == 2

        # _fetch_jwks rejecting non-object JSON.
        non_obj_client = httpx2.AsyncClient(
            transport=httpx2.MockTransport(lambda _req: httpx2.Response(200, json=["not-object"]))
        )
        old_client = verifier._http_client
        verifier._http_client = non_obj_client
        try:
            with pytest.raises(ValueError, match="JSON object"):
                await verifier._fetch_jwks()
        finally:
            await non_obj_client.aclose()
            verifier._http_client = old_client

        # Cache expiry and key selection errors.
        verifier._jwks_cache_by_kid = by_kid
        verifier._jwks_cache_all = all_keys
        verifier._jwks_cache_time = time.monotonic() - (verifier._jwks_cache_ttl + 10)
        assert verifier._lookup_cached_key("k1") is None

        with pytest.raises(ValueError, match="Multiple keys in JWKS"):
            verifier._select_key_from_cache(None)
        verifier._jwks_cache_all = []
        with pytest.raises(ValueError, match="No usable keys"):
            verifier._select_key_from_cache(None)

        # _decode_signed_jwt non-dict claims check.
        monkeypatch.setattr(
            ts.jwt,
            "decode",
            lambda *_a, **_kw: SimpleNamespace(claims=["not-dict"]),
        )
        with pytest.raises(ValueError, match="JWT payload must be a JSON object"):
            verifier._decode_signed_jwt("a.b.c", key1)
        monkeypatch.undo()

        # _check_mtls_binding edge cases with no peer cert bound.
        assert "JSON object" in (verifier._check_mtls_binding({"cnf": "bad"}) or "")
        assert "non-empty string" in (verifier._check_mtls_binding({"cnf": {"x5t#S256": ""}}) or "")
        assert "no verified client certificate" in (
            verifier._check_mtls_binding({"cnf": {"x5t#S256": "abc"}}) or ""
        )
        assert "MCP_OAUTH_REQUIRE_MTLS_BINDING" in (verifier._check_mtls_binding({}) or "")

        # verify_token missing required scopes and non-float exp branch.
        verifier.issuer = "https://iss-a.test"
        verifier._jwks_cache_by_kid = {"k1": key1}
        verifier._jwks_cache_all = [key1]
        verifier._jwks_cache_time = time.monotonic()
        now = int(time.time())
        token_missing_scope = jwt.encode(
            {"alg": "RS256", "kid": "k1"},
            {
                "iss": "https://iss-a.test",
                "aud": "mcp-aud",
                "sub": "user-1",
                "scope": "unifi.read",
                "iat": now,
                "exp": now + 300,
            },
            key1,
        )
        assert await verifier.verify_token(token_missing_scope) is None

        # Non-float exp defensive branch (line 1216) when time check is bypassed.
        verifier.required_scopes = ["unifi.read"]
        verifier.require_mtls_binding = False
        monkeypatch.setattr(ts, "jwt_time_claim_problem", lambda *_a: None)
        monkeypatch.setattr(ts, "_numeric_date", lambda *_a: "bad")
        assert await verifier.verify_token(token_missing_scope) is None
        monkeypatch.undo()

        # _forget_jwks_download + aclose cancelling an active download task.
        gate = asyncio.Event()

        async def _stuck() -> None:
            await gate.wait()

        pending_task = asyncio.create_task(_stuck())
        verifier._jwks_downloads.append(pending_task)
        verifier._forget_jwks_download(pending_task)
        assert pending_task not in verifier._jwks_downloads
        verifier._jwks_downloads.append(pending_task)
    finally:
        await verifier.aclose()


@pytest.mark.asyncio
async def test_strict_remote_auth_provider_and_write_scope_step_up_edge_cases() -> None:
    verifier = ts.StrictJWTVerifier(jwks_uri="https://idp.test/jwks")
    try:
        provider = ts.StrictRemoteAuthProvider(
            token_verifier=verifier,
            authorization_servers=["https://idp.test"],
            base_url="https://mcp.example.test",
        )
        # mcp_path unset -> None; mcp_path set with base_url cleared -> None.
        assert provider.resource_url() is None
        provider.set_mcp_path("/mcp")
        provider.base_url = None
        provider.resource_base_url = None
        assert provider.resource_url() is None
        assert provider.get_challenge_scopes(["custom.scope"]) == ["custom.scope"]
    finally:
        await verifier.aclose()

    # _classify_write_tool_call fallback when target_name != raw_name and fabric_connector_get.
    class _FakeServer:
        def __init__(self, tools: dict[str, Any]) -> None:
            self._tools = tools

        async def get_tool(self, name: str) -> Any:
            if name not in self._tools:
                raise NotFoundError(name)
            return self._tools[name]

    fake_tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
    is_write, target = await ts._classify_write_tool_call(
        _FakeServer({"call_write_tool": fake_tool}),
        "call_write_tool",
        {"name": "nonexistent_inner", "arguments": {}},
    )
    assert is_write is True
    assert target == "nonexistent_inner"

    is_write2, target2 = await ts._classify_write_tool_call(
        _FakeServer({}),
        "call_write_tool",
        {"name": "nonexistent_inner", "arguments": {}},
    )
    assert is_write2 is False
    assert target2 == "nonexistent_inner"

    is_write3, target3 = await ts._classify_write_tool_call(
        _FakeServer({}),
        "fabric_connector_get",
        {"method": "POST", "path": "/v1/sites/s1/devices"},
    )
    assert is_write3 is False
    assert target3 == "fabric_connector_get"

    # WriteScopeStepUpMiddleware edge cases.
    async def inner_app(scope: Scope, receive: Receive, send: Send) -> None:
        while True:
            msg = await receive()
            if msg["type"] != "http.request" or not msg.get("more_body", False):
                break
        await PlainTextResponse("passed")(scope, receive, send)

    recorded: list[tuple[str, str]] = []
    write_scope_val = "unifi.write"
    mw = ts.WriteScopeStepUpMiddleware(
        inner_app,
        server=_FakeServer({}),
        write_scope=lambda: write_scope_val,
        max_body_bytes=32,
        audit=lambda target, env: recorded.append((target, env)),
    )
    user = AuthenticatedUser(
        AccessToken(token="t", client_id="c1", scopes=["unifi.read"], expires_at=None)
    )

    # _record_refusal when audit is None and when auth_context_var is unset.
    mw_no_audit = ts.WriteScopeStepUpMiddleware(
        inner_app, server=_FakeServer({}), write_scope=lambda: "unifi.write", audit=None
    )
    mw_no_audit._record_refusal(user, "some_tool")
    assert auth_context_var.get() is None
    mw._record_refusal(user, "some_tool")
    assert recorded == [("some_tool", ts.WRITE_SCOPE_ENV)]
    assert auth_context_var.get() is None

    # GET passes through.
    status, _, body = await _call_asgi(mw, _http_scope(method="GET", user=user))
    assert (status, body) == (200, b"passed")

    # Empty write_scope passes through.
    write_scope_val = ""
    status, _, body = await _call_asgi(mw, _http_scope(method="POST", user=user))
    assert (status, body) == (200, b"passed")
    write_scope_val = "unifi.write"

    # Unauthenticated user passes through.
    status, _, body = await _call_asgi(mw, _http_scope(method="POST", user=None))
    assert (status, body) == (200, b"passed")

    # Non-http.request message terminates receive loop cleanly.
    status, _, body = await _call_asgi(
        mw, _http_scope(method="POST", user=user), messages=[{"type": "http.disconnect"}]
    )
    assert (status, body) == (200, b"passed")

    # Body larger than max_body_bytes passes through without buffering further.
    big_body = b"x" * 64
    status, _, body = await _call_asgi(
        mw,
        _http_scope(method="POST", user=user),
        messages=[{"type": "http.request", "body": big_body, "more_body": False}],
    )
    assert (status, body) == (200, b"passed")

    # Malformed params (non-dict) and missing name (non-string) are skipped cleanly.
    mw_large = ts.WriteScopeStepUpMiddleware(
        inner_app, server=_FakeServer({}), write_scope=lambda: "unifi.write", max_body_bytes=4096
    )
    batch = json.dumps(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "bad"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": ""}},
        ]
    ).encode("utf-8")
    status, _, body = await _call_asgi(
        mw_large,
        _http_scope(method="POST", user=user),
        messages=[{"type": "http.request", "body": batch, "more_body": False}],
    )
    assert (status, body) == (200, b"passed")


@pytest.mark.asyncio
async def test_sse_connection_limit_and_path_normalization_edge_cases() -> None:
    assert ts._normalize_http_path("sse/") == "/sse"

    seen: list[str] = []

    async def inner_app(scope: Scope, receive: Receive, send: Send) -> None:
        seen.append(scope["type"])

    with pytest.raises(ValueError, match="at least 1"):
        ts.SseConnectionLimitMiddleware(inner_app, max_connections=0, sse_path="/sse")

    mw = ts.SseConnectionLimitMiddleware(inner_app, max_connections=2, sse_path="sse")
    assert mw.sse_path == "/sse"
    await _call_asgi(mw, _http_scope(scope_type="lifespan"))
    assert seen == ["lifespan"]
