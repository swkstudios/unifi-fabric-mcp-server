"""HTTP transport hardening: findings F1-F5 and F7 of the security review, each on its live path.

- F1 / F5 / F7 and the plain-http JWKS URI: startup WARNINGs that name the variables and
  a fix (the server still starts).
- F2: Origin validation on by default (no Origin passes, an unlisted or ``null`` Origin
  is 403 naming the variable, an allowlisted one passes, ``MCP_HOST_ORIGIN_PROTECTION=off``
  turns it off) and FastMCP's Host check once ``MCP_ALLOWED_HOSTS`` is set.
- F3: a JWT without ``exp``, or with ``nbf`` / ``iat`` beyond the 60 s leeway, is 401 and
  the 401 names the claim.
- F4: the opt-in ``MCP_OAUTH_WRITE_SCOPE`` refuses write tools for a token without it.
- F7: the bearer check uses ``hmac.compare_digest``.
- The JWKS download is capped at 1 MiB.

Every request runs in-process (``httpx.ASGITransport``); hostnames are ``.test``.
"""

from __future__ import annotations

import json
import time
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from joserfc import jws, jwt
from joserfc.jwk import RSAKey

from tests.test_auth_http import post_initialize
from unifi_fabric.transport_security import StrictJWTVerifier

# A 64-character synthetic bearer secret (long enough not to draw the F7 warning).
_TOKEN = "f" * 64  # noqa: S105 -- test-only value, not a credential
_ISSUER = "https://idp.test/realms/unifi"
_AUDIENCE = "unifi-fabric-mcp"
_BASE_URL = "https://mcp.example.test"
_KEY = RSAKey.generate_key(2048, parameters={"kid": "k1"})


def _oauth_env(**extra: str) -> dict[str, str]:
    env = {
        "MCP_OAUTH_ISSUER": _ISSUER,
        "MCP_OAUTH_JWKS_URI": "https://idp.test/jwks",
        "MCP_OAUTH_AUDIENCE": _AUDIENCE,
        "MCP_OAUTH_BASE_URL": _BASE_URL,
        "MCP_OAUTH_REQUIRED_SCOPES": "unifi.read",
    }
    env.update(extra)
    return env


def _jwt(**claims: Any) -> str:
    now = int(time.time())
    body: dict[str, Any] = {
        "iss": _ISSUER,
        "aud": _AUDIENCE,
        "sub": "agent",
        "scope": "unifi.read",
        "iat": now,
        "exp": now + 600,
    }
    body.update(claims)
    body = {k: v for k, v in body.items() if v is not None}
    return jwt.encode({"alg": "RS256", "kid": "k1"}, body, _KEY)


def _jwt_with_raw_claim(name: str, literal: str) -> str:
    """A signed JWT whose ``name`` claim is the raw JSON number ``literal``: json.dumps
    cannot write an integer past the 4300-digit conversion limit, so splice it in."""
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": _ISSUER,
        "aud": _AUDIENCE,
        "sub": "agent",
        "scope": "unifi.read",
        "iat": now,
        "exp": now + 600,
    }
    claims[name] = "__RAW__"
    payload = json.dumps(claims).replace('"__RAW__"', literal).encode()
    return jws.serialize_compact({"alg": "RS256", "kid": "k1"}, payload, _KEY)


def _jwks() -> dict[str, Any]:
    return {"keys": [_KEY.as_dict(private=False)]}


async def _post(client, *, headers: dict[str, str] | None = None, authorization=None):
    hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if authorization:
        hdrs["Authorization"] = authorization
    hdrs.update(headers or {})
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"},
        },
    }
    return await client.post("/mcp", json=body, headers=hdrs)


# =================================================================== F2: Origin / Host


class TestOriginValidation:
    """The five Origin cases the review asked for, plus loopback and the Host check."""

    async def test_no_origin_passes(self, auth_http_client):
        async with auth_http_client("none") as client:
            resp = await _post(client)
        assert resp.status_code == 200

    async def test_evil_origin_is_403_naming_the_variable(self, auth_http_client):
        async with auth_http_client("none") as client:
            resp = await _post(client, headers={"Origin": "http://evil.example.test"})
        assert resp.status_code == 403
        assert "MCP_ALLOWED_ORIGINS" in resp.text
        assert "MCP_HOST_ORIGIN_PROTECTION=off" in resp.text

    async def test_null_origin_is_403(self, auth_http_client):
        async with auth_http_client("none") as client:
            resp = await _post(client, headers={"Origin": "null"})
        assert resp.status_code == 403

    async def test_allowlisted_origin_passes(self, auth_http_client):
        env = {"MCP_ALLOWED_ORIGINS": "https://app.example.test, https://other.example.test:8443"}
        async with auth_http_client("none", env=env) as client:
            ok = await _post(client, headers={"Origin": "https://app.example.test"})
            ported = await _post(client, headers={"Origin": "https://other.example.test:8443"})
            wrong_port = await _post(client, headers={"Origin": "https://app.example.test:8443"})
        assert ok.status_code == 200
        assert ported.status_code == 200
        assert wrong_port.status_code == 403

    async def test_opt_out_passes_any_origin(self, auth_http_client):
        env = {"MCP_HOST_ORIGIN_PROTECTION": "off"}
        async with auth_http_client("none", env=env) as client:
            evil = await _post(client, headers={"Origin": "http://evil.example.test"})
            null = await _post(client, headers={"Origin": "null"})
        assert evil.status_code == 200
        assert null.status_code == 200

    @pytest.mark.parametrize(
        "origin", ["http://localhost:6274", "http://127.0.0.1:3000", "https://[::1]:8443"]
    )
    async def test_loopback_origins_pass(self, auth_http_client, origin):
        async with auth_http_client("none") as client:
            resp = await _post(client, headers={"Origin": origin})
        assert resp.status_code == 200

    async def test_oauth_base_url_origin_passes(self, auth_http_client):
        with patch.object(StrictJWTVerifier, "_fetch_jwks", new=AsyncMock(return_value=_jwks())):
            async with auth_http_client("oauth", env=_oauth_env()) as client:
                resp = await _post(
                    client, headers={"Origin": _BASE_URL}, authorization=f"Bearer {_jwt()}"
                )
        assert resp.status_code == 200

    async def test_origin_refusal_comes_before_authentication(self, auth_http_client):
        env = {"MCP_BEARER_TOKEN": _TOKEN}
        async with auth_http_client("bearer", env=env) as client:
            resp = await _post(client, headers={"Origin": "http://evil.example.test"})
        assert resp.status_code == 403

    async def test_allowed_hosts_turns_the_host_check_on(self, auth_http_client):
        env = {"MCP_ALLOWED_HOSTS": "mcp.example.test"}
        async with auth_http_client("none", env=env) as client:
            evil = await _post(client, headers={"Host": "evil.example.test"})
            good = await _post(client, headers={"Host": "mcp.example.test"})
            loop = await _post(client, headers={"Host": "localhost:3000"})
        assert evil.status_code == 421
        assert good.status_code == 200
        assert loop.status_code == 200

    async def test_opt_out_also_disables_the_host_check(self, auth_http_client):
        env = {"MCP_ALLOWED_HOSTS": "mcp.example.test", "MCP_HOST_ORIGIN_PROTECTION": "off"}
        async with auth_http_client("none", env=env) as client:
            evil = await _post(client, headers={"Host": "evil.example.test"})
        assert evil.status_code == 200


class TestOriginHelpers:
    @pytest.mark.parametrize(
        "origin, expected",
        [
            ("https://App.Example.test", "https://app.example.test:443"),
            ("http://a.test:80", "http://a.test:80"),
            ("http://[::1]:3000", "http://[::1]:3000"),
            ("null", None),
            ("", None),
            ("file://x", None),
            ("https://a.test/path", None),
            ("https://u:p@a.test", None),
            ("https://a.test:99999", None),
        ],
    )
    def test_normalize_origin(self, origin, expected):
        from unifi_fabric.transport_security import normalize_origin

        assert normalize_origin(origin) == expected

    @pytest.mark.parametrize(
        "value", ["app.example.test", "https://a.test/x", "ftp://a.test", "null"]
    )
    def test_bad_allowed_origin_is_a_config_error_naming_the_variable(self, monkeypatch, value):
        from unifi_fabric.config import MCPTransportSettings

        monkeypatch.setenv("MCP_ALLOWED_ORIGINS", value)
        with pytest.raises(ValueError, match="MCP_ALLOWED_ORIGINS item 0"):
            MCPTransportSettings()

    @pytest.mark.parametrize("value", ["a b.test", "https://a.test", "a.test/x"])
    def test_bad_allowed_host_is_a_config_error_naming_the_variable(self, monkeypatch, value):
        from unifi_fabric.config import MCPTransportSettings

        monkeypatch.setenv("MCP_ALLOWED_HOSTS", value)
        with pytest.raises(ValueError, match="MCP_ALLOWED_HOSTS item 0"):
            MCPTransportSettings()

    @pytest.mark.parametrize(
        "value, expected", [("off", False), ("OFF", False), ("0", False), ("on", True), ("", True)]
    )
    def test_protection_switch(self, monkeypatch, value, expected):
        from unifi_fabric.config import MCPTransportSettings

        monkeypatch.setenv("MCP_HOST_ORIGIN_PROTECTION", value)
        assert MCPTransportSettings().host_origin_protection is expected

    def test_protection_switch_rejects_a_typo(self, monkeypatch):
        from unifi_fabric.config import MCPTransportSettings

        monkeypatch.setenv("MCP_HOST_ORIGIN_PROTECTION", "of")
        with pytest.raises(ValueError, match="MCP_HOST_ORIGIN_PROTECTION"):
            MCPTransportSettings()


# ========================================================== F1 / F5 / F7 / JWKS: warnings


def _settings(monkeypatch, **env: str):
    from unifi_fabric.config import MCPTransportSettings

    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return MCPTransportSettings()


def _warnings(monkeypatch, host="0.0.0.0", transport="streamable-http", **env: str) -> list[str]:  # noqa: S104
    from unifi_fabric.transport_security import startup_warnings

    return startup_warnings(_settings(monkeypatch, **env), transport, host, 3000)


class TestStartupWarnings:
    def test_f1_no_auth_on_a_public_bind_warns_with_a_fix(self, monkeypatch):
        (line,) = _warnings(monkeypatch)
        assert line.startswith("WARNING:")
        for needle in ("FASTMCP_HOST=0.0.0.0", "MCP_AUTH_MODE", "MCP_BEARER_TOKEN"):
            assert needle in line
        assert "openssl rand -hex 32" in line

    @pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
    def test_f1_no_auth_on_loopback_is_quiet(self, monkeypatch, host):
        assert _warnings(monkeypatch, host=host) == []

    def test_f1_stdio_is_quiet(self, monkeypatch):
        assert _warnings(monkeypatch, transport="stdio") == []

    def test_f5_mtls_optional_without_auth_warns(self, monkeypatch, tmp_path):
        lines = _warnings(
            monkeypatch,
            host="127.0.0.1",
            MCP_TLS_MODE="mtls",
            MCP_TLS_CERTFILE=str(tmp_path / "c.pem"),
            MCP_TLS_KEYFILE=str(tmp_path / "k.pem"),
            MCP_TLS_CA_CERTS=str(tmp_path / "ca.pem"),
            MCP_TLS_CERT_REQS="optional",
            MCP_TLS_ALLOWED_CNS="gateway.test",
        )
        assert len(lines) == 1
        assert "MCP_TLS_CERT_REQS=required" in lines[0]

    def test_f5_mtls_required_with_allowlist_is_quiet(self, monkeypatch, tmp_path):
        assert (
            _warnings(
                monkeypatch,
                host="127.0.0.1",
                MCP_TLS_MODE="mtls",
                MCP_TLS_CERTFILE=str(tmp_path / "c.pem"),
                MCP_TLS_KEYFILE=str(tmp_path / "k.pem"),
                MCP_TLS_CA_CERTS=str(tmp_path / "ca.pem"),
                MCP_TLS_ALLOWED_CNS="gateway.test",
            )
            == []
        )

    def test_mtls_without_identity_allowlist_warns(self, monkeypatch, tmp_path):
        (line,) = _warnings(
            monkeypatch,
            host="127.0.0.1",
            MCP_TLS_MODE="mtls",
            MCP_TLS_CERTFILE=str(tmp_path / "c.pem"),
            MCP_TLS_KEYFILE=str(tmp_path / "k.pem"),
            MCP_TLS_CA_CERTS=str(tmp_path / "ca.pem"),
        )
        assert "MCP_TLS_ALLOWED_CNS" in line
        assert "MCP_TLS_ALLOWED_SANS" in line
        assert "MCP_TLS_ALLOWED_FINGERPRINTS" in line

    def test_f7_short_bearer_token_warns_without_the_value(self, monkeypatch):
        (line,) = _warnings(monkeypatch, MCP_BEARER_TOKEN="x")
        assert "MCP_BEARER_TOKEN is shorter than 32 characters" in line
        assert "openssl rand -hex 32" in line
        assert "'x'" not in line

    def test_f7_32_character_token_is_quiet(self, monkeypatch):
        assert _warnings(monkeypatch, MCP_BEARER_TOKEN="a" * 32) == []

    def test_plain_http_jwks_to_a_remote_host_fails_closed_at_startup(self, monkeypatch):
        with pytest.raises(ValueError, match="MCP_OAUTH_JWKS_URI.*https://"):
            _settings(
                monkeypatch,
                MCP_AUTH_MODE="oauth",
                **_oauth_env(MCP_OAUTH_JWKS_URI="http://idp.test/jwks"),
            )

    @pytest.mark.parametrize(
        "uri",
        [
            "https://idp.test/jwks",
            "http://127.0.0.1:8080/jwks",
            "http://localhost:8080/jwks",
            "http://[::1]:8080/jwks",
        ],
    )
    def test_https_or_loopback_jwks_is_allowed_and_quiet(self, monkeypatch, uri):
        lines = _warnings(monkeypatch, MCP_AUTH_MODE="oauth", **_oauth_env(MCP_OAUTH_JWKS_URI=uri))
        assert lines == []

    def test_main_prints_the_warnings_to_stderr(self, monkeypatch, capsys):
        import importlib

        import fastmcp

        monkeypatch.setenv("UNIFI_API_KEY", "sk-test")
        monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
        monkeypatch.setenv("MCP_BEARER_TOKEN", "short")
        monkeypatch.setattr(fastmcp.settings, "host", "0.0.0.0")  # noqa: S104
        import unifi_fabric.server as srv

        importlib.reload(srv)
        monkeypatch.setattr(srv.mcp, "run", lambda **_: None)
        srv.main()
        err = capsys.readouterr().err
        assert "unifi-fabric-mcp: WARNING: MCP_BEARER_TOKEN is shorter" in err
        assert "short" not in err.replace("shorter", "")


# =============================================================== F3: JWT time claims


async def _oauth_initialize(auth_http_client, token: str, **env: str):
    with patch.object(StrictJWTVerifier, "_fetch_jwks", new=AsyncMock(return_value=_jwks())):
        async with auth_http_client("oauth", env=_oauth_env(**env)) as client:
            return await post_initialize(client, authorization=f"Bearer {token}")


class TestJWTTimeClaims:
    async def test_valid_token_is_accepted(self, auth_http_client):
        resp = await _oauth_initialize(auth_http_client, _jwt())
        assert resp.status_code == 200

    @pytest.mark.parametrize(
        "claims, claim",
        [
            ({"exp": None}, "exp"),
            ({"nbf": int(time.time()) + 86400}, "nbf"),
            ({"iat": int(time.time()) + 365 * 86400}, "iat"),
        ],
        ids=["no-exp", "nbf-tomorrow", "iat-next-year"],
    )
    async def test_rejected_and_the_401_names_the_claim(self, auth_http_client, claims, claim):
        resp = await _oauth_initialize(auth_http_client, _jwt(**claims))
        assert resp.status_code == 401
        assert f"claim '{claim}'" in resp.json()["error_description"]
        challenge = resp.headers["www-authenticate"]
        assert 'error="invalid_token"' in challenge and f"claim '{claim}'" in challenge
        assert "resource_metadata=" in challenge

    @pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
    @pytest.mark.parametrize(
        "value",
        [10**400, -(10**400), float("nan"), float("inf"), -float("inf")],
        ids=["overflow", "negative-overflow", "nan", "inf", "negative-inf"],
    )
    async def test_invalid_numeric_date_is_claim_specific_401(self, auth_http_client, claim, value):
        resp = await _oauth_initialize(auth_http_client, _jwt(**{claim: value}))
        assert resp.status_code == 401
        assert f"claim '{claim}'" in resp.json()["error_description"]
        assert f"claim '{claim}'" in resp.headers["www-authenticate"]

    @pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
    @pytest.mark.parametrize("sign", ["", "-"], ids=["positive", "negative"])
    async def test_integer_beyond_the_digit_limit_is_claim_specific_401(
        self, auth_http_client, claim, sign
    ):
        """A 5001-digit NumericDate exceeds Python's 4300-digit int conversion limit, so a
        plain json.loads of the payload raises; the 401 must still name the claim."""
        resp = await _oauth_initialize(
            auth_http_client, _jwt_with_raw_claim(claim, sign + "9" * 5001)
        )
        assert resp.status_code == 401
        assert f"claim '{claim}'" in resp.json()["error_description"]
        assert f"claim '{claim}'" in resp.headers["www-authenticate"]

    @pytest.mark.parametrize("claim", ["nbf", "iat"])
    @pytest.mark.parametrize("skew", [30, 45, 60], ids=["+30s", "+45s", "+60s"])
    async def test_skew_within_the_leeway_is_accepted(self, auth_http_client, claim, skew):
        now = int(time.time())
        claims = {"iat": now, "exp": now + 600, claim: now + skew}
        with patch("unifi_fabric.transport_security.time.time", return_value=float(now)):
            resp = await _oauth_initialize(
                auth_http_client,
                _jwt(**claims),
            )
        assert resp.status_code == 200

    async def test_nbf_at_61s_is_rejected_with_single_signature_verification(self):
        from unifi_fabric.transport_security import _claim_rejection

        now = int(time.time())
        token = _jwt(iat=now, nbf=now + 61, exp=now + 600)
        verifier = StrictJWTVerifier(
            jwks_uri="https://idp.test/jwks",
            issuer=_ISSUER,
            audience=_AUDIENCE,
            required_scopes=["unifi.read"],
        )
        decode_calls = 0
        real_decode = jwt.decode

        def spy_decode(*args: Any, **kwargs: Any) -> Any:
            nonlocal decode_calls
            decode_calls += 1
            return real_decode(*args, **kwargs)

        with (
            patch.object(StrictJWTVerifier, "_fetch_jwks", new=AsyncMock(return_value=_jwks())),
            patch("unifi_fabric.transport_security.jwt.decode", side_effect=spy_decode),
            patch("unifi_fabric.transport_security.time.time", return_value=float(now)),
        ):
            assert await verifier.verify_token(token) is None
        assert decode_calls == 1
        assert "claim 'nbf'" in (_claim_rejection.get() or "")

    async def test_a_later_request_without_a_token_gets_the_plain_401(self, auth_http_client):
        """A claim rejection never leaks into the next request's answer."""
        with patch.object(StrictJWTVerifier, "_fetch_jwks", new=AsyncMock(return_value=_jwks())):
            async with auth_http_client("oauth", env=_oauth_env()) as client:
                first = await post_initialize(client, authorization=f"Bearer {_jwt(exp=None)}")
                second = await post_initialize(client)
        assert first.status_code == 401
        assert second.status_code == 401
        assert "claim" not in second.text

    def test_problem_helper(self):
        from unifi_fabric.transport_security import jwt_time_claim_problem

        now = 1_000_000.0
        assert jwt_time_claim_problem({"exp": now + 10}, now) is None
        assert "exp" in (jwt_time_claim_problem({}, now) or "")
        assert "exp" in (jwt_time_claim_problem({"exp": True}, now) or "")
        # RFC 7519 §4.1.4 strict expiration: exp <= now rejected (including equality).
        assert "exp" in (jwt_time_claim_problem({"exp": now}, now) or "")
        assert "exp" in (jwt_time_claim_problem({"exp": now - 1}, now) or "")
        # Consistent 60s leeway for nbf.
        assert jwt_time_claim_problem({"exp": now + 120, "nbf": now + 30}, now) is None
        assert jwt_time_claim_problem({"exp": now + 120, "nbf": now + 45}, now) is None
        assert jwt_time_claim_problem({"exp": now + 120, "nbf": now + 60}, now) is None
        assert "nbf" in (jwt_time_claim_problem({"exp": now + 120, "nbf": now + 61}, now) or "")
        # Impossible validity windows: exp <= nbf rejected.
        assert "nbf" in (jwt_time_claim_problem({"exp": now + 30, "nbf": now + 30}, now) or "")
        assert "nbf" in (jwt_time_claim_problem({"exp": now + 10, "nbf": now + 30}, now) or "")

    async def test_future_nbf_names_nbf_only_when_signature_and_claims_match(self):
        from unifi_fabric.transport_security import _claim_rejection

        verifier = StrictJWTVerifier(
            jwks_uri="https://idp.test/jwks",
            issuer=_ISSUER,
            audience=_AUDIENCE,
            required_scopes=["unifi.read"],
        )
        with patch.object(StrictJWTVerifier, "_fetch_jwks", new=AsyncMock(return_value=_jwks())):
            assert await verifier.load_access_token(_jwt(nbf=int(time.time()) + 86400)) is None
            assert "claim 'nbf'" in (_claim_rejection.get() or "")
            assert (
                await verifier.load_access_token(_jwt(nbf=int(time.time()) + 86400, iss="wrong"))
                is None
            )
            assert _claim_rejection.get() is None


# ============================================================== JWKS download cap


def _mock_transport(body: bytes, *, declare: bool):
    import httpx2

    def handler(request):
        headers = {"content-type": "application/json"}
        if declare:
            return httpx2.Response(200, headers=headers, content=body)

        async def chunks():
            for i in range(0, len(body), 65536):
                yield body[i : i + 65536]

        return httpx2.Response(200, headers=headers, content=chunks())

    return httpx2.MockTransport(handler)


class TestJWKSCap:
    def _verifier(self, body: bytes, *, declare: bool):
        from unifi_fabric.transport_security import StrictJWTVerifier, capped_jwks_client

        return StrictJWTVerifier(
            jwks_uri="https://idp.test/jwks",
            issuer=_ISSUER,
            audience=_AUDIENCE,
            http_client=capped_jwks_client(_mock_transport(body, declare=declare)),
        )

    @pytest.mark.parametrize("declare", [True, False], ids=["content-length", "chunked"])
    async def test_a_jwks_over_1_mib_is_refused(self, declare):
        doc = dict(_jwks(), pad="x" * (1024 * 1024))
        verifier = self._verifier(json.dumps(doc).encode(), declare=declare)
        assert await verifier.verify_token(_jwt()) is None

    @pytest.mark.parametrize("declare", [True, False], ids=["content-length", "chunked"])
    async def test_a_normal_jwks_verifies(self, declare):
        verifier = self._verifier(json.dumps(_jwks()).encode(), declare=declare)
        assert await verifier.verify_token(_jwt()) is not None

    @pytest.mark.parametrize("encoding", ["gzip", "deflate", "br"])
    @pytest.mark.parametrize("extra", [0, 1], ids=["exact-limit", "over-limit"])
    async def test_compressed_decoded_size_is_capped(self, monkeypatch, encoding, extra):
        import gzip
        import zlib

        import httpx2

        import unifi_fabric.transport_security as security

        # An 8 KiB decoded document exercises the same boundary without large fixtures.
        limit = 8192
        monkeypatch.setattr(security, "JWKS_MAX_BYTES", limit)
        base = json.dumps(_jwks()).encode()
        body = base + b" " * (limit + extra - len(base))
        if encoding == "br":
            import brotli  # a dev dependency, so the br case always runs

            wire = brotli.compress(body)
        else:
            wire = {"gzip": gzip.compress, "deflate": zlib.compress}[encoding](body)
        assert len(wire) < limit
        consumed = []
        closed = []

        class WireStream(httpx2.AsyncByteStream):
            async def __aiter__(self):
                consumed.append("body")
                yield wire
                # If the oversized first chunk is decoded/buffered, do not read ahead.
                consumed.append("tail")
                yield b""

            async def aclose(self):
                closed.append(True)

        def handler(request):
            return httpx2.Response(
                200,
                headers={"content-encoding": encoding, "content-length": str(len(wire))},
                stream=WireStream(),
            )

        async with security.capped_jwks_client(httpx2.MockTransport(handler)) as client:
            if extra:
                with pytest.raises(httpx2.ReadError, match="JWKS.*exceeds"):
                    await client.get("https://idp.test/jwks")
                assert consumed == ["body"]
            else:
                resp = await client.get("https://idp.test/jwks")
                assert resp.content == body
                assert resp.json() == _jwks()
        assert closed == [True]

    @pytest.mark.parametrize("encoding", ["gzip", "deflate", "br"])
    async def test_decoders_yield_bounded_chunks(self, monkeypatch, encoding):
        """The decoded-size cap relies on httpx2 decoding a compressed body in bounded
        chunks (httpx2 >= 2.12, the floor pyproject.toml declares): a 32 MiB body arriving
        as one small wire chunk must reach the cap check in pieces of at most 1 MiB, never
        as one 32 MiB buffer."""
        import gzip
        import zlib

        import brotli
        import httpx2

        import unifi_fabric.transport_security as security

        decoded = 32 * 1024 * 1024
        monkeypatch.setattr(security, "JWKS_MAX_BYTES", decoded)
        body = b"\0" * decoded
        compress = {"gzip": gzip.compress, "deflate": zlib.compress, "br": brotli.compress}
        wire = compress[encoding](body)
        assert len(wire) < 1024 * 1024

        async def one_chunk():
            yield wire

        def handler(request):
            return httpx2.Response(200, headers={"content-encoding": encoding}, content=one_chunk())

        sizes = []
        async with security.capped_jwks_client(httpx2.MockTransport(handler)) as client:
            async with client.stream("GET", "https://idp.test/jwks") as response:
                async for chunk in response.aiter_raw():
                    sizes.append(len(chunk))
        assert sum(sizes) == decoded
        assert max(sizes) <= 1024 * 1024, max(sizes)

    def test_pyproject_floors_httpx2_at_the_bounded_decoders(self):
        """httpx2 is imported directly and its bounded decoders arrived in 2.12; fastmcp
        alone admits httpx2 2.5, whose decoders return a whole decompressed chunk."""
        import tomllib
        from pathlib import Path

        from packaging.requirements import Requirement
        from packaging.version import Version

        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        deps = tomllib.loads(pyproject.read_text())["project"]["dependencies"]
        reqs = [Requirement(d) for d in deps if Requirement(d).name == "httpx2"]
        assert reqs, "httpx2 is not a declared dependency"
        floor = [Version(s.version) for s in reqs[0].specifier if s.operator == ">="]
        assert floor and floor[0] >= Version("2.12.0"), reqs[0]
        ceiling = [Version(s.version) for s in reqs[0].specifier if s.operator == "<"]
        assert ceiling and ceiling[0] <= Version("3"), reqs[0]

    async def test_wire_overhead_does_not_reject_exact_decoded_limit(self, monkeypatch):
        import gzip

        import httpx2

        import unifi_fabric.transport_security as security

        monkeypatch.setattr(security, "JWKS_MAX_BYTES", 8192)
        body = b" " * 8192
        wire = gzip.compress(body, compresslevel=0)
        assert len(wire) > security.JWKS_MAX_BYTES

        async def chunks():
            yield wire

        def handler(request):
            return httpx2.Response(
                200,
                headers={"content-encoding": "gzip", "content-length": str(len(wire))},
                content=chunks(),
            )

        async with security.capped_jwks_client(httpx2.MockTransport(handler)) as client:
            response = await client.get("https://idp.test/jwks")
            assert response.content == body

    def test_build_auth_wires_the_capped_strict_verifier(self, monkeypatch):
        from unifi_fabric.server import build_auth
        from unifi_fabric.transport_security import (
            StrictJWTVerifier,
            StrictRemoteAuthProvider,
            _CappedTransport,
        )

        cfg = _settings(monkeypatch, MCP_AUTH_MODE="oauth", **_oauth_env())
        auth = build_auth(cfg)
        assert isinstance(auth, StrictRemoteAuthProvider)
        verifier = auth.token_verifier
        assert isinstance(verifier, StrictJWTVerifier)
        assert isinstance(verifier.http_client._transport, _CappedTransport)  # noqa: SLF001
        assert verifier.http_client.follow_redirects is False


# ========================================== hostile token and header input (no 500s)


def _b64(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


_GOOD_HEADER = _b64(json.dumps({"alg": "RS256", "kid": "k1"}).encode())


def _nested_tokens(depth: int) -> dict[str, str]:
    """Tokens whose header or payload nests ``depth`` arrays: unsigned, signed by the
    trusted key (so signature checks pass and the payload is decoded), and a nested
    header that the key lookup decodes first."""
    nested = b"[" * depth
    claims = _b64(json.dumps({"iss": _ISSUER, "exp": int(time.time()) + 600}).encode())
    return {
        "payload-unsigned": f"{_GOOD_HEADER}.{_b64(nested)}.{_b64(b'sig')}",
        "payload-signed": jws.serialize_compact({"alg": "RS256", "kid": "k1"}, nested, _KEY),
        "header": f"{_b64(nested)}.{claims}.{_b64(b'sig')}",
    }


def _assert_token_rejection(response):
    from unifi_fabric.access_log import B_HEADERS

    header_bytes = 2 + sum(
        len(name) + len(value) + 4 for name, value in response.request.headers.raw
    )
    if header_bytes > B_HEADERS:
        # The transport boundary rejects oversized fields before JWT decoding.
        assert response.status_code == 431
        assert response.content == b"Request headers too large\n"
        assert "www-authenticate" not in response.headers
    else:
        assert response.status_code == 401
        assert 'error="invalid_token"' in response.headers["www-authenticate"]


class TestHostileTokens:
    @pytest.mark.parametrize("depth", [10000, 40000])
    @pytest.mark.parametrize("where", ["payload-unsigned", "payload-signed", "header"])
    async def test_deeply_nested_token_is_rejected_before_or_during_auth(
        self, auth_http_client, depth, where
    ):
        """json's scanner raises RecursionError past the recursion limit; the verifier
        must answer invalid-token 401 within the header bound, or transport 431
        above it, never let it escape as a 500."""
        resp = await _oauth_initialize(auth_http_client, _nested_tokens(depth)[where])
        _assert_token_rejection(resp)

    @pytest.mark.parametrize(
        "token",
        [
            "no-dots-at-all",
            f"{_GOOD_HEADER}.{_b64(bytes([0xFF, 0xFE, 0x80]))}.sig",
            f"{_GOOD_HEADER}.!!!!.sig",
            f"{_GOOD_HEADER}.{_b64(b'{' * 10000)}.sig",
            f"{_GOOD_HEADER}.{_b64(b'[' * 10000 + b']' * 10000)}.sig",
        ],
        ids=["one-segment", "bad-utf8", "bad-base64", "open-braces", "balanced"],
    )
    async def test_malformed_token_is_rejected_before_or_during_auth(self, auth_http_client, token):
        resp = await _oauth_initialize(auth_http_client, token)
        _assert_token_rejection(resp)

    async def test_non_ascii_payload_is_rejected_without_raising(self):
        """HTTP clients cannot send it, but an ASGI server may decode one as latin-1."""
        from unifi_fabric.transport_security import StrictJWTVerifier

        verifier = StrictJWTVerifier(jwks_uri="https://idp.test/jwks", issuer=_ISSUER)
        with patch.object(StrictJWTVerifier, "_fetch_jwks", new=AsyncMock(return_value=_jwks())):
            assert await verifier.load_access_token(f"{_GOOD_HEADER}.\u00e9\u00e9.sig") is None

    @pytest.mark.parametrize("error_type", [RecursionError, IndexError])
    async def test_decoder_bug_warns_without_token_content(
        self, auth_http_client, caplog, error_type
    ):
        import logging

        token = f"{_GOOD_HEADER}.{_b64(b'{}')}.synthetic-private-signature"
        logger = logging.getLogger("unifi_fabric.transport_security")
        # Server setup replaces root handlers; capture on the module logger instead.
        logger.addHandler(caplog.handler)
        try:
            with (
                caplog.at_level(logging.WARNING, logger=logger.name),
                patch.object(
                    StrictJWTVerifier,
                    "_decode_signed_jwt",
                    side_effect=error_type(token),
                ),
            ):
                response = await _oauth_initialize(auth_http_client, token)
        finally:
            logger.removeHandler(caplog.handler)
        assert response.status_code == 401
        assert 'error="invalid_token"' in response.headers["www-authenticate"]
        records = [r for r in caplog.records if r.name == "unifi_fabric.transport_security"]
        assert len(records) == 1
        assert records[0].levelno == logging.WARNING
        assert (
            records[0].getMessage() == "Bearer token rejected: a token segment could not be parsed"
        )
        assert records[0].exc_info is None
        assert token not in caplog.text
        assert "synthetic-private-signature" not in caplog.text

    @pytest.mark.parametrize("depth", [10000, 40000])
    async def test_verifier_returns_none_without_raising(self, depth):
        from unifi_fabric.transport_security import StrictJWTVerifier

        verifier = StrictJWTVerifier(jwks_uri="https://idp.test/jwks", issuer=_ISSUER)
        with patch.object(StrictJWTVerifier, "_fetch_jwks", new=AsyncMock(return_value=_jwks())):
            for token in _nested_tokens(depth).values():
                assert await verifier.load_access_token(token) is None


class TestContentLengthParsing:
    @pytest.mark.parametrize(
        "value, expected",
        [
            ("123", "123"),
            (b"123", "123"),
            ("000", "0"),
            ("0042", "42"),
            ("9" * 5000, "9" * 5000),
            ("", None),
            (" 12", None),
            ("+5", None),
            ("1_000", None),
            ("-1", None),
            ("\u00b2", None),
            ("\uff11\uff12", None),
            (b"\xb2", None),
        ],
    )
    def test_length_digits(self, value, expected):
        from unifi_fabric.transport_security import length_digits

        assert length_digits(value) == expected

    @staticmethod
    def _declaring(value: bytes, body: bytes):
        import httpx2

        closed: list[bool] = []

        class Body(httpx2.AsyncByteStream):
            async def __aiter__(self):
                yield body

            async def aclose(self) -> None:
                closed.append(True)

        def handler(request):
            return httpx2.Response(
                200,
                headers=[(b"content-type", b"application/json"), (b"content-length", value)],
                stream=Body(),
            )

        return httpx2.MockTransport(handler), closed

    @pytest.mark.parametrize(
        "value",
        [b"9" * 5000, b"9" * 19, b"1048577", b"0" * 4000 + b"1048577"],
        ids=["5000-digits", "19-digits", "cap-plus-one", "zero-padded"],
    )
    async def test_oversized_declaration_is_the_cap_error(self, value):
        import httpx2

        from unifi_fabric.transport_security import capped_jwks_client

        transport, closed = self._declaring(value, b"{}")
        async with capped_jwks_client(transport) as client:
            with pytest.raises(httpx2.ReadError, match="byte cap") as info:
                await client.get("https://idp.test/jwks")
        assert closed == [True]
        assert len(str(info.value)) < 300
        digits = value.decode().lstrip("0")
        declared = f"{digits} bytes" if len(digits) <= 18 else f"a {len(digits)}-digit length"
        assert str(info.value) == (
            f"JWKS response from MCP_OAUTH_JWKS_URI declares {declared}, over the 1048576-byte cap"
        )

    @pytest.mark.parametrize(
        "value",
        [b"\xb2", b"1_0", b"+2", b"0" * 5000],
        ids=["superscript", "underscore", "plus", "zeros"],
    )
    async def test_unparseable_declaration_falls_back_to_the_streaming_cap(self, value):
        """A declaration that is not plain ASCII digits is not a length; the decoded
        stream is still capped, so a normal JWKS is read normally."""
        from unifi_fabric.transport_security import capped_jwks_client

        body = json.dumps(_jwks()).encode()
        transport, _ = self._declaring(value, body)
        async with capped_jwks_client(transport) as client:
            response = await client.get("https://idp.test/jwks")
        assert response.content == body

    @pytest.mark.parametrize(
        "value",
        [b"9" * 5000, b"\xb2", b"12x", b""],
        ids=["5000-digits", "superscript", "junk", "empty"],
    )
    async def test_host_hint_drops_an_unparseable_content_length(self, monkeypatch, value):
        import unifi_fabric.transport_security as security

        class FakeGuard:
            def __init__(self, app, **options):
                pass

            async def __call__(self, scope, receive, send):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 421,
                        "headers": [(b"content-length", value), (b"x-kept", b"1")],
                    }
                )
                await send({"type": "http.response.body", "body": b"Misdirected"})

        monkeypatch.setattr(security, "HostOriginGuardMiddleware", FakeGuard)
        messages: list[dict[str, Any]] = []

        async def send(message):
            messages.append(message)

        guard = security.HostRefusalHintMiddleware(lambda *a: None)
        await guard({"type": "http", "headers": []}, AsyncMock(), send)
        headers = messages[0]["headers"]
        assert headers == [(b"x-kept", b"1")]
        assert b"MCP_ALLOWED_HOSTS" in messages[1]["body"]

    async def test_host_hint_is_appended_once_to_streamed_refusal(self, monkeypatch):
        import unifi_fabric.transport_security as security

        class FakeGuard:
            def __init__(self, app, **options):
                pass

            async def __call__(self, scope, receive, send):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 421,
                        "headers": [(b"content-length", b"11")],
                    }
                )
                await send({"type": "http.response.body", "body": b"Mis", "more_body": True})
                await send({"type": "http.response.body", "body": b"directed", "more_body": False})

        monkeypatch.setattr(security, "HostOriginGuardMiddleware", FakeGuard)
        messages = []

        async def send(message):
            messages.append(message)

        guard = security.HostRefusalHintMiddleware(lambda *a: None)
        await guard({"type": "http", "headers": []}, AsyncMock(), send)
        body = b"".join(m["body"] for m in messages[1:])
        assert messages[1]["body"] == b"Mis"
        assert body.count(b"MCP_ALLOWED_HOSTS") == 1
        assert int(dict(messages[0]["headers"])[b"content-length"]) == len(body)

    async def test_host_hint_grows_a_zero_padded_content_length(self, monkeypatch):
        import unifi_fabric.transport_security as security

        assert security._lengthened([(b"Content-Length", b"0011")], 5) == [
            (b"Content-Length", b"16")
        ]


# ================================================================ F4: write scope


class _Ctx:
    def __init__(self, name: str) -> None:
        self.message = type("M", (), {"name": name})()


class TestWriteScope:
    async def _run(self, monkeypatch, tool: str, scopes: list[str] | None, write_scope="w"):
        from fastmcp.server.auth import AccessToken

        import unifi_fabric.server as srv
        from unifi_fabric.transport_security import WriteScopeMiddleware

        token = None
        if scopes is not None:
            token = AccessToken(token="t", client_id="c", scopes=scopes, expires_at=None)
        monkeypatch.setattr("fastmcp.server.dependencies.get_access_token", lambda: token)
        audit: list[tuple[str, str]] = []
        mw = WriteScopeMiddleware(
            srv.mcp, lambda: write_scope, audit=lambda t, r: audit.append((t, r))
        )
        call_next = AsyncMock(return_value="ran")
        return mw, call_next, audit, await self._call(mw, tool, call_next)

    async def _call(self, mw, tool, call_next):
        from fastmcp.exceptions import ToolError

        try:
            return await mw.on_call_tool(_Ctx(tool), call_next)
        except ToolError as exc:
            return exc

    async def test_write_tool_without_the_scope_is_refused_and_audited(self, monkeypatch):
        _, call_next, audit, out = await self._run(monkeypatch, "fabric_connector_delete", ["r"])
        assert "MCP_OAUTH_WRITE_SCOPE" in str(out) and "'w'" in str(out)
        call_next.assert_not_awaited()
        assert audit == [("fabric_connector_delete", "MCP_OAUTH_WRITE_SCOPE")]

    async def test_write_tool_with_the_scope_runs(self, monkeypatch):
        _, call_next, _, out = await self._run(monkeypatch, "fabric_connector_delete", ["r", "w"])
        assert out == "ran"

    async def test_read_tool_needs_no_write_scope(self, monkeypatch):
        _, _, _, out = await self._run(monkeypatch, "list_hosts", ["r"])
        assert out == "ran"

    async def test_unset_write_scope_keeps_every_tool_open(self, monkeypatch):
        _, _, _, out = await self._run(
            monkeypatch, "fabric_connector_delete", ["r"], write_scope=""
        )
        assert out == "ran"

    async def test_on_the_oauth_request_path_no_upstream_call_happens(
        self, auth_http_client, monkeypatch
    ):
        import fastmcp

        monkeypatch.setattr(fastmcp.settings, "stateless_http", True)
        call = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fabric_connector_delete",
                "arguments": {"host": "h", "path": "network/api/s/default/rest/user/x"},
            },
        }
        hdrs = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {_jwt()}",
        }
        sent = AsyncMock(side_effect=AssertionError("no upstream request may be sent"))
        with (
            patch.object(StrictJWTVerifier, "_fetch_jwks", new=AsyncMock(return_value=_jwks())),
            patch("unifi_fabric.client.UniFiClient.request", new=sent),
        ):
            env = _oauth_env(MCP_OAUTH_WRITE_SCOPE="unifi.write")
            async with auth_http_client("oauth", env=env) as client:
                resp = await client.post("/mcp", json=call, headers=hdrs)
        assert resp.status_code == 403
        assert 'error="insufficient_scope"' in resp.headers.get("www-authenticate", "")
        assert "MCP_OAUTH_WRITE_SCOPE" in resp.text
        sent.assert_not_awaited()

    def test_write_scope_outside_oauth_is_a_config_error(self, monkeypatch):
        with pytest.raises(ValueError, match="MCP_OAUTH_WRITE_SCOPE applies only"):
            _settings(monkeypatch, MCP_BEARER_TOKEN=_TOKEN, MCP_OAUTH_WRITE_SCOPE="w")

    def test_write_scope_must_be_one_scope_token(self, monkeypatch):
        with pytest.raises(ValueError, match="MCP_OAUTH_WRITE_SCOPE"):
            _settings(monkeypatch, MCP_AUTH_MODE="oauth", **_oauth_env(MCP_OAUTH_WRITE_SCOPE="a b"))


# ====================================================== F7: constant-time bearer check


class TestConstantTimeBearer:
    async def test_accepts_only_the_exact_token(self):
        from unifi_fabric.transport_security import ConstantTimeTokenVerifier

        verifier = ConstantTimeTokenVerifier(_TOKEN)
        assert (await verifier.verify_token(_TOKEN)).client_id == "mcp"
        for wrong in ("", _TOKEN[:-1], _TOKEN + "f", "g" * 64):
            assert await verifier.verify_token(wrong) is None

    async def test_uses_hmac_compare_digest(self, monkeypatch):
        import hmac

        from unifi_fabric import transport_security
        from unifi_fabric.transport_security import ConstantTimeTokenVerifier

        calls: list[tuple[bytes, bytes]] = []
        real = hmac.compare_digest

        def spy(a, b):
            calls.append((a, b))
            return real(a, b)

        monkeypatch.setattr(transport_security.hmac, "compare_digest", spy)
        await ConstantTimeTokenVerifier(_TOKEN).verify_token("guess")
        assert calls == [(b"guess", _TOKEN.encode())]

    def test_build_auth_uses_it(self, monkeypatch):
        from unifi_fabric.server import build_auth
        from unifi_fabric.transport_security import ConstantTimeTokenVerifier

        assert isinstance(
            build_auth(_settings(monkeypatch, MCP_BEARER_TOKEN=_TOKEN)), ConstantTimeTokenVerifier
        )


class TestStrictJWTVerifierHardening:
    """RFC 7517 JWK filtering, header hardening, scp fallback, and redirect refusal."""

    @staticmethod
    def _make_verifier(jwks_doc: dict[str, Any], **kwargs: Any) -> StrictJWTVerifier:
        import httpx2

        from unifi_fabric.transport_security import capped_jwks_client

        transport = httpx2.MockTransport(lambda req: httpx2.Response(200, json=jwks_doc))
        return StrictJWTVerifier(
            jwks_uri="https://idp.test/jwks",
            issuer=_ISSUER,
            audience=_AUDIENCE,
            http_client=capped_jwks_client(transport),
            **kwargs,
        )

    @pytest.mark.parametrize(
        "jwk_extra",
        [
            {"use": "enc"},
            {"alg": "RS512"},
            {"key_ops": ["encrypt"]},
            {"key_ops": []},
            {"key_ops": "verify"},
        ],
        ids=["use-enc", "mismatched-alg", "key-ops-encrypt", "key-ops-empty", "key-ops-not-list"],
    )
    async def test_rfc7517_jwk_filtering_rejects_unusable_keys(self, jwk_extra):
        entry = {**_KEY.as_dict(private=False), **jwk_extra}
        verifier = self._make_verifier({"keys": [entry]})
        assert await verifier.verify_token(_jwt()) is None

    async def test_rfc7517_jwk_filtering_accepts_valid_signing_key_and_skips_enc_sibling(self):
        enc_key = RSAKey.generate_key(2048, parameters={"kid": "enc-1"})
        jwks_doc = {
            "keys": [
                {**enc_key.as_dict(private=False), "use": "enc"},
                {
                    **_KEY.as_dict(private=False),
                    "use": "sig",
                    "key_ops": ["verify"],
                    "alg": "RS256",
                },
            ]
        }
        verifier = self._make_verifier(jwks_doc)
        token = await verifier.verify_token(_jwt())
        assert token is not None
        assert token.client_id == "agent"

    @pytest.mark.parametrize(
        "typ",
        [
            "secevent+jwt",
            "application/secevent+jwt",
            "SECEVENT+JWT",
            "logout+jwt",
            "application/logout+jwt",
            "id_token",
            "id+jwt",
            "application/id+jwt",
        ],
    )
    async def test_non_access_token_typ_headers_are_rejected(self, typ):
        now = int(time.time())
        claims = {
            "iss": _ISSUER,
            "aud": _AUDIENCE,
            "sub": "agent",
            "scope": "unifi.read",
            "iat": now,
            "exp": now + 600,
        }
        tok = jwt.encode({"alg": "RS256", "kid": "k1", "typ": typ}, claims, _KEY)
        verifier = self._make_verifier(_jwks())
        assert await verifier.verify_token(tok) is None

    async def test_strict_at_jwt_typ_mode(self):
        now = int(time.time())
        claims = {
            "iss": _ISSUER,
            "aud": _AUDIENCE,
            "sub": "agent",
            "scope": "unifi.read",
            "iat": now,
            "exp": now + 600,
        }
        verifier = self._make_verifier(_jwks(), require_at_jwt_typ=True)
        for accepted in ("at+jwt", "application/at+jwt", "APPLICATION/AT+JWT"):
            tok = jwt.encode({"alg": "RS256", "kid": "k1", "typ": accepted}, claims, _KEY)
            assert await verifier.verify_token(tok) is not None
        for rejected in ("JWT", None):
            header: dict[str, Any] = {"alg": "RS256", "kid": "k1"}
            if rejected is not None:
                header["typ"] = rejected
            tok = jwt.encode(header, claims, _KEY)
            assert await verifier.verify_token(tok) is None

    async def test_unknown_crit_header_is_rejected(self):
        from joserfc.jws import JWSRegistry
        from joserfc.registry import HeaderParameter

        now = int(time.time())
        claims = {
            "iss": _ISSUER,
            "aud": _AUDIENCE,
            "sub": "agent",
            "iat": now,
            "exp": now + 600,
        }
        tok = jws.serialize_compact(
            {"alg": "RS256", "kid": "k1", "crit": ["x-custom"], "x-custom": "1"},
            json.dumps(claims).encode(),
            _KEY,
            registry=JWSRegistry(header_registry={"x-custom": HeaderParameter("test", "str")}),
        )
        verifier = self._make_verifier(_jwks())
        assert await verifier.verify_token(tok) is None

    async def test_embedded_jku_x5u_jwk_headers_are_ignored_for_key_resolution(self):
        attacker = RSAKey.generate_key(2048, parameters={"kid": "k1"})
        now = int(time.time())
        claims = {"iss": _ISSUER, "aud": _AUDIENCE, "sub": "evil", "iat": now, "exp": now + 600}
        # Signed by attacker with embedded jku/x5u: must be rejected against trusted JWKS.
        evil_tok = jwt.encode(
            {
                "alg": "RS256",
                "kid": "k1",
                "jku": "https://attacker.test/jwks",
                "x5u": "https://attacker.test/cert.pem",
            },
            claims,
            attacker,
        )
        verifier = self._make_verifier(_jwks())
        assert await verifier.verify_token(evil_tok) is None

    async def test_jwks_redirect_is_not_followed_and_rejected(self):
        import httpx2

        from unifi_fabric.transport_security import capped_jwks_client

        transport = httpx2.MockTransport(
            lambda req: httpx2.Response(302, headers={"location": "https://other.test/jwks"})
        )
        verifier = StrictJWTVerifier(
            jwks_uri="https://idp.test/jwks",
            issuer=_ISSUER,
            audience=_AUDIENCE,
            http_client=capped_jwks_client(transport),
        )
        assert await verifier.verify_token(_jwt()) is None

    @pytest.mark.parametrize(
        "scope_claims",
        [
            {"scope": "", "scp": ["unifi:read"]},
            {"scope": "   ", "scp": ["unifi:read"]},
            {"scope": "", "scp": "unifi:read unifi:extra"},
            {"scope": [], "scp": ["unifi:read"]},
            {"scope": None, "scp": ["unifi:read"]},
        ],
        ids=[
            "empty-str-list-scp",
            "spaces-list-scp",
            "empty-str-str-scp",
            "empty-list-scp",
            "none-scope",
        ],
    )
    async def test_scp_fallback_when_scope_is_empty(self, scope_claims):
        verifier = self._make_verifier(_jwks(), required_scopes=["unifi:read"])
        access = await verifier.verify_token(_jwt(**scope_claims))
        assert access is not None
        assert "unifi:read" in access.scopes

    @pytest.mark.parametrize(
        "bad_claims",
        [
            {"scope": ["unifi:read", 123]},
            {"scope": 123},
            {"scope": "", "scp": ["unifi:read", 456]},
            {"scope": "", "scp": {"nested": True}},
        ],
        ids=["scope-list-int", "scope-int", "scp-list-int", "scp-dict"],
    )
    async def test_non_string_scope_entries_rejected_without_500(self, bad_claims):
        verifier = self._make_verifier(_jwks(), required_scopes=["unifi:read"])
        assert await verifier.verify_token(_jwt(**bad_claims)) is None

    async def test_strict_expiration_and_impossible_validity_window_rejected(self):
        now = int(time.time())
        verifier = self._make_verifier(_jwks())
        with patch("unifi_fabric.transport_security.time.time", return_value=float(now)):
            # exp <= nbf (impossible validity window)
            assert await verifier.verify_token(_jwt(iat=now, nbf=now + 30, exp=now + 30)) is None
            assert await verifier.verify_token(_jwt(iat=now, nbf=now + 30, exp=now + 20)) is None
            # exp == now (RFC 7519 §4.1.4 strict expiration)
            assert await verifier.verify_token(_jwt(iat=now - 10, exp=now)) is None


class TestNoPrivateFastMCPAccessContract:
    """Contract test: zero private FastMCP imports or auth attribute accesses in
    transport_security.py and server.py."""

    def test_zero_private_fastmcp_imports_or_auth_attributes(self):
        import ast
        from pathlib import Path

        from fastmcp.server.auth import TokenVerifier

        assert issubclass(StrictJWTVerifier, TokenVerifier)
        assert not any(base.__name__ == "JWTVerifier" for base in StrictJWTVerifier.__mro__)

        src_root = Path(__file__).resolve().parents[1] / "src" / "unifi_fabric"
        forbidden_private_names = {
            "_shared_jwks_refresh_lock",
            "_refresh_jwks_key",
            "_import_key_for_algorithm",
            "_has_unsupported_critical_headers",
            "_mcp_path",
            "_get_resource_url",
        }

        for rel in ("transport_security.py", "server.py"):
            tree = ast.parse((src_root / rel).read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("fastmcp"):
                    assert not any(
                        part.startswith("_") for part in (node.module or "").split(".")
                    ), f"{rel}:{node.lineno} imports private fastmcp module {node.module}"
                    for alias in node.names:
                        assert not alias.name.startswith("_"), (
                            f"{rel}:{node.lineno} imports private fastmcp symbol {alias.name}"
                        )
                        assert alias.name != "JWTVerifier", (
                            f"{rel}:{node.lineno} must not import FastMCP JWTVerifier"
                        )
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("fastmcp"):
                            assert not any(
                                part.startswith("_") for part in alias.name.split(".")
                            ), f"{rel}:{node.lineno} imports private fastmcp module {alias.name}"
                if isinstance(node, ast.Attribute):
                    assert node.attr not in forbidden_private_names, (
                        f"{rel}:{node.lineno} accesses forbidden private FastMCP attr {node.attr}"
                    )
                    # In server.py, auth / token_verifier must never access private _http_client.
                    if rel == "server.py" and node.attr == "_http_client":
                        raise AssertionError(f"{rel}:{node.lineno} accesses private _http_client")
                    # In transport_security.py, no fastmcp or self.provider private attrs.
                    if rel == "transport_security.py" and node.attr.startswith("_"):
                        if isinstance(node.value, ast.Name) and node.value.id == "fastmcp":
                            raise AssertionError(
                                f"{rel}:{node.lineno} accesses fastmcp.{node.attr}"
                            )
                        if isinstance(node.value, ast.Attribute) and node.value.attr == "provider":
                            raise AssertionError(
                                f"{rel}:{node.lineno} accesses provider.{node.attr}"
                            )


# ====================================================== Dual-token bearer & static 401


class TestDualTokenBearerAndStatic401:
    """Dual-token rotation, constant-time full scan, stateful session continuity, and 401s."""

    async def test_primary_and_secondary_both_verify_without_short_circuit(self, monkeypatch):
        import hmac

        from unifi_fabric import transport_security
        from unifi_fabric.transport_security import ConstantTimeTokenVerifier

        primary = "a" * 64
        secondary = "b" * 64
        calls: list[tuple[bytes, bytes]] = []
        real = hmac.compare_digest

        def spy(a, b):
            calls.append((a, b))
            return real(a, b)

        monkeypatch.setattr(transport_security.hmac, "compare_digest", spy)
        verifier = ConstantTimeTokenVerifier((primary, secondary))

        tok1 = await verifier.verify_token(primary)
        assert tok1 is not None and tok1.client_id == "mcp" and tok1.claims.get("sub") == "mcp"
        assert len(calls) == 2  # checked both slots even though primary matched first

        calls.clear()
        tok2 = await verifier.verify_token(secondary)
        assert tok2 is not None and tok2.client_id == "mcp" and tok2.claims.get("sub") == "mcp"
        assert len(calls) == 2

        calls.clear()
        assert await verifier.verify_token("c" * 64) is None
        assert len(calls) == 2

    async def test_stateful_session_survives_mid_session_token_rotation(self, auth_http_client):
        primary = "p" * 64
        secondary = "s" * 64
        env = {"MCP_BEARER_TOKEN": primary, "MCP_BEARER_TOKEN_SECONDARY": secondary}
        async with auth_http_client("bearer", env=env) as client:
            init = await _post(client, authorization=f"Bearer {primary}")
            assert init.status_code == 200
            session_id = init.headers.get("mcp-session-id")
            assert session_id

            # Follow-up notification + request using the secondary token on the same session.
            notif = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Authorization": f"Bearer {secondary}",
                    "Mcp-Session-Id": session_id,
                },
            )
            assert notif.status_code in (200, 202)

            ping = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 2, "method": "ping"},
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Authorization": f"Bearer {secondary}",
                    "Mcp-Session-Id": session_id,
                },
            )
            assert ping.status_code == 200

    async def test_static_bearer_401_missing_invalid_and_multiple_headers(self, auth_http_client):
        async with auth_http_client("bearer", env={"MCP_BEARER_TOKEN": _TOKEN}) as client:
            missing = await _post(client)
            assert missing.status_code == 401
            assert missing.headers.get("www-authenticate") == "Bearer"
            assert "re-register" not in missing.text.lower()

            invalid = await _post(client, authorization="Bearer wrong-token")
            assert invalid.status_code == 401
            www_invalid = invalid.headers.get("www-authenticate", "")
            assert 'error="invalid_token"' in www_invalid
            assert "re-register" not in invalid.text.lower()
            assert "re-register" not in www_invalid.lower()

            # Multiple Authorization headers must be rejected even when the first is valid.
            duplicate = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "t", "version": "1"},
                    },
                },
                headers=[
                    ("Content-Type", "application/json"),
                    ("Accept", "application/json, text/event-stream"),
                    ("Authorization", f"Bearer {_TOKEN}"),
                    ("Authorization", "Bearer wrong-token"),
                ],
            )
            assert duplicate.status_code == 401
            assert 'error="invalid_token"' in duplicate.headers.get("www-authenticate", "")


# ====================================================== Browser CORS & well-known discovery


class TestBrowserCORSAndWellKnown:
    """Browser OPTIONS preflight, exposed headers, disallowed origins, and RFC 9728 discovery."""

    @pytest.mark.parametrize(
        "origin",
        [
            "https://app.example.test",
            "http://localhost:5173",
            "http://127.0.0.1:8080",
        ],
    )
    async def test_options_preflight_succeeds_without_auth(self, auth_http_client, origin):
        env = {
            "MCP_BEARER_TOKEN": _TOKEN,
            "MCP_ALLOWED_ORIGINS": "https://app.example.test",
        }
        requested = (
            "Authorization, Content-Type, Accept, MCP-Protocol-Version, "
            "Mcp-Session-Id, Last-Event-ID, X-UniFi-Api-Key, "
            "X-UniFi-Write-Policy, X-UniFi-Family-Allow, X-UniFi-Exclude"
        )
        async with auth_http_client("bearer", env=env) as client:
            resp = await client.options(
                "/mcp",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": requested,
                },
            )
        assert resp.status_code == 200
        assert resp.headers.get("access-control-allow-origin") == origin
        allow_methods = resp.headers.get("access-control-allow-methods", "")
        for method in ("GET", "POST", "DELETE", "OPTIONS"):
            assert method in allow_methods
        allow_headers = resp.headers.get("access-control-allow-headers", "").lower()
        for hdr in (
            "authorization",
            "mcp-protocol-version",
            "mcp-session-id",
            "last-event-id",
            "x-unifi-api-key",
            "x-unifi-write-policy",
            "x-unifi-family-allow",
            "x-unifi-exclude",
        ):
            assert hdr in allow_headers

    async def test_post_exposes_session_id_and_www_authenticate(self, auth_http_client):
        origin = "https://app.example.test"
        env = {
            "MCP_BEARER_TOKEN": _TOKEN,
            "MCP_ALLOWED_ORIGINS": origin,
        }
        async with auth_http_client("bearer", env=env) as client:
            ok = await _post(client, headers={"Origin": origin}, authorization=f"Bearer {_TOKEN}")
            unauth = await _post(client, headers={"Origin": origin})
        assert ok.status_code == 200
        assert ok.headers.get("access-control-allow-origin") == origin
        exposed = ok.headers.get("access-control-expose-headers", "")
        assert "Mcp-Session-Id" in exposed
        assert "WWW-Authenticate" in exposed
        assert unauth.status_code == 401
        assert unauth.headers.get("access-control-allow-origin") == origin
        assert "WWW-Authenticate" in unauth.headers.get("access-control-expose-headers", "")

    async def test_disallowed_origin_is_rejected_and_gets_no_acao_when_guard_off(
        self, auth_http_client
    ):
        evil = "https://evil.example.test"
        async with auth_http_client("bearer", env={"MCP_BEARER_TOKEN": _TOKEN}) as client:
            opt = await client.options(
                "/mcp",
                headers={"Origin": evil, "Access-Control-Request-Method": "POST"},
            )
            post = await _post(client, headers={"Origin": evil}, authorization=f"Bearer {_TOKEN}")
        assert opt.status_code == 403
        assert post.status_code == 403

        env_off = {"MCP_BEARER_TOKEN": _TOKEN, "MCP_HOST_ORIGIN_PROTECTION": "off"}
        async with auth_http_client("bearer", env=env_off) as client:
            post_off = await _post(
                client, headers={"Origin": evil}, authorization=f"Bearer {_TOKEN}"
            )
        assert post_off.status_code == 200
        assert "access-control-allow-origin" not in post_off.headers

    async def test_well_known_protected_resource_allows_unlisted_browser_origin(
        self, auth_http_client
    ):
        unlisted = "https://browser-client.example.test"
        async with auth_http_client("oauth", env=_oauth_env()) as client:
            get_resp = await client.get(
                "/.well-known/oauth-protected-resource/mcp",
                headers={"Origin": unlisted},
            )
            opt_resp = await client.options(
                "/.well-known/oauth-protected-resource/mcp",
                headers={
                    "Origin": unlisted,
                    "Access-Control-Request-Method": "GET",
                },
            )
        assert get_resp.status_code == 200
        assert get_resp.headers.get_list("access-control-allow-origin") == ["*"]
        assert opt_resp.status_code == 200
        assert opt_resp.headers.get_list("access-control-allow-origin") == ["*"]


class TestAdditionalStartupWarnings:
    """Secondary short bearer token and header-mode plaintext startup warnings."""

    def test_short_secondary_bearer_token_warns_naming_secondary(self, monkeypatch):
        (line,) = _warnings(
            monkeypatch,
            MCP_AUTH_MODE="bearer",
            MCP_BEARER_TOKEN="a" * 32,
            MCP_BEARER_TOKEN_SECONDARY="short",
        )
        assert "MCP_BEARER_TOKEN_SECONDARY is shorter than 32 characters" in line
        assert "short" not in line.replace("shorter", "")

    def test_header_mode_none_auth_none_tls_non_loopback_warns(self, monkeypatch):
        monkeypatch.setenv("UNIFI_KEY_MODE", "header")
        lines = _warnings(monkeypatch, host="0.0.0.0", MCP_AUTH_MODE="none")  # noqa: S104
        assert any("UNIFI_KEY_MODE=header" in line and "X-UniFi-Api-Key" in line for line in lines)

    def test_header_mode_loopback_is_quiet(self, monkeypatch):
        monkeypatch.setenv("UNIFI_KEY_MODE", "header")
        assert _warnings(monkeypatch, host="127.0.0.1", MCP_AUTH_MODE="none") == []


def test_quote_rfc6750_escapes_quotes_backslashes_and_newlines():
    from unifi_fabric.transport_security import _quote_rfc6750

    assert _quote_rfc6750('bad "claim" \\ value\r\nnext') == 'bad \\"claim\\" \\\\ value  next'


def test_claim_rejection_challenge_includes_scopes_and_escapes_rfc6750():
    from unifi_fabric.transport_security import (
        ClaimRejectionMiddleware,
        StrictJWTVerifier,
        StrictRemoteAuthProvider,
    )

    verifier = StrictJWTVerifier(
        jwks_uri="https://idp.test/jwks",
        issuer="https://idp.test",
        audience="https://mcp.test/mcp",
    )
    provider = StrictRemoteAuthProvider(
        token_verifier=verifier,
        authorization_servers=["https://idp.test"],
        base_url="https://mcp.test",
        required_scopes=["fabric:read"],
        challenge_scopes=["fabric:read"],
    )
    provider.set_mcp_path("/mcp")
    mw = ClaimRejectionMiddleware(app=lambda s, r, se: None, provider=provider)
    header = mw._challenge('claim "exp" \\ invalid')
    assert 'error="invalid_token"' in header
    assert 'error_description="claim \\"exp\\" \\\\ invalid"' in header
    assert 'scope="fabric:read"' in header
    assert 'resource_metadata="https://mcp.test/.well-known/oauth-protected-resource/mcp"' in header
