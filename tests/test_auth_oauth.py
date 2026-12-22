"""OAuth 2.1 resource-server request-path tests — Phase 2 of the auth/transport/TLS matrix.

Where Phase 1 (``test_auth_http.py``) proved bearer auth on the *live* streamable-http
request path, this module does the same for ``MCP_AUTH_MODE=oauth``: it drives real MCP
``initialize`` requests through the server's in-process ASGI app and asserts on the HTTP
auth status the transport actually returns (200 accepted vs 401 rejected).

Design notes:

* Tokens are signed with FastMCP's bundled ``RSAKeyPair`` — the same JWT stack the
  ``JWTVerifier`` validates against (``joserfc``). No second JWT library (e.g. PyJWT) is
  introduced, so there is exactly one signing/verifying implementation under test.
* The production ``build_auth`` wires a **JWKS-URI** verifier. Tests serve the
  synthetic IdP document through ``httpx2.MockTransport`` inside the production
  capped JWKS client, so downloading/parsing/signature/claim checks all run without
  DNS, sockets or retries against an actual IdP.
* The harness (``auth_http_client`` factory + ``post_initialize``) is reused verbatim from
  Phase 1, imported below.

All IdP coordinates are obviously-synthetic ``.test`` hostnames; nothing here is a real
credential, endpoint, or secret.
"""

from __future__ import annotations

import pytest
from fastmcp.server.auth.providers.jwt import RSAKeyPair
from joserfc.jwk import RSAKey

# ``auth_http_client`` is provided suite-wide via tests/conftest.py (Phase 1 harness).
from tests.test_auth_http import post_initialize

# ---------------------------------------------------------------------------
# Synthetic IdP / resource-server descriptor
# ---------------------------------------------------------------------------

_ISSUER = "https://idp.test/realms/unifi"
_JWKS_URI = "https://idp.test/realms/unifi/protocol/openid-connect/certs"
_AUDIENCE = "unifi-fabric-mcp"
_RESOURCE_BASE_URL = "https://mcp.example.test"
_REQUIRED_SCOPE = "fabric:read"

# FastMCP mounts the streamable-http app at ``/mcp``; the RFC 9728 protected-resource
# metadata is therefore published at the *path-aware* well-known URI
# ``/.well-known/oauth-protected-resource/mcp`` — NOT the bare well-known path. This
# is the FastMCP 1348 behaviour, pinned empirically by the discovery tests below.
_MCP_PATH = "/mcp"
_DISCOVERY_PATH = "/.well-known/oauth-protected-resource/mcp"
_BARE_DISCOVERY_PATH = "/.well-known/oauth-protected-resource"

# One keypair signs every token in this module; its public half is served as the JWKS.
_KEYPAIR = RSAKeyPair.generate()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _oauth_env(**overrides: str) -> dict[str, str]:
    """The complete oauth resource-server descriptor env the Phase-0 validator requires."""
    env = {
        "MCP_OAUTH_ISSUER": _ISSUER,
        "MCP_OAUTH_JWKS_URI": _JWKS_URI,
        "MCP_OAUTH_AUDIENCE": _AUDIENCE,
        "MCP_OAUTH_BASE_URL": _RESOURCE_BASE_URL,
        "MCP_OAUTH_REQUIRED_SCOPES": _REQUIRED_SCOPE,
    }
    env.update(overrides)
    return env


def _jwks_document() -> dict:
    """JWKS advertising the test keypair's public key, built with FastMCP's own JWK stack."""
    return {"keys": [RSAKey.import_key(_KEYPAIR.public_key).as_dict()]}


def _bearer(
    *,
    issuer: str = _ISSUER,
    audience: str = _AUDIENCE,
    scopes: tuple[str, ...] = (_REQUIRED_SCOPE,),
    expires_in_seconds: int = 3600,
) -> str:
    """Sign a JWT with the module keypair and wrap it as an ``Authorization`` value."""
    token = _KEYPAIR.create_token(
        issuer=issuer,
        audience=audience,
        scopes=list(scopes),
        expires_in_seconds=expires_in_seconds,
    )
    return f"Bearer {token}"


async def _initialize_oauth(auth_http_client, authorization, *, env=None):
    """Drive real OAuth initialization using the synthetic IdP HTTP transport."""
    async with auth_http_client("oauth", env=env or _oauth_env(), jwks=_jwks_document()) as client:
        return await post_initialize(client, authorization=authorization)


# ---------------------------------------------------------------------------
# Accept path
# ---------------------------------------------------------------------------


class TestOAuthAccept:
    """A valid signed JWT (good issuer / audience / expiry / scopes) is accepted.

    Regression guard for the bearer-verification accept path: a valid signed JWT
    MUST verify to HTTP 200 on the live oauth request path. The synthetic IdP
    responds over the production JWKS client's mock transport. A future bump that
    breaks downloading keys or bearer verification therefore fails this assertion.
    """

    async def test_valid_signed_jwt_accepted(self, auth_http_client):
        resp = await _initialize_oauth(auth_http_client, _bearer())
        assert resp.status_code == 200, (
            f"valid signed JWT rejected with HTTP {resp.status_code}; expected 200 "
            "(bearer-verification accept-path regression)"
        )


# ---------------------------------------------------------------------------
# Reject path (security-load-bearing)
# ---------------------------------------------------------------------------


class TestOAuthReject:
    """Every malformed or non-conforming credential is rejected with 401 at the boundary.

    Each case is asserted through the live request path so the 401 originates from the
    real auth middleware, not from a verifier called in isolation.
    """

    @pytest.mark.parametrize(
        "authorization",
        [
            pytest.param(None, id="missing-header"),
            pytest.param("Bearer ", id="empty-token"),
            pytest.param("Bearer not-a-valid-jwt", id="malformed-token"),
            pytest.param(_bearer(expires_in_seconds=-1), id="expired"),
            pytest.param(_bearer(audience="wrong-audience"), id="wrong-audience"),
            pytest.param(_bearer(issuer="https://evil.test/realms/x"), id="wrong-issuer"),
        ],
    )
    async def test_invalid_token_rejected(self, auth_http_client, authorization):
        resp = await _initialize_oauth(auth_http_client, authorization)
        assert resp.status_code == 401

    async def test_missing_admission_scope_returns_403_insufficient_scope(self, auth_http_client):
        resp = await _initialize_oauth(auth_http_client, _bearer(scopes=()))
        assert resp.status_code == 403
        www_auth = resp.headers.get("www-authenticate", "")
        assert 'error="insufficient_scope"' in www_auth
        assert f'scope="{_REQUIRED_SCOPE}"' in www_auth
        assert f'resource_metadata="{_RESOURCE_BASE_URL}{_DISCOVERY_PATH}"' in www_auth


# ---------------------------------------------------------------------------
# Discovery — /.well-known/oauth-protected-resource (RFC 9728 / FastMCP 1348)
# ---------------------------------------------------------------------------


class TestOAuthDiscovery:
    """RemoteAuthProvider auto-serves the protected-resource metadata document."""

    async def test_protected_resource_metadata_published(self, auth_http_client):
        # No token needed: the discovery document is an unauthenticated GET.
        async with auth_http_client("oauth", env=_oauth_env()) as client:
            resp = await client.get(_DISCOVERY_PATH)
        assert resp.status_code == 200
        meta = resp.json()
        # The metadata names the upstream authorization server and this resource.
        servers = [s.rstrip("/") for s in meta["authorization_servers"]]
        assert _ISSUER in servers
        assert meta["resource"].rstrip("/") == f"{_RESOURCE_BASE_URL}{_MCP_PATH}"

    async def test_bare_well_known_path_matches_path_aware_metadata(self, auth_http_client):
        env = _oauth_env(MCP_OAUTH_WRITE_SCOPE="fabric:write")
        async with auth_http_client("oauth", env=env) as client:
            path_aware = await client.get(_DISCOVERY_PATH)
            bare = await client.get(_BARE_DISCOVERY_PATH)
        assert path_aware.status_code == 200
        assert bare.status_code == 200
        assert bare.json() == path_aware.json()
        assert bare.json()["scopes_supported"] == [_REQUIRED_SCOPE, "fabric:write"]

    async def test_sse_discovery_serves_bare_and_path_aware_with_write_scope(self, monkeypatch):
        import httpx

        from tests.test_auth_http import _BASE_URL, _server_app
        from unifi_fabric import server

        env = _oauth_env(
            FASTMCP_TRANSPORT="sse",
            MCP_OAUTH_WRITE_SCOPE="fabric:write",
        )
        with monkeypatch.context() as mp:
            _server_app(mp, auth_mode="oauth", env=env)
            app = server.mcp.http_app(transport="sse")
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url=_BASE_URL) as client:
                    path_aware = await client.get("/.well-known/oauth-protected-resource/sse")
                    bare = await client.get(_BARE_DISCOVERY_PATH)
        assert path_aware.status_code == 200
        assert bare.status_code == 200
        assert bare.json() == path_aware.json()
        assert bare.json()["resource"].rstrip("/") == f"{_RESOURCE_BASE_URL}/sse"
        assert bare.json()["scopes_supported"] == [_REQUIRED_SCOPE, "fabric:write"]


class TestOAuthHardeningLivePath:
    """Live ASGI checks for OAuth hardening (nbf leeway, scp fallback, typ rejection)."""

    async def test_nbf_within_60s_leeway_accepted_and_beyond_60s_rejected(self, auth_http_client):
        import time
        from unittest.mock import patch

        now = int(time.time())
        ok_token = _KEYPAIR.create_token(
            issuer=_ISSUER,
            audience=_AUDIENCE,
            scopes=[_REQUIRED_SCOPE],
            expires_in_seconds=600,
            additional_claims={"nbf": now + 45},
        )
        bad_token = _KEYPAIR.create_token(
            issuer=_ISSUER,
            audience=_AUDIENCE,
            scopes=[_REQUIRED_SCOPE],
            expires_in_seconds=600,
            additional_claims={"nbf": now + 61},
        )
        with patch("unifi_fabric.transport_security.time.time", return_value=float(now)):
            ok_resp = await _initialize_oauth(auth_http_client, f"Bearer {ok_token}")
            bad_resp = await _initialize_oauth(auth_http_client, f"Bearer {bad_token}")
        assert ok_resp.status_code == 200
        assert bad_resp.status_code == 401
        assert "claim 'nbf'" in bad_resp.json()["error_description"]

    async def test_scp_fallback_when_scope_is_empty_accepted_on_live_path(self, auth_http_client):
        import time

        from joserfc import jwt

        now = int(time.time())
        priv = RSAKey.import_key(_KEYPAIR.private_key.get_secret_value())
        tok = jwt.encode(
            {"alg": "RS256"},
            {
                "iss": _ISSUER,
                "aud": _AUDIENCE,
                "sub": "entra-user",
                "scope": "",
                "scp": [_REQUIRED_SCOPE],
                "iat": now,
                "exp": now + 600,
            },
            priv,
        )
        resp = await _initialize_oauth(auth_http_client, f"Bearer {tok}")
        assert resp.status_code == 200

    async def test_non_access_token_typ_rejected_on_live_path(self, auth_http_client):
        import time

        from joserfc import jwt

        now = int(time.time())
        priv = RSAKey.import_key(_KEYPAIR.private_key.get_secret_value())
        tok = jwt.encode(
            {"alg": "RS256", "typ": "secevent+jwt"},
            {
                "iss": _ISSUER,
                "aud": _AUDIENCE,
                "sub": "event",
                "scope": _REQUIRED_SCOPE,
                "iat": now,
                "exp": now + 600,
            },
            priv,
        )
        resp = await _initialize_oauth(auth_http_client, f"Bearer {tok}")
        assert resp.status_code == 401


class TestOAuthWriteStepUpAndCompliance:
    """MCP 2025-11-25 OAuth compliance: write step-up 403, exemptions, RFC 8707, audit."""

    @staticmethod
    async def _call_tool_http(
        client, *, session_id: str, authorization: str, name: str, arguments: dict
    ):
        from tests.test_auth_http import _STREAMABLE_HTTP_HEADERS

        headers = {
            **_STREAMABLE_HTTP_HEADERS,
            "Authorization": authorization,
            "mcp-session-id": session_id,
        }
        payload = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        return await client.post(_MCP_PATH, json=payload, headers=headers)

    async def test_write_step_up_403_and_audit_on_streamable_http(self, auth_http_client, tmp_path):
        import json

        audit_file = tmp_path / "oauth-step-up.jsonl"
        env = _oauth_env(
            MCP_OAUTH_WRITE_SCOPE="fabric:write",
            UNIFI_AUDIT_LOG=str(audit_file),
            UNIFI_AUDIT_CALLS="true",
        )
        read_token = _KEYPAIR.create_token(
            issuer=_ISSUER,
            audience=_AUDIENCE,
            subject="operator-read",
            scopes=[_REQUIRED_SCOPE],
            expires_in_seconds=600,
            additional_claims={"client_id": "mcp-client-1"},
        )
        write_token = _KEYPAIR.create_token(
            issuer=_ISSUER,
            audience=_AUDIENCE,
            subject="operator-write",
            scopes=[_REQUIRED_SCOPE, "fabric:write"],
            expires_in_seconds=600,
            additional_claims={"client_id": "mcp-client-2"},
        )
        async with auth_http_client("oauth", env=env, jwks=_jwks_document()) as client:
            init = await post_initialize(client, authorization=f"Bearer {read_token}")
            assert init.status_code == 200
            session_id = init.headers["mcp-session-id"]

            # Direct write tool -> 403 insufficient_scope with step-up scope union
            denied = await self._call_tool_http(
                client,
                session_id=session_id,
                authorization=f"Bearer {read_token}",
                name="delete_network",
                arguments={},
            )
            assert denied.status_code == 403
            www_auth = denied.headers.get("www-authenticate", "")
            assert 'error="insufficient_scope"' in www_auth
            assert 'scope="fabric:read fabric:write"' in www_auth
            assert f'resource_metadata="{_RESOURCE_BASE_URL}{_DISCOVERY_PATH}"' in www_auth
            body = denied.json()
            assert body["error"] == "insufficient_scope"
            assert "missing_api_key_header" not in denied.text

            # State-changing fabric_connector_get -> 403 insufficient_scope
            denied_get = await self._call_tool_http(
                client,
                session_id=session_id,
                authorization=f"Bearer {read_token}",
                name="fabric_connector_get",
                arguments={"path": "/proxy/protect/api/cameras/cam1/enable-control"},
            )
            assert denied_get.status_code == 403
            assert 'error="insufficient_scope"' in denied_get.headers.get("www-authenticate", "")

            # Discovery write dispatcher -> 403 insufficient_scope
            denied_dispatch = await self._call_tool_http(
                client,
                session_id=session_id,
                authorization=f"Bearer {read_token}",
                name="call_write_tool",
                arguments={"name": "delete_network", "arguments": {}},
            )
            assert denied_dispatch.status_code == 403
            assert 'error="insufficient_scope"' in denied_dispatch.headers.get(
                "www-authenticate", ""
            )

            # Read tool with read-only scope is NOT blocked by step-up (passes 403 gate)
            read_resp = await self._call_tool_http(
                client,
                session_id=session_id,
                authorization=f"Bearer {read_token}",
                name="list_tool_families",
                arguments={},
            )
            assert read_resp.status_code != 403

            # Same write tool with write scope passes step-up (does not return 403)
            init_w = await post_initialize(client, authorization=f"Bearer {write_token}")
            assert init_w.status_code == 200
            write_resp = await self._call_tool_http(
                client,
                session_id=init_w.headers["mcp-session-id"],
                authorization=f"Bearer {write_token}",
                name="delete_network",
                arguments={},
            )
            assert write_resp.status_code != 403

        raw_audit = audit_file.read_text(encoding="utf-8")
        assert read_token not in raw_audit
        assert write_token not in raw_audit
        records = [json.loads(line) for line in raw_audit.splitlines()]
        refusals = [
            r for r in records if r.get("event") == "audit" and r.get("outcome") == "refused"
        ]
        assert refusals, f"expected refused audit records, got {records}"
        assert any(
            r.get("tool") == "delete_network"
            and r.get("reason") == "other"
            and r.get("auth_mode") == "oauth"
            and r.get("oauth_sub") == "operator-read"
            and r.get("oauth_client_id") == "mcp-client-1"
            for r in refusals
        )

    async def test_sse_messages_write_step_up_returns_403(self, monkeypatch):
        import httpx
        import httpx2

        from tests.test_auth_http import _BASE_URL, _server_app
        from unifi_fabric import server
        from unifi_fabric.transport_security import capped_jwks_client

        env = _oauth_env(
            FASTMCP_TRANSPORT="sse",
            MCP_OAUTH_WRITE_SCOPE="fabric:write",
        )
        read_token = _KEYPAIR.create_token(
            issuer=_ISSUER,
            audience=_AUDIENCE,
            subject="sse-reader",
            scopes=[_REQUIRED_SCOPE],
            expires_in_seconds=600,
        )

        def serve_jwks(request):
            return httpx2.Response(200, json=_jwks_document())

        with monkeypatch.context() as mp:
            async with capped_jwks_client(inner=httpx2.MockTransport(serve_jwks)) as idp:
                mp.setattr(server, "capped_jwks_client", lambda: idp)
                _server_app(mp, auth_mode="oauth", env=env)
                app = server.mcp.http_app(transport="sse")
                async with app.router.lifespan_context(app):
                    transport = httpx.ASGITransport(app=app)
                    async with httpx.AsyncClient(transport=transport, base_url=_BASE_URL) as client:
                        resp = await client.post(
                            "/messages/?session_id=test-session",
                            headers={"Authorization": f"Bearer {read_token}"},
                            json={
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "tools/call",
                                "params": {"name": "delete_network", "arguments": {}},
                            },
                        )
        assert resp.status_code == 403
        www_auth = resp.headers.get("www-authenticate", "")
        assert 'error="insufficient_scope"' in www_auth
        assert 'scope="fabric:read fabric:write"' in www_auth
        assert (
            f'resource_metadata="{_RESOURCE_BASE_URL}/.well-known/oauth-protected-resource/sse"'
            in www_auth
        )

    async def test_health_and_options_ignore_bad_authorization_header(self, auth_http_client):
        env = _oauth_env(MCP_HEALTH_ROUTE="true")
        expired = _bearer(expires_in_seconds=-60)
        async with auth_http_client("oauth", env=env, jwks=_jwks_document()) as client:
            health_resp = await client.get("/health", headers={"Authorization": expired})
            opt_resp = await client.options(_MCP_PATH, headers={"Authorization": expired})
        assert health_resp.status_code == 200
        assert opt_resp.status_code != 401

    async def test_comma_separated_rfc8707_audience_accepted_and_unrelated_rejected(
        self, auth_http_client
    ):
        resource_uri = f"{_RESOURCE_BASE_URL}{_MCP_PATH}"
        env = _oauth_env(MCP_OAUTH_AUDIENCE=f"{resource_uri}, {_AUDIENCE}")
        async with auth_http_client("oauth", env=env, jwks=_jwks_document()) as client:
            r_uri = await post_initialize(client, authorization=_bearer(audience=resource_uri))
            r_legacy = await post_initialize(client, authorization=_bearer(audience=_AUDIENCE))
            r_bad = await post_initialize(
                client, authorization=_bearer(audience="https://other.test/mcp")
            )
        assert r_uri.status_code == 200
        assert r_legacy.status_code == 200
        assert r_bad.status_code == 401


class TestWriteScopeStepUpHostilePayloads:
    """Regression tests: WriteScopeStepUpMiddleware never 500s on hostile JSON or ToolError."""

    @pytest.mark.parametrize(
        "raw_body",
        [
            ("[" * 10000 + "]" * 10000).encode("ascii"),
            (b'{"jsonrpc":"2.0","id":' + b"1" * 5000 + b',"method":"tools/call"}'),
        ],
        ids=["deeply-nested-json", "oversized-integer-json"],
    )
    async def test_hostile_json_replays_without_http_500(self, raw_body):
        from fastmcp.server.auth import AccessToken
        from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

        from unifi_fabric.transport_security import WriteScopeStepUpMiddleware

        replayed: list[bytes] = []

        async def inner_app(scope, receive, send):
            chunks = []
            while True:
                msg = await receive()
                chunks.append(msg.get("body", b""))
                if not msg.get("more_body", False):
                    break
            replayed.append(b"".join(chunks))
            await send({"type": "http.response.start", "status": 400, "headers": []})
            await send({"type": "http.response.body", "body": b"bad request"})

        mw = WriteScopeStepUpMiddleware(
            inner_app,
            server=object(),
            write_scope=lambda: "fabric:write",
            required_scopes=["fabric:read"],
        )
        user = AuthenticatedUser(
            AccessToken(token="tok", client_id="c1", scopes=["fabric:read"], subject="u1")
        )
        sent: list[dict] = []
        delivered = False

        async def receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg):
            sent.append(msg)

        await mw(
            {"type": "http", "method": "POST", "path": "/mcp", "user": user, "headers": []},
            receive,
            send,
        )
        assert sent[0]["status"] == 400
        assert replayed == [raw_body]

    async def test_tool_error_during_classification_replays_without_http_500(self):
        import json

        from fastmcp.exceptions import ToolError
        from fastmcp.server.auth import AccessToken
        from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

        from unifi_fabric.transport_security import WriteScopeStepUpMiddleware

        class _FailingServer:
            async def get_tool(self, _name: str):
                raise ToolError("family_load_failed")

        replayed: list[bytes] = []

        async def inner_app(scope, receive, send):
            msg = await receive()
            replayed.append(msg.get("body", b""))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"handled"})

        mw = WriteScopeStepUpMiddleware(
            inner_app,
            server=_FailingServer(),
            write_scope=lambda: "fabric:write",
            required_scopes=["fabric:read"],
        )
        user = AuthenticatedUser(
            AccessToken(token="tok", client_id="c1", scopes=["fabric:read"], subject="u1")
        )
        raw_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "delete_network", "arguments": {}},
            }
        ).encode("utf-8")
        sent: list[dict] = []
        delivered = False

        async def receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg):
            sent.append(msg)

        await mw(
            {"type": "http", "method": "POST", "path": "/mcp", "user": user, "headers": []},
            receive,
            send,
        )
        assert sent[0]["status"] == 200
        assert replayed == [raw_body]
