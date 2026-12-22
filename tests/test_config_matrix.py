"""Tests for the auth/transport/TLS config selector matrix (Phase 0).

Covers MCPTransportSettings validation (fail-closed) and the two pure builders
build_auth / build_uvicorn_config in server.py.
"""

from __future__ import annotations

import os
import ssl

import pytest
from pydantic import ValidationError

from unifi_fabric.config import MCPTransportSettings
from unifi_fabric.server import build_auth, build_uvicorn_config

HTTP = "streamable-http"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """Isolate every test from ambient MCP_*/FASTMCP_* configuration."""
    for k in list(os.environ):
        if k.startswith(("MCP_", "FASTMCP_")):
            monkeypatch.delenv(k, raising=False)
    yield


def _settings(monkeypatch, **env: str) -> MCPTransportSettings:
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return MCPTransportSettings()


# ---------------------------------------------------------------------------
# Valid combinations construct
# ---------------------------------------------------------------------------

VALID_CASES: dict[str, dict[str, str]] = {
    "default_none_stdio": {},
    "explicit_none": {"MCP_AUTH_MODE": "none"},
    "bearer_http": {"MCP_BEARER_TOKEN": "secret", "FASTMCP_TRANSPORT": HTTP},
    "explicit_bearer_http": {
        "MCP_AUTH_MODE": "bearer",
        "MCP_BEARER_TOKEN": "secret",
        "FASTMCP_TRANSPORT": HTTP,
    },
    "oauth_http": {
        "MCP_AUTH_MODE": "oauth",
        "MCP_OAUTH_ISSUER": "https://issuer.example",
        "MCP_OAUTH_JWKS_URI": "https://issuer.example/jwks",
        "MCP_OAUTH_AUDIENCE": "unifi-fabric",
        "MCP_OAUTH_BASE_URL": "https://mcp.example",
        "FASTMCP_TRANSPORT": HTTP,
    },
    "https_http": {
        "MCP_TLS_MODE": "https",
        "MCP_TLS_CERTFILE": "/c/cert.pem",
        "MCP_TLS_KEYFILE": "/c/key.pem",
        "FASTMCP_TRANSPORT": HTTP,
    },
    "mtls_http": {
        "MCP_TLS_MODE": "mtls",
        "MCP_TLS_CERTFILE": "/c/cert.pem",
        "MCP_TLS_KEYFILE": "/c/key.pem",
        "MCP_TLS_CA_CERTS": "/c/ca.pem",
        "MCP_TLS_CERT_REQS": "required",
        "FASTMCP_TRANSPORT": HTTP,
    },
}


@pytest.mark.parametrize("case", VALID_CASES.values(), ids=list(VALID_CASES))
def test_valid_combo_constructs(monkeypatch, case):
    cfg = _settings(monkeypatch, **case)
    assert cfg.auth_mode in ("none", "bearer", "oauth")
    assert cfg.tls_mode in ("none", "https", "mtls")


# ---------------------------------------------------------------------------
# Invalid combinations raise with a clear message (fail-closed validation)
# ---------------------------------------------------------------------------

INVALID_CASES: dict[str, tuple[dict[str, str], str]] = {
    "bearer_stdio_a2": ({"MCP_BEARER_TOKEN": "secret"}, "stdio"),
    "https_stdio_a2": (
        {"MCP_TLS_MODE": "https", "MCP_TLS_CERTFILE": "c", "MCP_TLS_KEYFILE": "k"},
        "stdio",
    ),
    "oauth_stdio_a2": (
        {
            "MCP_AUTH_MODE": "oauth",
            "MCP_OAUTH_ISSUER": "https://i",
            "MCP_OAUTH_JWKS_URI": "https://j",
            "MCP_OAUTH_AUDIENCE": "a",
            "MCP_OAUTH_BASE_URL": "https://b",
        },
        "stdio",
    ),
    "https_missing_key": (
        {"MCP_TLS_MODE": "https", "MCP_TLS_CERTFILE": "c", "FASTMCP_TRANSPORT": HTTP},
        "MCP_TLS_KEYFILE",
    ),
    "mtls_missing_ca": (
        {
            "MCP_TLS_MODE": "mtls",
            "MCP_TLS_CERTFILE": "c",
            "MCP_TLS_KEYFILE": "k",
            "FASTMCP_TRANSPORT": HTTP,
        },
        "MCP_TLS_CA_CERTS",
    ),
    "oauth_remote_http_jwks_rejected": (
        {
            "MCP_AUTH_MODE": "oauth",
            "MCP_OAUTH_ISSUER": "https://issuer.example",
            "MCP_OAUTH_JWKS_URI": "http://issuer.example/jwks",
            "MCP_OAUTH_AUDIENCE": "unifi-fabric",
            "MCP_OAUTH_BASE_URL": "https://mcp.example",
            "FASTMCP_TRANSPORT": HTTP,
        },
        "MCP_OAUTH_JWKS_URI must use https://",
    ),
    "oauth_missing_fields": (
        {
            "MCP_AUTH_MODE": "oauth",
            "MCP_OAUTH_ISSUER": "https://i",
            "FASTMCP_TRANSPORT": HTTP,
        },
        "MCP_OAUTH_JWKS_URI",
    ),
    "bearer_no_token": (
        {"MCP_AUTH_MODE": "bearer", "FASTMCP_TRANSPORT": HTTP},
        "MCP_BEARER_TOKEN",
    ),
    "bad_auth_enum": (
        {"MCP_AUTH_MODE": "bogus", "FASTMCP_TRANSPORT": HTTP},
        "MCP_AUTH_MODE must be one of",
    ),
    "bad_tls_enum": (
        {"MCP_TLS_MODE": "ftps", "FASTMCP_TRANSPORT": HTTP},
        "MCP_TLS_MODE must be one of",
    ),
    "bad_cert_reqs_enum": (
        {
            "MCP_TLS_MODE": "mtls",
            "MCP_TLS_CERTFILE": "c",
            "MCP_TLS_KEYFILE": "k",
            "MCP_TLS_CA_CERTS": "ca",
            "MCP_TLS_CERT_REQS": "maybe",
            "FASTMCP_TRANSPORT": HTTP,
        },
        "MCP_TLS_CERT_REQS must be one of",
    ),
}


@pytest.mark.parametrize(("env", "needle"), INVALID_CASES.values(), ids=list(INVALID_CASES))
def test_invalid_combo_raises(monkeypatch, env, needle):
    with pytest.raises(ValidationError) as exc:
        _settings(monkeypatch, **env)
    assert needle in str(exc.value)


# ---------------------------------------------------------------------------
# Backward compatibility + resolution semantics
# ---------------------------------------------------------------------------


def test_token_only_resolves_to_bearer(monkeypatch):
    cfg = _settings(monkeypatch, MCP_BEARER_TOKEN="secret", FASTMCP_TRANSPORT=HTTP)
    assert cfg.auth_mode == "bearer"


def test_no_token_resolves_to_none(monkeypatch):
    cfg = _settings(monkeypatch)
    assert cfg.auth_mode == "none"


@pytest.mark.parametrize(
    ("env", "expected_vars"),
    [
        (
            {"MCP_AUTH_MODE": "none", "MCP_BEARER_TOKEN": "secret", "FASTMCP_TRANSPORT": HTTP},
            ("MCP_BEARER_TOKEN",),
        ),
        (
            {
                "MCP_AUTH_MODE": "none",
                "MCP_BEARER_TOKEN_SECONDARY": "secret2",
                "FASTMCP_TRANSPORT": HTTP,
            },
            ("MCP_BEARER_TOKEN_SECONDARY",),
        ),
        (
            {
                "MCP_AUTH_MODE": "none",
                "MCP_BEARER_TOKEN": "secret1",
                "MCP_BEARER_TOKEN_SECONDARY": "secret2",
                "FASTMCP_TRANSPORT": HTTP,
            },
            ("MCP_BEARER_TOKEN", "MCP_BEARER_TOKEN_SECONDARY"),
        ),
        (
            {
                "MCP_AUTH_MODE": "oauth",
                "MCP_OAUTH_ISSUER": "https://issuer.example",
                "MCP_OAUTH_JWKS_URI": "https://issuer.example/jwks",
                "MCP_OAUTH_AUDIENCE": "unifi-fabric",
                "MCP_OAUTH_BASE_URL": "https://mcp.example",
                "MCP_BEARER_TOKEN": "secret",
                "FASTMCP_TRANSPORT": HTTP,
            },
            ("MCP_BEARER_TOKEN",),
        ),
        (
            {
                "MCP_AUTH_MODE": "oauth",
                "MCP_OAUTH_ISSUER": "https://issuer.example",
                "MCP_OAUTH_JWKS_URI": "https://issuer.example/jwks",
                "MCP_OAUTH_AUDIENCE": "unifi-fabric",
                "MCP_OAUTH_BASE_URL": "https://mcp.example",
                "MCP_BEARER_TOKEN_SECONDARY": "secret2",
                "FASTMCP_TRANSPORT": HTTP,
            },
            ("MCP_BEARER_TOKEN_SECONDARY",),
        ),
    ],
)
def test_non_bearer_mode_with_bearer_token_fails_closed(monkeypatch, env, expected_vars):
    with pytest.raises(ValidationError) as exc:
        _settings(monkeypatch, **env)
    msg = str(exc.value)
    for var in expected_vars:
        assert var in msg
    assert "MCP_AUTH_MODE=bearer" in msg


def test_dual_token_bearer_config_valid(monkeypatch):
    cfg = _settings(
        monkeypatch,
        MCP_AUTH_MODE="bearer",
        MCP_BEARER_TOKEN="primary-token",
        MCP_BEARER_TOKEN_SECONDARY="secondary-token",
        FASTMCP_TRANSPORT=HTTP,
    )
    assert cfg.auth_mode == "bearer"
    assert cfg.bearer_tokens == ("primary-token", "secondary-token")


def test_secondary_token_without_primary_fails_closed(monkeypatch):
    with pytest.raises(ValidationError) as exc:
        _settings(
            monkeypatch,
            MCP_BEARER_TOKEN_SECONDARY="secondary-only",
            FASTMCP_TRANSPORT=HTTP,
        )
    assert "MCP_BEARER_TOKEN" in str(exc.value)


def test_secondary_token_invalid_chars_names_variable_only(monkeypatch):
    bad = "bad secondary\nvalue"
    with pytest.raises(ValidationError) as exc:
        _settings(
            monkeypatch,
            MCP_AUTH_MODE="bearer",
            MCP_BEARER_TOKEN="primary-token",
            MCP_BEARER_TOKEN_SECONDARY=bad,
            FASTMCP_TRANSPORT=HTTP,
        )
    msg = str(exc.value)
    assert "MCP_BEARER_TOKEN_SECONDARY" in msg
    assert bad not in msg


# ---------------------------------------------------------------------------
# CSV parsing + oauth authorization-server default
# ---------------------------------------------------------------------------


def test_required_scopes_csv_parses(monkeypatch):
    cfg = _settings(
        monkeypatch,
        MCP_AUTH_MODE="oauth",
        MCP_OAUTH_ISSUER="https://i",
        MCP_OAUTH_JWKS_URI="https://j",
        MCP_OAUTH_AUDIENCE="a",
        MCP_OAUTH_BASE_URL="https://b",
        MCP_OAUTH_REQUIRED_SCOPES="read, write , net.admin",
        FASTMCP_TRANSPORT=HTTP,
    )
    assert cfg.oauth_required_scopes == ["read", "write", "net.admin"]


def test_authorization_servers_defaults_to_issuer(monkeypatch):
    cfg = _settings(
        monkeypatch,
        MCP_AUTH_MODE="oauth",
        MCP_OAUTH_ISSUER="https://issuer.example",
        MCP_OAUTH_JWKS_URI="https://j",
        MCP_OAUTH_AUDIENCE="a",
        MCP_OAUTH_BASE_URL="https://b",
        FASTMCP_TRANSPORT=HTTP,
    )
    assert cfg.oauth_authorization_servers == ["https://issuer.example"]


def test_authorization_servers_explicit_csv(monkeypatch):
    cfg = _settings(
        monkeypatch,
        MCP_AUTH_MODE="oauth",
        MCP_OAUTH_ISSUER="https://issuer.example",
        MCP_OAUTH_JWKS_URI="https://j",
        MCP_OAUTH_AUDIENCE="a",
        MCP_OAUTH_BASE_URL="https://b",
        MCP_OAUTH_AUTHORIZATION_SERVERS="https://as1.example, https://as2.example",
        FASTMCP_TRANSPORT=HTTP,
    )
    assert cfg.oauth_authorization_servers == [
        "https://as1.example",
        "https://as2.example",
    ]


# ---------------------------------------------------------------------------
# build_auth — one provider per mode
# ---------------------------------------------------------------------------


def test_build_auth_none(monkeypatch):
    cfg = _settings(monkeypatch, MCP_AUTH_MODE="none")
    assert build_auth(cfg) is None


def test_build_auth_bearer(monkeypatch):
    from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

    cfg = _settings(monkeypatch, MCP_BEARER_TOKEN="secret", FASTMCP_TRANSPORT=HTTP)
    auth = build_auth(cfg)
    assert isinstance(auth, StaticTokenVerifier)


def test_build_auth_oauth(monkeypatch):
    # oauth mode wires a resource-server provider (a RemoteAuthProvider over a
    # JWKS-backed JWTVerifier). Verifier construction is lazy, so no network call
    # happens here. This replaces the pre-Phase-2 NotImplementedError placeholder.
    from fastmcp.server.auth import RemoteAuthProvider

    cfg = _settings(
        monkeypatch,
        MCP_AUTH_MODE="oauth",
        MCP_OAUTH_ISSUER="https://i",
        MCP_OAUTH_JWKS_URI="https://j",
        MCP_OAUTH_AUDIENCE="a",
        MCP_OAUTH_BASE_URL="https://b",
        FASTMCP_TRANSPORT=HTTP,
    )
    auth = build_auth(cfg)
    assert isinstance(auth, RemoteAuthProvider)


# ---------------------------------------------------------------------------
# build_uvicorn_config — ssl kwargs per mode
# ---------------------------------------------------------------------------


def test_build_uvicorn_config_none(monkeypatch):
    cfg = _settings(monkeypatch)
    assert build_uvicorn_config(cfg) == {
        "access_log": False,
        "ws": "none",
        "limit_concurrency": 256,
        "server_header": False,
    }


def test_build_uvicorn_config_https(monkeypatch):
    cfg = _settings(
        monkeypatch,
        MCP_TLS_MODE="https",
        MCP_TLS_CERTFILE="/c/cert.pem",
        MCP_TLS_KEYFILE="/c/key.pem",
        MCP_TLS_KEY_PASSWORD="hunter2",
        FASTMCP_TRANSPORT=HTTP,
    )
    from unifi_fabric.tls import TLSInfoHTTPProtocol

    out = build_uvicorn_config(cfg)
    assert out["access_log"] is False
    assert out["ws"] == "none"
    assert out["limit_concurrency"] == 256
    assert out["server_header"] is False
    assert out["ssl_certfile"] == "/c/cert.pem"
    assert out["ssl_keyfile"] == "/c/key.pem"
    assert out["ssl_keyfile_password"] == "hunter2"
    assert callable(out["ssl_context_factory"])
    assert out["http"] is TLSInfoHTTPProtocol
    assert "ssl_ca_certs" not in out


def test_build_uvicorn_config_https_no_password(monkeypatch):
    cfg = _settings(
        monkeypatch,
        MCP_TLS_MODE="https",
        MCP_TLS_CERTFILE="/c/cert.pem",
        MCP_TLS_KEYFILE="/c/key.pem",
        FASTMCP_TRANSPORT=HTTP,
    )
    out = build_uvicorn_config(cfg)
    assert out["ssl_keyfile_password"] is None


def test_build_uvicorn_config_mtls(monkeypatch):
    cfg = _settings(
        monkeypatch,
        MCP_TLS_MODE="mtls",
        MCP_TLS_CERTFILE="/c/cert.pem",
        MCP_TLS_KEYFILE="/c/key.pem",
        MCP_TLS_CA_CERTS="/c/ca.pem",
        FASTMCP_TRANSPORT=HTTP,
    )
    out = build_uvicorn_config(cfg)
    assert out["ssl_certfile"] == "/c/cert.pem"
    assert out["ssl_keyfile"] == "/c/key.pem"
    assert out["ssl_ca_certs"] == "/c/ca.pem"
    assert out["ssl_cert_reqs"] == ssl.CERT_REQUIRED


# ---------------------------------------------------------------------------
# Hardened mTLS & loopback health port config matrix
# ---------------------------------------------------------------------------


def _mtls_env(**extra: str) -> dict[str, str]:
    return {
        "FASTMCP_TRANSPORT": HTTP,
        "MCP_TLS_MODE": "mtls",
        "MCP_TLS_CERTFILE": "/c/cert.pem",
        "MCP_TLS_KEYFILE": "/c/key.pem",
        "MCP_TLS_CA_CERTS": "/c/ca.pem",
        **extra,
    }


def _oauth_mtls_env(**extra: str) -> dict[str, str]:
    return {
        **_mtls_env(),
        "MCP_AUTH_MODE": "oauth",
        "MCP_OAUTH_ISSUER": "https://idp.example.com",
        "MCP_OAUTH_JWKS_URI": "https://idp.example.com/jwks",
        "MCP_OAUTH_AUDIENCE": "https://mcp.example.com",
        "MCP_OAUTH_BASE_URL": "https://mcp.example.com",
        **extra,
    }


def test_mtls_allowlists_and_normalization(monkeypatch):
    raw_hex = "ab" * 32
    import base64

    b64 = base64.urlsafe_b64encode(bytes.fromhex(raw_hex)).rstrip(b"=").decode("ascii")
    colon_hex = "SHA256:" + ":".join(["CD"] * 32)
    cfg = _settings(
        monkeypatch,
        **_mtls_env(
            MCP_TLS_MIN_VERSION=" 1.3 ",
            MCP_TLS_CRL_FILE="/c/crl.pem",
            MCP_TLS_ALLOWED_CNS="gw-a, gw-b",
            MCP_TLS_ALLOWED_SANS=(
                "dns:API.Example.COM, URI:SPIFFE://trust.example/ns/Prod/sa/App, "
                "ip:2001:0db8:0000:0000:0000:0000:0000:0001, EMAIL:Ops@Example.COM"
            ),
            MCP_TLS_ALLOWED_FINGERPRINTS=f"{colon_hex}, {b64}",
            MCP_HEALTH_ROUTE="on",
            MCP_HEALTH_PORT="8081",
        ),
    )
    assert cfg.tls_min_version == "1.3"
    assert cfg.tls_crl_file == "/c/crl.pem"
    assert cfg.tls_allowed_cns == ["gw-a", "gw-b"]
    assert cfg.tls_allowed_sans == [
        "DNS:api.example.com",
        "URI:spiffe://trust.example/ns/Prod/sa/App",
        "IP:2001:db8::1",
        "email:ops@example.com",
    ]
    assert cfg.tls_allowed_fingerprints == ["cd" * 32, raw_hex]
    assert cfg.health_port == 8081


def test_oauth_require_mtls_binding_valid_combo(monkeypatch):
    cfg = _settings(monkeypatch, **_oauth_mtls_env(MCP_OAUTH_REQUIRE_MTLS_BINDING="true"))
    assert cfg.oauth_require_mtls_binding is True
    provider = build_auth(cfg)
    assert provider is not None
    assert provider.token_verifier.mtls_enabled is True
    assert provider.token_verifier.require_mtls_binding is True


@pytest.mark.parametrize(
    ("env", "needle"),
    [
        # MCP_TLS_MIN_VERSION invalid or set with tls_mode=none
        ({"FASTMCP_TRANSPORT": HTTP, "MCP_TLS_MIN_VERSION": "1.2"}, "MCP_TLS_MIN_VERSION"),
        ({"FASTMCP_TRANSPORT": HTTP, "MCP_TLS_MIN_VERSION": "1.3"}, "MCP_TLS_MIN_VERSION"),
        (_mtls_env(MCP_TLS_MIN_VERSION="1.1"), "MCP_TLS_MIN_VERSION"),
        # mTLS-only settings rejected when tls_mode != mtls
        ({"FASTMCP_TRANSPORT": HTTP, "MCP_TLS_CRL_FILE": "/c/crl.pem"}, "MCP_TLS_CRL_FILE"),
        (
            {
                "FASTMCP_TRANSPORT": HTTP,
                "MCP_TLS_MODE": "https",
                "MCP_TLS_CERTFILE": "/c/cert.pem",
                "MCP_TLS_KEYFILE": "/c/key.pem",
                "MCP_TLS_ALLOWED_CNS": "gw-a",
            },
            "MCP_TLS_ALLOWED_CNS",
        ),
        (
            {
                "FASTMCP_TRANSPORT": HTTP,
                "MCP_TLS_MODE": "https",
                "MCP_TLS_CERTFILE": "/c/cert.pem",
                "MCP_TLS_KEYFILE": "/c/key.pem",
                "MCP_TLS_ALLOWED_SANS": "DNS:a.example.com",
            },
            "MCP_TLS_ALLOWED_SANS",
        ),
        (
            {
                "FASTMCP_TRANSPORT": HTTP,
                "MCP_TLS_MODE": "https",
                "MCP_TLS_CERTFILE": "/c/cert.pem",
                "MCP_TLS_KEYFILE": "/c/key.pem",
                "MCP_TLS_ALLOWED_FINGERPRINTS": "ab" * 32,
            },
            "MCP_TLS_ALLOWED_FINGERPRINTS",
        ),
        # Malformed CN / SAN / fingerprint entries
        (_mtls_env(MCP_TLS_ALLOWED_CNS="gw-a,,gw-b"), "MCP_TLS_ALLOWED_CNS"),
        (_mtls_env(MCP_TLS_ALLOWED_CNS="bad\x07cn"), "MCP_TLS_ALLOWED_CNS"),
        (_mtls_env(MCP_TLS_ALLOWED_SANS="badentry"), "MCP_TLS_ALLOWED_SANS"),
        (_mtls_env(MCP_TLS_ALLOWED_SANS="FOO:bar"), "MCP_TLS_ALLOWED_SANS"),
        (_mtls_env(MCP_TLS_ALLOWED_SANS="IP:not-an-ip"), "MCP_TLS_ALLOWED_SANS"),
        (_mtls_env(MCP_TLS_ALLOWED_SANS="email:not-an-email"), "MCP_TLS_ALLOWED_SANS"),
        (_mtls_env(MCP_TLS_ALLOWED_SANS="URI:no-scheme"), "MCP_TLS_ALLOWED_SANS"),
        (_mtls_env(MCP_TLS_ALLOWED_FINGERPRINTS="not-a-hash"), "MCP_TLS_ALLOWED_FINGERPRINTS"),
        (_mtls_env(MCP_TLS_ALLOWED_FINGERPRINTS="ab" * 16), "MCP_TLS_ALLOWED_FINGERPRINTS"),
        # MCP_OAUTH_REQUIRE_MTLS_BINDING requires oauth + mtls
        (_mtls_env(MCP_OAUTH_REQUIRE_MTLS_BINDING="true"), "MCP_OAUTH_REQUIRE_MTLS_BINDING"),
        (
            {
                "FASTMCP_TRANSPORT": HTTP,
                "MCP_AUTH_MODE": "oauth",
                "MCP_OAUTH_ISSUER": "https://idp.example.com",
                "MCP_OAUTH_JWKS_URI": "https://idp.example.com/jwks",
                "MCP_OAUTH_AUDIENCE": "https://mcp.example.com",
                "MCP_OAUTH_BASE_URL": "https://mcp.example.com",
                "MCP_TLS_MODE": "https",
                "MCP_TLS_CERTFILE": "/c/cert.pem",
                "MCP_TLS_KEYFILE": "/c/key.pem",
                "MCP_OAUTH_REQUIRE_MTLS_BINDING": "true",
            },
            "MCP_OAUTH_REQUIRE_MTLS_BINDING",
        ),
        # MCP_HEALTH_PORT validation
        ({"FASTMCP_TRANSPORT": HTTP, "MCP_HEALTH_PORT": "8081"}, "MCP_HEALTH_ROUTE"),
        (
            {"FASTMCP_TRANSPORT": "stdio", "MCP_HEALTH_ROUTE": "on", "MCP_HEALTH_PORT": "8081"},
            "stdio",
        ),
        (
            {"FASTMCP_TRANSPORT": HTTP, "MCP_HEALTH_ROUTE": "on", "MCP_HEALTH_PORT": "0"},
            "MCP_HEALTH_PORT",
        ),
        (
            {"FASTMCP_TRANSPORT": HTTP, "MCP_HEALTH_ROUTE": "on", "MCP_HEALTH_PORT": "70000"},
            "MCP_HEALTH_PORT",
        ),
    ],
)
def test_mtls_and_health_port_invalid_configs_fail_closed(monkeypatch, env, needle):
    with pytest.raises(ValidationError) as exc:
        _settings(monkeypatch, **env)
    assert needle in str(exc.value)
