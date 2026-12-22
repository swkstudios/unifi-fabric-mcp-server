"""Focused unit tests for config helpers, MCPTransportSettings, and Settings validators."""

from __future__ import annotations

import base64
import builtins
import os
import sys
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError
from pydantic_settings import SettingsError

from unifi_fabric import config as cfg


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith(("UNIFI_", "MCP_", "FASTMCP_")):
            monkeypatch.delenv(key, raising=False)


def _valid_b64_key(byte_val: int) -> str:
    return base64.urlsafe_b64encode(bytes([byte_val]) * 32).rstrip(b"=").decode("ascii")


def test_numeric_and_text_helpers() -> None:
    assert cfg.whole_number(True) is None
    assert cfg.whole_number(False) is None
    assert cfg.whole_number(1.5) is None
    assert cfg.whole_number("42") == 42
    assert cfg.whole_number("1_000") is None

    assert cfg._negative_whole_number(-7) == -7
    assert cfg._negative_whole_number(7) is None
    assert cfg._negative_whole_number(True) is None
    assert cfg._negative_whole_number("-3") == -3

    lone_surrogate = "\ud800"
    assert "UTF-8" in (cfg.api_base_url_problem(f"https://example.test/{lone_surrogate}") or "")
    assert "UTF-8" in (cfg.text_setting_problem(lone_surrogate) or "")
    assert "control character" in (cfg.text_setting_problem("abc\x00def") or "")
    assert "surrounding whitespace" in (cfg.text_setting_problem(" padded ") or "")

    assert cfg._json_type(True) == "boolean"
    assert cfg._json_type(3) == "number"
    assert cfg._json_type(3.14) == "number"
    assert cfg._json_type("x") == "string"
    assert cfg._json_type({}) == "object"
    assert cfg._json_type([]) == "array"
    assert cfg._json_type(None) == "null"
    assert cfg._json_type(object()) == "object"


def test_api_base_url_warning_handles_urlsplit_value_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cfg, "api_base_url_problem", lambda _u: None)
    assert cfg.api_base_url_warning("http://[::1:999999") is None


def test_strict_env_source_reraises_non_env_format_settings_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = cfg._StrictEnvSource(cfg.MCPTransportSettings)

    def _boom(_self: Any) -> dict[str, Any]:
        raise SettingsError("generic settings failure")

    monkeypatch.setattr(cfg.EnvSettingsSource, "__call__", _boom)
    with pytest.raises(SettingsError, match="generic settings failure"):
        source()


def test_normalize_sha256_fingerprint_edge_cases() -> None:
    valid_bytes = bytes(32)
    valid_b64 = base64.urlsafe_b64encode(valid_bytes).rstrip(b"=").decode("ascii")
    assert valid_b64 == "A" * 43
    assert cfg.normalize_sha256_fingerprint(valid_b64) == valid_bytes.hex()

    # Non-canonical base64url: trailing unused 2 pad bits are non-zero ("B" = 0b000001).
    assert cfg.normalize_sha256_fingerprint("A" * 42 + "B") is None
    assert cfg.normalize_sha256_fingerprint("not-a-fingerprint") is None
    assert cfg.normalize_sha256_fingerprint("aa:bb") is None


def test_normalize_san_entry_and_resolved_fastmcp_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert cfg.normalize_san_entry("") is None
    assert cfg.normalize_san_entry("no-colon") is None
    assert cfg.normalize_san_entry("DNS:") is None
    assert cfg.normalize_san_entry("DNS:.leading.example.test") is None
    assert cfg.normalize_san_entry("DNS:trailing.example.test.") is None
    assert cfg.normalize_san_entry("DNS:bad..example.test") is None
    assert cfg.normalize_san_entry("DNS:bad/path") is None
    assert cfg.normalize_san_entry("DNS:App.Example.Test") == "DNS:app.example.test"

    assert cfg.normalize_san_entry("URI:bad space") is None
    assert cfg.normalize_san_entry("URI:no-scheme-colon") is None
    assert cfg.normalize_san_entry("URI:1bad://host") is None
    assert cfg.normalize_san_entry("URI:SPIFFE://trust.test/ns/default/sa/app") == (
        "URI:spiffe://trust.test/ns/default/sa/app"
    )

    assert cfg.normalize_san_entry("IP:not-an-ip") is None
    assert cfg.normalize_san_entry("IP:2001:0db8::0001") == "IP:2001:db8::1"

    assert cfg.normalize_san_entry("email:bad space@example.test") is None
    assert cfg.normalize_san_entry("email:no-at-sign") is None
    assert cfg.normalize_san_entry("email:a@b@c.test") is None
    assert cfg.normalize_san_entry("email:User@Example.Test") == "email:user@example.test"

    assert cfg.normalize_san_entry("OTHER:value") is None

    # _resolved_fastmcp_transport fallback when fastmcp import fails.
    real_import = builtins.__import__

    def _no_fastmcp(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "fastmcp":
            raise ImportError("no fastmcp")
        return real_import(name, *args, **kwargs)

    monkeypatch.delitem(sys.modules, "fastmcp", raising=False)
    monkeypatch.setattr(builtins, "__import__", _no_fastmcp)
    assert cfg._resolved_fastmcp_transport() == "stdio"


def test_mcp_transport_settings_validator_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_MCP_CACHE_TTL", "   ")
    # Empty strings collapse to clean defaults.
    s = cfg.MCPTransportSettings(
        oauth_required_scopes="",
        oauth_authorization_servers="",
        host_origin_protection="",
        health_route="",
        allowed_origins="",
        allowed_hosts="",
        oauth_algorithm="",
        oauth_audience=None,
        auth_mode="",
        tls_mode="",
        tls_cert_reqs="",
        http_max_concurrency="",
        sse_max_connections="",
        tls_min_version="",
        tls_allowed_cns="",
        tls_allowed_sans="",
        tls_allowed_fingerprints="",
        oauth_require_mtls_binding="",
        health_port="",
    )
    assert s.oauth_required_scopes == []
    assert s.host_origin_protection is True
    assert s.health_route is False
    assert s.oauth_algorithm == "RS256"
    assert s.cache_ttl == 300
    assert s.tls_mode == "none"
    assert s.http_max_concurrency == 256
    assert s.sse_max_connections == 64
    assert s.tls_min_version == "1.2"
    assert s.oauth_require_mtls_binding is False

    # Negative cache_ttl via alias rejected.
    monkeypatch.setenv("UNIFI_MCP_CACHE_TTL", "-5")
    with pytest.raises(ValidationError):
        cfg.MCPTransportSettings()
    monkeypatch.delenv("UNIFI_MCP_CACHE_TTL", raising=False)

    # Non-dict passed to _resolve_file_secrets returns unchanged.
    assert cfg.MCPTransportSettings._resolve_file_secrets("raw") == "raw"

    # Multi-audience splitting vs single opaque audience (requires HTTP + OAuth mode).
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    oauth_base = {
        "auth_mode": "oauth",
        "oauth_jwks_uri": "https://idp.test/jwks",
        "oauth_issuer": "https://idp.test",
        "oauth_base_url": "https://mcp.example.test",
    }
    multi = cfg.MCPTransportSettings(**oauth_base, oauth_audience="aud-one, aud-two")
    assert multi.oauth_audiences() == ["aud-one", "aud-two"]
    single = cfg.MCPTransportSettings(**oauth_base, oauth_audience="aud with space")
    assert single.oauth_audiences() == "aud with space"
    monkeypatch.delenv("FASTMCP_TRANSPORT", raising=False)

    # Rejection cases covering every validator branch.
    bad_kwargs_list: list[dict[str, Any]] = [
        {"oauth_required_scopes": [123]},
        {"oauth_required_scopes": 'bad"scope'},
        {"oauth_required_scopes": 123},
        {"oauth_authorization_servers": "ftp://bad.example.test"},
        {"allowed_origins": [123]},
        {"allowed_origins": 123},
        {"allowed_origins": "https://app.example.test/with-path"},
        {"allowed_hosts": "bad/host"},
        {"oauth_jwks_uri": 123},
        {"oauth_jwks_uri": "http://remote.example.test/jwks"},
        {"oauth_issuer": "not-a-url"},
        {"oauth_algorithm": "HS256"},
        {"oauth_audience": 123},
        {"oauth_audience": "\ud800"},
        {"oauth_audience": "bad\x00aud"},
        {"oauth_audience": "aud-one, "},
        {"tls_certfile": 123},
        {"tls_certfile": " /tmp/padded.pem "},
        {"auth_mode": "basic"},
        {"tls_mode": "invalid"},
        {"tls_cert_reqs": "always"},
        {"http_max_concurrency": 0},
        {"sse_max_connections": 0},
        {"tls_min_version": "1.1"},
        {"tls_allowed_cns": 123},
        {"tls_allowed_cns": [123]},
        {"tls_allowed_cns": ["bad\x00cn"]},
        {"tls_allowed_sans": 123},
        {"tls_allowed_sans": [123]},
        {"tls_allowed_sans": ["not-a-san"]},
        {"tls_allowed_fingerprints": 123},
        {"tls_allowed_fingerprints": [123]},
        {"tls_allowed_fingerprints": ["not-a-fp"]},
        {"health_port": 70000},
    ]
    for kwargs in bad_kwargs_list:
        with pytest.raises(ValidationError):
            cfg.MCPTransportSettings(**kwargs)


def test_settings_validator_edge_cases() -> None:
    k1 = _valid_b64_key(1)
    k2 = _valid_b64_key(2)

    # Non-dict passed to before model validators returns unchanged.
    assert cfg.Settings._resolve_audit_file_secrets("raw") == "raw"
    assert cfg.Settings._resolve_key_providers("raw") == "raw"

    # Valid Settings with empty optional values and SecretStr audit keys.
    s = cfg.Settings(
        log_level="",
        audit_log_format="",
        audit_sink="",
        audit_level="",
        audit_log_mode="",
        audit_remote_url="",
        audit_log="",
        audit_hmac_key=SecretStr(k1),
        audit_chain_key=SecretStr(k2),
        preload="",
        background_tasks="",
        tool_mode="",
        api_base_url="",
        api_keys=None,
        paginate_max_pages="",
        audit_remote_retry_backoff_seconds="",
    )
    assert s.log_level == "INFO"
    assert s.audit_log_format == "json"
    assert s.preload == "none"
    assert s.background_tasks == "off"
    assert s.tool_mode == "discovery"
    assert s.audit_hmac_key_bytes() == bytes([1]) * 32
    assert s.audit_chain_key_bytes() == bytes([2]) * 32

    # Rejection cases for Settings validators.
    bad_settings: list[dict[str, Any]] = [
        {"write_policy": 123},
        {"write_policy": "invalid-policy"},
        {"request_timeout_seconds": "30"},
        {"log_level": "TRACE"},
        {"audit_log_format": "xml"},
        {"audit_sink": "syslog"},
        {"audit_level": "verbose"},
        {"audit_log_mode": "0777"},
        {"audit_sink": "file"},
        {"audit_sink": "stderr", "audit_log": "/var/log/unifi-audit.log"},
        {"audit_remote_retry_backoff_seconds": "0"},
        {"audit_remote_retry_backoff_seconds": "not-a-float"},
        {"audit_remote_retry_backoff_seconds": True},
        {"audit_remote_url": 123},
        {"audit_remote_url": " https://example.test/audit "},
        {"audit_remote_url": "https://example.test/audit"},
        {
            "audit_sink": "remote",
            "audit_log_format": "text",
            "audit_remote_url": "https://example.test/audit",
        },
        {"audit_sink": "remote", "audit_remote_url": "http://example.test/audit"},
        {"audit_hmac_identifiers": True},
        {"audit_log": 123},
        {"audit_log": " /tmp/padded.log "},
        {"audit_hmac_key": 123},
        {"audit_hmac_key": "too-short"},
        {"audit_hmac_key": "A" * 42 + "B"},
        {"audit_hmac_key": k1, "audit_chain_key": k1},
        {"audit_chain": True},
        {"audit_chain": True, "audit_chain_key": k2, "audit_log_format": "text"},
        {"audit_chain": True, "audit_chain_key": k2, "audit_sink": "stderr"},
        {"background_tasks": "maybe"},
        {"tool_mode": "unknown"},
        {"tool_mode": "codemode"},
        {"api_base_url": "ftp://bad.example.test"},
        {"api_keys": "not-a-list"},
        {"api_keys": ["not-a-dict"]},
        {"api_keys": [{"key": "k", "unknown_extra": 1}]},
        {"api_keys": [{"key": 123}]},
        {"max_retries": -1},
        {"max_retries": "abc"},
    ]
    for kwargs in bad_settings:
        with pytest.raises(ValidationError):
            cfg.Settings(**kwargs)
