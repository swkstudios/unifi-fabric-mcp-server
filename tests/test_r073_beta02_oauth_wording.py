"""Pin the documented precedence of non-OAuth startup setting errors."""

from pathlib import Path

import pytest

from unifi_fabric.config import MCPTransportSettings

ROOT = Path(__file__).resolve().parents[1]


def test_oauth_guide_documents_write_scope_error_precedence():
    guide = (ROOT / "docs/AUTH-OAUTH.md").read_text()
    assert "After earlier validation succeeds, the OAuth-settings error names" in guide
    assert "`MCP_OAUTH_WRITE_SCOPE` when it is set" in guide
    assert "bearer mode without a token names `MCP_BEARER_TOKEN`" in guide
    assert "otherwise it names the other settings found above" in guide


@pytest.mark.parametrize("write_scope", ["", "synthetic:write"])
@pytest.mark.parametrize("auth_mode", ["none", "bearer"])
def test_non_oauth_startup_error_names_the_applicable_settings(monkeypatch, write_scope, auth_mode):
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    with pytest.raises(ValueError) as error:
        MCPTransportSettings(
            auth_mode=auth_mode,
            bearer_token="synthetic-bearer-token" if auth_mode == "bearer" else "",
            oauth_issuer="https://idp.example.test",
            oauth_audience="synthetic-audience",
            oauth_write_scope=write_scope,
        )
    # Inspect the validator message; ValidationError.__str__ also prints the input fields.
    message = error.value.errors()[0]["msg"]
    if write_scope:
        assert "MCP_OAUTH_WRITE_SCOPE" in message
        assert "MCP_OAUTH_ISSUER" not in message
        assert "MCP_OAUTH_AUDIENCE" not in message
    else:
        assert "MCP_OAUTH_ISSUER" in message
        assert "MCP_OAUTH_AUDIENCE" in message
        assert "MCP_OAUTH_WRITE_SCOPE" not in message


@pytest.mark.parametrize("write_scope", ["", "synthetic:write"])
def test_missing_bearer_token_precedes_oauth_settings_errors(monkeypatch, write_scope):
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    with pytest.raises(ValueError) as error:
        MCPTransportSettings(
            auth_mode="bearer",
            bearer_token="",
            oauth_issuer="https://idp.example.test",
            oauth_write_scope=write_scope,
        )
    message = error.value.errors()[0]["msg"]
    assert "requires a non-empty MCP_BEARER_TOKEN" in message
    assert "MCP_OAUTH_WRITE_SCOPE" not in message
    assert "MCP_OAUTH_ISSUER" not in message
