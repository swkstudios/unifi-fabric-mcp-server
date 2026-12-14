"""Startup configuration messages: one period before the docs pointer, and a warning
for a plain-http API base URL.

* A settings error is printed as ``invalid configuration: <reason>. See
  docs/CONFIGURATION.md``. A reason that ends with its own period printed ``..``.
* ``UNIFI_API_BASE_URL`` may be ``http://`` (a local proxy or a test server), but to any
  other host the API key then travels in cleartext: the startup gate says so, once.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from pydantic import ValidationError

from unifi_fabric import config, server
from unifi_fabric.config import Settings

CONFIG_SOURCE = Path(config.__file__).resolve()
DOCS_SUFFIX = ". See docs/CONFIGURATION.md"


# --- one period before the docs pointer ------------------------------------------------------


def _line(**settings: object) -> str:
    with pytest.raises(ValidationError) as caught:
        Settings(**settings)  # type: ignore[arg-type]
    return server._configuration_error_line(caught.value)


def test_the_removed_setting_error_has_one_period_before_the_docs_pointer() -> None:
    line = _line(request_timeout_seconds=30)
    assert "UNIFI_REQUEST_TIMEOUT_SECONDS setting removed; delete it from configuration" in line
    assert ".." not in line, line
    assert line.endswith("cancellation" + DOCS_SUFFIX), line


def _trailing_text(node: ast.expr) -> str | None:
    """The literal text an error message expression ends with, when it is known."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr) and node.values:
        return _trailing_text(node.values[-1])
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _trailing_text(node.right)
    return None


def _messages_ending_with_a_period() -> list[str]:
    tree = ast.parse(CONFIG_SOURCE.read_text(encoding="utf-8"))
    found: list[str] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call)):
            continue
        call = node.exc
        if not (isinstance(call.func, ast.Name) and call.func.id == "ValueError" and call.args):
            continue
        text = _trailing_text(call.args[0])
        if text is not None and text.rstrip().endswith("."):
            found.append(f"config.py:{node.lineno}: ...{text.rstrip()[-40:]}")
    return found


def test_no_settings_error_ends_with_its_own_period() -> None:
    # Every settings error is printed with ". See docs/CONFIGURATION.md" appended.
    assert _messages_ending_with_a_period() == []


@pytest.mark.parametrize(
    "settings",
    [
        {"request_timeout_seconds": 30},
        {"api_base_url": "ftp://api.ui.com"},
        {"connector_max_rpm": 0},
    ],
)
def test_a_settings_error_line_never_doubles_the_period(settings: dict[str, object]) -> None:
    line = _line(**settings)
    assert line.startswith("unifi-fabric-mcp: invalid configuration: ")
    assert ".." not in line, line
    assert line.endswith(DOCS_SUFFIX)


# --- a plain-http API base URL warns at startup ---------------------------------------------


def _startup_stderr(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], url: str
) -> str:
    """What the startup gate writes to stderr for a server configured with ``url``."""
    monkeypatch.setattr(config, "_startup_warned", set(), raising=False)
    assert Settings(api_key="k" * 24, api_base_url=url).api_base_url == url  # an accepted value
    capsys.readouterr()
    config.startup_gate({"UNIFI_API_KEY": "k" * 24, "UNIFI_API_BASE_URL": url})
    return capsys.readouterr().err


@pytest.mark.parametrize(
    "url",
    [
        "http://api.ui.com",
        "HTTP://api.ui.com",
        "http://unifi-proxy.example.test:8080",
        "http://192.0.2.10:8443/base",
    ],
)
def test_a_plain_http_base_url_warns_at_startup(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], url: str
) -> None:
    err = _startup_stderr(monkeypatch, capsys, url)
    lines = [line for line in err.splitlines() if "UNIFI_API_BASE_URL" in line]
    assert len(lines) == 1, err
    line = lines[0]
    assert line.startswith("unifi-fabric-mcp: WARNING: UNIFI_API_BASE_URL uses plain http://")
    assert "API key" in line and "cleartext" in line
    assert "https://" in line  # the fix
    assert "k" * 24 not in line


@pytest.mark.parametrize(
    "url",
    [
        "https://api.ui.com",
        "https://unifi-proxy.example.test:8443",
        "http://127.0.0.1:8080",
        "http://localhost:9000",
        "http://[::1]:9000",
    ],
)
def test_https_and_loopback_base_urls_do_not_warn(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], url: str
) -> None:
    assert "UNIFI_API_BASE_URL" not in _startup_stderr(monkeypatch, capsys, url)


def test_the_warning_is_printed_once_per_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The gate runs in the entrypoint and again in the server's main.
    monkeypatch.setattr(config, "_startup_warned", set(), raising=False)
    environ = {"UNIFI_API_BASE_URL": "http://unifi-proxy.example.test:8080"}
    capsys.readouterr()
    config.startup_gate(environ)
    config.startup_gate(environ)
    assert capsys.readouterr().err.count("UNIFI_API_BASE_URL uses plain http://") == 1


@pytest.mark.parametrize("value", ["", "   ", "not a url", "http://", "http://[::1", "ftp://x"])
def test_an_unset_or_refused_value_prints_no_warning(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    # A malformed value is the settings load's error to report, not a warning.
    monkeypatch.setattr(config, "_startup_warned", set(), raising=False)
    capsys.readouterr()
    config.startup_gate({"UNIFI_API_BASE_URL": value})
    config.startup_gate({})
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "LOCALHOST",
        "app.localhost",
        "127.0.0.1",
        "127.8.9.1",
        "[::1]",
        "::1",
        "192.0.2.10",
        "api.ui.com",
        "localhost.example.test",
        "198.51.100.7",
        "",
    ],
)
def test_the_loopback_rule_is_the_transport_rule(host: str) -> None:
    from unifi_fabric.transport_security import is_loopback_host

    assert config._is_loopback_host(host) == is_loopback_host(host)


def test_the_warning_never_echoes_the_url() -> None:
    from unifi_fabric.config import api_base_url_warning

    line = api_base_url_warning("http://unifi-proxy.example.test:8080/secret-path-segment")
    assert line is not None
    assert "unifi-proxy.example.test" not in line and "secret-path-segment" not in line
    assert api_base_url_warning("https://api.ui.com") is None
    assert api_base_url_warning("http://127.0.0.1:8080") is None


@pytest.mark.parametrize(
    "url",
    [
        "http://user:hunter2@proxy.example.test:8080",
        "http://proxy.example.test/?key=abc",
        "http://proxy.example.test:8080/#frag",
    ],
)
def test_a_refused_url_has_no_cleartext_warning(url):
    assert config.api_base_url_problem(url) is not None
    assert config.api_base_url_warning(url) is None


def test_cache_ttl_description_matches_the_private_tools_list_hint(monkeypatch):
    from unifi_fabric.config import MCPTransportSettings

    description = MCPTransportSettings.model_fields["cache_ttl"].description or ""
    assert "private cache hint" in description
    assert "public cache hint" not in description
    monkeypatch.setenv("UNIFI_MCP_CACHE_TTL", "300")
    monkeypatch.setattr(server.mcp._mcp_server, "cache_hints", {})  # noqa: SLF001
    monkeypatch.setattr(server, "_mcp_transport", None)
    monkeypatch.setattr(server, "_cache_ttl", None)
    monkeypatch.setattr(server.mcp, "auth", server.mcp.auth)
    server._configure_transport()  # noqa: SLF001
    hint = server.mcp._mcp_server.cache_hints["tools/list"]  # noqa: SLF001
    assert hint.scope == "private"
    assert f"{hint.scope} cache hint" in description
    assert hint.ttl_ms == 300_000
