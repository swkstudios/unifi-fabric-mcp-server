"""Settings fail fast on values that would hang, raise later, or misroute a key.

Covers duplicate API key labels, the integer lower bounds, and empty-string-as-unset
for every bool/int ``UNIFI_*`` setting (consistent with ``UNIFI_WRITE_POLICY``).
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from unifi_fabric import config, server
from unifi_fabric.config import Settings

_INT_ENV = {
    "UNIFI_MAX_CONCURRENCY": ("max_concurrency", 10),
    "UNIFI_CACHE_MAX_HOSTS": ("cache_max_hosts", 512),
    "UNIFI_CACHE_MAX_SITES": ("cache_max_sites", 2048),
    "UNIFI_PAGINATE_MAX_PAGES": ("paginate_max_pages", None),
    "UNIFI_CACHE_TTL_SECONDS": ("cache_ttl_seconds", 900),
}
_BOOL_ENV = {
    "UNIFI_REDACT_SECRETS": ("redact_secrets", False),
}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in [*_INT_ENV, *_BOOL_ENV, "UNIFI_API_KEY", "UNIFI_API_KEYS"]:
        monkeypatch.delenv(name, raising=False)


# --- duplicate API key labels -----------------------------------------------------


def test_duplicate_key_labels_fail_fast_listing_the_positions(monkeypatch):
    keys = [
        {"key": "sk-canary-a", "label": "acme"},
        {"key": "sk-canary-b", "label": "acme"},
        {"key": "sk-canary-c", "label": "globex"},
        {"key": "sk-canary-d", "label": "globex"},
        {"key": "sk-canary-e", "label": "solo"},
    ]
    monkeypatch.setenv("UNIFI_API_KEYS", json.dumps(keys))
    with pytest.raises(ValidationError) as exc:
        Settings()
    msg = str(exc.value)
    assert "duplicate key labels at entries 0, 1, 2, 3" in msg
    assert "'solo'" not in msg
    # Neither label nor key values are echoed.
    assert "acme" not in msg and "globex" not in msg
    assert "sk-canary" not in msg


def test_unique_key_labels_construct(monkeypatch):
    keys = [{"key": "sk-a", "label": "acme"}, {"key": "sk-b", "label": "globex"}]
    monkeypatch.setenv("UNIFI_API_KEYS", json.dumps(keys))
    assert [c.label for c in Settings().get_key_configs()] == ["acme", "globex"]


def test_duplicate_labels_rejected_on_direct_construction():
    with pytest.raises(ValidationError, match="duplicate key labels at entries 0, 1"):
        Settings(api_keys=[{"key": "k1", "label": "x"}, {"key": "k2", "label": "x"}])


def test_validation_errors_never_echo_key_values(monkeypatch):
    monkeypatch.setenv("UNIFI_API_KEYS", json.dumps([{"key": "sk-canary-z", "label": 7}]))
    with pytest.raises(ValidationError) as exc:
        Settings()
    assert "sk-canary-z" not in str(exc.value)


@pytest.mark.parametrize("legacy", [None, 0, 30, 600, "30", "1.5", "retired-value"])
def test_deprecated_request_deadline_cannot_restore_an_elapsed_cap(monkeypatch, legacy):
    assert Settings().request_timeout_seconds is None
    if legacy is None:
        assert Settings(request_timeout_seconds=None).request_timeout_seconds is None
    else:
        with pytest.raises(ValidationError, match="setting removed; delete it"):
            Settings(request_timeout_seconds=legacy)
        monkeypatch.setenv("UNIFI_REQUEST_TIMEOUT_SECONDS", str(legacy))
        with pytest.raises(ValidationError, match="setting removed; delete it"):
            Settings()


# --- LOW-4: integer lower bounds ------------------------------------------------------


@pytest.mark.parametrize(
    ("env", "value", "needle"),
    [
        ("UNIFI_MAX_CONCURRENCY", "0", "block every upstream request"),
        ("UNIFI_MAX_CONCURRENCY", "-3", "block every upstream request"),
        ("UNIFI_CACHE_MAX_HOSTS", "0", "host-cache write raise"),
        ("UNIFI_CACHE_MAX_SITES", "0", "site-cache write raise"),
        ("UNIFI_PAGINATE_MAX_PAGES", "0", "leave it unset for no page cap"),
        ("UNIFI_PAGINATE_MAX_PAGES", "-1", "leave it unset for no page cap"),
    ],
)
def test_below_one_fails_fast_with_actionable_message(monkeypatch, env, value, needle):
    monkeypatch.setenv(env, value)
    with pytest.raises(ValidationError) as exc:
        Settings()
    msg = str(exc.value)
    assert f"{env} must be >= 1: " in msg
    assert needle in msg


def test_negative_cache_ttl_fails_fast(monkeypatch):
    monkeypatch.setenv("UNIFI_CACHE_TTL_SECONDS", "-1")
    with pytest.raises(ValidationError, match=r"UNIFI_CACHE_TTL_SECONDS must be >= 0"):
        Settings()


def test_zero_cache_ttl_is_allowed(monkeypatch):
    monkeypatch.setenv("UNIFI_CACHE_TTL_SECONDS", "0")
    assert Settings().cache_ttl_seconds == 0


@pytest.mark.parametrize("env", sorted(_INT_ENV))
def test_non_integer_names_the_variable(monkeypatch, env):
    monkeypatch.setenv(env, "lots")
    with pytest.raises(ValidationError, match=rf"{env} must be a whole number"):
        Settings()


def test_bounds_also_apply_to_direct_construction():
    with pytest.raises(ValidationError, match="UNIFI_MAX_CONCURRENCY must be >= 1"):
        Settings(max_concurrency=0)


@pytest.mark.parametrize(
    ("env", "value"),
    [
        ("UNIFI_MAX_CONCURRENCY", "1"),
        ("UNIFI_CACHE_MAX_HOSTS", "1"),
        ("UNIFI_PAGINATE_MAX_PAGES", "1"),
        ("UNIFI_PAGINATE_MAX_PAGES", " 100000 "),
    ],
)
def test_lowest_valid_values_construct(monkeypatch, env, value):
    monkeypatch.setenv(env, value)
    field, _default = _INT_ENV[env]
    assert getattr(Settings(), field) == int(value)


# --- LOW-4: empty string means unset --------------------------------------------------


@pytest.mark.parametrize("value", ["", "   "])
@pytest.mark.parametrize("env", sorted({**_INT_ENV, **_BOOL_ENV}))
def test_empty_value_is_treated_as_unset(monkeypatch, env, value):
    monkeypatch.setenv(env, value)
    field, default = {**_INT_ENV, **_BOOL_ENV}[env]
    assert getattr(Settings(), field) == default


@pytest.mark.parametrize(
    ("env", "value", "expected"),
    [
        ("UNIFI_REDACT_SECRETS", "on", True),
        ("UNIFI_REDACT_SECRETS", " off ", False),
    ],
)
def test_set_bools_still_parse(monkeypatch, env, value, expected):
    monkeypatch.setenv(env, value)
    field, _default = _BOOL_ENV[env]
    assert getattr(Settings(), field) is expected


# ---------------------------------------------------------------------------
# Startup configuration messages: one period before the docs pointer, and a warning
# for a plain-http API base URL.
#
# * A settings error is printed as ``invalid configuration: <reason>. See
#   docs/CONFIGURATION.md``. A reason that ends with its own period printed ``..``.
# * ``UNIFI_API_BASE_URL`` may be ``http://`` (a local proxy or a test server), but to any
#   other host the API key then travels in cleartext: the startup gate says so, once.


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
