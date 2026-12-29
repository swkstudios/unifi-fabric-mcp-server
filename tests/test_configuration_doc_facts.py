"""docs/CONFIGURATION.md states what the code does (v0.7.3 redo, package D1).

Each test pins one fact of the page to the code path it describes, in both directions where
the page lists something the code also lists. The row ids are those of the redo plan.
"""

from __future__ import annotations

import hashlib
import inspect
import re
from pathlib import Path

import pytest

from unifi_fabric import (
    api_sources,
    audit,
    audit_vocabulary,
    header_credentials,
    policy,
    read_post_routes,
    redaction,
    secret_scrub,
    server,
    tracing,
)
from unifi_fabric import request_policy as rp
from unifi_fabric.catalog.membership import family_index
from unifi_fabric.config import MCPTransportSettings, Settings, startup_gate
from unifi_fabric.contracts import EffectivePolicy
from unifi_fabric.families import ALL_FAMILIES
from unifi_fabric.families.mobility import mobility

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "CONFIGURATION.md").read_text()


def _between(start: str, end: str) -> str:
    """The text of the page from ``start`` up to the next ``end`` (both must exist once)."""
    assert DOC.count(start) == 1, start
    head = DOC.split(start, 1)[1]
    assert end in head, end
    return start + head.split(end, 1)[0]


def _env_names() -> list[str]:
    names = [f"UNIFI_{field.upper()}" for field in Settings.model_fields]
    for field, info in MCPTransportSettings.model_fields.items():
        alias = info.validation_alias
        names.append(alias.upper() if isinstance(alias, str) else f"MCP_{field.upper()}")
    return [*names, "UNIFI_KEY_MODE"]


# ----------------------------------------------------------------------------- DF-M5


def _refuses_blank(monkeypatch: pytest.MonkeyPatch, name: str) -> bool:
    import os

    for key in [k for k in os.environ if k.startswith(("UNIFI_", "MCP_", "FASTMCP_"))]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("UNIFI_API_KEY", "k" * 20)
    monkeypatch.setenv(name, "  ")
    env = dict(os.environ)
    try:
        startup_gate(env)
        header_credentials.key_mode(env)
        Settings()
        MCPTransportSettings()
    except (SystemExit, header_credentials.StartupRefusal, ValueError):
        return True
    return False


def test_the_settings_that_refuse_a_blank_value_are_the_ones_the_page_lists(monkeypatch) -> None:
    sentence = _between("Five settings refuse a blank value instead", "`MCP_OAUTH_AUDIENCE`")
    listed = set(re.findall(r"`((?:UNIFI|MCP)_[A-Z_]+)`", sentence))
    refusing = {name for name in _env_names() if _refuses_blank(monkeypatch, name)}
    assert (
        refusing
        == listed
        == {
            "UNIFI_WRITE_POLICY",
            "UNIFI_WRITE_EXCEPTIONS",
            "UNIFI_FAMILY_ALLOW",
            "UNIFI_EXCLUDE",
            "UNIFI_KEY_MODE",
        }
    )


# ----------------------------------------------------------------------------- DF-M10


def _read_post_needle(template: str) -> str:
    if "/system-log/" in template:
        return f"`{template.rsplit('/', 1)[1]}`"
    for part in ("traffic-flows", "stat/session", "stat/report", "isp-metrics"):
        if part in template:
            return part
    raise AssertionError(f"name the new read-POST route in docs/CONFIGURATION.md: {template}")


def test_every_read_post_route_is_named_in_the_dry_run_section() -> None:
    section = _between("### Dry-run behavior", "### API-source selection")
    routes = [route.template for route in read_post_routes.READ_POST_ROUTES]
    assert f"the {len(routes)} query routes" in section
    for template in routes:
        assert _read_post_needle(template) in section, template
    for command in read_post_routes.READ_COMMANDS:
        assert f'"{command.command}"' in section, command


def test_the_read_only_mode_section_does_not_shorten_the_allowlist() -> None:
    section = _between("### Read-only mode details", "## Write switches")
    assert "nine Network v2 system-log queries" in section
    assert len([r for r in read_post_routes.READ_POST_ROUTES if "/system-log/" in r.template]) == 9


# ----------------------------------------------------------------------------- DF-M11


def test_audit_reason_is_a_closed_code_and_the_text_goes_to_the_log() -> None:
    assert audit_vocabulary.reason_code("unlisted_reason_code") == (
        "other",
        "unlisted_reason_code",
    )
    assert audit_vocabulary.reason_code("some argument check text")[0] == "other"
    paragraph = _between("Point `UNIFI_AUDIT_LOG` at a file path", "Other outcomes include")
    assert "closed vocabulary" in paragraph and "`other`" in paragraph
    assert "it is the refusal message" not in paragraph
    assert "`required_body_fields`" not in paragraph


# ----------------------------------------------------------------------------- DF-L16


def test_the_free_text_audit_fields_are_named() -> None:
    section = _between("### Audit record fields", "### Remote audit sink")
    free = {
        "body": "audit",
        "arguments": "call",
        "message": "error",
    }
    for field, event in free.items():
        assert field in audit.EVENT_FIELDS[event]["optional"], (field, event)
        assert f"`{field}`" in section.split("`path` keeps its shape")[0], field
    assert "nothing the caller typed or the upstream returned reaches the record as free text" in (
        section
    )
    assert "UNIFI_AUDIT_LEVEL=debug" in section.split("`path` keeps its shape")[0]


# ----------------------------------------------------------------------------- DF-L13


def test_the_exclude_selectors_the_page_lists_are_accepted_and_the_three_part_form_is_not() -> None:
    paragraph = _between("Select an app (`network`)", "An access level\nfollows")
    selectors = [token for token in re.findall(r"`([^`]+)`", paragraph) if "<" not in token]
    assert {"network/write", "protect/write", "*/write", "network/private"} <= set(selectors)
    for selector in selectors:
        assert policy.parse_exclude(f"source:{selector}", None) == (f"source:{selector}",), selector
    with pytest.raises(policy._GrammarError):
        policy.parse_exclude("source:network/private/write", None)
    assert "network/private/write" not in api_sources.valid_selectors()
    assert DOC.count("network/private/write") == 1  # only as the example that is refused


# ----------------------------------------------------------------------------- DF-L14


def test_a_write_policy_header_hides_no_tool_from_the_list() -> None:
    evaluator = next(
        m for m in server.mcp.middleware if isinstance(m, rp.RequestPolicyMiddleware)
    ).evaluator
    catalog = evaluator.catalog()
    operator = EffectivePolicy("allow", (), frozenset(ALL_FAMILIES), frozenset())

    def headers(name: str) -> list[str] | None:
        return ["deny"] if name.lower() == policy.WRITE_POLICY_HEADER else None

    effective, _ignored = rp.tighten(headers, operator, catalog)
    assert effective.write_policy == "deny"
    assert policy.exposed_names(effective, catalog) == policy.exposed_names(operator, catalog)
    section = _between("## Request policy headers", "## Tool catalog mode")
    assert "`X-UniFi-Write-Policy: deny` does not hide any tool" in section
    assert (
        "`tools/list` and `search_tools` list only the\ntools the request may call" not in section
    )


# ----------------------------------------------------------------------------- DF-L15


def test_the_otlp_sdk_rate_limits_the_queue_full_warning_to_about_one_per_20_seconds() -> None:
    from opentelemetry.sdk._shared_internal import DuplicateFilter
    from opentelemetry.sdk._shared_internal import _logger as batch_logger

    assert any(isinstance(f, DuplicateFilter) for f in batch_logger.filters)
    assert "// 20" in inspect.getsource(DuplicateFilter.filter)
    section = _between("**Exit and backpressure.**", "**Resource detectors.**")
    assert "one warning per dropped span" not in section
    assert "about one line per 20 seconds" in section


# ----------------------------------------------------------------------------- DF-L12


def test_every_exact_credential_name_is_in_the_table() -> None:
    table = _between(
        "| Class | Masked fields (rule 1, exact key names) |", "When enabled, the same fields"
    )
    listed = set(re.findall(r"`([^`]+)`", table))
    assert not {name for name in redaction.CREDENTIAL_FIELDS if name not in listed}
    assert "pin_code" in redaction.CREDENTIAL_FIELDS and "pin_code" in listed


# ----------------------------------------------------------------------------- DF-G4.03


def test_the_always_scrubbed_secrets_the_page_names_match_the_scrubber(monkeypatch) -> None:
    section = _between("## Credential redaction", "Where the server needs to tell API keys apart")
    for name in secret_scrub.SECRET_ENV_VARS:
        assert name == "UNIFI_API_KEY" or f"`{name}`" in section, name
    assert "`OTEL_EXPORTER_OTLP_HEADERS`" in section
    chain = "chain" + "x" * 20
    otlp = "otlp" + "y" * 20
    monkeypatch.setenv("UNIFI_AUDIT_CHAIN_KEY", chain)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_HEADERS", f"Authorization=Bearer {otlp}")
    secrets = secret_scrub.configured_secrets(include_call=False)
    assert chain in secrets
    assert otlp in secrets
    assert secret_scrub.scrub(f"echo {otlp} {chain}", secrets) == "echo *** ***"


# ----------------------------------------------------------------------------- DF-G4.04


def test_header_key_identity_is_a_keyed_digest_not_plain_sha256() -> None:
    key = "synthetic" + "k" * 16
    assert header_credentials.full_key_digest(key) != hashlib.sha256(key.encode()).hexdigest()
    bullet = _between("- **Credential cache.**", "- **Secrets.**")
    assert "SHA-256 digest of the key" not in bullet.replace("HMAC-SHA256 under", "")
    assert "HMAC-SHA256 under a random key drawn once per server process" in bullet


# ----------------------------------------------------------------------------- DW-G6.04


def test_log_text_masks_a_short_secret_inside_a_longer_token_and_the_page_says_so() -> None:
    assert secret_scrub.scrub("see xabc12y", ["abc12"]) == "see xabc12y"
    assert secret_scrub.scrub_log_text("see xabc12y", ["abc12"]) == "see x***y"
    section = _between(
        "A shorter secret is masked only as a whole token", "The generated [settings reference]"
    )
    assert "also masked inside a longer token" in section
    assert "Structured tool data keeps the whole-token rule" in section


# ----------------------------------------------------------------------------- DW-G6.05


def _slug(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def test_every_in_page_link_has_an_anchor_and_none_points_at_the_page_itself() -> None:
    headings = {_slug(m.group(2)) for m in re.finditer(r"^(#{1,6}) (.+)$", DOC, re.M)}
    anchors = set(re.findall(r"\]\(#([^)\s]+)\)", DOC))
    assert not sorted(anchors - headings)
    assert "](CONFIGURATION.md)" not in DOC
    assert "[Audit log](#audit-log)" in DOC and "audit-log" in headings


# ----------------------------------------------------------------------------- DW-G6.06/07


def test_the_trace_startup_line_port_is_optional() -> None:
    assert tracing.display_endpoint("https://collector.example/v1/traces") == (
        "https://collector.example"
    )
    assert tracing.display_endpoint("https://collector.example:4318/v1/traces") == (
        "https://collector.example:4318"
    )
    assert "<scheme>://<host>[:<port>] (from <variable>)" in DOC
    assert "the port appears only when the endpoint names one" in DOC


def test_package_checks_run_before_the_existing_provider_check(monkeypatch) -> None:
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider

    config = tracing.resolve_trace_export(
        {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector.example:4318"}
    )
    assert isinstance(config, tracing.TraceExportConfig)
    monkeypatch.setattr(trace, "get_tracer_provider", lambda: TracerProvider())
    result, provider = tracing._install(config, {})
    assert provider is None
    assert result.status == "existing-provider"
    real_import = tracing.importlib.import_module

    def without_exporter(name: str, *args, **kwargs):
        if name.startswith("opentelemetry.exporter"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(tracing.importlib, "import_module", without_exporter)
    result, _provider = tracing._install(config, {})
    assert result.status == "unavailable"
    assert result.message.startswith("trace export is off:")
    assert "The package checks run first" in DOC


# ----------------------------------------------------------------------------- DF-L11, DF-M7


def test_family_rows_name_where_the_hotspot_and_isp_metrics_tools_are() -> None:
    families = family_index()
    assert {t for t, f in families.items() if f == "hotspot"} == {
        "create_hotspot_operator",
        "delete_hotspot_operator",
        "list_hotspot_operators",
        "update_hotspot_operator",
    }
    for tool in ("list_hotspot_vouchers", "create_hotspot_package", "get_hotspot_settings"):
        assert families[tool] == "network"
    for tool in ("get_isp_metrics", "query_isp_metrics"):
        assert families[tool] == "site_manager"
    rows = {
        m.group(1): m.group(4)
        for m in re.finditer(r"^\| `(\w+)` \| (\d+) \| (\d+) \| (.+) \|$", DOC, re.M)
    }
    assert rows["hotspot"].startswith("Hotspot operators") and "`network`" in rows["hotspot"]
    assert "`site_manager`" in rows["statistics"] and "ISP metrics" in rows["statistics"]
    assert "ISP metrics, and system logs" not in rows["statistics"]


# ----------------------------------------------------------------------------- DF-M9


def test_the_mobility_list_tools_the_page_calls_first_key_tools_do_not_aggregate() -> None:
    for name in ("list_mobility_admins", "list_mobility_devices", "list_mobility_clients"):
        source = inspect.getsource(getattr(mobility, name))
        assert "first_success" in source and "fan_out" not in source, name
    assert "fan_out" in inspect.getsource(mobility.list_mobility_workspaces)
    paragraph = _between("> **Per-host key routing:**", "## Key files and helper commands")
    aggregate = paragraph.split("records are tagged")[0]
    assert "`list_mobility_workspaces`" in aggregate
    for name in ("list_mobility_admins", "list_mobility_devices", "list_mobility_clients"):
        assert f"`{name}`" not in aggregate
    assert "the answer of the first key, in configuration order, that succeeds" in paragraph


def test_docker_http_examples_publish_loopback_with_bearer_auth() -> None:
    """Each example that publishes the HTTP port binds 127.0.0.1 and turns bearer auth on."""
    blocks = re.findall(r"```[a-z]*\n(.*?)```", DOC, re.S)
    published = [block for block in blocks if "3000:3000" in block]
    assert len(published) == 3
    for block in published:
        assert "127.0.0.1:3000:3000" in block
        assert re.search(r"MCP_AUTH_MODE[=:]\s*bearer", block), block
