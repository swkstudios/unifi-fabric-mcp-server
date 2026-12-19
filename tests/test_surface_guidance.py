"""Guidance an AI client needs survives on the advertised surface itself.

Descriptions were shortened to fit Claude Code's 2,048-character limit; these checks
pin the parts that must stay on the wire rather than only in docs/TOOL-USAGE.md: the
connector relay's return and refusal contract, a consequence line on every delete and
physical-action tool, and the firewall / tool-family / ordering / Mobility guidance.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client, FastMCP
from fastmcp.tools import ToolResult
from mcp.types import TextContent

from unifi_fabric import code_mode, server
from unifi_fabric._read_only_audit import classify_tool_verbs, is_destructive
from unifi_fabric.code_mode import MAX_RESULT_BYTES, CodeModeError, run_script
from unifi_fabric.discovery import apply_tool_mode
from unifi_fabric.tool_annotations import for_tool
from unifi_fabric.tool_titles import ACRONYMS, acronym_title


def _tools() -> dict[str, Any]:
    return {tool.name: tool for tool in asyncio.run(server.mcp.list_tools())}


def _flat(text: str | None) -> str:
    """Description text with line wrapping undone, so a phrase may span a wrap."""
    return " ".join((text or "").split())


RELAY_COMMON = (
    "status",
    "contentType",
    "bodyBase64",
    "sizeBytes",
    "dry_run",
    "family:connector=deny",
    "UNIFI_WRITE_POLICY",
    "family:network/protect/mobility/carrier/innerspace=deny",
    "unclassified",
    "never auto-retried on 429",
)
RELAY_TWIN = ("readBefore", "readAfter", "noOp", "changed", "readAfterError")


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_relay_write_descriptions_state_return_and_refusal_contract(method: str) -> None:
    raw = _tools()[f"fabric_connector_{method}"].description or ""
    description = _flat(raw)
    missing = [term for term in RELAY_COMMON if term not in description]
    if method == "post":
        assert "no read-before/after" in description
        assert not [term for term in RELAY_TWIN if term in description]
    else:
        missing += [term for term in RELAY_TWIN if term not in description]
    assert missing == []
    assert len(raw) <= 2048


def _consequence_tools(tools: dict[str, Any]) -> set[str]:
    """Every tool that can remove upstream state, plus every POST command/action tool."""
    verbs = classify_tool_verbs(list(tools.values()))
    out = set()
    for name, tool in tools.items():
        if not verbs[name]:
            continue
        if is_destructive(tool.fn):
            out.add(name)
        elif verbs[name] == {"POST"} and not name.startswith("create_"):
            out.add(name)
    return out


def test_every_delete_and_physical_action_states_its_consequence() -> None:
    tools = _tools()
    swept = _consequence_tools(tools)
    assert {"delete_network", "unadopt_device", "forget_device", "restart_device"} <= swept
    assert {"siren_play", "execute_port_action", "fabric_connector_delete"} <= swept
    assert len(swept) > 50
    missing = sorted(n for n in swept if "Consequence:" not in _flat(tools[n].description))
    assert missing == []
    assert "disconnects all clients on that network" in _flat(tools["delete_network"].description)
    unadopt = _flat(tools["unadopt_device"].description)
    assert "removes the device's association" in unadopt
    assert "must be re-adopted" in unadopt


def test_acl_rules_say_what_they_are_and_when_to_use_them() -> None:
    tools = _tools()
    for name in ("list_acl_rules", "create_acl_rule"):
        description = _flat(tools[name].description)
        assert "network-layer" in description, name
        assert "only when the user asks for ACL rules" in description, name
        assert "create_firewall_policy" in description, name
    assert "unless the user asks for ACL" in _flat(server.INSTRUCTIONS)


def test_instructions_name_the_tool_family_allowlist() -> None:
    assert "UNIFI_FAMILY_ALLOW" in server.INSTRUCTIONS
    assert len(server.INSTRUCTIONS) <= 2048


def test_firewall_ordering_guidance_is_on_the_wire() -> None:
    description = _flat(_tools()["set_firewall_policy_ordering"].description)
    assert "Use [] for an empty side" in description
    assert "read back with get_firewall_policy_ordering" in description
    assert "HTTP 400" in description


def test_mobility_network_update_says_explicit_null_is_forwarded() -> None:
    description = _flat(_tools()["update_mobility_device_network"].description)
    assert "explicit null is forwarded" in description


def test_tool_usage_explains_annotation_semantics() -> None:
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "docs/TOOL-USAGE.md").read_text()
    section = text.split("## Tool annotations\n", 1)[1].split("\n## ", 1)[0]
    for term in ("readOnlyHint: true", "destructiveHint: false", "destructiveHint: true"):
        assert term in section


# ---- Folded from tests/test_r073_beta09_served_surface.py: Regressions for the served surface:
#   instructions, cache hint, Code Mode, titles, startup.
#
# Each test pins one behaviour a client or an operator sees:
#
# * the server instructions name the capped-drain markers the tools emit, say what the
#   generic relay does with an upstream 4xx/5xx, and point at documentation an installed
#   package can reach;
# * ``tools/list`` is filtered per request, so its cache hint is private;
# * Code Mode advertises counts of the tools it can reach, serves a clean ``execute``
#   description with a described ``code`` parameter, and names the real reason a value or
#   an argument object is not strict JSON;
# * tool titles spell networking acronyms as UniFi does;
# * a malformed transport setting is reported before any tool family is loaded.
ROOT = Path(__file__).resolve().parents[1]
AUDIT_KEY = bytes(range(32))
DOCS_URL = "https://github.com/swkstudios/unifi-fabric-mcp-server/blob/main/docs/"


def _flat_beta09_served_surface(text: str) -> str:
    return " ".join(text.split())


# --------------------------------------------------------------------------- instructions


def test_instructions_name_both_capped_drain_markers() -> None:
    """Most drains mark a capped result ``incomplete``; the site overview tools mark it
    ``_incomplete``. An agent told only the first would read a capped overview as whole."""
    text = _flat_beta09_served_surface(server.INSTRUCTIONS)
    assert "incomplete=true" in text
    assert "_incomplete=true" in text
    tools = {tool.name: tool for tool in asyncio.run(server.mcp.list_tools())}
    assert "_incomplete" in (tools["get_sites_overview"].description or "")


def test_instructions_say_the_generic_relay_returns_upstream_errors_as_results() -> None:
    """``fabric_connector_*`` returns an upstream 4xx/5xx as a result with ``status``;
    only typed tools raise. The instructions must not promise an error for the relay."""
    text = _flat_beta09_served_surface(server.INSTRUCTIONS)
    assert "relay 4xx/5xx are errors" not in text
    assert "fabric_connector_* returns upstream 4xx/5xx as a result" in text
    assert "check status" in text
    tools = {tool.name: tool for tool in asyncio.run(server.mcp.list_tools())}
    for method in ("get", "post"):
        description = tools[f"fabric_connector_{method}"].description or ""
        assert "4xx/5xx returned, not raised" in description


def test_instructions_point_at_documentation_an_installed_package_can_reach() -> None:
    """The wheel ships no ``docs/`` directory, so a repository-relative path leads nowhere."""
    text = server.INSTRUCTIONS
    assert re.findall(r"(?<![\w/.-])docs/[\w.-]+\.md", text) == []
    assert DOCS_URL + "TOOLS.md" in text
    assert DOCS_URL + "TOOL-USAGE.md" in text
    assert len(text) <= 2048
    for line in text.splitlines():
        assert line.rstrip().endswith((".", ";", ":")), line


# --------------------------------------------------------------------------- cache hint


def test_list_cache_hints_are_private(monkeypatch: pytest.MonkeyPatch) -> None:
    """``tools/list`` keeps only the tools the request's policy headers allow, so one
    caller's list must never be reused for another: the hint is private."""
    from mcp.server.caching import CacheHint

    monkeypatch.setattr(server.mcp._mcp_server, "cache_hints", {})  # noqa: SLF001
    monkeypatch.setattr(server, "_mcp_transport", None)
    monkeypatch.setattr(server, "_cache_ttl", None)
    monkeypatch.setattr(server.mcp, "auth", server.mcp.auth)
    monkeypatch.delenv("UNIFI_MCP_CACHE_TTL", raising=False)
    server._configure_transport()  # noqa: SLF001
    hints = server.mcp._mcp_server.cache_hints  # noqa: SLF001
    assert hints["tools/list"] == CacheHint(ttl_ms=300_000, scope="private")
    assert {str(method): hint.scope for method, hint in hints.items()} == dict.fromkeys(
        hints, "private"
    )


# --------------------------------------------------------------------------- Code Mode


def _synthetic_app() -> FastMCP:
    app = FastMCP("served-surface")

    @app.tool(annotations=for_tool(writes=False))
    def list_things() -> dict[str, Any]:
        """List things."""
        return {"data": ["a", "b"]}

    @app.tool(annotations=for_tool(writes=True))
    def delete_thing(thing: str) -> dict[str, Any]:
        """Delete a thing."""
        return {"deleted": thing}

    @app.tool(annotations=for_tool(writes=True))
    def update_thing(thing: str) -> dict[str, Any]:
        """Update a thing."""
        return {"updated": thing}

    return app


async def test_codemode_family_counts_cover_only_the_tools_it_can_reach() -> None:
    """Code Mode searches, describes and calls read tools only; a count that includes
    writes advertises tools no script can use."""
    app = _synthetic_app()
    restore = await apply_tool_mode(app, "codemode", audit_hmac_key=AUDIT_KEY)
    try:
        async with Client(app) as client:
            tools = {tool.name: tool for tool in await client.list_tools()}
            found = (
                await client.call_tool("search_tools", {"query": "", "limit": None})
            ).structured_content["result"]
        assert [row["name"] for row in found] == ["list_things"]
        assert "Enabled families: other:1." in app.instructions
        assert tools["search_tools"].description.endswith(
            "Enabled families (tool counts): other: 1."
        )
    finally:
        restore()


async def test_discovery_family_counts_still_cover_every_enabled_tool() -> None:
    app = _synthetic_app()
    restore = await apply_tool_mode(app, "discovery")
    try:
        assert "Enabled families (counts): other: 3." in app.instructions
    finally:
        restore()


async def test_codemode_tools_are_served_clean_with_described_parameters() -> None:
    app = _synthetic_app()
    restore = await apply_tool_mode(app, "codemode", audit_hmac_key=AUDIT_KEY)
    try:
        async with Client(app) as client:
            tools = {tool.name: tool for tool in await client.list_tools()}
    finally:
        restore()
    assert set(tools) == {"search_tools", "describe_tool", "execute"}
    for name, tool in tools.items():
        description = tool.description or ""
        assert "Args:" not in description, name
        assert not re.search(r"^[ \t]+\S", description, flags=re.MULTILINE), name
        properties = _input_schema(tool)["properties"]
        assert properties, name
        for parameter, schema in properties.items():
            assert schema.get("description", "").strip(), f"{name}.{parameter}"
    code = _input_schema(tools["execute"])["properties"]["code"]["description"]
    assert "call_tool" in code and "list_hosts" in code


def _input_schema(tool: Any) -> dict[str, Any]:
    schema: dict[str, Any] = tool.model_dump(by_alias=True, exclude_none=True)["inputSchema"]
    return schema


class _Broker:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def __call__(self, name: str, arguments: dict[str, Any]) -> ToolResult:
        self.calls.append((name, arguments))
        value = {"data": []}
        return ToolResult(
            content=[TextContent(type="text", text=json.dumps(value))],
            structured_content=value,
        )


async def _run(script: str, broker: _Broker) -> str:
    assert not code_mode.SLOT.busy
    try:
        return await run_script(
            script, dispatch=broker, audit=lambda _record: None, audit_hmac_key=AUDIT_KEY
        )
    finally:
        assert not code_mode.SLOT.busy


async def test_big_integer_final_value_is_reported_as_an_integer_limit() -> None:
    digits = sys.get_int_max_str_digits()
    with pytest.raises(CodeModeError) as caught:
        await _run("10 ** 5000", _Broker())
    message = caught.value.message
    assert "NaN or Infinity" not in message
    assert f"an integer of more than {digits} digits" in message


async def test_nan_final_value_is_still_reported_as_nan_or_infinity() -> None:
    with pytest.raises(CodeModeError) as caught:
        await _run("float('nan')", _Broker())
    assert "NaN or Infinity" in caught.value.message


@pytest.mark.parametrize(
    ("argument", "reason"),
    [
        ("10 ** 5000", "an integer of more than {digits} digits"),
        ("float('nan')", "NaN or Infinity"),
        ("float('inf')", "NaN or Infinity"),
    ],
)
async def test_non_json_argument_is_refused_with_its_real_reason(
    argument: str, reason: str
) -> None:
    broker = _Broker()
    out = await _run(
        f"(await call_tool('list_hosts', {{'n': {argument}}}))['error']",
        broker,
    )
    error = json.loads(out)
    assert error["code"] == "invalid_arguments"
    assert reason.format(digits=sys.get_int_max_str_digits()) in error["message"]
    assert "bytes" not in error["message"]
    assert error["message"].endswith("no request was sent.")
    assert broker.calls == []


async def test_oversized_argument_is_still_refused_by_size() -> None:
    broker = _Broker()
    out = await _run(
        f"(await call_tool('list_hosts', {{'n': 'a' * {MAX_RESULT_BYTES + 1}}}))['error']",
        broker,
    )
    error = json.loads(out)
    assert error["code"] == "invalid_arguments"
    assert f"more than {MAX_RESULT_BYTES} bytes" in error["message"]
    assert broker.calls == []


def test_argument_size_helper_keeps_its_two_argument_contract() -> None:
    size = code_mode._strict_argument_json_size  # noqa: SLF001
    assert size({"n": 1}, MAX_RESULT_BYTES) == len('{"n":1}')
    assert size({"n": 10**5000}, MAX_RESULT_BYTES) is None
    assert size({"n": float("nan")}, MAX_RESULT_BYTES) is None


# --------------------------------------------------------------------------- titles


@pytest.mark.parametrize(
    ("name", "title"),
    [
        ("create_bgp_config", "Create BGP Config"),
        ("get_ospf_status", "Get OSPF Status"),
        ("list_nat_rules", "List NAT Rules"),
        ("reorder_qos_rules", "Reorder QoS Rules"),
        ("list_ssl_inspection_profiles", "List SSL Inspection Profiles"),
        ("refresh_sso_session", "Refresh SSO Session"),
        ("set_lte_apn_profile", "Set LTE APN Profile"),
        ("create_wan_sla", "Create WAN SLA"),
        ("list_wan_slas", "List WAN SLAs"),
        ("resend_mfa_code", "Resend MFA Code"),
        ("report_ai_false_positive", "Report AI False Positive"),
        ("get_5g_topology", "Get 5G Topology"),
        ("list_doh_servers", "List DoH Servers"),
        ("manage_esim_profile", "Manage eSIM Profile"),
        ("list_ips_events", "List IPS Events"),
        ("list_dhcp_excluded_ips", "List DHCP Excluded IPs"),
        ("get_ipsec_settings", "Get IPsec Settings"),
        ("query_switch_mac_tables", "Query Switch MAC Tables"),
        ("manage_mclag_group", "Manage MC-LAG Group"),
        ("get_mdns_settings", "Get mDNS Settings"),
        ("reboot_unifi_os_console", "Reboot UniFi OS Console"),
        ("get_proav_matrix", "Get ProAV Matrix"),
        ("get_sdn_status", "Get SDN Status"),
        ("verify_sim_pin", "Verify SIM PIN"),
        ("manage_device_ssh_session", "Manage Device SSH Session"),
        ("set_tv_wall_calibration", "Set TV Wall Calibration"),
        ("get_device_tx_retries", "Get Device TX Retries"),
        ("get_network_ui_data", "Get Network UI Data"),
        ("list_ups_devices", "List UPS Devices"),
        ("get_protect_stream_url", "Get Protect Stream URL"),
        ("enable_arm", "Enable Arm"),
        ("list_mc_lag_domains", "List MC-LAG Domains"),
    ],
)
def test_acronym_title_spells_networking_acronyms(name: str, title: str) -> None:
    assert acronym_title(name) == title


def test_no_served_title_title_cases_a_known_acronym() -> None:
    wrong = {word.capitalize() for word in ACRONYMS} - set(ACRONYMS.values())
    assert {"Bgp", "Ospf", "Nat", "Qos", "Ssl", "Sso", "Lte", "Sla", "Mfa", "Ai"} <= wrong
    bad = [
        f"{tool.name}: {tool.title}"
        for tool in asyncio.run(server.mcp.list_tools())
        if wrong & set((tool.title or "").split())
    ]
    assert bad == []


# --------------------------------------------------------------------------- startup order

_DRIVER = textwrap.dedent(
    """
    import sys

    import unifi_fabric.catalog.deferred as deferred
    import unifi_fabric.catalog.loaders as loaders

    _load, _environment = loaders.load, deferred.environment


    def load(*args, **kwargs):
        print("FAMILIES-LOADED", file=sys.stderr, flush=True)
        return _load(*args, **kwargs)


    # A snapshot that cannot be trusted (here: another optimisation level) is the one
    # case that loads every family while the server module is imported.
    loaders.load = load
    deferred.environment = lambda: {**_environment(), "optimize": 2}

    from unifi_fabric.entrypoint import main

    sys.argv = ["unifi-fabric-mcp"]
    try:
        main()
    finally:
        if "unifi_fabric.server" in sys.modules:
            print("SERVER-IMPORTED", file=sys.stderr, flush=True)
    """
)


@pytest.mark.parametrize(
    "settings",
    [
        {"MCP_AUTH_MODE": "bogus", "FASTMCP_TRANSPORT": "http"},
        {"MCP_TLS_MODE": "mtls", "MCP_TLS_CERT_REQS": "none", "FASTMCP_TRANSPORT": "http"},
        {"MCP_TLS_MODE": "https"},
        {"UNIFI_MCP_CACHE_TTL": "soon"},
    ],
)
def test_transport_configuration_error_is_reported_before_any_family_loads(
    settings: dict[str, str],
) -> None:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("UNIFI_", "MCP_", "FASTMCP_"))
    }
    env.update(settings)
    env["UNIFI_API_KEY"] = "synthetic-key-for-startup-order"
    done = subprocess.run(  # noqa: S603 - fixed interpreter, test-controlled script
        [sys.executable, "-c", _DRIVER],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1, done.stderr[-2000:]
    lines = done.stderr.strip().splitlines()
    assert lines, done.stderr
    assert lines[-1].startswith("unifi-fabric-mcp: invalid configuration: "), done.stderr[-2000:]
    assert "FAMILIES-LOADED" not in done.stderr
    assert "SERVER-IMPORTED" not in done.stderr
    assert "synthetic-key-for-startup-order" not in done.stderr + done.stdout
    assert "Traceback" not in done.stderr
