"""The docs claim ledger passes and the corrected audit/auth/docker/paging claims hold."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import re
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.tool_reference_tree import write_tool_reference
from unifi_fabric import server, transport_security
from unifi_fabric.audit import build_audit_sink
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import APIKeyConfig, MCPTransportSettings, Settings
from unifi_fabric.families.carrier import carrier_fabric
from unifi_fabric.families.innerspace import innerspace
from unifi_fabric.families.mobility import mobility
from unifi_fabric.families.site_manager import site_manager
from unifi_fabric.registry import Registry

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import docs_claim_ledger as claims  # noqa: E402

SCRIPT = ROOT / "scripts" / "docs_claim_ledger.py"
MANUAL = ROOT / "scripts" / "docs_claim_ledger_manual.json"
README = (ROOT / "README.md").read_text(encoding="utf-8")
MIGRATING = (ROOT / "docs" / "MIGRATING-0.7.md").read_text(encoding="utf-8")
TOOL_USAGE = (ROOT / "docs" / "TOOL-USAGE.md").read_text(encoding="utf-8")


def test_claim_ledger_check_passes(tmp_path: Path) -> None:
    report = tmp_path / "ledger.json"
    done = subprocess.run(  # noqa: S603
        [sys.executable, str(SCRIPT), "--check", "--report", str(report)],
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    data = json.loads(report.read_text())
    records = data["records"]
    fields = {"claim_id", "doc", "claim", "kind", "source", "disposition", "reviewer"}
    assert records and all(set(r) == fields for r in records)
    assert {r["disposition"] for r in records} <= {
        "verified",
        "corrected",
        "historical",
        "manual-accepted",
    }
    ids = [r["claim_id"] for r in records]
    assert len(ids) == len(set(ids))
    assert {r["claim_id"] for r in records if r["disposition"] == "corrected"} >= {
        "readme-relay-audit",
        "auth-tls-bearer-mode",
        "migrating-change-027",
        "tool-usage-list-paging",
    }
    # Each manual source is reported at the line its source_find text starts on now.
    by_id = {r["claim_id"]: r for r in records}
    for entry in json.loads(MANUAL.read_text(encoding="utf-8")):
        if entry["source"] == "manual":
            continue
        rel, line = by_id[entry["claim_id"]]["source"].rsplit(":", 1)
        assert rel == entry["source"]
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert text[: text.index(entry["source_find"])].count("\n") + 1 == int(line), entry


def _manual_only(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, entries: list[dict]) -> Any:
    spec = importlib.util.spec_from_file_location("docs_claim_ledger_manual_only", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    manual = tmp_path / "manual.json"
    manual.write_text(json.dumps(entries), encoding="utf-8")
    monkeypatch.setattr(module, "MANUAL_FILE", manual)
    # manual() reads only the root and its two output lists; skip the source sweep.
    ledger = module.Ledger.__new__(module.Ledger)
    ledger.root, ledger.records, ledger.findings = tmp_path, [], []
    ledger.manual()
    return ledger


def test_manual_source_line_follows_its_text(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "DOC.md").write_text("intro\nThe claim.\n", encoding="utf-8")
    (tmp_path / "src.py").write_text("a = 1\n\n\ndef evidence():\n    pass\n", encoding="utf-8")
    entry = {
        "claim_id": "c",
        "doc": "DOC.md",
        "find": "The claim.",
        "claim": "claim",
        "kind": "manual",
        "disposition": "verified",
        "reviewer": "maintainer",
        "source_find": "def evidence",
    }
    ledger = _manual_only(monkeypatch, tmp_path, [{**entry, "source": "src.py"}])
    assert ledger.findings == []
    assert [(r["doc"], r["source"]) for r in ledger.records] == [("DOC.md:2", "src.py:4")]

    pinned = _manual_only(monkeypatch, tmp_path, [{**entry, "source": "src.py:1"}])
    unanchored = _manual_only(
        monkeypatch, tmp_path, [{**entry, "source": "src.py", "source_find": ""}]
    )
    for ledger in (pinned, unanchored):
        assert ledger.records == []
        assert [
            "must be a file path with a source_find" in f["problem"] for f in ledger.findings
        ] == [True]


def _passages() -> dict[str, str]:
    usage = (ROOT / "docs" / "TOOL-USAGE.md").read_text(encoding="utf-8")
    config = (ROOT / "docs" / "CONFIGURATION.md").read_text(encoding="utf-8")
    relay = next(line for line in usage.splitlines() if line.startswith("- **Verbatim bodies"))
    start = config.index("\n## Audit log\n")
    section = config[start : config.index("<!-- BEGIN GENERATED: audit-schema -->", start)]
    return {"relay (Verbatim bodies + audit)": relay, "Optional audit log": section}


def test_audit_chain_section_states_its_limits() -> None:
    """The section that
    describes the audit hash chain says it is tamper-evident, not tamper-proof, and
    lists what it does not detect, next to the feature."""
    config = (ROOT / "docs" / "CONFIGURATION.md").read_text(encoding="utf-8")
    start = config.index("\n### Tamper evidence (`UNIFI_AUDIT_CHAIN`)\n")
    end = config.find("\n## ", start + 1)
    section = config[start : end if end != -1 else len(config)]
    assert "**tamper-evident, not tamper-proof**" in section
    limits = section[section.index("**What it does not detect.**") :]
    assert re.findall(r"^(\d)\. ", limits, re.M)[:6] == ["1", "2", "3", "4", "5", "6"]
    for phrase in (
        "A cut tail",  # 1: tail truncation
        "replaced by an older valid copy, or deleted",  # 2: rollback or deletion
        "Forgery by anyone who holds the key",  # 3: a key holder (actor C)
        "symmetric (HMAC-SHA256)",  # the symmetric-key limit
        "Records that were never written",  # 4
        "Whether a record is true",  # 5
        "Lines written before the chain was turned on",  # 6
        "only an anchor",  # the external anchor
        "where the server host cannot rewrite it",
        "`copytruncate` can lose lines",
        "`SEQ_GAP`",
        "`create`-style rotation",
        "not an independent anchor",  # the /dev/stderr note
        "it is not an MCP tool",
        "No option takes a key",
    ):
        assert phrase in section, phrase
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "tamper-evident hash chain" in readme and "unifi-fabric-audit-verify" in readme


def test_audit_passages_carry_best_effort_qualifier() -> None:
    for name, text in _passages().items():
        lowered = text.lower()
        assert "best-effort" in lowered, name
        assert "UNIFI_AUDIT_LOG" in text, name
        assert re.search(r"unset[^.]*writes no audit", lowered), name


@pytest.mark.asyncio
async def test_relayed_mutation_without_audit_log_writes_no_record(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tests import test_cross_tool_invariants as cti
    from tests import upstream_harness as uh

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UNIFI_AUDIT_LOG", raising=False)
    assert build_audit_sink(Settings(api_key="k-audit")) is None
    up = uh.FakeUpstream()
    args = {
        "host": uh.HOST,
        "site": uh.SITE,
        "path": "network/api/s/{site}/rest/probe/1",
        "body": {"a": 1},
    }
    await cti._call(
        monkeypatch, "fabric_connector_put", up, args, env={"UNIFI_WRITE_POLICY": "dry-run"}
    )
    assert not [s for s in up.served if s.method == "PUT"], "a PUT was sent under dry-run"
    assert not client_audit_enabled(server)
    assert list(tmp_path.iterdir()) == [], (
        "a relayed mutation wrote a file with the audit log unset"
    )


def client_audit_enabled(srv: Any) -> bool:
    client = srv._client
    return bool(client is not None and client.audit_enabled)


def _warnings(monkeypatch: pytest.MonkeyPatch, transport: str, **env: str) -> list[str]:
    # Settings validate against an HTTP transport; the transport argument is what the
    # server passes to startup_warnings when it starts.
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return transport_security.startup_warnings(MCPTransportSettings(), transport, "127.0.0.1", 8000)


def test_bearer_warning_threshold_and_conditions(monkeypatch: pytest.MonkeyPatch) -> None:
    limit = transport_security.MIN_BEARER_TOKEN_LENGTH
    doc = (ROOT / "docs" / "AUTH-TLS.md").read_text(encoding="utf-8")
    assert f"shorter than {limit} characters" in doc
    short, exact = "a" * (limit - 1), "a" * limit
    bearer = {"MCP_AUTH_MODE": "bearer"}
    (line,) = _warnings(monkeypatch, "streamable-http", MCP_BEARER_TOKEN=short, **bearer)
    assert f"shorter than {limit} characters" in line and short not in line
    assert _warnings(monkeypatch, "streamable-http", MCP_BEARER_TOKEN=exact, **bearer) == []
    # HTTP-only: stdio prints no startup warning even for a short token.
    stdio = _warnings(monkeypatch, "stdio", MCP_BEARER_TOKEN=short, **bearer)
    assert stdio == []
    # Secondary bearer token also triggers the 32-character warning naming itself.
    (sec_line,) = _warnings(
        monkeypatch,
        "streamable-http",
        MCP_BEARER_TOKEN=exact,
        MCP_BEARER_TOKEN_SECONDARY=short,
        **bearer,
    )
    assert "MCP_BEARER_TOKEN_SECONDARY is shorter" in sec_line and short not in sec_line
    # Bearer-only: auth mode none (with no bearer tokens) emits no short-token warning.
    monkeypatch.delenv("MCP_BEARER_TOKEN", raising=False)
    monkeypatch.delenv("MCP_BEARER_TOKEN_SECONDARY", raising=False)
    none = _warnings(monkeypatch, "streamable-http", MCP_AUTH_MODE="none")
    assert not [w for w in none if "MCP_BEARER_TOKEN" in w and "shorter" in w]


def test_auth_mode_none_with_token_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    from pydantic import ValidationError

    token = "t" * 40
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("MCP_BEARER_TOKEN", token)
    derived = MCPTransportSettings()
    assert derived.auth_mode == "bearer"  # unset mode: derived from the token
    assert server.build_auth(derived) is not None
    monkeypatch.setenv("MCP_AUTH_MODE", "none")
    with pytest.raises(ValidationError, match="MCP_BEARER_TOKEN"):
        MCPTransportSettings()


CHANGE_027 = [
    "get_host",
    "get_sdwan_config",
    "get_sdwan_config_status",
    "get_carrier_subscriber",
    "get_carrier_service_plan",
    "get_mobility_device",
    "get_innerspace_project",
]


def test_change_027_text_names_every_tool_and_both_innerspace_shapes() -> None:
    section = MIGRATING[MIGRATING.index("### change-027") : MIGRATING.index("### change-028")]
    for tool in CHANGE_027:
        assert f"`{tool}`" in section
    assert "`{data, httpStatusCode, traceId}`" in section
    assert "legacy route" in section and "no `data` wrapper" in section


@pytest.fixture(scope="module")
def demo_mock() -> Any:
    spec = importlib.util.spec_from_file_location(
        "u_b_demo_mock", ROOT / "tests/support/tool_usage_mock/mock_api.py"
    )
    assert spec and spec.loader
    mock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mock)
    mock.Handler.state = mock.build(json.loads(mock.FIXTURES.read_text()))
    mock.Handler.snapshot = mock.snapshot_image()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), mock.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield mock, f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join()


def _change_027_call(tool: str, mock: Any, host: dict[str, Any]) -> tuple[Any, str]:
    """The coroutine factory for one change-027 read and the resource id it must return."""
    calls: dict[str, tuple[Any, str]] = {
        "get_host": (lambda c, r: site_manager.get_host(c, r, host["id"]), host["id"]),
        "get_sdwan_config": (
            lambda c, r: site_manager.get_sdwan_config(c, mock.SDWAN_CONFIG_ID),
            mock.SDWAN_CONFIG_ID,
        ),
        "get_sdwan_config_status": (
            lambda c, r: site_manager.get_sdwan_config_status(c, mock.SDWAN_CONFIG_ID),
            mock.SDWAN_CONFIG_ID,
        ),
        "get_carrier_subscriber": (
            lambda c, r: carrier_fabric.get_carrier_subscriber(c, mock.CARRIER_SUBSCRIBER_ID),
            mock.CARRIER_SUBSCRIBER_ID,
        ),
        "get_carrier_service_plan": (
            lambda c, r: carrier_fabric.get_carrier_service_plan(c, mock.CARRIER_PLAN_ID),
            mock.CARRIER_PLAN_ID,
        ),
        "get_mobility_device": (
            lambda c, r: mobility.get_mobility_device(
                c, mock.MOBILITY_WORKSPACE_ID, mock.MOBILITY_DEVICE_ID
            ),
            mock.MOBILITY_DEVICE_ID,
        ),
        "get_innerspace_project": (
            lambda c, r: innerspace.get_innerspace_project(c, r, host["id"]),
            mock.innerspace_project()["id"],
        ),
    }
    assert set(calls) == set(CHANGE_027)
    return calls[tool]


def _run_against_mock(mock: Any, base_url: str, call: Any) -> Any:
    settings = Settings(
        api_keys=[APIKeyConfig(key=mock.API_KEY, label="demo", is_org_key=False)],
        api_base_url=base_url,
    )

    async def run() -> Any:
        client = UniFiClient(settings)
        registry = Registry(client, ttl_seconds=60)
        try:
            return await call(client, registry)
        finally:
            await client.close()

    return asyncio.run(run())


@pytest.mark.parametrize("tool", CHANGE_027)
def test_change_027_shapes_match_mock(tool: str, demo_mock: Any) -> None:
    # Each parameter calls its own tool: the claim covers all seven, not get_host alone.
    mock, base_url = demo_mock
    host = mock.Handler.state["hosts"][0]
    call, resource_id = _change_027_call(tool, mock, host)
    result = _run_against_mock(mock, base_url, call)
    assert set(result) == {"data", "httpStatusCode", "traceId"}, tool
    assert result["data"]["id"] == resource_id


def test_change_027_innerspace_legacy_route_is_the_bare_project(demo_mock: Any) -> None:
    mock, base_url = demo_mock
    host = mock.Handler.state["hosts"][0]
    result = _run_against_mock(
        mock,
        base_url,
        lambda c, r: innerspace.get_innerspace_project(c, r, host["id"], site_id="default"),
    )
    assert "data" not in result
    assert result["id"] == mock.innerspace_project()["id"]


def test_every_list_tool_drains_pages_as_documented() -> None:
    tools = asyncio.run(server.mcp.list_tools())
    lists = [t for t in tools if t.name.startswith("list_")]
    assert len(lists) > 100
    paging = re.compile(r"page|limit|offset|cursor", re.I)
    capped: list[str] = []
    for tool in lists:
        for arg, schema in tool.parameters.get("properties", {}).items():
            if paging.search(arg) and schema.get("default") is not None:
                capped.append(f"{tool.name}.{arg}={schema['default']!r}")
    assert not capped, f"list tools with a default page cap: {capped}"
    assert Settings(api_key="k").paginate_max_pages is None
    assert "every list tool that pages upstream drains every page by default" in TOOL_USAGE
    assert "`list_configured_api_keys`" in TOOL_USAGE


def test_instructions_and_descriptions_within_stated_limit() -> None:
    stated = re.search(r"within ([\d,]+) characters", TOOL_USAGE)
    assert stated, "docs/TOOL-USAGE.md no longer states a description limit"
    limit = int(stated.group(1).replace(",", ""))
    assert limit == 1200
    instructions = re.search(r"Server instructions stay within ([\d,]+)\s+characters", TOOL_USAGE)
    assert instructions, "docs/TOOL-USAGE.md no longer states an instruction budget"
    instruction_limit = int(instructions.group(1).replace(",", ""))
    assert instruction_limit == 2048
    assert len(server.INSTRUCTIONS) <= instruction_limit
    over = {
        t.name: len(t.description or "")
        for t in asyncio.run(server.mcp.list_tools())
        if len(t.description or "") > limit
    }
    assert not over, over


def test_docker_md_states_stateless_except_audit_file() -> None:
    text = (ROOT / "docs" / "DOCKER.md").read_text(encoding="utf-8")
    assert "stateless except the opt-in audit file" in text
    assert "No data loss risk" not in text


@pytest.mark.parametrize("default", ["discovery", ""])
@pytest.mark.parametrize("suffix", ["", " (default)"])
def test_stale_string_default(default, suffix):
    ledger = claims.Ledger.__new__(claims.Ledger)
    ledger.src = SimpleNamespace(
        fields={"UNIFI_TOOL_MODE": SimpleNamespace(default=default, annotation=str)},
        field_source=lambda _: "config.py",
    )
    ledger.records, ledger.findings, ledger._ids = [], [], {}
    ledger._config_row(
        "CONFIGURATION.md", 1, f"| `UNIFI_TOOL_MODE` | `retired`{suffix} | Mode. |", 0
    )
    assert len(ledger.findings) == 1
    assert "stale" in ledger.findings[0]["problem"]


def test_type_column_is_not_default():
    ledger = claims.Ledger.__new__(claims.Ledger)
    ledger.src = SimpleNamespace(
        fields={"UNIFI_TOOL_MODE": SimpleNamespace(default="discovery", annotation=str)},
        field_source=lambda _: "config.py",
    )
    ledger.records, ledger.findings, ledger._ids = [], [], {}
    ledger._config_row("CONFIGURATION.md", 1, "| `UNIFI_TOOL_MODE` | `string` | `discovery` |", 1)
    assert not ledger.findings
    assert len(ledger.records) == 1


@pytest.mark.parametrize("header,expected", [("Default", 1), ("Required when", 0), ("File", 0)])
def test_only_default_columns_make_default_claims(tmp_path, monkeypatch, header, expected):
    ledger = claims.Ledger.__new__(claims.Ledger)
    ledger.root = tmp_path
    ledger.src = SimpleNamespace(
        fields={"MCP_TLS_CA_CERTS": SimpleNamespace(default="", annotation=str)},
        field_source=lambda _: "config.py",
    )
    ledger.records, ledger.findings, ledger._ids = [], [], {}
    doc = tmp_path / "config.md"
    doc.write_text(
        f"| Variable | {header} | Purpose |\n|---|---|---|\n"
        "| `MCP_TLS_CA_CERTS` | `mtls` | CA bundle |\n"
    )
    monkeypatch.setattr(claims, "_doc_files", lambda _: [doc])
    monkeypatch.setattr(
        ledger,
        "_line",
        lambda path, rel, number, text, context, column: ledger._config_row(
            rel, number, text, column
        ),
    )
    ledger.sweep()
    assert len(ledger.findings) == expected


@pytest.mark.parametrize("token", ['""', "''"])
def test_quoted_empty_string_matches_empty_default(token):
    ledger = claims.Ledger.__new__(claims.Ledger)
    ledger.src = SimpleNamespace(
        fields={"MCP_TLS_CA_CERTS": SimpleNamespace(default="", annotation=str)},
        field_source=lambda _: "config.py",
    )
    ledger.records, ledger.findings, ledger._ids = [], [], {}
    ledger._config_row("config.md", 1, f"| `MCP_TLS_CA_CERTS` | `{token}` | CA bundle |", 0)
    assert not ledger.findings
    assert len(ledger.records) == 1


def test_future_record_does_not_verify_unpublished_install_claim(tmp_path, monkeypatch):
    (tmp_path / "src").mkdir()
    (tmp_path / "scripts").mkdir()
    (tmp_path / "docs").mkdir()
    write_tool_reference(tmp_path / "docs", {"network": {"list_things": "read"}})
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.7.4"\n')
    (tmp_path / "scripts/published-version.txt").write_text("0.7.3\n")
    (tmp_path / "CHANGELOG.md").write_text("## [0.7.3]\n\n## [0.7.2] - 2026-10-01\n")
    empty_model = SimpleNamespace(model_fields={})
    config = SimpleNamespace(Settings=empty_model, MCPTransportSettings=empty_model)

    async def list_tools():
        return []

    server = SimpleNamespace(mcp=SimpleNamespace(list_tools=list_tools))
    monkeypatch.setattr(
        claims.importlib,
        "import_module",
        lambda name: config if name == "unifi_fabric.config" else server,
    )
    monkeypatch.setattr(claims.Source, "_run", lambda self, args, key: (0, ""))
    ledger = claims.Ledger(tmp_path)
    readme = tmp_path / "README.md"
    ledger._line(
        readme,
        "README.md",
        1,
        "pip install unifi-fabric-mcp-server==0.7.2",
        "install current version",
    )
    ledger._line(
        readme,
        "README.md",
        2,
        "pip install unifi-fabric-mcp-server==0.7.3",
        "install current version",
    )
    assert any(
        row["kind"] == "version"
        and row["claim"] == "0.7.2"
        and row["source"] == "scripts/published-version.txt"
        for row in ledger.records
    )
    assert any(
        finding["kind"] == "version" and finding["claim"] == "0.7.3" for finding in ledger.findings
    )
