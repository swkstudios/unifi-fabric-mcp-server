import ast
import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import respx

from unifi_fabric import _spec_drift, families, server
from unifi_fabric.client import PaginationAbortedError, UniFiClient, UniFiConnectionError
from unifi_fabric.config import MCPTransportSettings, Settings
from unifi_fabric.entrypoint import _unknown_command_message
from unifi_fabric.families.devices.device_radios import _update_device_radio
from unifi_fabric.families.network.network import update_wifi_broadcast
from unifi_fabric.read_only import ReadOnlyModeError, is_write_request
from unifi_fabric.redaction import RedactionScopeMiddleware, write_redaction_enabled
from unifi_fabric.secret_scrub import install_log_scrubber
from unifi_fabric.transport_security import WriteScopeMiddleware


def test_case_variant_state_changing_get():
    assert is_write_request("GET", "protect/api/cameras/abc/Enable-Control")


def test_unknown_command_hides_value():
    assert "sensitive-value" not in _unknown_command_message("sensitive-value")


@pytest.mark.asyncio
async def test_httpx_info_does_not_expose_query(caplog):
    install_log_scrubber()
    with caplog.at_level(logging.INFO):
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(200))
        ) as client:
            await client.get("https://example.test/path", params={"token": "query-value"})
    assert "HTTP Request: GET https://example.test/path" in caplog.text
    assert "query-value" not in caplog.text
    assert "?" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["scope", "read_only", "area", "empty_update"])
async def test_lookup_exception_does_not_forward_tool_call(kind, monkeypatch):
    server = SimpleNamespace(get_tool=AsyncMock(side_effect=RuntimeError("lookup failed")))
    next_call = AsyncMock()
    from unifi_fabric import relay_policy
    from unifi_fabric.read_only_tools import AreaOptOutMiddleware, ReadOnlyToolMiddleware
    from unifi_fabric.write_body import EmptyUpdateMiddleware

    monkeypatch.setenv("UNIFI_WRITE_POLICY", "deny")
    monkeypatch.setattr(relay_policy, "area_write_refusal", lambda family: "area disabled")
    middleware = {
        "scope": lambda: WriteScopeMiddleware(server, lambda: "write"),
        "read_only": lambda: ReadOnlyToolMiddleware(server),
        "area": lambda: AreaOptOutMiddleware(server, lambda: True),
        "empty_update": lambda: EmptyUpdateMiddleware(server),
    }[kind]()
    context = SimpleNamespace(message=SimpleNamespace(name="write_tool", arguments={}))
    with pytest.raises(RuntimeError, match="lookup failed"):
        await middleware.on_call_tool(context, next_call)
    next_call.assert_not_awaited()


@pytest.mark.asyncio
async def test_pagination_error_hides_cursor():
    client = UniFiClient(Settings(api_key="sk-test"))
    client.get = AsyncMock(return_value={"data": [1], "nextToken": "private-cursor"})
    with pytest.raises(PaginationAbortedError) as exc:
        await client.paginate("/items")
    assert "private-cursor" not in str(exc.value)


@pytest.mark.asyncio
async def test_not_found_delegates_to_framework():
    from fastmcp.exceptions import NotFoundError

    server = SimpleNamespace(get_tool=AsyncMock(side_effect=NotFoundError("missing")))
    next_call = AsyncMock(return_value="framework result")
    middleware = WriteScopeMiddleware(server, lambda: "write")
    context = SimpleNamespace(message=SimpleNamespace(name="missing", arguments={}))
    assert await middleware.on_call_tool(context, next_call) == "framework result"
    next_call.assert_awaited_once()


# ---- Folded from tests/test_rc071_src_core_fixup.py: Regression coverage for source-core review
#   corrections.
def test_vpn_resource_lists_share_family():
    index = families.build_family_index()
    assert {index[name] for name in ("list_vpn_servers", "list_vpn_clients", "list_vpn_users")} == {
        "vpn"
    }


def test_spec_index_accepts_only_official_https_origin():
    legitimate = "[spec](https://developer.ui.com/network/v1.2.3/openapi.json)"
    assert _spec_drift.parse_root_index(legitimate)["network"][0] == "1.2.3"
    for url in (
        "http://developer.ui.com/network/v1.2.3/openapi.json",
        "https://developer.ui.com.evil.example/network/v1.2.3/openapi.json",
        "https://evil.example/network/v1.2.3/openapi.json",
    ):
        with pytest.raises(ValueError):
            _spec_drift.parse_root_index(f"[spec]({url})")


def test_registered_wrapper_only_imported_by_generated_adapters():
    root = Path(__file__).resolve().parents[1] / "src" / "unifi_fabric"
    for path in root.rglob("*.py"):
        if "_generated/adapters" in path.as_posix():
            continue
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.endswith("_adapter_runtime")
            ):
                assert all(alias.name != "registered_wrapper" for alias in node.names), path


@pytest.mark.parametrize("dispatcher", ["call_read_tool", "call_write_tool", "execute"])
def test_nested_audit_records_dispatch_provenance(tmp_path, dispatcher):
    import json

    from unifi_fabric.audit import AuditStream, FileSink, audit_call

    path = tmp_path / "audit.jsonl"
    stream = AuditStream(sink=FileSink(str(path)), secrets=())
    with audit_call(dispatcher):
        with audit_call("update_network"):
            stream.record(method="PUT", path="/synthetic", outcome="ok", status=200)
    with audit_call("update_network"):
        stream.record(method="PUT", path="/synthetic", outcome="ok", status=200)
    nested, direct = [json.loads(line) for line in path.read_text().splitlines()]
    assert nested["tool"] == "update_network"
    assert nested["via"] == dispatcher
    assert "via" not in direct


async def test_codemode_filters_request_visibility_before_limit(monkeypatch):
    from fastmcp import Client, FastMCP

    from unifi_fabric.discovery import apply_tool_mode
    from unifi_fabric.tool_annotations import for_tool

    app = FastMCP("visibility-before-limit")

    @app.tool(annotations=for_tool(writes=False))
    def list_alpha():
        """List synthetic alpha resources."""
        return []

    @app.tool(annotations=for_tool(writes=False))
    def list_beta():
        """List synthetic beta resources."""
        return []

    monkeypatch.setattr(
        "unifi_fabric.request_policy.visible_to_request", lambda name: name != "list_alpha"
    )
    restore = await apply_tool_mode(app, "codemode", audit_hmac_key=bytes(range(32)))
    try:
        async with Client(app) as client:
            found = (
                await client.call_tool("search_tools", {"query": "", "limit": 1})
            ).structured_content["result"]
            assert [row["name"] for row in found] == ["list_beta"]
    finally:
        restore()


@pytest.mark.parametrize(
    "dispatcher,target",
    [
        ("call_read_tool", "list_hosts"),
        ("call_write_tool", "create_network"),
        ("execute", "list_hosts"),
    ],
)
async def test_production_middleware_dispatch_audit(tmp_path, monkeypatch, dispatcher, target):
    import json

    from fastmcp import Client, FastMCP

    from tests import upstream_harness as uh
    from unifi_fabric import server
    from unifi_fabric.discovery import DiscoveryMiddleware, apply_tool_mode
    from unifi_fabric.tool_annotations import for_tool

    path = tmp_path / "audit.jsonl"
    client = uh.install(monkeypatch, uh.FakeUpstream(), audit_sink="file", audit_log=str(path))
    app = FastMCP("production-audit")
    app.middleware = list(server.mcp.middleware)

    @app.tool(name=target, annotations=for_tool(writes=dispatcher == "call_write_tool"))
    async def record_target():
        client.audit_stream.record(method="PUT", path="/synthetic", outcome="success", status=200)
        return {"ok": True}

    mode = "codemode" if dispatcher == "execute" else "discovery"
    restore = await apply_tool_mode(
        app,
        mode,
        audit_hmac_key=bytes(range(32)) if mode == "codemode" else None,
    )
    try:
        order = [type(mw) for mw in app.middleware]
        assert order.index(DiscoveryMiddleware) < order.index(server.AuditContextMiddleware)
        async with Client(app) as transport:
            if dispatcher == "execute":
                await transport.call_tool(
                    "execute",
                    {"code": f'result = await call_tool("{target}", {{}})\nprint(result)'},
                )
            else:
                await transport.call_tool(dispatcher, {"name": target, "arguments": {}})
            if dispatcher != "execute":
                await transport.call_tool(target, {})
        records = [json.loads(line) for line in path.read_text().splitlines()]
        audits = [row for row in records if row["event"] == "audit"]
        assert audits[0]["tool"] == target
        assert audits[0]["via"] == dispatcher
        if dispatcher != "execute":
            assert audits[1]["tool"] == target
            assert "via" not in audits[1]
    finally:
        restore()
        await client.close()


# ---- Folded from tests/test_core_review_followup.py: Regression coverage for core review follow-
#   ups, with hermetic upstream responses.
@respx.mock
@pytest.mark.parametrize("bad_listing", ["nextToken", "siteId"])
async def test_isp_upstream_site_shape_failure_is_scoped_to_key(
    multikey_client, multikey_registry, monkeypatch, bad_listing
):
    base = "https://api.ui.com"
    hosts = {"k-alpha": "AAAAAAAAAAAA0000:1", "k-beta": "BBBBBBBBBBBB0000:2"}
    respx.get(f"{base}/v1/hosts").mock(
        side_effect=lambda request: httpx.Response(
            200, json={"data": [{"id": hosts[request.headers["X-API-KEY"]]}]}
        )
    )

    def listing(request):
        host = hosts[request.headers["X-API-KEY"]]
        record = {"hostId": host, "siteId": "site-beta", "meta": {"name": "Office"}}
        body = {"data": [record]}
        if request.headers["X-API-KEY"] == "k-alpha":
            if bad_listing == "nextToken":
                body["nextToken"] = 5
            else:
                record["siteId"] = 5
        return httpx.Response(200, json=body)

    respx.get(f"{base}/v1/sites").mock(side_effect=listing)
    query = respx.post(f"{base}/v1/isp-metrics/5m/query").mock(
        return_value=httpx.Response(
            200, json={"data": {"metrics": [{"siteId": "site-beta", "latency": 17}]}}
        )
    )
    monkeypatch.setattr(server, "_client", multikey_client)
    monkeypatch.setattr(server, "_registry", multikey_registry)
    result = await server.query_isp_metrics(
        "5m", sites=[{"hostId": host, "siteId": "Office"} for host in hosts.values()]
    )
    assert result["data"]["metrics"] == [
        {"siteId": "site-beta", "latency": 17, "_keyLabel": "beta"}
    ]
    assert result["_key_labels"] == ["beta"]
    assert len(result["errors"]) == 1
    assert "alpha" in result["errors"][0] and bad_listing in result["errors"][0]
    assert query.call_count == 1
    assert query.calls[0].request.headers["X-API-KEY"] == "k-beta"


@pytest.mark.parametrize("enabled", [False, True])
async def test_redaction_scope_loads_lazy_settings_before_lifespan(monkeypatch, enabled):
    monkeypatch.setattr(server, "_settings", None)
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", str(enabled).lower())
    middleware = next(
        item for item in server.mcp.middleware if isinstance(item, RedactionScopeMiddleware)
    )

    async def handler(_context):
        assert write_redaction_enabled() is enabled
        return "handled"

    assert await middleware.on_call_tool(SimpleNamespace(), handler) == "handled"
    assert server._settings.redact_secrets is enabled


def test_redaction_scope_defers_malformed_settings_to_startup(monkeypatch):
    monkeypatch.setattr(server, "_settings", None)
    monkeypatch.setenv("UNIFI_API_KEYS", "not-json")
    assert server._redaction_scope_enabled() is False
    assert server._settings is None


@pytest.mark.parametrize("primary_failure", [False, True])
async def test_jwks_cleanup_preserves_primary_close_failure(monkeypatch, primary_failure):
    monkeypatch.setenv("FASTMCP_TRANSPORT", "streamable-http")
    auth = server.build_auth(
        MCPTransportSettings(
            auth_mode="oauth",
            oauth_issuer="https://issuer.example/",
            oauth_jwks_uri="https://issuer.example/jwks",
            oauth_audience="https://resource.example/",
            oauth_base_url="https://resource.example/",
        )
    )
    real_jwks = auth.token_verifier._http_client
    await real_jwks.aclose()
    jwks = AsyncMock()
    jwks.aclose.side_effect = RuntimeError("synthetic JWKS close failure")
    auth.token_verifier._http_client = jwks
    app = MagicMock()
    app.list_tools = AsyncMock(return_value=[])
    app.auth = auth
    client = AsyncMock()
    primary = ValueError("synthetic UniFi close failure")
    if primary_failure:
        client.close.side_effect = primary
    with (
        patch("unifi_fabric.config.Settings.get_key_configs", return_value=[{"key": "test"}]),
        patch("unifi_fabric.server.UniFiClient", return_value=client),
        patch("unifi_fabric.server.Registry", return_value=MagicMock()),
    ):
        with pytest.raises(ValueError if primary_failure else RuntimeError) as caught:
            async with server.lifespan(app):
                pass
    if primary_failure:
        assert caught.value is primary
        assert "synthetic JWKS close failure" in " ".join(caught.value.__notes__)
    else:
        assert str(caught.value) == "synthetic JWKS close failure"
    jwks.aclose.assert_awaited_once()
    assert server._client is None and server._registry is None


# ---- Folded from the retired test_r073_b2_code module: Regressions for batch C source and raw-
#   helper findings.
async def test_device_radio_deny_names_put(monkeypatch):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "deny")

    class Client:
        def audit_refusal(self, **kwargs):
            pass

    with pytest.raises(ReadOnlyModeError, match="^PUT refused"):
        await _update_device_radio(Client(), None, "h", "s", "dev", {})


async def test_wifi_update_default_network_error_has_hint():
    class Registry:
        async def resolve_key_for_host(self, host):
            return None

        async def resolve_host_id(self, host, key):
            return "host"

        async def resolve_site_id(self, site, host_id, key):
            return "11111111-1111-4111-8111-111111111111"

    class Client:
        async def put(self, *args, **kwargs):
            raise UniFiConnectionError(
                '{"code":"api.wifi-broadcast.validation.referencing-default-network-not-allowed"}',
                status=400,
            )

    with pytest.raises(UniFiConnectionError, match="NATIVE"):
        await update_wifi_broadcast(Client(), Registry(), "h", "s", "broadcast", {"name": "x"})
