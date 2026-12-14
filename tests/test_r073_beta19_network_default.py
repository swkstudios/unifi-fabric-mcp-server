"""P19 default-network WLAN refusal and served guidance contracts."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastmcp import FastMCP

from unifi_fabric.client import UniFiConnectionError
from unifi_fabric.families.network import registrar
from unifi_fabric.families.network.network import create_wifi_broadcast
from unifi_fabric.tool_shapes import install_tool_shapes

ROOT = Path(__file__).resolve().parents[1]
CODE = "api.wifi-broadcast.validation.referencing-default-network-not-allowed"
UPSTREAM = (
    'HTTP 400 from POST /wifi/broadcasts: {"statusCode":400,"statusName":"BAD_REQUEST",'
    '"code":"api.wifi-broadcast.validation.referencing-default-network-not-allowed",'
    '"message":"Default network cannot be referenced by id",'
    '"details":{"networkId":"default-id","retained":[1,2]}}'
)


def _deps():
    client = AsyncMock()
    registry = AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "host-001"
    registry.resolve_site_id.return_value = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
    return client, registry


async def test_default_network_refusal_preserves_body_and_adds_spec_hint_once():
    client, registry = _deps()
    client.post.side_effect = UniFiConnectionError(UPSTREAM, request_sent=True, status=400)
    broadcast = {
        "type": "STANDARD",
        "securityConfiguration": {"type": "OPEN"},
        "network": {"type": "SPECIFIC", "networkId": "default-id"},
    }
    with pytest.raises(UniFiConnectionError) as raised:
        await create_wifi_broadcast(client, registry, "h", "s", broadcast)
    error = raised.value
    assert str(error).startswith(UPSTREAM)
    assert str(error).count(UPSTREAM) == 1
    assert "-- Hint:" in str(error)
    assert 'network: {type: "NATIVE"}' in str(error)
    assert "verified live" in str(error).lower()
    assert "pending" not in str(error).lower()
    assert error.status == 400 and error.request_sent is True
    client.post.assert_awaited_once()
    assert client.post.await_args.kwargs["json"] is broadcast
    client.get.assert_not_awaited()


@pytest.mark.parametrize(
    ("status", "code"),
    [(400, "api.wifi-broadcast.validation.name"), (422, CODE)],
)
async def test_unrelated_refusal_has_no_default_network_hint(status: int, code: str):
    client, registry = _deps()
    upstream = f'HTTP {status} from POST /wifi/broadcasts: {{"code":"{code}"}}'
    client.post.side_effect = UniFiConnectionError(upstream, request_sent=True, status=status)
    with pytest.raises(UniFiConnectionError) as raised:
        await create_wifi_broadcast(
            client, registry, "h", "s", {"type": "STANDARD", "network": {"type": "NATIVE"}}
        )
    assert str(raised.value) == upstream
    client.post.assert_awaited_once()
    client.get.assert_not_awaited()


async def test_default_refusal_code_in_message_only_gets_no_hint():
    client, registry = _deps()
    upstream = (
        "HTTP 400 from POST /wifi/broadcasts: "
        '{"code":"api.wifi-broadcast.validation.name",'
        '"message":"api.wifi-broadcast.validation.referencing-default-network-not-allowed"}'
    )
    client.post.side_effect = UniFiConnectionError(upstream, request_sent=True, status=400)
    with pytest.raises(UniFiConnectionError) as raised:
        await create_wifi_broadcast(client, registry, "h", "s", {"type": "STANDARD"})
    assert str(raised.value) == upstream
    client.post.assert_awaited_once()
    client.get.assert_not_awaited()


def test_served_create_and_update_guidance_names_verified_default_variant():
    mcp = FastMCP("p19-wlan")
    registrar.register(mcp, lambda: _deps())
    install_tool_shapes(mcp)
    tools = {tool.name: tool for tool in asyncio.run(mcp.list_tools(run_middleware=False))}
    for name in ("create_wifi_broadcast", "update_wifi_broadcast"):
        tool = tools[name]
        description = tool.description
        parameter = tool.parameters["properties"]["broadcast"]["description"]
        assert "referencing-default-network-not-allowed" in description
        assert 'network: {type: "NATIVE"}' in description
        assert "verified live" in description.lower()
        assert "pending" not in description.lower()
        assert 'network: {type: "NATIVE"}' in parameter
        assert "verified live" in parameter.lower()
        assert "pending" not in parameter.lower()
        assert "SPECIFIC" in parameter
        assert CODE in parameter
        assert len(description) <= 1200


def test_usage_doc_records_verified_default_network_and_live_refusal():
    section = (
        (ROOT / "docs/TOOL-USAGE.md")
        .read_text()
        .split("## create_wifi_broadcast", 1)[1]
        .split("## update_wifi_broadcast", 1)[0]
    )
    assert "referencing-default-network-not-allowed" in section
    assert 'network: {"type": "NATIVE"}' in section
    assert "verified live" in section.lower()
    assert "pending" not in section.lower()
    assert "SPECIFIC" in section


@pytest.mark.parametrize(
    "details",
    ["[" * 10000 + "0" + "]" * 10000, "1" * 5000],
    ids=["deep-json", "oversized-integer"],
)
async def test_complex_error_body_keeps_original_upstream_exception(details):
    client, registry = _deps()
    upstream = (
        'HTTP 400 from POST /wifi/broadcasts: {"code":"api.other.error","details":' + details + "}"
    )
    client.post.side_effect = UniFiConnectionError(upstream, request_sent=True, status=400)
    with pytest.raises(UniFiConnectionError) as raised:
        await create_wifi_broadcast(client, registry, "h", "s", {"type": "STANDARD"})
    assert str(raised.value) == upstream
    assert raised.value.status == 400 and raised.value.request_sent is True
    client.post.assert_awaited_once()
    client.get.assert_not_awaited()
