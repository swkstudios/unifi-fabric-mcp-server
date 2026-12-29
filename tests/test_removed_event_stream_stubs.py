"""Regression tests for removing dead WebSocket event-stream stubs in v0.8.1."""

from __future__ import annotations

import importlib
import json

import pytest
from fastmcp import Client

from unifi_fabric import server
from unifi_fabric.catalog import load_catalog
from unifi_fabric.removed_tools import REMOVED_TOOLS, TOOL_REMOVED, removed_tool_error

REMOVED_EVENT_STREAM_TOOLS = ("get_event_stream_status", "read_recent_events")
EXPECTED_POLLING_REPLACEMENTS = (
    "list_network_events",
    "list_protect_events",
    "collect_protect_events",
    "collect_protect_device_changes",
)
PROTECT_TOOLS_KEPT = (
    "get_camera_snapshot",
    "get_rtsps_stream",
    "create_rtsps_stream",
    "delete_rtsps_stream",
    "collect_protect_events",
    "collect_protect_device_changes",
)


@pytest.fixture
def full_mode(_reset_server_singletons, monkeypatch):
    monkeypatch.setattr(
        server, "_settings", server.Settings(api_key="u2-unit-test-key", tool_mode="full")
    )


@pytest.fixture
def discovery_mode(_reset_server_singletons, monkeypatch):
    monkeypatch.setattr(
        server, "_settings", server.Settings(api_key="u2-unit-test-key", tool_mode="discovery")
    )


async def test_event_stream_stubs_absent_from_active_registration(full_mode):
    async with Client(server.mcp) as client:
        names = {tool.name for tool in await client.list_tools()}
    for removed in REMOVED_EVENT_STREAM_TOOLS:
        assert removed not in names
    catalog_names = set(load_catalog().by_name())
    for removed in REMOVED_EVENT_STREAM_TOOLS:
        assert removed not in catalog_names


@pytest.mark.parametrize("name", REMOVED_EVENT_STREAM_TOOLS)
async def test_event_stream_stubs_absent_from_discovery_and_return_removed_error(
    discovery_mode, name
):
    async with Client(server.mcp) as client:
        search = (await client.call_tool("search_tools", {"query": name})).structured_content
        assert name not in {item["name"] for item in search["result"]}

        desc = await client.call_tool("describe_tool", {"name": name}, raise_on_error=False)
        assert desc.is_error

        call = await client.call_tool(
            "call_read_tool", {"name": name, "arguments": {}}, raise_on_error=False
        )
        assert call.is_error
        payload = json.loads(call.content[0].text)["error"]
        assert payload["code"] == TOOL_REMOVED
        assert "was removed in 0.8.1:" in payload["message"]
        assert "docs/MIGRATING-0.8.1.md" in payload["message"]
        for replacement in EXPECTED_POLLING_REPLACEMENTS:
            assert replacement in payload["message"]


@pytest.mark.parametrize("name", REMOVED_EVENT_STREAM_TOOLS)
def test_removed_tools_registry_reports_v0_8_1_event_stream_stubs(name):
    assert name in REMOVED_TOOLS
    error = removed_tool_error(name)
    assert error is not None
    payload = json.loads(str(error))["error"]
    assert payload["code"] == TOOL_REMOVED
    assert "was removed in 0.8.1:" in payload["message"]
    assert "docs/MIGRATING-0.8.1.md" in payload["message"]
    for replacement in EXPECTED_POLLING_REPLACEMENTS:
        assert replacement in payload["message"]


@pytest.mark.parametrize(
    "module_name",
    ("unifi_fabric.stream_buffers", "unifi_fabric.families.statistics.event_streams"),
)
def test_deleted_event_stream_modules_are_not_importable(module_name):
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(module_name)


async def test_protect_snapshot_rtsps_and_collectors_remain_registered(full_mode):
    async with Client(server.mcp) as client:
        names = {tool.name for tool in await client.list_tools()}
    for tool_name in PROTECT_TOOLS_KEPT:
        assert tool_name in names, f"expected Protect tool {tool_name!r} to stay registered"


async def test_protect_snapshot_rtsps_and_collectors_remain_discoverable(discovery_mode):
    async with Client(server.mcp) as client:
        for tool_name in PROTECT_TOOLS_KEPT:
            search = (
                await client.call_tool("search_tools", {"query": tool_name})
            ).structured_content
            assert tool_name in {item["name"] for item in search["result"]}, tool_name
            desc = (await client.call_tool("describe_tool", {"name": tool_name})).structured_content
            assert desc["name"] == tool_name
