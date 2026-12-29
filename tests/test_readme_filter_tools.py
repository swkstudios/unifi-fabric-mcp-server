"""docs/PAGINATION.md lists exactly the registered ``filter`` tools, as a generated block.

The count and the names come from the registry (``filter-tools`` in scripts/doc_blocks.py,
rendered by scripts/gen_reference_blocks.py); this test reads the block back and compares it
with the registry by a second route, so a renderer that stopped reading the registry fails.
"""

from __future__ import annotations

import asyncio
import inspect
import re
from pathlib import Path

import respx

from tests._pagination_docs import SITE, example
from tests._pagination_docs import pagination_tools as pagination_tools
from tests.test_reference_blocks import gen
from unifi_fabric import server

PAGINATION = Path(__file__).resolve().parents[1] / "docs" / "PAGINATION.md"


def _registered_filter_tools() -> set[str]:
    res = server.mcp.list_tools()
    if inspect.isawaitable(res):
        res = asyncio.run(res)
    return {t.name for t in res if "filter" in (t.parameters.get("properties") or {})}


def _block() -> str:
    match = gen.doc_blocks.BLOCK_RE.search(PAGINATION.read_text())
    while match and match["name"] != "filter-tools":
        match = gen.doc_blocks.BLOCK_RE.search(PAGINATION.read_text(), match.end())
    assert match, "docs/PAGINATION.md has no filter-tools block"
    return match["body"]


def test_filter_tools_block_equals_the_registry():
    body = _block()
    listed = set(re.findall(r"`((?:get|list)_[a-z0-9_]+)`", body))
    actual = _registered_filter_tools()
    assert listed == actual, (
        f"missing from docs/PAGINATION.md: {sorted(actual - listed)}; not registered with filter: "
        f"{sorted(listed - actual)}"
    )
    assert re.findall(r"These (\d+) ", body) == [str(len(actual))]


def test_a_stale_filter_tool_count_is_reported_as_a_stale_block():
    stale = re.sub(
        r"These \d+ Network tools", "These 0 Network tools", PAGINATION.read_text(), count=1
    )
    assert gen.stale_blocks(PAGINATION, stale) == ["filter-tools"]


@respx.mock
async def test_example_filters_reach_the_controller(pagination_tools):
    cases = [
        ("list_networks", "networks", "vlanId.eq(100)"),
        ("list_clients", "clients", "macAddress.eq('AA:BB:CC:DD:EE:FF')"),
        ("list_site_devices", "devices", "state.eq('ONLINE')"),
    ]
    shown = example("Server-side filtering", "text", __file__)
    host, site = "HQ", "Default"
    assert shown == "".join(
        f'{name}(host="{host}", site="{site}", filter="{value}")\n' for name, _, value in cases
    )
    for name, endpoint, value in cases:
        route = respx.get(f"{SITE}/{endpoint}").respond(200, json={"data": [], "totalCount": 0})
        await pagination_tools.call_tool(name, {"host": host, "site": site, "filter": value})
        assert route.call_count == 1
        assert route.calls[0].request.url.params.get_list("filter") == [value]
