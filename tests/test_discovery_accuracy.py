"""Committed catalog-wide Recall@5 baseline; query creation is rank-independent."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest
from fastmcp import Client, FastMCP

from scripts import gen_discovery_queries as gen
from unifi_fabric import server
from unifi_fabric.discovery import apply_tool_mode
from unifi_fabric.families import build_family_index

FIXTURES = Path(__file__).with_name("fixtures")


def test_generated_queries_do_not_embed_expected_tool_names():
    fixture = json.loads((FIXTURES / "discovery_queries.json").read_text())
    leaks = [
        row
        for row in fixture["queries"]
        if " ".join(row["expected"].split("_")).casefold() in row["query"].casefold()
    ]
    assert not leaks, leaks[:12]


async def measure_accuracy():
    fixture = json.loads((FIXTURES / "discovery_queries.json").read_text())
    app = FastMCP("discovery-accuracy")
    for tool in await server.mcp.list_tools(run_middleware=False):
        app.add_tool(tool)
    assert {t.name for t in await app.list_tools()} == set(fixture["tools"])
    counts = Counter(row["expected"] for row in fixture["queries"] if row["kind"] != "confusable")
    assert counts == Counter({name: 2 for name in fixture["tools"]})
    assert sum(row["kind"] == "confusable" for row in fixture["queries"]) >= 8
    # Every family, including families added after the baseline, is measured on at least
    # one handwritten confusable intent as well as on its generated per-tool queries.
    family = build_family_index()
    confusable_families = {
        family.get(row["expected"], "other")
        for row in fixture["queries"]
        if row["kind"] == "confusable"
    }
    assert confusable_families == set(family.values()), set(family.values()) - confusable_families
    cleanup = await apply_tool_mode(app, "discovery")
    hits = 0
    misses = []
    try:
        async with Client(app) as client:
            for row in fixture["queries"]:
                result = await client.call_tool("search_tools", {"query": row["query"], "limit": 5})
                names = [item["name"] for item in result.structured_content["result"]]
                if row["expected"] in names:
                    hits += 1
                else:
                    misses.append({**row, "top5": names})
    finally:
        cleanup()
    return {
        "hits": hits,
        "queries": len(fixture["queries"]),
        "recall_at_5": hits / len(fixture["queries"]),
        "misses": misses,
    }


async def test_search_recall_at_5_does_not_regress():
    baseline = json.loads((FIXTURES / "discovery_accuracy_baseline.json").read_text())
    result = await measure_accuracy()
    assert result["recall_at_5"] >= baseline["recall_at_5"], (
        result["recall_at_5"],
        baseline["recall_at_5"],
        result["misses"][:12],
    )


@pytest.mark.parametrize("prefix", ["I need to", "Help me"])
async def test_poll_count_collector_retains_polling_window_discoverability(prefix):
    """A count-bounded collector remains discoverable using polling-window vocabulary."""
    from unifi_fabric.discovery import SearchIndex

    catalog = {tool.name: tool for tool in await server.mcp.list_tools()}
    collector = catalog["collect_protect_events"]
    assert "bounded by `poll_count` complete polls, never by elapsed time" in collector.description
    assert "poll_count" in collector.parameters["properties"]
    assert "window_seconds" not in collector.parameters["properties"]
    index = SearchIndex(catalog, build_family_index())
    results = index.search(
        f"{prefix} this task over a bounded polling window (live-feed stand-in)",
        family=None,
        writes=None,
        write_names=set(),
        limit=5,
    )
    assert "collect_protect_events" in [row["name"] for row in results]


@pytest.mark.parametrize("query", ["list firewall zones", "firewall zone ids"])
async def test_firewall_zone_list_is_discoverable(query):
    from unifi_fabric.discovery import SearchIndex

    catalog = {tool.name: tool for tool in await server.mcp.list_tools()}
    index = SearchIndex(catalog, build_family_index())
    rows = index.search(query, family=None, writes=None, write_names=set(), limit=5)
    assert "list_firewall_zones_proxy" in [row["name"] for row in rows]


async def test_query_fixture_matches_generator():
    import importlib.util

    path = FIXTURES.parents[1] / "scripts" / "gen_discovery_queries.py"
    spec = importlib.util.spec_from_file_location("gen_discovery_queries", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    generated = await module.generate()
    assert (json.dumps(generated, indent=2) + "\n").encode() == (
        FIXTURES / "discovery_queries.json"
    ).read_bytes()


@pytest.mark.parametrize("prefix", ["I need to", "Help me"])
async def test_integration_device_tags_purpose_is_discoverable_in_discovery_mode(prefix):
    """Collection reads must not be crowded out by WiFi or tag assignment writes."""
    app = FastMCP("integration-device-tags-discovery")
    for tool in await server.mcp.list_tools():
        app.add_tool(tool)
    cleanup = await apply_tool_mode(app, "discovery")
    try:
        async with Client(app) as client:
            result = await client.call_tool(
                "search_tools",
                {
                    "query": (
                        f"{prefix} list the Network Integration device-tag collection for a site"
                    ),
                    "limit": 5,
                },
            )
            rows = result.structured_content["result"]
            assert "list_integration_device_tags" in [row["name"] for row in rows]
    finally:
        cleanup()


# ---- Folded from tests/test_r073_beta15_gen_discovery_queries.py: Purpose corpus generation
#   regressions moved from the test support lane.
@pytest.mark.parametrize("description", [None, "", " \n "])
def test_empty_purpose_has_actionable_error(description):
    with pytest.raises(ValueError, match="no usable description"):
        gen._purpose("list_widgets", description)


def test_purpose_retains_operation_and_bounds_prose():
    purpose = gen._purpose("list_widgets", "List widgets " + "detail " * 60)
    assert "this task" not in purpose
    assert "enumerate widgets" in purpose.lower()
    assert len(purpose) <= 180


def test_queries_are_deduplicated(monkeypatch):
    import asyncio
    from contextlib import nullcontext
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from unifi_fabric import server

    tools = [
        SimpleNamespace(name=n, description="Return all available widgets")
        for n in ("get_alpha", "get_beta")
    ]
    monkeypatch.setattr(gen, "complete_catalog_env", nullcontext)
    monkeypatch.setattr(server.mcp, "list_tools", AsyncMock(return_value=tools))
    monkeypatch.setattr(gen, "build_family_index", lambda: {n.name: "network" for n in tools})
    monkeypatch.setattr(gen, "CONFUSABLE", [("get_alpha", "Show alpha inventory")])
    queries = asyncio.run(gen.generate())["queries"]
    assert len({q["query"].casefold() for q in queries}) == len(queries)
    assert all("operation operation" not in q["query"] for q in queries)


def test_check_mode_compares_fixture_bytes_and_write_leaves_baseline_alone(monkeypatch, tmp_path):
    import json
    from unittest.mock import AsyncMock

    target = tmp_path / "discovery_queries.json"
    baseline = target.with_name("discovery_accuracy_baseline.json")
    baseline_bytes = json.dumps({"floor": 0.99, "recall_at_5": 0.99}, indent=2).encode()
    baseline.write_bytes(baseline_bytes)
    monkeypatch.setattr(gen, "TARGET", target)
    monkeypatch.setattr(gen, "generate", AsyncMock(return_value={"queries": []}))
    assert gen.main([]) == 0
    assert baseline.read_bytes() == baseline_bytes
    assert gen.main(["--check"]) == 0
    target.write_text("{}")
    assert gen.main(["--check"]) != 0
    assert baseline.read_bytes() == baseline_bytes
