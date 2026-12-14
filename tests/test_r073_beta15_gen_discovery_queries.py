"""Purpose corpus generation regressions moved from the test support lane."""

import pytest

from scripts import gen_discovery_queries as gen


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


def test_check_mode_pins_corpus_hash_without_lowering_floor(monkeypatch, tmp_path):
    import hashlib
    import json
    from unittest.mock import AsyncMock

    target = tmp_path / "discovery_queries.json"
    baseline = target.with_name("discovery_accuracy_baseline.json")
    baseline.write_text(json.dumps({"floor": 0.99, "query_fixture_sha256": "stale"}))
    monkeypatch.setattr(gen, "TARGET", target)
    monkeypatch.setattr(gen, "generate", AsyncMock(return_value={"queries": []}))
    assert gen.main([]) == 0
    data = json.loads(baseline.read_text())
    assert data["floor"] == 0.99
    assert data["query_fixture_sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    assert gen.main(["--check"]) == 0
    before = baseline.read_bytes()
    target.write_text("{}")
    assert gen.main(["--check"]) != 0
    assert baseline.read_bytes() == before


async def test_proposed_corpus_preserves_reviewed_accuracy_floor(monkeypatch):
    """Measure the proposed corpus without writing deferred generated files."""
    import json
    from pathlib import Path

    from tests import test_discovery_accuracy as accuracy

    candidate = await gen.generate()
    fixture_path = accuracy.FIXTURES / "discovery_queries.json"
    baseline = json.loads((accuracy.FIXTURES / "discovery_accuracy_baseline.json").read_text())
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        if path == fixture_path:
            return json.dumps(candidate)
        return original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    result = await accuracy.measure_accuracy()
    assert result["queries"] == baseline["queries"]
    assert result["recall_at_5"] >= baseline["recall_at_5"], result["misses"][:8]
