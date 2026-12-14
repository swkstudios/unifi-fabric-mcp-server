"""Reference table default and singleton rendering regressions."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from scripts import gen_reference_blocks as gen


@pytest.mark.parametrize(
    "cell", ["alligator", "offline", "none of these", "no longer supported", "n,one"]
)
def test_unset_default_requires_exact_cell(cell):
    assert not gen._value_agrees(None, cell)


@pytest.mark.parametrize("names", [[], ["sample"]])
def test_filter_tools_zero_and_one(monkeypatch, names):
    from unifi_fabric import server

    tools = [SimpleNamespace(name=n, parameters={"properties": {"filter": {}}}) for n in names]
    monkeypatch.setattr(server.mcp, "list_tools", AsyncMock(return_value=tools))
    text = gen.filter_tools()
    assert " and " not in text
    assert "`sample`" in text if names else "No Network tools" in text
