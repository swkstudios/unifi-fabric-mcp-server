"""Protect tool-description cap for the served full catalog."""

import asyncio

from unifi_fabric import server
from unifi_fabric.catalog import deferred
from unifi_fabric.families import build_family_index


def test_protect_descriptions_fit_cap():
    deferred.load_all(server.mcp)
    tools = asyncio.run(server.mcp.list_tools(run_middleware=False))
    protect_names = {name for name, family in build_family_index().items() if family == "protect"}
    served = {tool.name: tool for tool in tools if tool.name in protect_names}
    assert len(served) == 233
    over = {
        name: len(tool.description or "")
        for name, tool in served.items()
        if len(tool.description or "") > 1200
    }
    assert not over, over
