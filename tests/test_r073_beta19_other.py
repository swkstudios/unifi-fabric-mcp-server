"""Description budget for the non-Network, non-Protect family tools."""

from __future__ import annotations

from unifi_fabric import server
from unifi_fabric.families import build_family_index


async def test_other_family_served_descriptions_fit_1200_characters() -> None:
    family_of = build_family_index()
    tools = await server.mcp.list_tools()
    over = {
        tool.name: len(tool.description or "")
        for tool in tools
        if family_of[tool.name] not in {"network", "protect"} and len(tool.description or "") > 1200
    }
    assert not over, over
