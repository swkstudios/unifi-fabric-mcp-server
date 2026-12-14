"""C3: write-relay path schemas describe all registered action GET routes."""

import pytest
from fastmcp import FastMCP

from unifi_fabric.families.connector import registrar


@pytest.mark.parametrize(
    "name",
    [
        "fabric_connector_post",
        "fabric_connector_put",
        "fabric_connector_patch",
        "fabric_connector_delete",
    ],
)
async def test_write_relay_path_names_all_action_get_routes(name):
    mcp = FastMCP("relay policy review")
    registrar.register(mcp, lambda: None)
    tool = await mcp.get_tool(name)
    description = tool.parameters["properties"]["path"]["description"]
    for route in [
        "protect/api/cameras/{id}/enable-control",
        "protect/api/cameras/{id}/disable-control",
        "protect/api/edge-recording/{id}/prepare",
        "protect/api/cases/{id}/export/prepare",
    ]:
        assert route in description
