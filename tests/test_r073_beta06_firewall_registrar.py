"""Public firewall examples use an unmistakably synthetic network UUID."""

import pytest

from unifi_fabric import server


@pytest.mark.asyncio
async def test_UV_21():
    tools = {tool.name: tool for tool in await server.mcp.list_tools()}
    assert (
        '"networkIds": ["00000000-0000-4000-8000-000000000001"]'
        in tools["create_firewall_zone_proxy"].description
    )
