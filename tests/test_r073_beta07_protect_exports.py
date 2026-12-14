"""CD-L25: write-capable exports describe the complete suppressed-write result."""

import pytest

from unifi_fabric import server


@pytest.mark.parametrize("name", ["export_edge_recording", "export_protect_case"])
async def test_export_write_preview_description(name):
    tools = {tool.name: tool for tool in await server.mcp.list_tools()}
    tool = tools[name]
    assert tool.annotations.readOnlyHint is False
    description = tool.description or ""
    for token in (
        "dry-run policy",
        '"dry_run"',
        "dryRun",
        "sent",
        "message",
        "preview",
        "method",
        "path",
        "params",
        "body",
    ):
        assert token in description, (name, token)
