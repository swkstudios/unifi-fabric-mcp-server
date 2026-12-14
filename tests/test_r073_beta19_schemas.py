"""Advertised schemas preserve the established ref-free client contract."""

import asyncio

from tests._tool_catalog import tools_by_name


def _has_ref(value):
    if isinstance(value, dict):
        return any(k in value for k in ("$ref", "$defs", "definitions")) or any(
            _has_ref(v) for v in value.values()
        )
    return isinstance(value, list) and any(_has_ref(v) for v in value)


def test_advertised_input_schemas_are_fully_inlined():
    for name, tool in tools_by_name().items():
        assert not _has_ref(tool.parameters), name


def test_large_camera_schema_matches_discovery_description():
    from unifi_fabric import server
    from unifi_fabric.discovery import listed_entry

    tool = tools_by_name()["update_camera_private"]
    described = asyncio.run(listed_entry(server.mcp, tool))
    assert described["inputSchema"] == tool.parameters
    assert not _has_ref(described["inputSchema"])
