"""CD-L8: failed read-before stays explained even when the relay write is rejected."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.families.connector.connector import connector_write


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize("write_status", [200, 400, 500])
@pytest.mark.parametrize("read_after_status", [200, 503])
async def test_failed_read_before_always_has_an_explanation(
    method, write_status, read_after_status
):
    path = "protect/api/cases/case-001"
    url = "https://api.ui.com/v1/connector/consoles/host-001/proxy/" + path
    registry = SimpleNamespace(
        resolve_key_for_host=AsyncMock(return_value=None),
        resolve_host_id=AsyncMock(return_value="host-001"),
    )
    client = UniFiClient(Settings(api_key="test-key"))
    write_body = {"unknownFuture": [None, True, "kept"]}
    with respx.mock:
        respx.get(url).mock(
            side_effect=[
                httpx.Response(500, json={"error": "read-before unavailable"}),
                httpx.Response(read_after_status, json={"name": "after"}),
            ]
        )
        respx.route(method=method, url=url).respond(write_status, json=write_body)
        try:
            result = await connector_write(
                client, registry, "example", method, path, body={"name": "after"}
            )
        finally:
            await client.close()
    assert result["status"] == write_status
    assert result["body"] == write_body
    assert result["readBefore"]["status"] == 500
    assert result["noOp"] is None
    assert "changed" not in result
    assert result.get("noOpReason") or result.get("readAfterError")
    if read_after_status == 200:
        assert "read-before" in result["noOpReason"]
    else:
        assert result["readAfterError"]
