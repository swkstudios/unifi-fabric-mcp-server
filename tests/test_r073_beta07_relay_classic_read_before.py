"""CD-L8: Upstream error markers retain failed-read explanations and unknown verdicts."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.families.connector.connector import connector_write


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize("read_before_status", [200, 500])
@pytest.mark.parametrize("route", ["classic", "v2"])
async def test_classic_rejection_never_claims_a_verdict_and_explains_failed_read_before(
    method, read_before_status, route
):
    path = (
        "network/api/s/default/rest/networkconf/network-001"
        if route == "classic"
        else "network/v2/api/site/default/trafficrules/rule-001"
    )
    url = "https://api.ui.com/v1/connector/consoles/host-001/proxy/" + path
    registry = SimpleNamespace(
        resolve_key_for_host=AsyncMock(return_value=None),
        resolve_host_id=AsyncMock(return_value="host-001"),
    )
    client = UniFiClient(Settings(api_key="test-key"))
    readable = {"meta": {"rc": "ok"}, "data": [{"name": "after"}]}
    write_body = {"meta": {"rc": "error", "msg": "synthetic rejection"}, "future": [None, True]}
    marker = "_classicRcError"
    if route == "v2":
        readable = {"name": "after"}
        write_body = {"error": {"code": "synthetic", "message": "synthetic rejection"}}
        marker = "_upstreamError"
    with respx.mock:
        respx.get(url).mock(
            side_effect=[
                httpx.Response(read_before_status, json=readable),
                httpx.Response(200, json=readable),
            ]
        )
        respx.route(method=method, url=url).respond(200, json=write_body)
        try:
            result = await connector_write(
                client, registry, "example", method, path, body={"name": "after"}
            )
        finally:
            await client.close()
    assert result["status"] == 200
    assert result["body"] == write_body
    assert result[marker]
    assert result["noOp"] is None
    assert "changed" not in result
    if read_before_status == 500:
        assert result.get("noOpReason") or result.get("readAfterError")
        assert "read-before" in result["noOpReason"]
