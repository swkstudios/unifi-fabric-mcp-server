"""fabric_connector_put / fabric_connector_patch define readAfterError where they use it.

The descriptions refer to readAfterError ("noOpReason unless readAfterError explains"), so
each must also say what it is, and stay under the 2,048-character connector limit.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from tests._tool_catalog import tools as catalog_tools
from tests.test_core_data_path_regressions import DEV_ID, _device_row, _relay_registry, _Resp
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.families.connector import connector
from unifi_fabric.families.connector.connector import connector_write

DEFINITION = "readAfterError explains a failed or non-2xx read-after."


@pytest.mark.parametrize("name", ["fabric_connector_put", "fabric_connector_patch"])
def test_read_after_error_is_defined_where_it_is_referenced(name):
    tool = next(tool for tool in catalog_tools() if tool.name == name)
    text = " ".join((tool.description or "").split())
    assert "unless readAfterError explains" in text
    assert DEFINITION in text
    assert len(tool.description or "") < 2048


# ---------------------------------------------------------------------------
# CD-L8: Upstream error markers retain failed-read explanations and unknown verdicts.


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


# ---------------------------------------------------------------------------
# CD-L8: unusable device read-before results stay explained on rejected writes.


@pytest.mark.parametrize("method", sorted(connector._REMAPPED_TWIN_METHODS))
@pytest.mark.parametrize("before_kind", ["http", "missing", "malformed"])
@pytest.mark.parametrize("write_kind", ["accepted", "http", "marker"])
async def test_unusable_device_read_before_is_explained(method, before_kind, write_kind):
    clean = {"meta": {"rc": "ok"}, "data": [_device_row("AP", 10)]}
    before = (
        {"meta": {"rc": "ok"}, "data": []}
        if before_kind == "missing"
        else {"meta": {"rc": "ok"}, "data": [_device_row("AP", 10), None]}
        if before_kind == "malformed"
        else clean
    )
    pending = [(500 if before_kind == "http" else 200, before), (200, clean)]
    write_status = 400 if write_kind == "http" else 200
    write_body = {"meta": {"rc": "error" if write_kind == "marker" else "ok"}, "future": [None]}

    async def request(verb, path, **kwargs):
        if verb == "GET":
            status, body = pending.pop(0)
            return _Resp(status, body)
        return _Resp(write_status, write_body)

    client = SimpleNamespace(
        request=AsyncMock(side_effect=request),
        _settings=Settings(api_key="test-key"),
        dry_run=False,
    )
    result = await connector.connector_write(
        client,
        _relay_registry(),
        "example",
        method,
        "network/api/s/{site}/rest/device/" + DEV_ID,
        site="Default",
        body={"name": "AP"},
        scope="device",
    )
    assert result["status"] == write_status
    assert result["body"] == write_body
    assert result["readBefore"]["body"] == before
    assert result["noOp"] is None
    assert "changed" not in result
    assert result.get("noOpReason") or result.get("readAfterError")
    assert sum(call.args[0] != "GET" for call in client.request.await_args_list) == 1


# ---------------------------------------------------------------------------
# CD-L8: failed read-before stays explained even when the relay write is rejected.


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
