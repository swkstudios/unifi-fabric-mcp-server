"""CD-L8: unusable device read-before results stay explained on rejected writes."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from tests.test_core_data_path_regressions import DEV_ID, _device_row, _relay_registry, _Resp
from unifi_fabric.config import Settings
from unifi_fabric.families.connector import connector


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
