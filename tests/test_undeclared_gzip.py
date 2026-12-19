"""Gzip bodies the Site Manager connector sends without ``Content-Encoding``."""

from __future__ import annotations

import base64
import gzip
import json
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from unifi_fabric import client as client_module
from unifi_fabric import route_secrets
from unifi_fabric.client import (
    ClassicApiError,
    UniFiClient,
    UniFiConnectionError,
    UniFiHTTPError,
    UpstreamErrorBodyError,
)
from unifi_fabric.config import Settings
from unifi_fabric.families.connector.connector import connector_get

BASE = "https://api.ui.com"
KEY = "sk-undeclared-gzip-test"
JSON = "application/json"
HOST_ID = "AABBCCDDEEFF:1"


def _zipped(body: bytes, content_type: str = JSON, status: int = 200, **headers) -> httpx.Response:
    return httpx.Response(
        status, content=gzip.compress(body), headers={"content-type": content_type, **headers}
    )


def _json(body: object, **kwargs) -> httpx.Response:
    return _zipped(json.dumps(body).encode(), **kwargs)


def _client(**kwargs) -> UniFiClient:
    return UniFiClient(Settings(api_key=KEY, **kwargs))


def _registry() -> AsyncMock:
    registry = AsyncMock()
    registry.resolve_key_for_host = AsyncMock(return_value=None)
    registry.resolve_host_id = AsyncMock(return_value=HOST_ID)
    return registry


@respx.mock
@pytest.mark.parametrize("content_type", [JSON, "application/problem+json", "Application/JSON"])
async def test_get_and_post_json_are_decoded(content_type):
    respx.get(f"{BASE}/v1/x").mock(return_value=_json({"a": 1}, content_type=content_type))
    respx.post(f"{BASE}/v1/x").mock(return_value=_json({"b": 2}, content_type=content_type))
    client = _client()
    assert await client.get("/v1/x") == {"a": 1}
    assert await client.post("/v1/x", json={}) == {"b": 2}


@respx.mock
async def test_text_comes_back_as_text():
    respx.get(f"{BASE}/v1/x").mock(
        return_value=_zipped("héllo".encode(), "text/plain; charset=utf-8")
    )
    assert await _client().get("/v1/x") == "héllo"


@respx.mock
async def test_classic_and_v2_errors_are_still_raised():
    classic = "/v1/connector/consoles/c1/proxy/network/api/s/default/rest/networkconf"
    v2 = "/v1/connector/consoles/c1/proxy/network/v2/api/site/default/trafficrules"
    respx.get(f"{BASE}{classic}").mock(
        return_value=_json({"meta": {"rc": "error", "msg": "api.err.Invalid"}, "data": []})
    )
    respx.get(f"{BASE}{v2}").mock(
        return_value=_json({"error": {"code": 400, "message": "api.err.InvalidPayload"}})
    )
    client = _client()
    with pytest.raises(ClassicApiError, match="api.err.Invalid"):
        await client.get(classic)
    with pytest.raises(UpstreamErrorBodyError, match="api.err.InvalidPayload"):
        await client.get(v2)


@respx.mock
async def test_relay_returns_a_parsed_body():
    respx.get(url__regex=r".*/proxy/network/integration/v1/sites$").mock(
        return_value=_json({"data": []})
    )
    result = await connector_get(_client(), _registry(), "h", "network/integration/v1/sites")
    assert result["body"] == {"data": []}
    assert "bodyBase64" not in result


@respx.mock
async def test_secrets_are_masked_and_route_binding_sees_plain_text(monkeypatch):
    bound: list[bytes] = []
    real = route_secrets.bind_response

    def spy(method, path, content, headers, *, status_code):
        bound.append(content)
        real(method, path, content, headers, status_code=status_code)

    monkeypatch.setattr(route_secrets, "bind_response", spy)
    body = {
        "headers": {"Authorization": "hook-secret-9911"},
        "auth": {"password": "pw-7788"},
        "echo": KEY,
    }
    respx.get(url__regex=r".*/proxy/protect/api/automations$").mock(return_value=_json(body))
    result = await connector_get(
        _client(redact_secrets=True), _registry(), "h", "protect/api/automations"
    )
    assert json.loads(bound[0]) == body
    assert result["body"] == {
        "headers": route_secrets.MASK,
        "auth": route_secrets.MASK,
        "echo": "***",
    }
    text = json.dumps(result)
    for secret in (KEY, "pw-7788", "hook-secret-9911"):
        assert secret not in text


@respx.mock
async def test_declared_encoding_is_decoded_once():
    inner = gzip.compress(b"payload")
    respx.get(f"{BASE}/v1/x").mock(
        return_value=_zipped(inner, "text/plain", **{"content-encoding": "gzip"})
    )
    resp = await _client().request("GET", "/v1/x")
    assert resp.content == inner


@respx.mock
async def test_get_binary_keeps_the_exact_bytes():
    sent = gzip.compress(b'{"a": 1}')
    respx.get(f"{BASE}/v1/x").mock(
        return_value=httpx.Response(200, content=sent, headers={"content-type": JSON})
    )
    assert await _client().get_binary("/v1/x") == (sent, JSON)


@respx.mock
@pytest.mark.parametrize("content_type", ["application/gzip", "application/octet-stream"])
async def test_relay_keeps_binary_types(content_type):
    sent = gzip.compress(b"archive")
    respx.get(url__regex=r".*/proxy/network/file$").mock(
        return_value=httpx.Response(200, content=sent, headers={"content-type": content_type})
    )
    result = await connector_get(_client(), _registry(), "h", "network/file")
    assert base64.b64decode(result["bodyBase64"]) == sent


@respx.mock
async def test_get_binary_error_body_is_readable():
    respx.get(f"{BASE}/v1/x").mock(return_value=_json({"message": "no such file"}, status=404))
    with pytest.raises(UniFiHTTPError, match="no such file"):
        await _client().get_binary("/v1/x")


_GOOD = gzip.compress(b'{"a": 1}')


@respx.mock
@pytest.mark.parametrize(
    "sent",
    [
        b"\x1f\x8b not gzip at all",
        _GOOD[:-6],
        _GOOD[:-8] + bytes([_GOOD[-8] ^ 0xFF]) + _GOOD[-7:],
        _GOOD + b"trailing garbage",
    ],
    ids=["fake-magic", "truncated", "bad-crc", "trailing-garbage"],
)
async def test_invalid_stream_is_unchanged(sent):
    respx.get(f"{BASE}/v1/x").mock(
        return_value=httpx.Response(200, content=sent, headers={"content-type": JSON})
    )
    assert (await _client().request("GET", "/v1/x")).content == sent


@respx.mock
async def test_multi_member_stream_inflates_fully():
    sent = gzip.compress(b"one,") + gzip.compress(b"two")
    respx.get(f"{BASE}/v1/x").mock(
        return_value=httpx.Response(200, content=sent, headers={"content-type": "text/csv"})
    )
    assert await _client().get("/v1/x") == "one,two"


@respx.mock
async def test_cap_boundary(monkeypatch):
    monkeypatch.setattr(client_module, "MAX_UNDECLARED_GZIP_BYTES", 100)
    respx.get(f"{BASE}/at").mock(return_value=_zipped(b"a" * 100, "text/plain"))
    respx.get(f"{BASE}/over").mock(return_value=_zipped(b"a" * 101, "text/plain"))
    members = gzip.compress(b"a" * 60) * 2
    respx.get(f"{BASE}/members").mock(
        return_value=httpx.Response(200, content=members, headers={"content-type": "text/plain"})
    )
    client = _client()
    assert await client.get("/at") == "a" * 100
    for path in ("/over", "/members"):
        with pytest.raises(UniFiConnectionError, match="inflates past 100 bytes") as exc:
            await client.get(path)
        assert exc.value.status == 200


@respx.mock
async def test_over_cap_write_is_unknown_audited_and_sent_once(monkeypatch, tmp_path):
    monkeypatch.setattr(client_module, "MAX_UNDECLARED_GZIP_BYTES", 10)
    route = respx.post(f"{BASE}/v1/x").mock(return_value=_zipped(b"a" * 11, "text/plain"))
    log = tmp_path / "audit.log"
    client = _client(audit_log=str(log), audit_log_format="text")
    with pytest.raises(UniFiConnectionError) as exc:
        await client.post("/v1/x", json={})
    assert exc.value.request_sent is True
    assert client_module.unknown_outcome_hint("/v1/x") in str(exc.value)
    assert "outcome=error" in log.read_text()
    assert route.call_count == 1
