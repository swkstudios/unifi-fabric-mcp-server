"""download_packet_capture: capture bytes are redacted under the opt-in and never corrupted."""

from __future__ import annotations

import base64
from typing import Any

import httpx
import pytest

from unifi_fabric import route_secrets as rs
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import Settings
from unifi_fabric.redaction import REDACTION_MASK

PCAP_PATH = "/v1/connector/consoles/host-1/proxy/network/v2/api/site/default/pcap-get/abc"
PEM = b"-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
# pcap magic, non-UTF-8 bytes, an embedded PEM, then a JSON-looking tail.
PCAP = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\xff\xfe\x80" + PEM + b"\x00\xc3\x28"
GZ = b"\x1f\x8b\x08\x00\x00\xff\x80\xfe" + PEM


def _client(monkeypatch, body: bytes, ctype: str | None, redact: bool):
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
    headers = {"content-type": ctype} if ctype else {}
    http = httpx.AsyncClient(
        base_url=client._settings.api_base_url,
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body, headers=headers)),
    )

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    monkeypatch.setattr(client, "_get_client", get_client)
    return client, http


def test_pcap_get_is_a_registered_whole_body_route() -> None:
    assert rs.masks_whole_body("GET", "network/v2/api/site/default/pcap-get/abc")
    assert not rs.masks_whole_body("GET", "network/v2/api/site/default/pcap-list")


@pytest.mark.parametrize("body", [PCAP, GZ])
@pytest.mark.parametrize(
    "ctype", ["application/octet-stream", "application/vnd.tcpdump.pcap", None]
)
async def test_pcap_bytes_pass_through_exactly_without_redaction(monkeypatch, body, ctype) -> None:
    client, http = _client(monkeypatch, body, ctype, redact=False)
    try:
        data, _ = await client.get_binary(PCAP_PATH)
    finally:
        await http.aclose()
    assert data == body


@pytest.mark.parametrize("body", [PCAP, GZ, b'{"meta": {"rc": "error"}}', b'{"error": {}}'])
async def test_pcap_bytes_are_masked_whole_under_redaction(monkeypatch, body) -> None:
    client, http = _client(monkeypatch, body, "application/octet-stream", redact=True)
    try:
        data, _ = await client.get_binary(PCAP_PATH)
    finally:
        await http.aclose()
    assert data == REDACTION_MASK.encode()
    assert b"PRIVATE KEY" not in data


async def test_json_looking_binary_is_not_classified_as_an_upstream_error(monkeypatch) -> None:
    body = b'{"error": {"code": "x"}}'
    client, http = _client(monkeypatch, body, "application/octet-stream", redact=False)
    try:
        data, _ = await client.get_binary(PCAP_PATH)
    finally:
        await http.aclose()
    assert data == body
    assert base64.b64encode(data)
