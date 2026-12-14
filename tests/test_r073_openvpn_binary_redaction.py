"""Under UNIFI_REDACT_SECRETS no OpenVPN client configuration leaves the server, in any
encoding; with the opt-in off the body is passed through unchanged.

The client's success-path masking decided "JSON or text" with ``httpx.Response.json``,
which parses raw bytes and so auto-detects UTF-16 and UTF-32. A non-UTF-8 configuration
that happened to parse as JSON (an object with an unlisted key, or an array) was masked
only at its listed keys, and get_openvpn_client_config then returned it as bodyBase64 (or
as replacement-decoded text). On a whole-body credential route a body that is not UTF-8
text is now masked whole, and the tool never base64-encodes a body under the opt-in.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
import pytest

from tests.test_network_vpn_dns import HOST, NETWORKCONF, SERVER, SITE, V2, Registry
from unifi_fabric.client import (
    UPSTREAM_ERROR_EXTENSION,
    UniFiClient,
    UpstreamErrorBodyError,
    decode_body,
)
from unifi_fabric.config import Settings
from unifi_fabric.families.vpn import network_vpn_dns as vd
from unifi_fabric.redaction import REDACTION_MASK

_KEY = "SYNTHETICKEYSENTINEL"
_TLS = "SYNTHETICTLSAUTHSENTINEL"
_CONFIG = (
    "# café profile\nclient\ndev tun\nremote vpn.example.com 1194\n"
    f"<key>\n-----BEGIN PRIVATE KEY-----\n{_KEY}\n-----END PRIVATE KEY-----\n</key>\n"
    f"<tls-auth>\n{_TLS}\n</tls-auth>\n"
)

#: Non-UTF-8 encodings of one configuration that carries a key block.
BODIES = {
    "latin1-text": _CONFIG.encode("latin-1"),
    "utf16-text": _CONFIG.encode("utf-16"),
    "utf16-json-string": json.dumps(_CONFIG).encode("utf-16"),
    "utf16-json-object": json.dumps({"ovpn": _CONFIG}).encode("utf-16"),
    "utf16-json-array": json.dumps([_CONFIG]).encode("utf-16"),
    "utf16le-json-object": json.dumps({"ovpn": _CONFIG}).encode("utf-16-le"),
    "utf32-json-object": json.dumps({"ovpn": _CONFIG}).encode("utf-32"),
}
CONTENT_TYPES = [
    "application/octet-stream",
    "application/x-openvpn-profile",
    "text/plain",
    "application/json",
    None,
    "application/octet-stream; charset=utf-16",
]
_CONFIG_PATH = f"{V2}/vpn/openvpn/{SERVER}/configuration"


def _carries_secret(rendered: bytes) -> bool:
    """True when the sentinel survives in any plausible decoding of ``rendered``."""
    texts = [rendered.decode(codec, "ignore") for codec in ("utf-8", "utf-16", "utf-32")]
    texts += [text.replace("\x00", "") for text in texts]
    return any(_KEY in text or _TLS in text for text in texts)


def _leaks(result: Any) -> bool:
    """True when the sentinel survives in ``result``, its NUL escapes dropped or base64-decoded."""
    if _carries_secret(json.dumps(result).replace("\\u0000", "").encode("utf-8")):
        return True
    if isinstance(result, dict) and isinstance(result.get("bodyBase64"), str):
        return _carries_secret(base64.b64decode(result["bodyBase64"]))
    return False


def _upstream(body: bytes, content_type: str | None, seen: list[str]) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        if request.url.path == NETWORKCONF:
            listed = {"_id": SERVER, "purpose": "remote-user-vpn", "vpn_type": "openvpn-server"}
            return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [listed]})
        assert request.url.path == _CONFIG_PATH
        headers = {"content-type": content_type} if content_type else {}
        return httpx.Response(200, content=body, headers=headers)

    return httpx.MockTransport(handle)


async def _tool_result(
    monkeypatch: pytest.MonkeyPatch, body: bytes, content_type: str | None, *, redact: bool
) -> Any:
    seen: list[str] = []
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
    http = httpx.AsyncClient(
        base_url=client._settings.api_base_url, transport=_upstream(body, content_type, seen)
    )

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    monkeypatch.setattr(client, "_get_client", get_client)
    try:
        return await vd.get_openvpn_client_config(client, Registry(), HOST, SITE, SERVER)
    finally:
        await http.aclose()
        assert seen.count(_CONFIG_PATH) == 1


@pytest.mark.parametrize("content_type", CONTENT_TYPES)
@pytest.mark.parametrize("encoding", sorted(BODIES))
async def test_non_utf8_openvpn_config_is_masked_whole_under_redaction(
    monkeypatch: pytest.MonkeyPatch, encoding: str, content_type: str | None
) -> None:
    result = await _tool_result(monkeypatch, BODIES[encoding], content_type, redact=True)
    assert not _leaks(result), result
    assert result == REDACTION_MASK


@pytest.mark.parametrize("content_type", CONTENT_TYPES)
@pytest.mark.parametrize("encoding", sorted(BODIES))
async def test_non_utf8_openvpn_config_passes_through_unchanged_without_redaction(
    monkeypatch: pytest.MonkeyPatch, encoding: str, content_type: str | None
) -> None:
    body = BODIES[encoding]
    result = await _tool_result(monkeypatch, body, content_type, redact=False)
    if isinstance(result, dict) and "bodyBase64" in result:
        assert base64.b64decode(result["bodyBase64"]) == body
        assert result["sizeBytes"] == len(body)
        assert result["contentType"] == content_type
    else:
        headers = {"content-type": content_type} if content_type else {}
        assert result == decode_body(httpx.Response(200, content=body, headers=headers))


async def test_utf8_json_openvpn_config_keeps_field_masking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A UTF-8 JSON body is still masked at its listed keys, not replaced whole."""
    body = json.dumps({"configuration": _CONFIG, "name": "office"}).encode("utf-8")
    result = await _tool_result(monkeypatch, body, "application/json", redact=True)
    assert result == {"configuration": REDACTION_MASK, "name": "office"}


async def test_relay_get_of_the_openvpn_route_is_masked_whole_under_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fabric_connector_get on the same route shares the client's masking."""
    from unifi_fabric.families.connector.connector import connector_get

    body = BODIES["utf16-json-object"]
    for redact in (True, False):
        seen: list[str] = []
        client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
        http = httpx.AsyncClient(
            base_url=client._settings.api_base_url,
            transport=_upstream(body, "application/octet-stream", seen),
        )

        async def get_client(_key: Any, http: httpx.AsyncClient = http) -> httpx.AsyncClient:
            return http

        monkeypatch.setattr(client, "_get_client", get_client)
        result = await connector_get(
            client,
            Registry(),
            HOST,
            f"network/v2/api/site/{{site}}/vpn/openvpn/{SERVER}/configuration",
            site=SITE,
        )
        await http.aclose()
        if redact:
            assert not _leaks(result), result
        else:
            assert base64.b64decode(result["bodyBase64"]) == body


# --------------------------------------------------------------------------- same class
# Other binary downloads whose whole body carries credentials: a device support archive
# (get_support_file download=true) and a controller backup fetched through the relay.

_ARCHIVE = b"\x1f\x8b\x08\x00" + b"\x00\xff" + _CONFIG.encode("latin-1") + b"\x00\x00"
_MAC = "aa:bb:cc:dd:ee:ff"


def _binary_upstream(path: str, seen: list[str]) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        assert request.url.path == path
        return httpx.Response(200, content=_ARCHIVE, headers={"content-type": "application/gzip"})

    return httpx.MockTransport(handle)


@pytest.mark.parametrize("redact", [True, False])
async def test_support_file_download_is_masked_only_under_redaction(
    monkeypatch: pytest.MonkeyPatch, redact: bool
) -> None:
    from unifi_fabric.families.network import network_controller_admin as admin

    async def no_device_check(*_args: Any) -> None:
        return None

    monkeypatch.setattr(admin, "_device_mac", no_device_check)
    seen: list[str] = []
    path = f"{V2}/support/{_MAC}/download"
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
    http = httpx.AsyncClient(
        base_url=client._settings.api_base_url, transport=_binary_upstream(path, seen)
    )

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    monkeypatch.setattr(client, "_get_client", get_client)
    result = await admin.get_support_file(client, Registry(), HOST, SITE, _MAC, download=True)
    await http.aclose()
    assert seen == [path]
    raw = base64.b64decode(result["content_base64"])
    if redact:
        assert not _carries_secret(raw) and raw == REDACTION_MASK.encode()
    else:
        assert raw == _ARCHIVE and result["sizeBytes"] == len(_ARCHIVE)


@pytest.mark.parametrize("redact", [True, False])
async def test_relay_controller_backup_download_is_masked_only_under_redaction(
    monkeypatch: pytest.MonkeyPatch, redact: bool
) -> None:
    from unifi_fabric.families.connector.connector import connector_get

    seen: list[str] = []
    path = "/v1/connector/consoles/host-1/proxy/network/dl/backup/9.0.0.unf"
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
    http = httpx.AsyncClient(
        base_url=client._settings.api_base_url, transport=_binary_upstream(path, seen)
    )

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    monkeypatch.setattr(client, "_get_client", get_client)
    result = await connector_get(client, Registry(), HOST, "network/dl/backup/9.0.0.unf")
    await http.aclose()
    assert seen == [path]
    if redact:
        assert not _leaks(result), result
    else:
        assert base64.b64decode(result["bodyBase64"]) == _ARCHIVE


# --------------------------------------------------------------------------- error envelope
# A whole-body credential route answering HTTP 200 with a Network v2 error envelope in a
# non-UTF-8 charset: the body is masked whole under the opt-in, so the outcome must be
# classified from the response as received, before the mask (v0.7.3 x-core #2).

_ENVELOPE = {"error": {"code": "not_ready", "message": "The requested operation is unavailable"}}
_ENVELOPE_CHARSETS = ["utf-8", "utf-16", "utf-16-le", "utf-32"]


def _envelope_upstream(path: str, charset: str, seen: list[str]) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        assert request.url.path == path
        return httpx.Response(
            200,
            content=json.dumps(_ENVELOPE).encode(charset),
            headers={"content-type": f"application/json; charset={charset}"},
        )

    return httpx.MockTransport(handle)


def _client_on(
    monkeypatch: pytest.MonkeyPatch, transport: httpx.MockTransport, redact: bool
) -> tuple[UniFiClient, httpx.AsyncClient]:
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
    http = httpx.AsyncClient(base_url=client._settings.api_base_url, transport=transport)

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    monkeypatch.setattr(client, "_get_client", get_client)
    return client, http


@pytest.mark.parametrize("charset", _ENVELOPE_CHARSETS)
@pytest.mark.parametrize("redact", [True, False])
@pytest.mark.parametrize(
    "path",
    [
        f"/v1/connector/consoles/host-1/proxy/network/v2/api/site/default/support/{_MAC}/download",
        _CONFIG_PATH,
    ],
)
async def test_whole_body_route_error_envelope_raises_in_any_charset(
    monkeypatch: pytest.MonkeyPatch, path: str, redact: bool, charset: str
) -> None:
    seen: list[str] = []
    client, http = _client_on(monkeypatch, _envelope_upstream(path, charset, seen), redact)
    try:
        with pytest.raises(UpstreamErrorBodyError) as exc:
            await client.request("GET", path)
        # The failure keeps its diagnostics (the envelope is not the credential).
        assert "HTTP 200 with an error object (code not_ready" in str(exc.value)
        assert "The requested operation is unavailable" in str(exc.value)
        # A raw reply (the relay) keeps the classification beside its (masked) body.
        resp = await client.request("GET", path, raise_on_error=False)
        outcome, reason = resp.extensions[UPSTREAM_ERROR_EXTENSION]
        assert outcome == "upstream_error_body" and "not_ready" in reason
        if redact and charset != "utf-8":
            assert decode_body(resp) == REDACTION_MASK
    finally:
        await http.aclose()
    assert len(seen) == 2


@pytest.mark.parametrize("charset", _ENVELOPE_CHARSETS)
@pytest.mark.parametrize("redact", [True, False])
async def test_support_file_download_error_envelope_is_a_failure_under_redaction(
    monkeypatch: pytest.MonkeyPatch, redact: bool, charset: str
) -> None:
    from unifi_fabric.families.network import network_controller_admin as admin

    async def no_device_check(*_args: Any) -> None:
        return None

    monkeypatch.setattr(admin, "_device_mac", no_device_check)
    seen: list[str] = []
    path = f"{V2}/support/{_MAC}/download"
    client, http = _client_on(monkeypatch, _envelope_upstream(path, charset, seen), redact)
    try:
        with pytest.raises(UpstreamErrorBodyError, match="not_ready"):
            await admin.get_support_file(client, Registry(), HOST, SITE, _MAC, download=True)
    finally:
        await http.aclose()
    assert seen == [path]


@pytest.mark.parametrize("charset", _ENVELOPE_CHARSETS)
@pytest.mark.parametrize("redact", [True, False])
async def test_relay_support_file_error_envelope_keeps_its_marker_under_redaction(
    monkeypatch: pytest.MonkeyPatch, redact: bool, charset: str
) -> None:
    from unifi_fabric.families.connector.connector import UPSTREAM_ERROR_KEY, connector_get

    seen: list[str] = []
    relay = f"network/v2/api/site/default/support/{_MAC}/download"
    path = f"/v1/connector/consoles/host-1/proxy/{relay}"
    client, http = _client_on(monkeypatch, _envelope_upstream(path, charset, seen), redact)
    try:
        result = await connector_get(client, Registry(), HOST, relay)
    finally:
        await http.aclose()
    assert seen == [path]
    assert result["status"] == 200
    assert "not_ready" in result[UPSTREAM_ERROR_KEY], result
    if redact and charset != "utf-8":
        assert result["body"] == REDACTION_MASK, result
