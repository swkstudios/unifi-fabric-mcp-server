"""Under UNIFI_REDACT_SECRETS a non-UTF-8 OpenVPN client configuration is masked whole.

The client's success-body masking (``UniFiClient._route_response``) decodes a body that is
not JSON with replacement characters and masks the whole text of a ``response_body`` route
(``route_secrets`` openvpn-client-config), so get_openvpn_client_config never sees the
credential bytes and never returns them as bodyBase64. With redaction off the body is
returned as received (verbatim text or bodyBase64).
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from tests.test_network_vpn_dns import HOST, NETWORKCONF, SERVER, SITE, V2, Registry
from unifi_fabric.families.vpn import network_vpn_dns as vd


@pytest.mark.parametrize(
    "content_type",
    ["application/octet-stream", "application/x-openvpn-profile", "text/plain"],
)
async def test_openvpn_config_non_utf8_body_is_masked_under_redaction(
    monkeypatch: pytest.MonkeyPatch, content_type: str
) -> None:
    from unifi_fabric.client import UniFiClient
    from unifi_fabric.config import Settings
    from unifi_fabric.redaction import REDACTION_MASK

    secret = b"\xff\xfe\x00-----BEGIN PRIVATE KEY-----synthetic"
    seen: list[str] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        if request.url.path == NETWORKCONF:
            listed = {"_id": SERVER, "purpose": "remote-user-vpn", "vpn_type": "openvpn-server"}
            return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [listed]})
        assert request.url.path == f"{V2}/vpn/openvpn/{SERVER}/configuration"
        return httpx.Response(200, content=secret, headers={"content-type": content_type})

    for redact in (True, False):
        client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
        http = httpx.AsyncClient(
            base_url=client._settings.api_base_url, transport=httpx.MockTransport(upstream)
        )

        async def get_client(_key: Any, http: httpx.AsyncClient = http) -> httpx.AsyncClient:
            return http

        monkeypatch.setattr(client, "_get_client", get_client)
        result = await vd.get_openvpn_client_config(client, Registry(), HOST, SITE, SERVER)
        rendered = json.dumps(result)
        if redact:
            assert result == REDACTION_MASK, result
            assert "PRIVATE KEY" not in rendered and "bodyBase64" not in rendered
        else:
            assert "PRIVATE KEY" in rendered or "bodyBase64" in rendered
        await http.aclose()
    assert seen.count(f"{V2}/vpn/openvpn/{SERVER}/configuration") == 2
