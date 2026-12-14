"""Under UNIFI_REDACT_SECRETS every private-key block is masked wherever a response
carries it; with the opt-in off every body passes through byte for byte.

Field masking matches key names, so a PEM private key or an OpenVPN static key under an
unlisted key, or in a plain-text body, used to leave unmasked. With the opt-in on, each
such block in a text body or a JSON string value is now replaced by ``***REDACTED***``
and the text around it is kept. On a whole-body credential route (``response_body``) a
string value holding a block is masked whole, whatever its key. A certificate is public
and is never masked.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.test_network_vpn_dns import HOST, SERVER, SITE, Registry
from unifi_fabric import server
from unifi_fabric.config import Settings
from unifi_fabric.families.connector.connector import connector_get
from unifi_fabric.redaction import (
    REDACTION_MASK,
    holds_private_key_block,
    mask_error_text,
    mask_private_key_blocks,
    mask_private_key_blocks_in,
    redact_credentials,
)
from unifi_fabric.route_secrets import mask_response_body

_SENTINEL = "SYNTHETICKEYMATERIALSENTINEL"
_CERT_BODY = "SYNTHETICPUBLICCERTIFICATEBODY"

#: Every key-block label masked under the opt-in.
KEY_LABELS = [
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
    "X9.42 DH PRIVATE KEY",
    "OpenVPN Static key V1",
    "OpenVPN tls-crypt-v2 client key",
    "OpenVPN tls-crypt-v2 server key",
]
#: Public blocks: never masked.
PUBLIC_LABELS = [
    "CERTIFICATE",
    "TRUSTED CERTIFICATE",
    "X509 CRL",
    "PUBLIC KEY",
    "RSA PUBLIC KEY",
    "CERTIFICATE REQUEST",
    "PGP PUBLIC KEY BLOCK",
]
NEWLINES = ["\n", "\r\n", "\\n", "\\r\\n"]


def _block(label: str, newline: str = "\n", body: str = _SENTINEL) -> str:
    return f"-----BEGIN {label}-----{newline}{body}{newline}-----END {label}-----"


_CERT = _block("CERTIFICATE", body=_CERT_BODY)
_PEM_KEY = _block("PRIVATE KEY")
_OVPN = (
    "client\ndev tun\nremote vpn.example.com 1194\n"
    f"<ca>\n{_CERT}\n</ca>\n<key>\n{_block('RSA PRIVATE KEY')}\n</key>\n"
    f"<tls-auth>\n{_block('OpenVPN Static key V1')}\n</tls-auth>\nverb 3\n"
)
_OVPN_MASKED = (
    "client\ndev tun\nremote vpn.example.com 1194\n"
    f"<ca>\n{_CERT}\n</ca>\n<key>\n{REDACTION_MASK}\n</key>\n"
    f"<tls-auth>\n{REDACTION_MASK}\n</tls-auth>\nverb 3\n"
)


# --------------------------------------------------------------------------- masker


@pytest.mark.parametrize("newline", NEWLINES)
@pytest.mark.parametrize("label", KEY_LABELS)
def test_every_key_block_variant_is_masked_in_place(label: str, newline: str) -> None:
    text = f"before {newline}{_block(label, newline)}{newline} after"
    assert holds_private_key_block(text)
    assert mask_private_key_blocks(text) == f"before {newline}{REDACTION_MASK}{newline} after"


@pytest.mark.parametrize("label", KEY_LABELS)
def test_key_block_labels_match_whatever_their_case(label: str) -> None:
    assert mask_private_key_blocks(_block(label.lower())) == REDACTION_MASK


@pytest.mark.parametrize("label", PUBLIC_LABELS)
def test_public_blocks_are_never_masked(label: str) -> None:
    text = f"x\n{_block(label)}\ny"
    assert not holds_private_key_block(text)
    assert mask_private_key_blocks(text) is text


def test_block_without_its_end_line_is_masked_to_the_end_of_the_text() -> None:
    assert mask_private_key_blocks(f"a {_PEM_KEY[:-30]}") == f"a {REDACTION_MASK}"
    mismatched = "-----BEGIN RSA PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----\ntail"
    assert mask_private_key_blocks(f"a {mismatched}") == f"a {REDACTION_MASK}"


def test_openvpn_profile_keeps_its_directives_and_certificate() -> None:
    assert mask_private_key_blocks(_OVPN) == _OVPN_MASKED


def test_ordinary_text_is_returned_as_the_same_object() -> None:
    for text in ("", "plain", "-----", "PRIVATE KEY", "BEGIN PRIVATE KEY", "---- BEGIN x"):
        assert mask_private_key_blocks(text) is text
    record = {"name": "office", "list": [1, "two", ("t",)], "cert": _CERT}
    assert mask_private_key_blocks_in(record) is record


_FILLER = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="-"), max_size=40
)
_BASE64 = st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n")


@settings(max_examples=300, deadline=None)
@given(
    before=_FILLER,
    after=_FILLER,
    label=st.sampled_from(KEY_LABELS),
    newline=st.sampled_from(NEWLINES),
    body=_BASE64,
)
def test_property_any_key_block_is_masked_and_its_surroundings_kept(
    before: str, after: str, label: str, newline: str, body: str
) -> None:
    secret = _SENTINEL + body
    text = before + _block(label, newline, secret) + after
    masked = mask_private_key_blocks(text)
    assert masked == before + REDACTION_MASK + after
    assert _SENTINEL not in masked
    # In a JSON string value, decoded or still encoded, and idempotent.
    assert redact_credentials({"anything": text}) == {"anything": masked}
    assert _SENTINEL not in mask_private_key_blocks(json.dumps({"v": text}))
    assert mask_private_key_blocks(masked) == masked


@settings(max_examples=300, deadline=None)
@given(
    before=_FILLER,
    after=_FILLER,
    label=st.sampled_from(PUBLIC_LABELS),
    body=_BASE64,
)
def test_property_public_blocks_and_ordinary_text_are_untouched(
    before: str, after: str, label: str, body: str
) -> None:
    text = before + _block(label, body=body) + after
    assert mask_private_key_blocks(text) is text
    assert mask_private_key_blocks(before + after) == before + after


def test_no_recorded_upstream_shape_is_altered() -> None:
    """No over-masking: every recorded fixture passes the key-block pass as the same object."""
    root = Path(__file__).parent / "fixtures" / "recorded"
    files = sorted(root.rglob("*.json"))
    assert files
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        assert mask_private_key_blocks_in(data) is data, path


def test_error_text_masks_a_key_block() -> None:
    text = f"upstream 500: could not import {_PEM_KEY} (bad padding)"
    masked = mask_error_text(text)
    assert _SENTINEL not in masked
    assert masked == f"upstream 500: could not import {REDACTION_MASK} (bad padding)"


# --------------------------------------------------------------------------- route rules

_VPN_ROUTE = f"network/v2/api/site/default/vpn/openvpn/{SERVER}/configuration"
_SSL_ROUTE = "network/v2/api/site/default/ssl-inspection/certificates"
_PLAIN_ROUTE = "network/v2/api/site/default/settings"


def test_whole_body_route_masks_any_value_holding_a_key_block_whatever_its_key() -> None:
    body = {"ovpn_profile": _OVPN, "name": "office", "ca": _CERT, "list": [_PEM_KEY, "x"]}
    assert mask_response_body("GET", _VPN_ROUTE, body, redact_secrets=True) == {
        "ovpn_profile": REDACTION_MASK,
        "name": "office",
        "ca": _CERT,
        "list": [REDACTION_MASK, "x"],
    }


@pytest.mark.parametrize("route", [_SSL_ROUTE, _PLAIN_ROUTE])
def test_other_routes_mask_the_block_in_place(route: str) -> None:
    text = f"{_CERT}\n{_PEM_KEY}\n"
    assert mask_response_body("GET", route, text, redact_secrets=True) == (
        f"{_CERT}\n{REDACTION_MASK}\n"
    )
    body = {"bundle": text, "name": "office"}
    assert mask_response_body("GET", route, body, redact_secrets=True) == {
        "bundle": f"{_CERT}\n{REDACTION_MASK}\n",
        "name": "office",
    }


@pytest.mark.parametrize("route", [_VPN_ROUTE, _SSL_ROUTE, _PLAIN_ROUTE])
def test_opt_in_off_returns_the_body_itself(route: str) -> None:
    for body in (_OVPN, {"ovpn_profile": _OVPN, "key": _PEM_KEY}):
        assert mask_response_body("GET", route, body, redact_secrets=False) is body


# --------------------------------------------------------------------------- real tool path

_JSON_UNLISTED = json.dumps(
    {"data": [{"name": "inspect-ca", "cert_bundle": f"{_CERT}\n{_PEM_KEY}\n", "id": "c1"}]}
).encode()
_TEXT_KEY = f"{_CERT}\n{_PEM_KEY}\n".encode()
_CERT_ONLY_JSON = json.dumps({"data": [{"name": "inspect-ca", "cert_bundle": _CERT}]}).encode()
_CERT_ONLY_TEXT = f"{_CERT}\n".encode()
_OVPN_JSON_UNLISTED = json.dumps({"ovpn_profile": _OVPN, "name": "office"}).encode()

#: (relay route, upstream body, content type)
RELAY_CASES = {
    "ssl-json-unlisted-key": (_SSL_ROUTE, _JSON_UNLISTED, "application/json"),
    "ssl-text-bare-pem": (_SSL_ROUTE, _TEXT_KEY, "text/plain"),
    "plain-route-json-unlisted-key": (_PLAIN_ROUTE, _JSON_UNLISTED, "application/json"),
    "plain-route-text": (_PLAIN_ROUTE, _TEXT_KEY, "text/plain; charset=utf-8"),
    "ovpn-utf8-json-unlisted-key": (_VPN_ROUTE, _OVPN_JSON_UNLISTED, "application/json"),
    "ssl-cert-only-json": (_SSL_ROUTE, _CERT_ONLY_JSON, "application/json"),
    "ssl-cert-only-text": (_SSL_ROUTE, _CERT_ONLY_TEXT, "text/plain"),
    "plain-route-cert-only-json": (_PLAIN_ROUTE, _CERT_ONLY_JSON, "application/json"),
}


async def _relay(
    monkeypatch: pytest.MonkeyPatch, route: str, body: bytes, content_type: str, *, redact: bool
) -> dict[str, Any]:
    from unifi_fabric.client import UniFiClient

    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(200, content=body, headers={"content-type": content_type})

    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=redact))
    http = httpx.AsyncClient(
        base_url=client._settings.api_base_url, transport=httpx.MockTransport(handle)
    )

    async def get_client(_key: Any) -> httpx.AsyncClient:
        return http

    monkeypatch.setattr(client, "_get_client", get_client)
    try:
        relay_path = route.replace("site/default/", "site/{site}/")
        return await connector_get(client, Registry(), HOST, relay_path, site=SITE)
    finally:
        await http.aclose()
        assert len(seen) == 1 and seen[0].endswith(route)


def _rendered(body: Any) -> bytes:
    return body.encode() if isinstance(body, str) else json.dumps(body).encode()


@pytest.mark.parametrize("case", sorted(RELAY_CASES))
async def test_relay_masks_every_key_block_under_redaction(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    route, raw, content_type = RELAY_CASES[case]
    result = await _relay(monkeypatch, route, raw, content_type, redact=True)
    rendered = json.dumps(result)
    assert _SENTINEL not in rendered, result
    if "cert-only" in case:
        # A certificate is public: the body is returned as received.
        assert (
            hashlib.sha256(_rendered(result["body"])).hexdigest()
            == hashlib.sha256(
                _rendered(json.loads(raw) if "json" in content_type else raw.decode())
            ).hexdigest()
        )
        return
    body = result["body"]
    if case == "ovpn-utf8-json-unlisted-key":
        # A whole-body credential route masks the whole value that holds the block.
        assert body == {"ovpn_profile": REDACTION_MASK, "name": "office"}
        return
    # Elsewhere only the block is masked: the certificate beside it is kept.
    assert _CERT_BODY in rendered
    if isinstance(body, str):
        assert body == f"{_CERT}\n{REDACTION_MASK}\n"
    else:
        assert body == {
            "data": [
                {"name": "inspect-ca", "cert_bundle": f"{_CERT}\n{REDACTION_MASK}\n", "id": "c1"}
            ]
        }


@pytest.mark.parametrize("case", sorted(RELAY_CASES))
async def test_relay_body_is_byte_identical_without_redaction(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    route, raw, content_type = RELAY_CASES[case]
    result = await _relay(monkeypatch, route, raw, content_type, redact=False)
    expected = json.loads(raw) if "json" in content_type else raw.decode()
    assert result["body"] == expected
    assert (
        hashlib.sha256(_rendered(result["body"])).hexdigest()
        == hashlib.sha256(_rendered(expected)).hexdigest()
    )


@pytest.fixture
def _stub_require(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "_require", lambda: (MagicMock(), MagicMock()))


@pytest.mark.parametrize("enabled", [False, True])
async def test_registered_tool_masks_a_key_block_under_an_unlisted_key(
    monkeypatch: pytest.MonkeyPatch, _stub_require: None, enabled: bool
) -> None:
    """The server-wide response point: a typed read tool's result, any string value."""
    payload = {"data": [{"name": "Corp", "eap_bundle": _OVPN, "ca": _CERT, "vlan": 20}]}
    baseline = json.dumps(payload, sort_keys=True)
    monkeypatch.setattr(
        server.network_services_proxy,
        "get_wlan_config",
        AsyncMock(return_value=json.loads(baseline)),
    )
    monkeypatch.setattr(server, "_settings", Settings(redact_secrets=enabled))
    tool = await server.mcp.get_tool("get_wlan_config")
    result = await tool.run({"host": "h", "site": "s", "wlan_id": "w"})
    rendered = json.dumps(result.structured_content, sort_keys=True)
    if enabled:
        assert _SENTINEL not in rendered + "".join(getattr(b, "text", "") for b in result.content)
        assert result.structured_content == {
            "data": [{"name": "Corp", "eap_bundle": _OVPN_MASKED, "ca": _CERT, "vlan": 20}]
        }
    else:
        assert (
            hashlib.sha256(rendered.encode()).hexdigest()
            == hashlib.sha256(baseline.encode()).hexdigest()
        )
