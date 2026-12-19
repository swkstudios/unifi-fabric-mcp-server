"""Opt-in credential redaction (public #26, UNIFI_REDACT_SECRETS).

Redaction is installed at ONE shared point (``install_response_redaction``) that
wraps every registered tool handler, so when the flag is on EVERY tool response is
masked and when off the output is byte-identical. Covers:

* pure ``redact_credentials`` behaviour (explicit field list, nesting, no mutation),
* the shared installer wraps every registered tool (full coverage) and is idempotent,
* an exhaustive payload carrying every documented credential field: nothing escapes
  when enabled, identity when disabled,
* end-to-end through real registered read tools (settings, connector GET, WLAN, WiFi
  broadcast, Dynamic DNS, RADIUS accounts/profiles): nothing escapes on, byte-identity off,
* the suffix and ``x_`` rules across Classic, v2 and integration shapes (nested, in
  lists), non-secret look-alikes, and a classification of every recorded ``x_`` key.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastmcp.tools.function_tool import FunctionTool
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.test_network_vpn_dns import HOST, NETWORKCONF, SERVER, SITE, V2, Registry
from unifi_fabric import redaction, server
from unifi_fabric.client import (
    UPSTREAM_ERROR_EXTENSION,
    UniFiClient,
    UpstreamErrorBodyError,
    decode_body,
)
from unifi_fabric.config import Settings
from unifi_fabric.families.connector.connector import connector_get
from unifi_fabric.families.vpn import network_vpn_dns as vd
from unifi_fabric.redaction import (
    CREDENTIAL_FIELDS,
    CREDENTIAL_SUFFIXES,
    REDACTION_MASK,
    X_FIELD_CREDENTIAL_ENDINGS,
    holds_private_key_block,
    install_response_redaction,
    is_credential_field,
    mask_error_text,
    mask_private_key_blocks,
    mask_private_key_blocks_in,
    redact_credentials,
    split_key_block_items,
)
from unifi_fabric.route_secrets import mask_response_body

SEEDED_WLAN = {
    "data": [
        {
            "_id": "wlan-1",
            "name": "Corp-SSID",
            "enabled": True,
            "security": "wpapsk",
            "x_passphrase": "super-secret-wifi-pw",
            "wpa_mode": "wpa2",
            "vlan": 20,
            "radius_profile": {
                "name": "corp-radius",
                "x_secret": "radius-shared-secret",
                "auth_servers": [{"ip": "10.0.0.5", "x_secret": "server-secret", "port": 1812}],
            },
        }
    ]
}

SEEDED_BROADCAST = {
    "name": "Guest",
    "enabled": True,
    "securityConfiguration": {"securityProtocol": "WPA2", "passphrase": "guest-pass"},
    "broadcastingFrequenciesGHz": [2.4, 5.0],
}


# --------------------------------------------------------------------------- #
# pure redact_credentials
# --------------------------------------------------------------------------- #
def test_redact_masks_documented_fields_and_keeps_others():
    out = redact_credentials(SEEDED_WLAN)
    row = out["data"][0]
    assert row["x_passphrase"] == REDACTION_MASK
    assert row["radius_profile"]["x_secret"] == REDACTION_MASK
    assert row["radius_profile"]["auth_servers"][0]["x_secret"] == REDACTION_MASK
    assert row["name"] == "Corp-SSID"
    assert row["enabled"] is True
    assert row["vlan"] == 20
    assert row["radius_profile"]["auth_servers"][0]["ip"] == "10.0.0.5"
    assert row["radius_profile"]["auth_servers"][0]["port"] == 1812


def test_redact_is_case_insensitive_on_key_name():
    out = redact_credentials({"Password": "pw", "PASSPHRASE": "pp", "Other": "x"})
    assert out["Password"] == REDACTION_MASK
    assert out["PASSPHRASE"] == REDACTION_MASK
    assert out["Other"] == "x"


def test_redact_handles_lists_and_leaves_scalars():
    assert redact_credentials([{"secret": "s"}, {"ok": 1}]) == [
        {"secret": REDACTION_MASK},
        {"ok": 1},
    ]
    assert redact_credentials("plain") == "plain"
    assert redact_credentials(42) == 42


def test_redact_does_not_mutate_input():
    original = json.dumps(SEEDED_WLAN, sort_keys=True)
    _ = redact_credentials(SEEDED_WLAN)
    assert json.dumps(SEEDED_WLAN, sort_keys=True) == original


def test_credential_field_list_is_explicit_and_documented():
    for name in (
        "x_passphrase",
        "x_password",
        "passphrase",
        "password",
        "secret",
        "token",
        "x_private_key",
        "ssh_password",
        "pre_shared_key",
        "api_token",
    ):
        assert name in CREDENTIAL_FIELDS
    # Deliberately NOT in the list — too broad / not inherently a credential.
    assert "key" not in CREDENTIAL_FIELDS
    assert "name" not in CREDENTIAL_FIELDS
    assert "username" not in CREDENTIAL_FIELDS


def test_settings_default_off_and_env_read(monkeypatch):
    assert Settings().redact_secrets is False
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    assert Settings().redact_secrets is True


# --------------------------------------------------------------------------- #
# the shared installer covers EVERY registered tool
# --------------------------------------------------------------------------- #
def _registered_function_tools():
    return [
        c for c in server.mcp._local_provider._components.values() if isinstance(c, FunctionTool)
    ]


def test_every_registered_tool_handler_is_wrapped():
    tools = _registered_function_tools()
    assert len(tools) > 0
    unwrapped = [t.name for t in tools if not getattr(t.fn, "_unifi_redaction_wrapped", False)]
    assert unwrapped == [], f"tools not covered by the shared redaction point: {unwrapped}"


def test_install_is_idempotent():
    # Everything is already wrapped at import, so re-installing wraps nothing new.
    added = install_response_redaction(server.mcp, lambda: False)
    assert added == 0
    assert install_response_redaction(server.mcp, lambda: True) == 0


# --------------------------------------------------------------------------- #
# exhaustive: a payload carrying EVERY documented credential field
# --------------------------------------------------------------------------- #
def _all_fields_payload():
    # Each credential field gets a unique sentinel value; add non-credential fields too.
    secrets = {f: f"example-{f}-value" for f in sorted(CREDENTIAL_FIELDS)}
    return {
        "meta": {"name": "keepme", "count": 7, "nested": {"flag": True}},
        "list": [dict(secrets), {"ok": "stays", **secrets}],
        **secrets,
    }


def test_nothing_escapes_when_enabled():
    payload = _all_fields_payload()
    masked = redact_credentials(payload)
    blob = json.dumps(masked)
    # Not a single sentinel secret value survives anywhere in the output.
    assert "example-" not in blob
    # Every documented field present is masked.
    for f in CREDENTIAL_FIELDS:
        assert masked[f] == REDACTION_MASK
    # Non-credential fields preserved.
    assert masked["meta"] == {"name": "keepme", "count": 7, "nested": {"flag": True}}
    assert masked["list"][1]["ok"] == "stays"


# --------------------------------------------------------------------------- #
# end-to-end through real registered read tools
# --------------------------------------------------------------------------- #
# name, delegate module attr on `server`, delegate function name, run-args
E2E_READ_TOOLS = [
    (
        "get_wlan_config",
        "network_services_proxy",
        "get_wlan_config",
        {"host": "h", "site": "s", "wlan_id": "w"},
    ),
    (
        "get_wifi_broadcast",
        "network",
        "get_wifi_broadcast",
        {"host": "h", "site": "s", "broadcast_id": "b"},
    ),
    (
        "get_dynamic_dns",
        "network_services_proxy",
        "get_dynamic_dns",
        {"host": "h", "site": "s", "ddns_id": "d"},
    ),
    (
        "get_account",
        "network_services_proxy",
        "get_account",
        {"host": "h", "site": "s", "account_id": "a"},
    ),
    (
        "list_radius_profiles",
        "network_services_proxy",
        "list_radius_profiles",
        {"host": "h", "site": "s"},
    ),
    (
        "get_setting",
        "network_services_proxy",
        "get_setting",
        {"host": "h", "site": "s", "setting_key": "mgmt"},
    ),
    ("fabric_connector_get", "connector", "connector_get", {"host": "h", "path": "/stat/health"}),
]

_SECRETFUL = {
    "data": [
        {
            "name": "obj",
            "id": "x1",
            "x_passphrase": "example-pass-value",
            "x_password": "example-pw-value",
            "x_secret": "example-radius-value",
            "ssh_password": "example-ssh-value",
            "private_key": "example-pk-value",
            "pre_shared_key": "example-psk-value",
            "api_token": "example-token-value",
            "vlan": 42,
        }
    ]
}


@pytest.fixture
def _stub_require(monkeypatch):
    monkeypatch.setattr(server, "_require", lambda: (MagicMock(), MagicMock()))


@pytest.mark.parametrize("name,modattr,fnname,args", E2E_READ_TOOLS)
async def test_read_tool_nothing_escapes_when_enabled(
    monkeypatch, _stub_require, name, modattr, fnname, args
):
    monkeypatch.setattr(
        getattr(server, modattr), fnname, AsyncMock(return_value=json.loads(json.dumps(_SECRETFUL)))
    )
    monkeypatch.setattr(server, "_settings", Settings(redact_secrets=True))
    tool = await server.mcp.get_tool(name)
    result = await tool.run(args)
    blob = json.dumps(result.structured_content) + "".join(
        getattr(b, "text", "") for b in result.content
    )
    assert "example-" not in blob, f"{name} leaked a secret when redaction was enabled"
    assert REDACTION_MASK in blob


@pytest.mark.parametrize("name,modattr,fnname,args", E2E_READ_TOOLS)
async def test_read_tool_byte_identical_when_disabled(
    monkeypatch, _stub_require, name, modattr, fnname, args
):
    baseline = json.loads(json.dumps(_SECRETFUL))
    monkeypatch.setattr(
        getattr(server, modattr), fnname, AsyncMock(return_value=json.loads(json.dumps(_SECRETFUL)))
    )
    monkeypatch.setattr(server, "_settings", Settings())  # default OFF
    tool = await server.mcp.get_tool(name)
    result = await tool.run(args)
    assert json.dumps(result.structured_content, sort_keys=True) == json.dumps(
        baseline, sort_keys=True
    )


@pytest.mark.parametrize(
    "name,args",
    [
        ("list_wlan_configs", {"host": "h", "site": "s"}),
        ("get_wlan_config", {"host": "h", "site": "s", "wlan_id": "w"}),
    ],
)
@pytest.mark.parametrize("enabled", [False, True])
async def test_wlan_empty_password_suffix_contract(monkeypatch, _stub_require, name, args, enabled):
    key = "radius_macacl_empty_password"
    payload = {"data": [{key: False}, {key: "synthetic-value"}]}
    assert is_credential_field(key)
    monkeypatch.setattr(server.network_services_proxy, name, AsyncMock(return_value=payload))
    monkeypatch.setattr(server, "_settings", Settings(redact_secrets=enabled))
    result = await (await server.mcp.get_tool(name)).run(args)
    assert result.structured_content == {
        "data": [{key: False}, {key: REDACTION_MASK if enabled else "synthetic-value"}]
    }
    assert payload == {"data": [{key: False}, {key: "synthetic-value"}]}


# --------------------------------------------------------------------------- #
# wrapper internals: sync handler path + tuple recursion + defensive install
# --------------------------------------------------------------------------- #
def test_make_redacting_fn_sync_handler():
    from unifi_fabric.redaction import _make_redacting_fn

    calls = {"n": 0}

    def handler(x):
        calls["n"] += 1
        return {"password": "pw", "keep": x}

    on = _make_redacting_fn(handler, lambda: True)
    off = _make_redacting_fn(handler, lambda: False)
    assert on(5) == {"password": REDACTION_MASK, "keep": 5}
    assert off(7) == {"password": "pw", "keep": 7}
    assert getattr(on, "_unifi_redaction_wrapped", False) is True


def test_redact_tuple_recurses():
    assert redact_credentials(({"secret": "s"}, "keep")) == ({"secret": REDACTION_MASK}, "keep")


def test_install_without_components_refuses_enabled_redaction():
    class Dummy:
        pass

    assert install_response_redaction(Dummy(), lambda: False) == 0
    with pytest.raises(RuntimeError, match="UNIFI_REDACT_SECRETS"):
        install_response_redaction(Dummy(), lambda: True)


# --------------------------------------------------------------------------- #
# Real relay path (no module mock): the connector returns upstream bodies verbatim
# by default and is masked only by the opt-in wrapper. Regression for the relay's
# former unconditional "[REDACTED]" masking.
# --------------------------------------------------------------------------- #
class _Resp:
    def __init__(self, body):
        self.status_code = 200
        self._body = body
        self.text = json.dumps(body)
        self.content = self.text.encode()
        self.headers = {"content-type": "application/json"}

    def json(self):
        return self._body


_RELAY_BODY = {"data": [{"name": "ssid", "x_passphrase": "example-pass-value", "vlan": 7}]}


@pytest.fixture
def _relay(monkeypatch):
    client = MagicMock()
    client.request = AsyncMock(
        side_effect=lambda *a, **k: _Resp(json.loads(json.dumps(_RELAY_BODY)))
    )
    registry = MagicMock()
    registry.resolve_key_for_host = AsyncMock(return_value=None)
    registry.resolve_host_id = AsyncMock(return_value="aabbccddeeff0000:12345")
    registry.resolve_site_slug = AsyncMock(return_value="default")
    registry.resolve_site_id = AsyncMock(return_value="a1b2c3d4-e5f6-7890-abcd-ef1234567890")
    monkeypatch.setattr(server, "_client", client)
    monkeypatch.setattr(server, "_registry", registry)
    return client


_RELAY_CALLS = [
    (
        "fabric_connector_get",
        {"host": "h", "path": "network/api/s/{site}/rest/wlanconf", "site": "s"},
    ),
    (
        "fabric_connector_post",
        {"host": "h", "path": "network/integration/v1/sites/x/wifi/broadcasts", "body": {}},
    ),
]


@pytest.mark.parametrize("name,args", _RELAY_CALLS)
async def test_relay_body_verbatim_when_redaction_unset(monkeypatch, _relay, name, args):
    monkeypatch.setattr(server, "_settings", Settings())  # UNIFI_REDACT_SECRETS unset
    result = await server.mcp.call_tool(name, args)
    assert result.structured_content["body"] == _RELAY_BODY


@pytest.mark.parametrize("name,args", _RELAY_CALLS)
async def test_relay_body_masked_only_when_redaction_enabled(monkeypatch, _relay, name, args):
    monkeypatch.setattr(server, "_settings", Settings(redact_secrets=True))
    result = await server.mcp.call_tool(name, args)
    body = result.structured_content["body"]
    assert body["data"][0]["x_passphrase"] == REDACTION_MASK
    assert body["data"][0]["vlan"] == 7


# --------------------------------------------------------------------------- #
# A masked value fed back into a write is never sent upstream
# --------------------------------------------------------------------------- #


class TestDropMaskedFields:
    @pytest.fixture(autouse=True)
    def enable_write_redaction(self, monkeypatch):
        monkeypatch.setenv("UNIFI_REDACT_SECRETS", "true")

    def test_drops_top_level_nested_and_list_fields(self):
        from unifi_fabric.redaction import drop_masked_fields

        body = {
            "name": "Corp",
            "x_passphrase": REDACTION_MASK,
            "radius_profile": {"x_secret": REDACTION_MASK, "port": 1812},
            "peers": [{"private_key": REDACTION_MASK, "peer": "a"}, "plain"],
        }
        clean, dropped = drop_masked_fields(body)
        assert clean == {
            "name": "Corp",
            "radius_profile": {"port": 1812},
            "peers": [{"peer": "a"}, "plain"],
        }
        assert dropped == ["x_passphrase", "radius_profile.x_secret", "peers[0].private_key"]
        assert body["x_passphrase"] == REDACTION_MASK, "input must not be mutated"

    def test_any_field_with_exact_mask_is_dropped_but_not_lookalikes(self):
        from unifi_fabric.redaction import drop_masked_fields

        body = {"note": REDACTION_MASK, "other": REDACTION_MASK + " ", "x": "***"}
        clean, dropped = drop_masked_fields(body)
        assert clean == {"other": REDACTION_MASK + " ", "x": "***"}
        assert dropped == ["note"]

    def test_body_without_mask_is_returned_unchanged(self):
        from unifi_fabric.redaction import drop_masked_fields

        body = {"a": [1, {"b": "c"}], "d": {"e": None}}
        clean, dropped = drop_masked_fields(body)
        assert clean is body
        assert dropped == []


class TestMaskedFieldsReport:
    @pytest.mark.parametrize("redact", [False, True])
    async def test_wrapper_reports_dropped_paths_on_dict_and_list_results(self, redact):
        from unifi_fabric.redaction import (
            MASKED_FIELDS_KEY,
            _make_redacting_fn,
            drop_and_note_masked_fields,
        )

        async def dict_tool():
            drop_and_note_masked_fields({"x_passphrase": REDACTION_MASK})
            return {"ok": True}

        async def list_tool():
            drop_and_note_masked_fields({"a": {"psk": REDACTION_MASK}})
            return [1, 2]

        async def clean_tool():
            drop_and_note_masked_fields({"name": "n"})
            return {"ok": True}

        enabled = lambda: redact  # noqa: E731
        expected = {"ok": True}
        if redact:
            expected[MASKED_FIELDS_KEY] = ["x_passphrase"]
        assert await _make_redacting_fn(dict_tool, enabled)() == expected
        # Scalar array entries cannot carry additive keys; the array shape is preserved.
        assert await _make_redacting_fn(list_tool, enabled)() == [1, 2]
        assert await _make_redacting_fn(clean_tool, enabled)() == {"ok": True}

    async def test_client_write_path_drops_mask_and_dry_run_preview_shows_clean_body(
        self, monkeypatch
    ):
        monkeypatch.setenv("UNIFI_WRITE_POLICY", "dry-run")
        from unifi_fabric.client import UniFiClient, is_dry_run_preview

        client = UniFiClient(Settings(api_key="sk-test", redact_secrets=True))
        body = {"name": "n", "x_passphrase": REDACTION_MASK, "nested": {"psk": REDACTION_MASK}}
        out = await client.put("/v1/connector/consoles/H/proxy/network/x", json=body)
        assert is_dry_run_preview(out)
        assert out["preview"]["body"] == {"name": "n", "nested": {}}
        await client.close()

    def test_mask_drop_is_documented(self):
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        readme = (root / "docs" / "CONFIGURATION.md").read_text()
        assert "_redactedFieldsNotSent" in readme
        changelog = (root / "CHANGELOG.md").read_text()
        section = changelog.split("## [0.7.0]", 1)[1].split("\n## [", 1)[0]
        assert "_redactedFieldsNotSent" in section


# --------------------------------------------------------------------------- #
# Opt-in suffix and x_ rules (rules 2 and 3): google_maps_api_key and every other
# suffix / x_ credential is verbatim by default and masked only when opted in, in
# Classic, v2 and integration shapes, nested and in lists. Look-alikes stay verbatim.
# --------------------------------------------------------------------------- #

#: Keys matched only by the suffix rule or the x_ rule (none is in CREDENTIAL_FIELDS).
PATTERN_SECRETS = {
    "google_maps_api_key": "example-gmaps-key-value",
    "Openweather_API_KEY": "example-weather-key-value",
    "utm_token": "example-utm-token-value",
    "guest_token": "example-guest-token-value",
    "ddns_password": "example-ddns-pw-value",
    "client_secret": "example-client-secret-value",
    "hotspot_passphrase": "example-hotspot-pp-value",
    "x_authkey": "example-authkey-value",
    "x_inform_authkey": "example-inform-authkey-value",
    "x_vwirekey": "example-vwire-value",
    "x_mgmt_key": "example-mgmt-key-value",
    "x_pregenerated_dh_key": "example-dh-value",
    "x_stripe_api_key": "example-stripe-value",
    "x_quickpay_apikey": "example-quickpay-value",
    "x_merchantwarrior_apikey": "example-mw-key-value",
    "x_merchantwarrior_apipassphrase": "example-mw-pp-value",
    "x_authorize_transactionkey": "example-authorize-value",
    "x_element_psk": "example-element-psk-value",
    "x_paypal_password": "example-paypal-pw-value",
    "x_paypal_signature": "example-paypal-sig-value",
    "x_ssh_sha512passwd": "example-sha512-value",
    "x_sso_token": "example-sso-value",
    # VPN clients (r18 list_vpn_clients / create_vpn_client dry-run)
    "wireguard_private_key": "example-wg-plain-pk-value",
    "Peer_Private_Key": "example-peer-plain-pk-value",
}

#: The VPN-client credentials c0a512ef also lists explicitly in CREDENTIAL_FIELDS (so
#: they are masked whichever rule matches): kept out of PATTERN_SECRETS, which proves the
#: pattern rules alone.
EXPLICIT_VPN_SECRETS = {
    "x_wireguard_private_key": "example-wg-pk-value",
    "x_openvpn_password": "example-openvpn-pw-value",
}

#: Non-secret look-alikes: never masked, with or without the opt-in.
LOOKALIKES = {
    "token_count": 3,
    "token_count_label": "three",
    "key_id": "kid-1",
    "api_key_id": "akid-1",
    "secret_santa_mode": True,
    "secret_santa_mode_label": "on",
    "password_enabled": True,
    "passphrase_autogenerated": False,
    "profileToken": "profile-token-0",
    "digitalInputTokens": ["digital-input-0"],
    "regularAdminLongTermToken": True,
    "supportAPIKeysMigration": True,
    "public_key": "public-key-material",
    # suffix match but not a string: a setting flag, never a credential
    "radius_macacl_empty_password": False,
    "session_token": None,
    "max_password": 64,
    # x_ fields that are identifiers, flags or public material
    "x_ssh_username": "admin",
    "x_paypal_username": "merchant@example.invalid",
    "x_quickpay_merchantid": "m-1",
    "x_authorize_loginid": "login-1",
    "x_mesh_essid": "mesh-ssid",
    "x_ssh_enabled": True,
    "x_ssh_auth_password_enabled": True,
    "x_aes_gcm": False,
    "x_has_ssh_hostkey": True,
    "x_ssh_hostkey_fingerprint": "aa:bb:cc",
    "x_certificate_pem": "-----BEGIN CERTIFICATE-----",
    "x_certificate_arn": "arn:aws:iot:example",
    "x_ssh_keys": ["ssh-ed25519 AAAA public"],
}


def _record(i: int) -> dict:
    return {
        "_id": f"obj-{i}",
        "name": f"obj-{i}",
        "server_certificate_key": "example-server-cert-key",
        "sso_app_id": "sso-app-id-0001",
        "syslog_key": "example-syslog-key",
        **PATTERN_SECRETS,
        **EXPLICIT_VPN_SECRETS,
        **LOOKALIKES,
        # a pattern key holding an object is recursed into, not masked wholesale
        "portal_token": {"ttl": 60, "x_secret": "example-nested-x-secret"},
        "nested": {"peers": [{"x_wireguard_private_key": "example-peer-pk", "port": 51820}]},
    }


# The three upstream response shapes the server relays.
SHAPES = {
    "classic": {"meta": {"rc": "ok"}, "data": [_record(0), _record(1)]},
    "v2": [_record(0), _record(1)],
    "integration": {
        "offset": 0,
        "limit": 25,
        "count": 2,
        "totalCount": 2,
        "data": [_record(0), _record(1)],
    },
}


def _records_of(shape):
    return shape if isinstance(shape, list) else shape["data"]


def _assert_masked(shape):
    blob = json.dumps(shape)
    assert "example-" not in blob, blob
    for row in _records_of(shape):
        assert row["server_certificate_key"] == REDACTION_MASK
        assert row["syslog_key"] == REDACTION_MASK
        assert row["sso_app_id"] == "sso-app-id-0001"
        for key in (*PATTERN_SECRETS, *EXPLICIT_VPN_SECRETS):
            assert row[key] == REDACTION_MASK, key
        for key, value in LOOKALIKES.items():
            assert row[key] == value, key
        assert row["portal_token"] == {"ttl": 60, "x_secret": REDACTION_MASK}
        assert row["nested"]["peers"][0] == {
            "x_wireguard_private_key": REDACTION_MASK,
            "port": 51820,
        }


def test_pattern_keys_are_not_in_the_explicit_list():
    # Proves the suffix and x_ rules (not the explicit list) are what mask these keys.
    assert not {k.lower() for k in PATTERN_SECRETS} & CREDENTIAL_FIELDS
    assert all(is_credential_field(k) for k in PATTERN_SECRETS)
    assert set(CREDENTIAL_SUFFIXES) == {
        "_api_key",
        "_private_key",
        "_secret",
        "_token",
        "_password",
        "_passphrase",
    }
    assert "key" in X_FIELD_CREDENTIAL_ENDINGS


@pytest.mark.parametrize("shape_name", sorted(SHAPES))
def test_pattern_rules_mask_every_shape_when_enabled(shape_name):
    shape = SHAPES[shape_name]
    before = json.dumps(shape, sort_keys=True)
    _assert_masked(redact_credentials(shape))
    assert json.dumps(shape, sort_keys=True) == before, "input must not be mutated"


@pytest.mark.parametrize("shape_name", sorted(SHAPES))
@pytest.mark.parametrize("env", [None, "0", "false"], ids=["unset", "zero", "false"])
async def test_pattern_fields_verbatim_by_default(monkeypatch, _relay, shape_name, env):
    """Default mode through the real relay: google_maps_api_key and every look-alike."""
    if env is None:
        monkeypatch.delenv("UNIFI_REDACT_SECRETS", raising=False)
    else:
        monkeypatch.setenv("UNIFI_REDACT_SECRETS", env)
    shape = SHAPES[shape_name]
    _relay.request = AsyncMock(side_effect=lambda *a, **k: _Resp(json.loads(json.dumps(shape))))
    monkeypatch.setattr(server, "_settings", Settings())
    result = await server.mcp.call_tool(
        "fabric_connector_get",
        {"host": "h", "path": "network/api/s/{site}/rest/setting", "site": "s"},
    )
    body = result.structured_content["body"]
    assert body == shape
    first_record = _records_of(body)[0]
    assert first_record["google_maps_api_key"] == "example-gmaps-key-value"
    assert first_record["server_certificate_key"] == "example-server-cert-key"
    assert first_record["syslog_key"] == "example-syslog-key"
    assert first_record["sso_app_id"] == "sso-app-id-0001"


@pytest.mark.parametrize("shape_name", sorted(SHAPES))
async def test_pattern_fields_masked_through_relay_when_opted_in(monkeypatch, _relay, shape_name):
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    shape = SHAPES[shape_name]
    _relay.request = AsyncMock(side_effect=lambda *a, **k: _Resp(json.loads(json.dumps(shape))))
    monkeypatch.setattr(server, "_settings", Settings())
    result = await server.mcp.call_tool(
        "fabric_connector_get",
        {"host": "h", "path": "network/api/s/{site}/rest/setting", "site": "s"},
    )
    body = result.structured_content["body"]
    _assert_masked(body)
    first_record = _records_of(body)[0]
    assert first_record["server_certificate_key"] == REDACTION_MASK
    assert first_record["syslog_key"] == REDACTION_MASK
    assert first_record["sso_app_id"] == "sso-app-id-0001"
    text = "".join(getattr(b, "text", "") for b in result.content)
    assert "example-" not in text


@pytest.mark.parametrize("name,modattr,fnname,args", E2E_READ_TOOLS)
@pytest.mark.parametrize("enabled", [False, True], ids=["off", "on"])
async def test_pattern_fields_through_typed_read_tools(
    monkeypatch, _stub_require, name, modattr, fnname, args, enabled
):
    payload = SHAPES["classic"]
    monkeypatch.setattr(
        getattr(server, modattr), fnname, AsyncMock(return_value=json.loads(json.dumps(payload)))
    )
    monkeypatch.setattr(server, "_settings", Settings(redact_secrets=enabled))
    result = await (await server.mcp.get_tool(name)).run(args)
    if enabled:
        _assert_masked(result.structured_content)
    else:
        assert json.dumps(result.structured_content, sort_keys=True) == json.dumps(
            payload, sort_keys=True
        )


# Every x_ key in the recorded real-response fixtures, classified. A new recorded x_
# key fails here until it is placed in one of the two sets (with a reason in the
# redaction module docstring for X_FIELD_CREDENTIAL_ENDINGS).
RECORDED_X_MASKED = {
    "x_api_token",
    "x_authkey",
    "x_authorize_transactionkey",
    "x_element_psk",
    "x_iapp_key",
    "x_inform_authkey",
    "x_merchantwarrior_apikey",
    "x_merchantwarrior_apipassphrase",
    "x_mesh_psk",
    "x_mgmt_key",
    "x_passphrase",
    "x_password",
    "x_paypal_password",
    "x_paypal_signature",
    "x_pregenerated_dh_key",
    "x_private_key",
    "x_quickpay_apikey",
    "x_secret",
    "x_ssh_password",
    "x_ssh_sha512passwd",
    "x_sso_token",
    "x_stripe_api_key",
    "x_vwirekey",
    "x_wireguard_private_key",
}
RECORDED_X_VERBATIM = {
    "x_aes_gcm",
    "x_authorize_loginid",
    "x_certificate_arn",
    "x_certificate_pem",
    "x_element_essid",
    "x_has_ssh_hostkey",
    "x_ippay_terminalid",
    "x_merchantwarrior_merchantuuid",
    "x_mesh_essid",
    "x_paypal_username",
    "x_quickpay_agreementid",
    "x_quickpay_merchantid",
    "x_ssh_auth_password_enabled",
    "x_ssh_bind_wildcard",
    "x_ssh_enabled",
    "x_ssh_hostkey_fingerprint",
    "x_ssh_keys",
    "x_ssh_username",
}

_RECORDED = Path(__file__).resolve().parent / "fixtures" / "recorded"


def _recorded_bodies():
    for path in sorted(_RECORDED.rglob("*.json")):
        doc = json.loads(path.read_text())
        if isinstance(doc, dict) and "body" in doc:
            yield path, doc["body"]


def _walk_keys(node, out):
    if isinstance(node, dict):
        for key, value in node.items():
            out.append((key, value))
            _walk_keys(value, out)
    elif isinstance(node, list):
        for item in node:
            _walk_keys(item, out)


def test_every_recorded_x_key_is_classified():
    pairs: list = []
    for _path, body in _recorded_bodies():
        _walk_keys(body, pairs)
    seen = {k for k, _v in pairs if isinstance(k, str) and k.lower().startswith("x_")}
    assert seen, "recorded fixtures must contain x_ keys"
    assert RECORDED_X_MASKED.isdisjoint(RECORDED_X_VERBATIM)
    assert seen <= RECORDED_X_MASKED | RECORDED_X_VERBATIM, sorted(
        seen - RECORDED_X_MASKED - RECORDED_X_VERBATIM
    )
    assert {k for k in RECORDED_X_MASKED if is_credential_field(k)} == RECORDED_X_MASKED
    assert {k for k in RECORDED_X_VERBATIM if is_credential_field(k)} == set()


def test_recorded_fixtures_masked_only_on_classified_keys():
    """Real recorded bodies: opt-in masks exactly the credential keys, nothing else."""
    bodies = list(_recorded_bodies())
    assert bodies
    for path, body in bodies:
        masked = redact_credentials(body)
        before: list = []
        after: list = []
        _walk_keys(body, before)
        _walk_keys(masked, after)
        assert len(before) == len(after), path
        for (key, value), (key2, value2) in zip(before, after, strict=True):
            assert key == key2
            lowered = key.lower() if isinstance(key, str) else key
            empty = value is None or value == ""
            if lowered in CREDENTIAL_FIELDS and empty:
                # an exact-name field with nothing in it is left as is
                assert value2 == value, (path.name, key)
            elif lowered in CREDENTIAL_FIELDS or (
                isinstance(value, str) and lowered in RECORDED_X_MASKED
            ):
                assert value2 == REDACTION_MASK, (path.name, key)
            elif lowered in RECORDED_X_VERBATIM or lowered in {
                "google_maps_api_key",
                "utm_token",
                "guest_token",
            }:
                if lowered in RECORDED_X_VERBATIM:
                    assert value2 == value, (path.name, key)
                else:
                    assert value2 == (REDACTION_MASK if isinstance(value, str) else value)
            elif not isinstance(value, dict | list):
                assert value2 == value, (path.name, key)


def test_recorded_google_maps_api_key_default_verbatim_and_opt_in_masked():
    body = json.loads(
        (_RECORDED / "network_classic" / "network_api_s_SITE_stat_sysinfo.json").read_text()
    )["body"]
    pairs: list = []
    _walk_keys(body, pairs)
    values = [v for k, v in pairs if k == "google_maps_api_key"]
    assert values and all(isinstance(v, str) for v in values)
    masked: list = []
    _walk_keys(redact_credentials(body), masked)
    assert [v for k, v in masked if k == "google_maps_api_key"] == [REDACTION_MASK] * len(values)


def test_server_certificate_key_opt_in_masked_and_default_verbatim_unit():
    raw = {"server_certificate_key": "private-key-material-xxxx"}
    assert is_credential_field("server_certificate_key") is True
    from unifi_fabric.redaction import _make_redacting_fn

    assert _make_redacting_fn(lambda: raw, lambda: False)() == raw
    # Opt-in masked
    masked = redact_credentials(raw)
    assert masked == {"server_certificate_key": REDACTION_MASK}


def test_recorded_radius_server_certificate_key_default_verbatim_and_opt_in_masked():
    path = _RECORDED / "network_classic" / "network_api_s_SITE_rest_setting.json"
    doc = json.loads(path.read_text())
    body = doc["body"]
    pairs: list = []
    _walk_keys(body, pairs)
    # Find the radius record entries
    key_values = [v for k, v in pairs if k == "server_certificate_key"]
    assert key_values and all(isinstance(v, str) for v in key_values)
    # Verify default verbatim on recorded body
    assert all(v == "xxxxxxxx" for v in key_values)
    # Verify opt-in masked
    masked: list = []
    _walk_keys(redact_credentials(body), masked)
    masked_key_values = [v for k, v in masked if k == "server_certificate_key"]
    assert masked_key_values == [REDACTION_MASK] * len(key_values)


def test_sso_app_id_canary_allowlist_verbatim_in_both_modes():
    assert is_credential_field("sso_app_id") is False
    data = {"sso_app_id": "sso-app-id-0001"}
    from unifi_fabric.redaction import _make_redacting_fn

    assert _make_redacting_fn(lambda: data, lambda: False)() == data
    # Verbatim under opt-in redaction
    assert redact_credentials(data) == {"sso_app_id": "sso-app-id-0001"}
    # Also verify in recorded sysinfo fixture
    path = _RECORDED / "network_classic" / "network_api_s_SITE_stat_sysinfo.json"
    doc = json.loads(path.read_text())
    body = doc["body"]
    pairs: list = []
    _walk_keys(body, pairs)
    sso_values = [v for k, v in pairs if k == "sso_app_id"]
    assert sso_values == ["sso-app-id-0001"]
    masked_pairs: list = []
    _walk_keys(redact_credentials(body), masked_pairs)
    assert [v for k, v in masked_pairs if k == "sso_app_id"] == ["sso-app-id-0001"]


# --------------------------------------------------------------------------- #
# VPN client credentials (NET-B list_vpn_clients / create_vpn_client): the WireGuard
# private key and OpenVPN password are verbatim by default and masked under the
# opt-in, in list results and in a write's dry-run preview.
# --------------------------------------------------------------------------- #
_VPN_CLIENTS = {
    "meta": {"rc": "ok"},
    "data": [
        {
            "_id": "vpnc-1",
            "name": "wg-client",
            "vpn_type": "wireguard-client",
            "x_wireguard_private_key": "example-wg-client-pk",
            "wireguard_private_key": "example-wg-client-plain-pk",
            "wireguard_public_key": "public-key-stays",
            "peers": [{"x_wireguard_private_key": "example-wg-peer-pk", "port": 51820}],
        },
        {
            "_id": "vpnc-2",
            "name": "ovpn-client",
            "vpn_type": "openvpn-client",
            "x_openvpn_password": "example-ovpn-pw",
            "openvpn_username": "ovpn-user",
        },
    ],
}
_VPN_SECRET_KEYS = ("x_wireguard_private_key", "wireguard_private_key", "x_openvpn_password")


def _vpn_secret_values(node, out):
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _VPN_SECRET_KEYS:
                out.append(value)
            _vpn_secret_values(value, out)
    elif isinstance(node, list):
        for item in node:
            _vpn_secret_values(item, out)
    return out


@pytest.mark.parametrize("enabled", [False, True], ids=["off", "on"])
async def test_vpn_client_list_credentials_follow_opt_in(monkeypatch, _relay, enabled):
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1" if enabled else "0")
    _relay.request = AsyncMock(
        side_effect=lambda *a, **k: _Resp(json.loads(json.dumps(_VPN_CLIENTS)))
    )
    monkeypatch.setattr(server, "_settings", Settings())
    result = await server.mcp.call_tool(
        "fabric_connector_get",
        {"host": "h", "path": "network/api/s/{site}/rest/networkconf", "site": "s"},
    )
    body = result.structured_content["body"]
    values = _vpn_secret_values(body, [])
    assert len(values) == 4
    if enabled:
        assert values == [REDACTION_MASK] * 4
        assert "example-" not in json.dumps(body)
        assert body["data"][0]["wireguard_public_key"] == "public-key-stays"
        assert body["data"][1]["openvpn_username"] == "ovpn-user"
        assert body["data"][0]["peers"][0]["port"] == 51820
    else:
        assert body == _VPN_CLIENTS


@pytest.mark.parametrize("enabled", [False, True], ids=["off", "on"])
async def test_vpn_client_create_dry_run_preview_follows_opt_in(enabled, monkeypatch):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "dry-run")
    from unifi_fabric.client import UniFiClient, is_dry_run_preview

    client = UniFiClient(Settings(api_key="sk-test", redact_secrets=enabled))
    body = {
        "name": "wg-client",
        "x_wireguard_private_key": "example-wg-create-pk",
        "x_openvpn_password": "example-ovpn-create-pw",
        "wireguard_private_key": "example-wg-create-plain-pk",
        "wireguard_public_key": "public-key-stays",
    }
    out = await client.post(
        "/v1/connector/consoles/H/proxy/network/api/s/default/rest/networkconf", json=body
    )
    await client.close()
    assert is_dry_run_preview(out)
    preview = out["preview"]["body"]
    if enabled:
        assert _vpn_secret_values(preview, []) == [REDACTION_MASK] * 3
        assert preview["wireguard_public_key"] == "public-key-stays"
        assert "example-" not in json.dumps(out)
    else:
        assert preview == body


def test_camel_case_credential_fields_are_opt_in_masked() -> None:
    names = (
        "sharedSecret",
        "authServerSecret",
        "wanPassword",
        "wireguardPrivateKey",
        "clientSecret",
        "bearerToken",
        "apiToken",
        "accessToken",
        "refreshToken",
        "radiusSecret",
        "pppoePassword",
        "sshPassword",
    )
    original = {name: "secret-value" for name in names}
    assert redact_credentials(original) == {name: REDACTION_MASK for name in names}
    assert original == {name: "secret-value" for name in names}


def test_camelcase_and_x_alias_credential_fields_are_masked() -> None:
    keys = (
        "sharedSecret",
        "authServerSecret",
        "wanPassword",
        "wireguardPrivateKey",
        "clientSecret",
        "bearerToken",
        "apiToken",
        "accessToken",
        "refreshToken",
        "radiusSecret",
        "pppoePassword",
        "sshPassword",
        "x_bearer_token",
        "x_shared_secret",
        "x_client_secret",
    )
    payload = {key: key for key in keys} | {"x_has_password": True}
    masked = redact_credentials(payload)
    assert all(masked[key] == REDACTION_MASK for key in keys)
    assert masked["x_has_password"] is True


# --------------------------------------------------------------------------- #
# Code review of swkstudios/unifi-fabric-mcp-server#37 and swkstudios/unifi-fabric-mcp-server#38:
# camelCase credential names (string values only),
# pagination cursors exempt from the _token suffix rule, null/empty exact-name values
# left as is, and x_ identifiers that are never masked.
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "key", ["acctServerSecret", "authToken", "hashedPassword", "wpaPsk", "wpa_psk"]
)
def test_camel_case_credential_names_mask_string_values(key):
    masked = redact_credentials({key: "s3cret-value", "name": "kept"})
    assert masked == {key: REDACTION_MASK, "name": "kept"}
    assert is_credential_field(key)


@pytest.mark.parametrize("key", ["acctServerSecret", "authToken", "hashedPassword", "wpaPsk"])
@pytest.mark.parametrize("value", [True, 7, {"nested": "x"}, ["x"]])
def test_camel_case_credential_names_leave_non_string_values(key, value):
    assert redact_credentials({key: value}) == {key: value}


@pytest.mark.parametrize(
    "key",
    [
        "nextToken",
        "next_token",
        "pageToken",
        "page_token",
        "continuation_token",
        "continuationToken",
    ],
)
def test_pagination_cursors_are_never_masked(key):
    payload = {key: "page-cursor-not-a-secret", "data": [{"id": 1}]}
    assert redact_credentials(payload) == payload
    assert not is_credential_field(key)
    # other _token keys still follow the suffix rule
    assert redact_credentials({"utm_token": "abc"}) == {"utm_token": REDACTION_MASK}


@pytest.mark.parametrize("key", ["x_passphrase", "password", "token", "psk", "wpa_psk", "secret"])
@pytest.mark.parametrize("value", [None, ""])
def test_exact_name_with_null_or_empty_value_is_left_as_is(key, value):
    assert redact_credentials({key: value}) == {key: value}


@pytest.mark.parametrize("key", ["x_passphrase", "password", "psk"])
@pytest.mark.parametrize("value", ["v", 0, False, ["x"], {"a": 1}, [], {}])
def test_exact_name_with_a_value_is_still_masked_whatever_its_type(key, value):
    assert redact_credentials({key: value}) == {key: REDACTION_MASK}


@pytest.mark.parametrize(
    "key", ["x_ssh_username", "x_certificate_pem", "x_wan_ip", "x_mac", "x_name"]
)
def test_x_identifier_fields_are_never_masked(key):
    payload = {key: "value-kept-verbatim"}
    assert redact_credentials(payload) == payload
    assert not is_credential_field(key)


async def test_dry_run_preview_says_nothing_was_sent_and_keeps_the_key_label(monkeypatch):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "dry-run")
    from unifi_fabric.client import DRY_RUN_MESSAGE, UniFiClient, is_dry_run_preview
    from unifi_fabric.config import APIKeyConfig

    key = APIKeyConfig(key="sk-alpha", label="alpha")
    client = UniFiClient(Settings(api_keys=[key]))
    out = await client.put("/v1/connector/consoles/H/proxy/network/x", key=key, json={"a": 1})
    assert is_dry_run_preview(out)
    assert out["status"] == "dry_run" and out["dryRun"] is True and out["sent"] is False
    assert out["message"] == DRY_RUN_MESSAGE
    assert out["preview"]["keyLabel"] == "alpha"
    assert out["preview"]["body"] == {"a": 1}
    await client.close()


@pytest.mark.parametrize("enabled", [False, True])
def test_mask_literal_is_a_value_unless_redaction_is_explicitly_enabled(monkeypatch, enabled):
    from unifi_fabric.redaction import drop_masked_fields

    monkeypatch.setenv("UNIFI_REDACT_SECRETS", str(enabled))
    body = {"note": REDACTION_MASK, "nested": [{"password": REDACTION_MASK}]}
    clean, dropped = drop_masked_fields(body)
    assert clean == ({"nested": [{}]} if enabled else body)
    assert dropped == (["note", "nested[0].password"] if enabled else [])
    if not enabled:
        assert clean is body


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("async_handler", [False, True])
async def test_tool_setting_controls_write_masks_and_restores_context(
    monkeypatch, enabled, async_handler
):
    from unifi_fabric.redaction import (
        MASKED_FIELDS_KEY,
        _make_redacting_fn,
        drop_and_note_masked_fields,
        write_redaction_enabled,
    )

    monkeypatch.setenv("UNIFI_REDACT_SECRETS", str(not enabled))
    body = {"note": REDACTION_MASK}

    def sync_tool():
        return drop_and_note_masked_fields(body)

    async def async_tool():
        return sync_tool()

    result = _make_redacting_fn(async_tool if async_handler else sync_tool, lambda: enabled)()
    if async_handler:
        result = await result
    assert result == ({MASKED_FIELDS_KEY: ["<key>"]} if enabled else body)
    assert write_redaction_enabled() is not enabled


@pytest.mark.parametrize("enabled", [False, True])
async def test_redaction_middleware_binds_setting_before_handler_and_restores_it(
    monkeypatch, enabled
):
    from types import SimpleNamespace

    from unifi_fabric.redaction import RedactionScopeMiddleware, write_redaction_enabled

    monkeypatch.setenv("UNIFI_REDACT_SECRETS", str(not enabled))

    async def next_call(context):
        assert write_redaction_enabled() is enabled
        raise RuntimeError("synthetic handler failure")

    middleware = RedactionScopeMiddleware(lambda: enabled)
    with pytest.raises(RuntimeError, match="synthetic handler failure"):
        await middleware.on_call_tool(SimpleNamespace(), next_call)
    assert write_redaction_enabled() is not enabled


# --------------------------------------------------------------------------- #
# Protect 7.4.114 external arm profile PINs: pin_codes[].code (opt-in rule 4)
# --------------------------------------------------------------------------- #

_PIN_PROFILE = {
    "id": "000000000000000000000ab1",
    "title": "Night",
    "has_pin": True,
    "pin_codes": [
        {"title": "Front door", "code": "4821"},
        {"title": "Garage", "code": "7390"},
    ],
    "error": {"code": "E_OK"},
}


def test_pin_codes_code_masked_and_title_kept():
    from unifi_fabric.redaction import CREDENTIAL_ITEM_FIELDS

    assert CREDENTIAL_ITEM_FIELDS["pin_codes"] == frozenset({"code"})
    out = redact_credentials(_PIN_PROFILE)
    assert [item["code"] for item in out["pin_codes"]] == [REDACTION_MASK] * 2
    assert [item["title"] for item in out["pin_codes"]] == ["Front door", "Garage"]
    # ``code`` is masked only inside the documented list: an error code is not a PIN.
    assert out["error"] == {"code": "E_OK"}
    assert out["has_pin"] is True
    assert "4821" not in json.dumps(out) and "7390" not in json.dumps(out)
    assert _PIN_PROFILE["pin_codes"][0]["code"] == "4821"  # input not mutated


def test_pin_codes_rule_edges():
    assert redact_credentials({"PIN_CODES": ({"Title": "a", "CODE": "1234"},)}) == {
        "PIN_CODES": ({"Title": "a", "CODE": REDACTION_MASK},)
    }
    # An integer PIN is still a PIN; null and the empty string hold nothing to mask.
    assert redact_credentials({"pin_codes": [{"code": 1234}]}) == {
        "pin_codes": [{"code": REDACTION_MASK}]
    }
    cleared = {"pin_codes": [{"title": "a", "code": None}, {"title": "b", "code": ""}]}
    assert redact_credentials(cleared) == cleared
    assert redact_credentials({"pin_codes": None}) == {"pin_codes": None}
    assert redact_credentials({"pin_codes": ["4821"]}) == {"pin_codes": ["4821"]}
    # Other documented rules still apply inside an item.
    assert redact_credentials({"pin_codes": [{"code": "1", "password": "p"}]}) == {
        "pin_codes": [{"code": REDACTION_MASK, "password": REDACTION_MASK}]
    }


def test_pin_codes_masked_in_error_text():
    from unifi_fabric.redaction import mask_error_text

    text = 'HTTP 400: {"pin_codes": [{"title": "Front door", "code": "4821"}], "code": 400}'
    masked = mask_error_text(text)
    assert "4821" not in masked
    assert "Front door" in masked
    assert '"code": 400' in masked


_PIN_RELAY = (
    "fabric_connector_get",
    {"host": "h", "path": "protect/integration/v1/external/arm-profiles"},
)


@pytest.mark.parametrize("enabled", [False, True], ids=["off", "on"])
async def test_pin_codes_relay_body_follows_opt_in(monkeypatch, _relay, enabled):
    _relay.request = AsyncMock(
        side_effect=lambda *a, **k: _Resp(json.loads(json.dumps([_PIN_PROFILE])))
    )
    monkeypatch.setattr(server, "_settings", Settings(redact_secrets=enabled))
    result = await server.mcp.call_tool(*_PIN_RELAY)
    body = result.structured_content["body"]
    if enabled:
        assert [item["code"] for item in body[0]["pin_codes"]] == [REDACTION_MASK] * 2
        assert [item["title"] for item in body[0]["pin_codes"]] == ["Front door", "Garage"]
        assert body[0]["error"] == {"code": "E_OK"}
    else:
        assert body == [_PIN_PROFILE]


@pytest.mark.parametrize("enabled", [False, True], ids=["off", "on"])
async def test_pin_codes_dry_run_preview_follows_opt_in(enabled, monkeypatch):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "dry-run")
    from unifi_fabric.client import UniFiClient, is_dry_run_preview

    client = UniFiClient(Settings(api_key="sk-test", redact_secrets=enabled))
    body = {"title": "Night", "pin_codes": [{"title": "Front door", "code": "4821"}]}
    out = await client.post(
        "/v1/connector/consoles/H/proxy/protect/integration/v1/external/arm-profiles", json=body
    )
    await client.close()
    assert is_dry_run_preview(out)
    preview = out["preview"]["body"]
    if enabled:
        assert preview["pin_codes"] == [{"title": "Front door", "code": REDACTION_MASK}]
        assert "4821" not in json.dumps(out)
    else:
        assert preview == body


# ---------------------------------------------------------------------------
# ``redaction`` holds no dead masking code.
#
# The error-text mask is ``mask_error_text`` -> ``_mask_embedded_json`` ->
# ``_fail_closed_error_text``. A private helper nothing in the package reaches is dead
# code whose docstring describes behaviour the server no longer has.


SRC = Path(redaction.__file__).resolve().parent
MODULE = Path(redaction.__file__).resolve()

#: The pair scanner and the helpers only it used.
REMOVED = (
    "_mask_error_pairs",
    "_quoted_error_key",
    "_error_key_forms",
    "_structure_end",
    "_ERROR_KEY",
    "_ERROR_KEY_ESCAPE",
    "_ERROR_KEY_MAX",
    "_ERROR_KEY_SEPARATOR",
    "_ERROR_PAIR_BARE_VALUE",
    "_ERROR_LITERAL_PREFIX",
)


def _private_definitions(tree: ast.Module) -> dict[str, ast.stmt]:
    """Module-level private functions, classes and assignments, by name."""
    found: dict[str, ast.stmt] = {}
    for node in tree.body:
        names: list[str] = []
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        for name in names:
            if name.startswith("_") and not name.startswith("__"):
                found[name] = node
    return found


def _references(tree: ast.AST, skip: set[int]) -> set[str]:
    """Every name or attribute read in ``tree`` outside the nodes in ``skip``."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if id(node) in skip:
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            out.add(node.id)
        elif isinstance(node, ast.Attribute):
            out.add(node.attr)
        elif isinstance(node, ast.alias):
            out.add(node.name)
    return out


def unreferenced_private_names() -> list[str]:
    """Private module-level names of ``redaction`` that the package never reads.

    A read inside the name's own definition (recursion) does not count.
    """
    module_tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    defined = _private_definitions(module_tree)
    elsewhere: set[str] = set()
    for path in sorted(SRC.rglob("*.py")):
        if path != MODULE:
            elsewhere |= _references(ast.parse(path.read_text(encoding="utf-8")), set())
    dead: list[str] = []
    for name, node in defined.items():
        own = {id(child) for child in ast.walk(node)}
        if name not in elsewhere and name not in _references(module_tree, own):
            dead.append(name)
    return sorted(dead)


def test_redaction_has_no_unreferenced_private_helper() -> None:
    assert unreferenced_private_names() == []


def test_the_pair_scanner_and_its_helpers_are_gone() -> None:
    assert [name for name in REMOVED if hasattr(redaction, name)] == []


def test_the_error_mask_docstring_describes_the_current_scan() -> None:
    doc = " ".join((redaction.mask_error_text.__doc__ or "").split())
    # What the text mask does today: complete literals are re-rendered masked, and a
    # credential key outside one withholds the rest of the message.
    assert "_mask_embedded_json" in doc
    assert "_fail_closed_error_text" in doc
    assert "to the end of the message" in doc


def test_masking_behaviour_is_unchanged_by_the_removal() -> None:
    mask = redaction.REDACTION_MASK
    marker = "synthetic-boundary-marker-0001"
    assert redaction.mask_error_text(f'failed: {{"password": "{marker}", "id": 7}} (HTTP 400)') == (
        f'failed: {{"password": "{mask}", "id": 7}} (HTTP 400)'
    )
    assert redaction.mask_error_text(f"call(password={marker!r}) failed") == f"call({mask}"
    assert redaction.mask_error_text(f"token={marker}; retry later") == mask
    plain = "HTTP 404 from GET /v1/hosts: not found"
    assert redaction.mask_error_text(plain) == plain


# ---------------------------------------------------------------------------
def test_json_string_with_json_boolean_keeps_safe_fields():
    inner = json.dumps(
        {"enabled": True, "password": "synthetic-secret", "reason": "bad_input", "ok": None}
    )
    result = mask_error_text("prefix " + json.dumps(inner))
    assert "synthetic-secret" not in result
    assert "bad_input" in result
    assert "ok" in result


# ---- Folded from tests/test_r073_private_key_block_redaction.py: Under UNIFI_REDACT_SECRETS
#   every private-key block is masked wherever a response
# carries it; with the opt-in off every body passes through byte for byte.
#
# Field masking matches key names, so a PEM private key or an OpenVPN static key under an
# unlisted key, or in a plain-text body, used to leave unmasked. With the opt-in on, each
# such block in a text body or a JSON string value is now replaced by ``***REDACTED***``
# and the text around it is kept. On a whole-body credential route (``response_body``) a
# string value holding a block is masked whole, whatever its key. A certificate is public
# and is never masked.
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


async def _relay_private_key_block_redaction(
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
    result = await _relay_private_key_block_redaction(
        monkeypatch, route, raw, content_type, redact=True
    )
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
    result = await _relay_private_key_block_redaction(
        monkeypatch, route, raw, content_type, redact=False
    )
    expected = json.loads(raw) if "json" in content_type else raw.decode()
    assert result["body"] == expected
    assert (
        hashlib.sha256(_rendered(result["body"])).hexdigest()
        == hashlib.sha256(_rendered(expected)).hexdigest()
    )


@pytest.fixture
def _stub_require_private_key_block_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "_require", lambda: (MagicMock(), MagicMock()))


@pytest.mark.parametrize("enabled", [False, True])
async def test_registered_tool_masks_a_key_block_under_an_unlisted_key(
    monkeypatch: pytest.MonkeyPatch, _stub_require_private_key_block_redaction: None, enabled: bool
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


# ---- Folded from tests/test_r073_key_formats_redaction.py: Under UNIFI_REDACT_SECRETS the
#   private-key masker also covers SSH2 four-dash keys,
# X9.42 DH keys, PuTTY ``.ppk`` keys and a key split across JSON list items; with the
# opt-in off every body passes through byte for byte.
#
# The single masker (:func:`unifi_fabric.redaction.mask_private_key_blocks`) matched PEM
# five-dash blocks with a dotless label only, and a key written one line per list item
# left its body and END line in the items after the BEGIN item. Certificates, public keys
# and certificate requests stay public and are never masked.
_MASK = REDACTION_MASK


def _armor(edge: str, label: str) -> str:
    """A PEM armour line built at runtime, as ``_block`` builds whole blocks: no source line
    holds a literal private-key header for a secret scanner to match."""
    return f"-----{edge} {label}-----"


def _ssh2(label: str = "SSH2 ENCRYPTED PRIVATE KEY", nl: str = "\n", body: str = _SENTINEL) -> str:
    return (
        f'---- BEGIN {label} ----{nl}Comment: "rsa-key-20261122"{nl}{body}{nl}---- END {label} ----'
    )


def _ppk(nl: str = "\n", body: str = _SENTINEL, version: int = 3) -> str:
    return (
        f"PuTTY-User-Key-File-{version}: ssh-ed25519{nl}Encryption: none{nl}"
        f"Comment: eddsa-key-20261122{nl}Public-Lines: 2{nl}AAAAC3NzaC1lZDI1NTE5{nl}"
        f"AAAAIPUBLICHALF{nl}Private-Lines: 1{nl}{body}{nl}Private-MAC: 0f1e2d3c4b5a6978"
    )


#: The new private-key forms: every one masked under the opt-in.
NEW_KEYS = {
    "ssh2-encrypted": lambda nl, body: _ssh2(nl=nl, body=body),
    "ssh2-plain": lambda nl, body: _ssh2("SSH2 PRIVATE KEY", nl, body),
    "x9.42-dh": lambda nl, body: _block("X9.42 DH PRIVATE KEY", nl, body),
    "ppk-v2": lambda nl, body: _ppk(nl, body, 2),
    "ppk-v3": lambda nl, body: _ppk(nl, body, 3),
}

#: Public forms beside them: never masked.
PUBLIC_TEXTS = [
    '---- BEGIN SSH2 PUBLIC KEY ----\nComment: "k"\nAAAAB3NzaC1yc2E\n---- END SSH2 PUBLIC KEY ----',
    _block("X9.42 DH PARAMETERS", body="MIIBpublicparams"),
    _block("DH PARAMETERS", body="MIIBpublicparams"),
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPUBLIC user@host",
    _CERT,
    _block("CERTIFICATE REQUEST", body="MIICsr"),
    _block("PUBLIC KEY", body="MIIBpub"),
]

# --------------------------------------------------------------------------- items 1-3


@pytest.mark.parametrize("newline", NEWLINES)
@pytest.mark.parametrize("kind", sorted(NEW_KEYS))
def test_new_key_forms_are_masked_in_place(kind: str, newline: str) -> None:
    key = NEW_KEYS[kind](newline, _SENTINEL)
    text = f"before {newline}{key}{newline} after"
    assert holds_private_key_block(text)
    assert mask_private_key_blocks(text) == f"before {newline}{_MASK}{newline} after"
    assert redact_credentials({"anything": text}) == {
        "anything": f"before {newline}{_MASK}{newline} after"
    }
    assert _SENTINEL not in mask_error_text(f"upstream 500: {text}")


@pytest.mark.parametrize("kind", sorted(NEW_KEYS))
def test_new_key_forms_without_their_end_are_masked_to_the_end(kind: str) -> None:
    key = NEW_KEYS[kind]("\n", _SENTINEL)
    cut = key[: key.index(_SENTINEL) + len(_SENTINEL)]
    assert mask_private_key_blocks(f"a {cut}\nmore") == f"a {_MASK}"


def test_ssh2_and_ppk_match_whatever_their_case() -> None:
    assert mask_private_key_blocks(_ssh2().lower()) == _MASK
    assert mask_private_key_blocks(_ppk().replace("PuTTY", "putty")) == _MASK


@pytest.mark.parametrize("text", PUBLIC_TEXTS)
def test_public_forms_are_never_masked(text: str) -> None:
    wrapped = f"x\n{text}\ny"
    assert not holds_private_key_block(wrapped)
    assert mask_private_key_blocks(wrapped) is wrapped
    record = {"v": wrapped, "l": wrapped.split("\n")}
    assert mask_private_key_blocks_in(record) is record


def test_ppk_mac_ends_the_block_and_the_text_after_it_is_kept() -> None:
    assert mask_private_key_blocks(f"{_ppk()}\nnext line") == f"{_MASK}\nnext line"
    escaped = json.dumps({"ppk": _ppk(), "name": "office"})
    masked = mask_private_key_blocks(escaped)
    assert _SENTINEL not in masked
    assert json.loads(masked) == {"ppk": _MASK, "name": "office"}


# --------------------------------------------------------------------------- item 4

_PEM_LINES = [
    _armor("BEGIN", "RSA PRIVATE KEY"),
    f"MIIE{_SENTINEL}",
    f"AAAA{_SENTINEL}",
    _armor("END", "RSA PRIVATE KEY"),
]
SPLIT_KEYS = {
    "pem": _PEM_LINES,
    "pem-x9.42": _block("X9.42 DH PRIVATE KEY", "\n", f"{_SENTINEL}\nB{_SENTINEL}").split("\n"),
    "ssh2": _ssh2(body=f"{_SENTINEL}\nB{_SENTINEL}").split("\n"),
    "ppk": _ppk(body=f"{_SENTINEL}\nB{_SENTINEL}").split("\n"),
    "openvpn": _block("OpenVPN Static key V1", "\n", f"{_SENTINEL}\nB{_SENTINEL}").split("\n"),
}


@pytest.mark.parametrize("kind", sorted(SPLIT_KEYS))
def test_key_split_across_list_items_is_masked_through_its_end_item(kind: str) -> None:
    lines = SPLIT_KEYS[kind]
    items = ["before", *lines, "after", _CERT]
    expected = ["before", *([_MASK] * len(lines)), "after", _CERT]
    assert split_key_block_items(items) == frozenset(range(2, len(lines) + 1))
    assert mask_private_key_blocks_in(items) == expected
    assert mask_private_key_blocks_in(tuple(items)) == tuple(expected)
    assert redact_credentials({"lines": items}) == {"lines": expected}
    for route in (_PLAIN_ROUTE, _SSL_ROUTE, _VPN_ROUTE):
        masked = mask_response_body("GET", route, {"lines": items}, redact_secrets=True)
        assert masked == {"lines": expected}, route
        assert mask_response_body("GET", route, {"lines": items}, redact_secrets=False) == {
            "lines": items
        }


def test_split_key_without_an_end_item_runs_to_a_non_string_or_the_list_end() -> None:
    items = [_armor("BEGIN", "PRIVATE KEY"), _SENTINEL, _SENTINEL]
    assert mask_private_key_blocks_in(items) == [_MASK] * 3
    items_stop = [_armor("BEGIN", "PRIVATE KEY"), _SENTINEL, 7, "kept"]
    assert mask_private_key_blocks_in(items_stop) == [_MASK, _MASK, 7, "kept"]
    # A mismatched END line does not close the block: the run continues to the real END.
    mixed = [
        _armor("BEGIN", "RSA PRIVATE KEY"),
        _SENTINEL,
        _armor("END", "PRIVATE KEY"),
        _SENTINEL,
        _armor("END", "RSA PRIVATE KEY"),
        "after",
    ]
    assert mask_private_key_blocks_in(mixed) == [_MASK] * 5 + ["after"]


def test_an_end_item_that_opens_the_next_key_continues_the_run() -> None:
    items = [
        _armor("BEGIN", "EC PRIVATE KEY"),
        _SENTINEL,
        f"{_armor('END', 'EC PRIVATE KEY')} {_armor('BEGIN', 'PRIVATE KEY')}",
        _SENTINEL,
        _armor("END", "PRIVATE KEY"),
        "after",
    ]
    assert mask_private_key_blocks_in(items) == [_MASK] * 5 + ["after"]


def test_closed_blocks_and_public_lists_leave_later_items_alone() -> None:
    closed = [_block("PRIVATE KEY", body=_SENTINEL), "next", "items"]
    assert mask_private_key_blocks_in(closed) == [_MASK, "next", "items"]
    cert_lines = _CERT.split("\n") + ["tail"]
    assert split_key_block_items(cert_lines) == frozenset()
    assert mask_private_key_blocks_in(cert_lines) is cert_lines
    ssh2_pub = PUBLIC_TEXTS[0].split("\n")
    assert mask_private_key_blocks_in(ssh2_pub) is ssh2_pub


# --------------------------------------------------------------------------- properties

_FILLER_key_formats_redaction = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="-"), max_size=40
).filter(lambda s: "putty-user-key-file-" not in s.lower())
_BASE64_key_formats_redaction = st.text(
    alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)


@settings(max_examples=300, deadline=None)
@given(
    before=_FILLER_key_formats_redaction,
    after=_FILLER_key_formats_redaction,
    kind=st.sampled_from(sorted(NEW_KEYS)),
    newline=st.sampled_from(NEWLINES),
    body=_BASE64_key_formats_redaction,
)
def test_property_new_key_forms_are_masked_and_their_surroundings_kept(
    before: str, after: str, kind: str, newline: str, body: str
) -> None:
    text = before + NEW_KEYS[kind](newline, _SENTINEL + body) + newline + after
    masked = mask_private_key_blocks(text)
    assert masked == before + _MASK + newline + after
    assert _SENTINEL not in masked
    assert redact_credentials({"anything": text}) == {"anything": masked}
    assert _SENTINEL not in mask_private_key_blocks(json.dumps({"v": text}))
    assert mask_private_key_blocks(masked) == masked


@settings(max_examples=300, deadline=None)
@given(
    before=st.lists(_FILLER_key_formats_redaction, max_size=4),
    after=st.lists(_FILLER_key_formats_redaction, max_size=4),
    kind=st.sampled_from(sorted(SPLIT_KEYS)),
)
def test_property_split_key_items_are_masked_and_other_items_kept(
    before: list[str], after: list[str], kind: str
) -> None:
    lines = SPLIT_KEYS[kind]
    items: list[Any] = [*before, *lines, *after]
    expected = [*before, *([_MASK] * len(lines)), *after]
    assert mask_private_key_blocks_in(items) == expected
    assert redact_credentials(items) == expected
    assert _SENTINEL not in json.dumps(
        mask_response_body("GET", _VPN_ROUTE, {"l": items}, redact_secrets=True)
    )


@settings(max_examples=300, deadline=None)
@given(
    before=_FILLER_key_formats_redaction,
    after=_FILLER_key_formats_redaction,
    text=st.sampled_from(PUBLIC_TEXTS),
)
def test_property_public_forms_are_untouched(before: str, after: str, text: str) -> None:
    whole = before + text + after
    assert mask_private_key_blocks(whole) is whole
    lines = whole.split("\n")
    assert mask_private_key_blocks_in(lines) is lines


# --------------------------------------------------------------------------- real tool path

_SPLIT_JSON = json.dumps({"data": [{"name": "k", "key_lines": _PEM_LINES, "id": "c1"}]}).encode()
#: (relay route, upstream body, content type)
RELAY_CASES_key_formats_redaction = {
    "ssl-json-split-key": (_SSL_ROUTE, _SPLIT_JSON, "application/json"),
    "plain-json-split-key": (_PLAIN_ROUTE, _SPLIT_JSON, "application/json"),
    "plain-text-ssh2": (_PLAIN_ROUTE, f"{_CERT}\n{_ssh2()}\n".encode(), "text/plain"),
    "plain-text-ppk": (_PLAIN_ROUTE, f"{_CERT}\n{_ppk()}\n".encode(), "text/plain"),
    "ssl-text-x942": (
        _SSL_ROUTE,
        f"{_CERT}\n{_block('X9.42 DH PRIVATE KEY')}\n".encode(),
        "text/plain",
    ),
}


@pytest.mark.parametrize("case", sorted(RELAY_CASES_key_formats_redaction))
async def test_relay_masks_the_new_forms_under_redaction(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    route, raw, content_type = RELAY_CASES_key_formats_redaction[case]
    result = await _relay_private_key_block_redaction(
        monkeypatch, route, raw, content_type, redact=True
    )
    assert _SENTINEL not in json.dumps(result), result
    body = result["body"]
    if isinstance(body, str):
        assert body == f"{_CERT}\n{_MASK}\n"
    else:
        assert body == {"data": [{"name": "k", "key_lines": [_MASK] * 4, "id": "c1"}]}


@pytest.mark.parametrize("case", sorted(RELAY_CASES_key_formats_redaction))
async def test_relay_body_is_byte_identical_without_redaction_key_formats_redaction(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    route, raw, content_type = RELAY_CASES_key_formats_redaction[case]
    result = await _relay_private_key_block_redaction(
        monkeypatch, route, raw, content_type, redact=False
    )
    expected = json.loads(raw) if "json" in content_type else raw.decode()
    assert (
        hashlib.sha256(_rendered(result["body"])).hexdigest()
        == hashlib.sha256(_rendered(expected)).hexdigest()
    )


@pytest.mark.parametrize("enabled", [False, True])
async def test_registered_tool_masks_a_split_key_and_new_forms(
    monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    monkeypatch.setattr(server, "_require", lambda: (MagicMock(), MagicMock()))
    payload = {"data": [{"name": "Corp", "lines": _PEM_LINES, "ppk": _ppk(), "ca": _CERT}]}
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
            "data": [{"name": "Corp", "lines": [_MASK] * 4, "ppk": _MASK, "ca": _CERT}]
        }
    else:
        assert (
            hashlib.sha256(rendered.encode()).hexdigest()
            == hashlib.sha256(baseline.encode()).hexdigest()
        )


# ---- Folded from tests/test_r073_openvpn_binary_redaction.py: Under UNIFI_REDACT_SECRETS no
#   OpenVPN client configuration leaves the server, in any
# encoding; with the opt-in off the body is passed through unchanged.
#
# The client's success-path masking decided "JSON or text" with ``httpx.Response.json``,
# which parses raw bytes and so auto-detects UTF-16 and UTF-32. A non-UTF-8 configuration
# that happened to parse as JSON (an object with an unlisted key, or an array) was masked
# only at its listed keys, and get_openvpn_client_config then returned it as bodyBase64 (or
# as replacement-decoded text). On a whole-body credential route a body that is not UTF-8
# text is now masked whole, and the tool never base64-encodes a body under the opt-in.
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
