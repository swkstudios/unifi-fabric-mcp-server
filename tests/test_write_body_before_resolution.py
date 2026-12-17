"""Direct Integration updates refuse locally empty bodies before selector resolution."""

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from tests import tool_args
from tests import upstream_harness as uh
from tests._tool_catalog import tools_by_name
from unifi_fabric import server
from unifi_fabric.families.network import firewall_proxy, network, network_services_proxy
from unifi_fabric.redaction import REDACTION_MASK, mask_error_text, write_redaction_scope
from unifi_fabric.write_body import NO_FIELDS, update_problem

UPDATES = (
    network.update_network,
    network.update_wifi_broadcast,
    network_services_proxy.update_dns_policy,
    network_services_proxy.update_traffic_matching_list,
    firewall_proxy.update_firewall_policy,
    firewall_proxy.patch_firewall_policy,
    firewall_proxy.update_firewall_zone,
    firewall_proxy.update_acl_rule,
)


@pytest.mark.parametrize("update", UPDATES, ids=lambda f: f.__name__)
@pytest.mark.parametrize(
    "body", [{}, {"_note": "read result"}, {"id": "identifier"}, {"password": REDACTION_MASK}]
)
async def test_invalid_body_precedes_direct_update_resolution(update, body, monkeypatch):
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "true")
    registry = SimpleNamespace(
        resolve_key_for_host=AsyncMock(
            side_effect=AssertionError("resolution before local validation")
        )
    )
    client = SimpleNamespace(put=AsyncMock(), patch=AsyncMock())
    with pytest.raises(ValueError, match="No fields provided"):
        await update(
            client,
            registry,
            "unknown-host",
            "unknown-site",
            "00000000-0000-4000-8000-000000000001",
            body,
        )
    registry.resolve_key_for_host.assert_not_awaited()
    client.put.assert_not_awaited()
    client.patch.assert_not_awaited()


# ---------------------------------------------------------------------------
# The masked-only update refusal reaches the caller without a re-masked mask string.
#
# Under ``UNIFI_REDACT_SECRETS`` an update whose every field held the redaction mask is
# refused before any request. The mask the caller passed in a credential field is a value
# bound to the call, so the error boundary replaces it wherever the message quotes it: the
# message must not quote it.


#: (tool, the argument that becomes the body, the field the message names)
MASKED_ONLY = [
    ("update_wlan_config", "payload", {"x_passphrase": REDACTION_MASK}, "x_passphrase"),
    ("update_radius_profile", "profile", {"x_secret": REDACTION_MASK}, "x_secret"),
    ("update_protect_device_password", "device_password", REDACTION_MASK, "devicePassword"),
]


async def _boundary_error(monkeypatch: pytest.MonkeyPatch, name: str, arg: str, value: Any) -> str:
    """The error text an MCP client receives for a masked-only update of ``name``."""
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    upstream = uh.FakeUpstream()
    uh.install(monkeypatch, upstream, tool_mode="full", redact_secrets=True)
    tool_args.prepare_upstream(name, upstream)
    args = {**tool_args.generated_args(tools_by_name()[name]), arg: value}
    async with Client(server.mcp) as client:
        with pytest.raises(ToolError) as caught:
            await client.call_tool(name, args)
    assert upstream.writes() == [], "a masked-only update sent a write"
    return str(caught.value)


@pytest.mark.parametrize(("name", "arg", "value", "field"), MASKED_ONLY)
async def test_the_masked_only_refusal_is_not_re_masked_at_the_boundary(
    monkeypatch: pytest.MonkeyPatch, name: str, arg: str, value: Any, field: str
) -> None:
    text = await _boundary_error(monkeypatch, name, arg, value)
    assert NO_FIELDS in text
    assert f"field held the redaction mask ({field}) and is never sent" in text, text
    assert "***" not in text, text  # nothing in it was masked, scrubbed or withheld
    assert "so the stored value is kept" in text
    assert "No request was sent." in text
    assert mask_error_text(text) == text


def test_the_refusal_text_does_not_quote_the_mask() -> None:
    with write_redaction_scope(True):
        _clean, dropped, reason = update_problem(
            {"x_passphrase": REDACTION_MASK, "auth": {"x_secret": REDACTION_MASK}},
            "PATCH body",
        )
    assert dropped == ["x_passphrase", "auth.x_secret"]
    assert reason == (
        f"{NO_FIELDS}: every provided PATCH body field held the redaction mask "
        "(x_passphrase, <key>.x_secret) and is never sent, so the stored value is kept. "
        "Pass the real value for a field you want to change, or leave the field out. "
        "No request was sent."
    )
    assert REDACTION_MASK not in reason


PLANTED_KEYS = [
    "synthetic-planted-key-0001",
    "synthetic-planted-secret-0001_password",
    "x_synthetic-planted-secret-0001key",
    "synthetic[planted-secret-0001]_token",
]


@pytest.mark.parametrize("key", PLANTED_KEYS)
async def test_a_planted_key_is_not_echoed_in_the_masked_only_refusal(monkeypatch, key):
    text = await _boundary_error(
        monkeypatch, "update_wlan_config", "payload", {key: REDACTION_MASK}
    )
    assert key not in text
    assert "(<key>)" in text
    assert "No request was sent." in text


@pytest.mark.parametrize("key", PLANTED_KEYS)
async def test_a_planted_key_is_not_echoed_in_a_successful_writes_notice(monkeypatch, key):
    import json

    from unifi_fabric.redaction import MASKED_FIELDS_KEY

    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    upstream = uh.FakeUpstream()
    uh.install(monkeypatch, upstream, tool_mode="full", redact_secrets=True)
    name = "update_wlan_config"
    tool_args.prepare_upstream(name, upstream)
    args = {
        **tool_args.generated_args(tools_by_name()[name]),
        "payload": {
            "name": "renamed",
            key: REDACTION_MASK,
        },
    }
    async with Client(server.mcp) as client:
        result = await client.call_tool(name, args)
    assert upstream.writes()
    text = json.dumps(result.data)
    assert key not in text
    assert result.data[MASKED_FIELDS_KEY] == ["<key>"]


@pytest.mark.parametrize(
    "path,expected",
    [
        ("x_passphrase", "x_passphrase"),
        ("auth.x_secret", "<key>.x_secret"),
        ("synthetic-planted-key-0001[0].private_key", "<key>.private_key"),
        ("synthetic[not-an-index].x_secret", "<key>.x_secret"),
        ("devicePassword", "devicePassword"),
        ("[1234567890]", "<key>"),
    ],
)
def test_only_credential_segments_are_named(path, expected):
    from unifi_fabric.redaction import masked_field_path

    assert masked_field_path(path) == expected


@pytest.mark.parametrize("key", PLANTED_KEYS[1:])
def test_pattern_credentials_remain_recognised_but_are_not_display_names(key):
    from unifi_fabric.redaction import is_credential_field, masked_field_path

    assert is_credential_field(key), "the stored-secret matcher must retain its full rules"
    assert masked_field_path(key) == "<key>"


def test_every_explicit_credential_name_remains_displayable():
    from unifi_fabric.redaction import (
        CREDENTIAL_FIELDS,
        CREDENTIAL_STRING_FIELDS,
        masked_field_path,
    )

    for name in CREDENTIAL_FIELDS | CREDENTIAL_STRING_FIELDS:
        assert masked_field_path(name) == name
        assert masked_field_path(name.upper()) == name.upper()


@pytest.mark.parametrize("key", ["private_key[0]", "[0]password", "apiKey"])
def test_brackets_and_unicode_lookalikes_are_not_display_names(key):
    from unifi_fabric.redaction import masked_field_path

    assert masked_field_path(key) == "<key>"
