"""Contract tests for Network hotspot guests."""

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastmcp import FastMCP

from tests.conftest import MULTIKEY_HOSTS_BY_LABEL
from unifi_fabric import server
from unifi_fabric.config import Settings
from unifi_fabric.families.network import network_services_proxy as guest
from unifi_fabric.families.network.registrar import register_9
from unifi_fabric.redaction import REDACTION_MASK

SITE = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
GUEST = "b1b2c3d4-e5f6-7890-abcd-ef1234567890"


@pytest.mark.parametrize(
    ("name", "method", "suffix"),
    [
        ("get_hotspot_guest", "get", ""),
        ("end_hotspot_guest_access", "delete", ""),
        ("issue_hotspot_guest_password", "post", "/personal-wifi-password"),
        ("revoke_hotspot_guest_password", "delete", "/personal-wifi-password"),
    ],
)
async def test_guest_routes(name, method, suffix):
    client = AsyncMock()
    registry = AsyncMock()
    registry.resolve_key_for_host.return_value = "key"
    registry.resolve_host_id.return_value = "host-id"
    registry.resolve_site_id.return_value = SITE
    getattr(client, method).return_value = {"upstream": True}
    result = await getattr(guest, name)(client, registry, "host", "site", GUEST)
    assert result == {"upstream": True}
    getattr(client, method).assert_awaited_once_with(
        f"/v1/connector/consoles/host-id/proxy/network/integration/v1/sites/{SITE}/hotspot/guests/{GUEST}{suffix}",
        key="key",
    )
    registry.resolve_host_id.assert_awaited_once_with("host", key="key")


async def test_bulk_filter_and_invalid_guest_are_validated_before_resolution():
    client = AsyncMock()
    registry = AsyncMock()
    with pytest.raises(ValueError):
        await guest.get_hotspot_guest(client, registry, "host", "site", "../bad")
    registry.resolve_key_for_host.assert_not_awaited()


async def test_list_and_bulk_routes():
    client = AsyncMock()
    client.paginate_max_pages = None
    registry = AsyncMock()
    registry.resolve_key_for_host.return_value = "key"
    registry.resolve_host_id.return_value = "host-id"
    registry.resolve_site_id.return_value = SITE
    client.get.return_value = {
        "data": [{"guestDetails": {"email": "guest@example.com"}}],
        "totalCount": 1,
        "offset": 0,
        "limit": 25,
        "count": 1,
    }
    result = await guest.list_hotspot_guests(
        client,
        registry,
        "host",
        "site",
        offset=0,
        limit=25,
        filter="guestDetails.roomNumber.eq('101')",
    )
    assert result["data"][0]["guestDetails"]["email"] == "guest@example.com"
    assert client.get.await_args.kwargs["params"] == {
        "offset": 0,
        "limit": 25,
        "filter": "guestDetails.roomNumber.eq('101')",
    }
    client.delete.return_value = {"unauthorizedGuestDeviceCount": 1}
    result = await guest.end_hotspot_guests_access(
        client, registry, "host", "site", "guestDetails.roomNumber.eq('101')"
    )
    assert result == {"unauthorizedGuestDeviceCount": 1}
    assert client.delete.await_args.kwargs == {
        "key": "key",
        "params": {"filter": "guestDetails.roomNumber.eq('101')"},
    }


@pytest.mark.parametrize("offset", [None, 0, 5])
async def test_zero_limit_is_refused_before_any_request(offset):
    client = AsyncMock()
    registry = AsyncMock()
    with pytest.raises(ValueError, match=r"limit must be a positive integer \(1 or more\); got 0"):
        await guest.list_hotspot_guests(client, registry, "host", "site", offset=offset, limit=0)
    client.get.assert_not_awaited()
    registry.resolve_site_id.assert_not_awaited()


@pytest.mark.parametrize(
    ("name", "method", "args"),
    [
        ("list_hotspot_guests", "get", ()),
        ("end_hotspot_guests_access", "delete", ("guestDetails.roomNumber.eq('101')",)),
        ("get_hotspot_guest", "get", (GUEST,)),
        ("end_hotspot_guest_access", "delete", (GUEST,)),
        ("issue_hotspot_guest_password", "post", (GUEST,)),
        ("revoke_hotspot_guest_password", "delete", (GUEST,)),
    ],
)
async def test_routes_to_owning_key(multikey_client, multikey_registry, name, method, args):
    for label, hosts in MULTIKEY_HOSTS_BY_LABEL.items():
        await multikey_registry.set_hosts(hosts, key=multikey_client.get_key_by_label(label))
    multikey_registry.resolve_host_id = AsyncMock(return_value="console-beta-1")
    multikey_registry.resolve_site_id = AsyncMock(return_value=SITE)
    response = {"data": [], "count": 0, "totalCount": 0} if name == "list_hotspot_guests" else {}
    setattr(multikey_client, method, AsyncMock(return_value=response))
    await getattr(guest, name)(multikey_client, multikey_registry, "Beta-Branch", "Default", *args)
    assert getattr(multikey_client, method).await_args.kwargs["key"].label == "beta"


async def test_bulk_tool_forwards_required_filter_expression():
    client = AsyncMock()
    registry = AsyncMock()
    registry.resolve_key_for_host.return_value = "key"
    registry.resolve_host_id.return_value = "host-id"
    registry.resolve_site_id.return_value = SITE
    client.delete.return_value = {"unauthorizedGuestDeviceCount": 2}
    tools = register_9(FastMCP("hotspot-test"), lambda: (client, registry))
    result = await tools["end_hotspot_guests_access"](
        "host", "site", "guestDetails.roomNumber.eq('101')"
    )
    assert result == {"unauthorizedGuestDeviceCount": 2}
    assert client.delete.await_args.kwargs["params"] == {
        "filter": "guestDetails.roomNumber.eq('101')"
    }


async def test_revoke_tool_preserves_response_and_dry_run():
    client = AsyncMock()
    registry = AsyncMock()
    registry.resolve_host_id.return_value = "host-id"
    registry.resolve_site_id.return_value = SITE
    tools = register_9(FastMCP("hotspot-delete-test"), lambda: (client, registry))
    client.delete.return_value = {"upstream": "preserved"}
    result = await tools["revoke_hotspot_guest_password"]("host", "site", GUEST)
    assert result["deleted"] is True
    assert result["response"] == {"upstream": "preserved"}
    preview = {
        "status": "dry_run",
        "dryRun": True,
        "sent": False,
        "message": "DRY RUN - no upstream write was performed",
        "preview": {},
    }
    client.delete.return_value = preview
    result = await tools["revoke_hotspot_guest_password"]("host", "site", GUEST)
    assert result["deleted"] is False
    assert result["response"] == preview


def test_guest_routes_match_pinned_network_spec():
    spec_path = Path(__file__).parent / "fixtures/openapi/network-11.1.61.json"
    paths = json.loads(spec_path.read_text())["paths"]
    base = "/v1/sites/{siteId}/hotspot/guests"
    assert {method: paths[base][method]["operationId"] for method in ("get", "delete")} == {
        "get": "getGuests",
        "delete": "unauthorizeGuests",
    }
    assert {
        method: paths[base + "/{guestId}"][method]["operationId"] for method in ("get", "delete")
    } == {"get": "getGuest", "delete": "unauthorizeGuest"}
    passwords = paths[base + "/{guestId}/personal-wifi-password"]
    assert {method: passwords[method]["operationId"] for method in ("post", "delete")} == {
        "post": "issuePersonalWifiPassword",
        "delete": "revokePersonalWifiPassword",
    }
    params = {item["name"]: item for item in paths[base]["get"]["parameters"]}
    assert params["limit"]["schema"]["minimum"] == 0
    assert params["limit"]["schema"]["maximum"] == 200
    filters = {item["name"]: item for item in paths[base]["delete"]["parameters"]}
    assert filters["filter"]["required"] is True


@pytest.mark.parametrize("redact", [False, True])
async def test_issued_password_follows_the_redaction_opt_in(monkeypatch, redact):
    # Spec 11.1.61 issuePersonalWifiPassword answers {chosenByGuest, ssid, password}.
    # Through the registered tool, the password is returned verbatim by default and
    # masked only when the operator opts in with UNIFI_REDACT_SECRETS; the other fields
    # are passed through either way.
    issued = {"chosenByGuest": False, "ssid": "Example-Guest", "password": "SYNTHETIC_SECRET"}
    client = AsyncMock()
    client.post.return_value = dict(issued)
    registry = AsyncMock()
    registry.resolve_key_for_host.return_value = "key"
    registry.resolve_host_id.return_value = "host-id"
    registry.resolve_site_id.return_value = SITE
    monkeypatch.setattr(server, "_require", lambda: (client, registry))
    monkeypatch.setattr(server, "_settings", Settings(redact_secrets=redact))
    tool = await server.mcp.get_tool("issue_hotspot_guest_password")
    result = await tool.run({"host": "host", "site": "site", "guest_id": GUEST})
    client.post.assert_awaited_once()
    expected = {**issued, "password": REDACTION_MASK} if redact else issued
    assert result.structured_content == expected
    text = "".join(getattr(block, "text", "") for block in result.content)
    assert ("SYNTHETIC_SECRET" in text) is (not redact)
