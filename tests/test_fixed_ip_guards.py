import ipaddress

import pytest

from unifi_fabric.shared_shapes._fixed_ip_precondition import (
    ClassicClientOwnership,
    require_free_fixed_ip,
    validate_fixed_ip_lan,
)


@pytest.mark.parametrize("value,record", [(None, None), ("", None), (None, ""), ("", "")])
def test_empty_ownership_fields_match(value, record):
    owner = ClassicClientOwnership(
        console_id="host",
        site_slug="site",
        user_id="id",
        mac="00005e005342",
        name=value,
        note=value,
    )
    row = {"_id": "id", "mac": "00:00:5e:00:53:42"}
    if record is not None:
        row.update(name=record, note=record)
    assert owner.select([row]) == row


@pytest.mark.parametrize("source", ["list_users", "list_clients", "list_known_clients"])
@pytest.mark.parametrize("identity", [{"_id": "id"}, {"mac": "00:00:5e:00:53:42"}])
def test_own_address_is_not_a_conflict(source, identity):
    require_free_fixed_ip(
        "192.0.2.50", [{**identity, "ip": "192.0.2.50"}], source, user_id="id", mac="00005e005342"
    )


@pytest.mark.parametrize("source", ["list_users", "list_clients", "list_known_clients"])
def test_other_address_holder_is_refused(source):
    with pytest.raises(ValueError, match="conflicts"):
        require_free_fixed_ip(
            "192.0.2.50",
            [{"_id": "other", "mac": "00:00:5e:00:53:43", "ip": "192.0.2.50"}],
            source,
            user_id="id",
            mac="00005e005342",
        )


@pytest.mark.parametrize(
    "network,address,message",
    [
        ({"purpose": "wan", "ip_subnet": "192.0.2.1/24"}, "192.0.2.50", "verified LAN"),
        ({"purpose": "corporate", "ip_subnet": "192.0.2.1/24"}, "192.0.2.1", "usable"),
        (
            {
                "purpose": "corporate",
                "ip_subnet": "192.0.2.1/24",
                "dhcpd_enabled": True,
                "dhcpd_start": "192.0.2.100",
                "dhcpd_stop": "192.0.2.10",
            },
            "192.0.2.50",
            "unproven",
        ),
        (
            {
                "purpose": "corporate",
                "ip_subnet": "192.0.2.1/24",
                "dhcpd_enabled": True,
                "dhcpd_start": "192.0.2.10",
                "dhcpd_stop": "192.0.2.100",
            },
            "192.0.2.50",
            "outside",
        ),
        ({"purpose": "corporate", "ip_subnet": "192.0.2.1/24"}, "192.0.2.50", "unproven"),
    ],
)
def test_lan_refusals(network, address, message):
    with pytest.raises(ValueError, match=message):
        validate_fixed_ip_lan(ipaddress.IPv4Address(address), network)


@pytest.mark.parametrize(
    "case,message",
    [
        ("connected_invalid", "invalid address"),
        ("connected_conflict", "conflicts"),
        ("known_conflict", "conflicts"),
        ("network_identity", "network identity"),
        ("network_lan", "verified LAN"),
        ("network_changed", "network changed"),
        ("user_changed", "reservation changed"),
        ("user_conflict", "conflicts"),
    ],
)
async def test_send_refusals_prevent_put(monkeypatch, case, message):
    from unittest.mock import AsyncMock

    from unifi_fabric.families.clients import client_records as records
    from unifi_fabric.shared_shapes._fixed_ip_precondition import (
        FixedIPPrecondition,
        fixed_ip_network_digest,
    )

    network = {
        "_id": "lan",
        "purpose": "corporate",
        "ip_subnet": "192.0.2.1/24",
        "dhcpd_enabled": False,
    }
    owner = {"_id": "id", "mac": "00:00:5e:00:53:42", "name": "name", "note": "note"}
    target = FixedIPPrecondition(
        console_id="host",
        site_slug="site",
        user_id="id",
        mac="00005e005342",
        name="name",
        note="note",
        site_id="siteid",
        network_id="lan",
        fixed_ip="192.0.2.50",
        network_digest=fixed_ip_network_digest(network),
    )
    conflict = {"_id": "other", "mac": "00:00:5e:00:53:43", "ip": "192.0.2.50"}
    connected = (
        [{"ip": "invalid"}]
        if case == "connected_invalid"
        else [conflict]
        if case == "connected_conflict"
        else []
    )
    known = [conflict] if case == "known_conflict" else []
    if case == "network_identity":
        network["_id"] = "other"
    if case == "network_lan":
        network["purpose"] = "wan"
    if case == "network_changed":
        network["ip_subnet"] = "192.0.2.2/24"
    if case == "user_changed":
        owner["use_fixedip"] = True
    users = [owner, conflict] if case == "user_conflict" else [owner]
    monkeypatch.setattr(records, "collect_offset", AsyncMock(return_value=connected))
    monkeypatch.setattr(records, "connected_list_result", lambda value: value)
    monkeypatch.setattr(records, "complete_connected_rows", lambda value: value)
    monkeypatch.setattr(records, "complete_classic_rows", lambda value: value)
    client = AsyncMock()
    client.get.side_effect = [known, [network], users]
    sent = []

    async def put(*args, before_send, **kwargs):
        await before_send()
        sent.append(True)
        return {"body": "unchanged"}

    client.put.side_effect = put
    with pytest.raises(ValueError, match=message):
        await records._reserve_exact_fixed_ip(
            client, None, target, ipaddress.IPv4Address("192.0.2.50")
        )
    assert not sent


@pytest.mark.parametrize("field", ["name", "note"])
def test_nonempty_ownership_must_match_exactly(field):
    owner = ClassicClientOwnership(
        console_id="host",
        site_slug="site",
        user_id="id",
        mac="00005e005342",
        name="name",
        note="note",
    )
    row = {"_id": "id", "mac": "00:00:5e:00:53:42", "name": "name", "note": "note"}
    row[field] = row[field].upper()
    with pytest.raises(ValueError, match="ownership is unproven"):
        owner.select([row])


@pytest.mark.parametrize(
    "tool,case",
    [
        ("forget_client", "request"),
        ("forget_client", "scope"),
        ("remove_client_fixed_ip", "request"),
        ("remove_client_fixed_ip", "scope"),
        ("set_client_fixed_ip", "request"),
        ("set_client_fixed_ip", "network"),
        ("set_client_fixed_ip", "address"),
        ("set_client_fixed_ip", "scope"),
        ("set_client_fixed_ip", "site_id"),
    ],
)
async def test_guard_refusal_is_marked_unsent_through_mcp(monkeypatch, tool, case):
    from unittest.mock import AsyncMock

    from unifi_fabric import server
    from unifi_fabric.client import UNSENT_META_KEY, UniFiClient
    from unifi_fabric.config import Settings

    monkeypatch.setenv("UNIFI_WRITE_POLICY", "allow")
    client = UniFiClient(Settings(api_key="k-test"))
    client.get = AsyncMock()
    client.post = AsyncMock()
    client.put = AsyncMock()
    client.request = AsyncMock()
    registry = AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "console"
    registry.resolve_site_slug.return_value = "different" if case == "scope" else "site"
    registry.resolve_site_id.return_value = "different" if case == "site_id" else "site-id"
    monkeypatch.setattr(server, "_client", client)
    monkeypatch.setattr(server, "_registry", registry)
    monkeypatch.setattr(server, "_settings", Settings(api_key="k-test"))
    owner = {
        "console_id": "console",
        "site_slug": "site",
        "user_id": "user-id",
        "mac": "00005e005342",
        "name": "name",
        "note": "note",
    }
    args = {"host": "console", "site": "site"}
    if tool == "forget_client":
        args.update(
            mac="00:00:5e:00:53:43" if case == "request" else "00:00:5e:00:53:42", ownership=owner
        )
    elif tool == "remove_client_fixed_ip":
        args.update(client="other" if case == "request" else "user-id", ownership=owner)
    else:
        condition = {
            **owner,
            "site_id": "site-id",
            "network_id": "network-id",
            "fixed_ip": "192.0.2.50",
            "network_digest": "a" * 64,
        }
        args.update(
            client="other" if case == "request" else "user-id",
            network="other" if case == "network" else "network-id",
            fixed_ip="192.0.2.51" if case == "address" else "192.0.2.50",
            precondition=condition,
        )
    result = await server.mcp.call_tool(tool, args)
    assert result.is_error
    assert result.meta[UNSENT_META_KEY] == "unsent"
    client.get.assert_not_awaited()
    client.post.assert_not_awaited()
    client.put.assert_not_awaited()
    client.request.assert_not_awaited()


@pytest.mark.parametrize("tool", ["forget_client", "remove_client_fixed_ip", "set_client_fixed_ip"])
async def test_guarded_upstream_failure_is_not_marked_unsent(monkeypatch, tool):
    from unittest.mock import AsyncMock

    from fastmcp.exceptions import ToolError

    from unifi_fabric import server
    from unifi_fabric.client import UniFiClient, UniFiConnectionError
    from unifi_fabric.config import Settings

    monkeypatch.setenv("UNIFI_WRITE_POLICY", "allow")
    client = UniFiClient(Settings(api_key="k-test"))
    client.request = AsyncMock(side_effect=UniFiConnectionError("upstream write failed"))
    client.put = AsyncMock(side_effect=UniFiConnectionError("upstream write failed"))
    registry = AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "console"
    registry.resolve_site_slug.return_value = "site"
    registry.resolve_site_id.return_value = "site-id"
    monkeypatch.setattr(server, "_client", client)
    monkeypatch.setattr(server, "_registry", registry)
    monkeypatch.setattr(server, "_settings", Settings(api_key="k-test"))
    owner = {
        "console_id": "console",
        "site_slug": "site",
        "user_id": "user-id",
        "mac": "00005e005342",
        "name": "name",
        "note": "note",
    }
    args = {"host": "console", "site": "site"}
    if tool == "forget_client":
        args.update(mac="00:00:5e:00:53:42", ownership=owner)
    elif tool == "remove_client_fixed_ip":
        args.update(client="user-id", ownership=owner)
    else:
        condition = {
            **owner,
            "site_id": "site-id",
            "network_id": "network-id",
            "fixed_ip": "192.0.2.50",
            "network_digest": "a" * 64,
        }
        args.update(
            client="user-id", network="network-id", fixed_ip="192.0.2.50", precondition=condition
        )
    with pytest.raises(ToolError, match="upstream write failed"):
        await server.mcp.call_tool(tool, args)


def test_require_free_fixed_ip_matches_list_clients_mac_address():
    owned = {"id": "client-uuid", "macAddress": "00:00:5e:00:53:42", "ipAddress": "192.0.2.50"}
    foreign = {"id": "other-uuid", "macAddress": "00:00:5e:00:53:43", "ipAddress": "192.0.2.50"}
    require_free_fixed_ip(
        "192.0.2.50", [owned], "list_clients", user_id="user-id", mac="00005e005342"
    )
    with pytest.raises(ValueError, match="conflicts"):
        require_free_fixed_ip(
            "192.0.2.50", [owned, foreign], "list_clients", user_id="user-id", mac="00005e005342"
        )


def _guard_fixtures():
    from unifi_fabric.shared_shapes._fixed_ip_precondition import FixedIPPrecondition

    owner = ClassicClientOwnership(
        console_id="console",
        site_slug="site",
        user_id="user-id",
        mac="00005e005342",
        name="name",
        note="note",
    )
    precondition = FixedIPPrecondition(
        console_id="console",
        site_slug="site",
        user_id="user-id",
        mac="00005e005342",
        name="name",
        note="note",
        site_id="site-id",
        network_id="network-id",
        fixed_ip="192.0.2.50",
        network_digest="a" * 64,
    )
    return owner, precondition


def _mock_client_and_registry():
    from unittest.mock import AsyncMock

    from unifi_fabric.client import UniFiClient
    from unifi_fabric.config import Settings

    client = UniFiClient(Settings(api_key="k-test"))
    client.get = AsyncMock(return_value={"data": []})
    client.post = AsyncMock()
    client.put = AsyncMock()
    client.request = AsyncMock()
    registry = AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "console"
    registry.resolve_site_slug.return_value = "site"
    registry.resolve_site_id.return_value = "site-id"
    return client, registry


@pytest.mark.parametrize(
    "case",
    [
        "forget_bad_mac",
        "forget_resolve_site",
        "set_bad_selector",
        "set_bad_network_selector",
        "set_bad_user_id",
        "set_bad_network_id",
        "set_bad_ip",
        "set_resolve_site",
        "set_resolve_site_id",
        "remove_bad_selector",
        "remove_bad_user_id",
        "remove_resolve_site",
        "create_bad_mac",
        "create_bad_network_selector",
        "create_resolve_site",
        "create_resolve_network",
    ],
)
async def test_guarded_client_pre_send_refusals_raise_write_not_sent(case):
    from unifi_fabric.client import UniFiConnectionError, WriteNotSentError
    from unifi_fabric.families.clients.client_records import (
        _create_client_reservation,
        _forget_client,
        _remove_client_fixed_ip,
        _set_client_fixed_ip,
    )

    owner, precondition = _guard_fixtures()
    client, registry = _mock_client_and_registry()

    if case == "forget_bad_mac":
        call = _forget_client(client, registry, "console", "site", "not-a-mac", ownership=owner)
    elif case == "forget_resolve_site":
        registry.resolve_site_slug.side_effect = RuntimeError("site lookup failed")
        call = _forget_client(
            client, registry, "console", "site", "00:00:5e:00:53:42", ownership=owner
        )
    elif case == "set_bad_selector":
        call = _set_client_fixed_ip(
            client,
            registry,
            "console",
            "site",
            "bad/id",
            "192.0.2.50",
            "network-id",
            precondition=precondition,
        )
    elif case == "set_bad_network_selector":
        call = _set_client_fixed_ip(
            client,
            registry,
            "console",
            "site",
            "user-id",
            "192.0.2.50",
            "bad/net",
            precondition=precondition,
        )
    elif case == "set_bad_user_id":
        bad_pre = precondition.model_copy(update={"user_id": "bad id"})
        call = _set_client_fixed_ip(
            client,
            registry,
            "console",
            "site",
            "bad id",
            "192.0.2.50",
            "network-id",
            precondition=bad_pre,
        )
    elif case == "set_bad_network_id":
        bad_pre = precondition.model_copy(update={"network_id": "bad net"})
        call = _set_client_fixed_ip(
            client,
            registry,
            "console",
            "site",
            "user-id",
            "192.0.2.50",
            "bad net",
            precondition=bad_pre,
        )
    elif case == "set_bad_ip":
        bad_pre = precondition.model_copy(update={"fixed_ip": "not-an-ip"})
        call = _set_client_fixed_ip(
            client,
            registry,
            "console",
            "site",
            "user-id",
            "not-an-ip",
            "network-id",
            precondition=bad_pre,
        )
    elif case == "set_resolve_site":
        registry.resolve_site_slug.side_effect = UniFiConnectionError("site lookup failed")
        call = _set_client_fixed_ip(
            client,
            registry,
            "console",
            "site",
            "user-id",
            "192.0.2.50",
            "network-id",
            precondition=precondition,
        )
    elif case == "set_resolve_site_id":
        registry.resolve_site_id.side_effect = UniFiConnectionError("site id lookup failed")
        call = _set_client_fixed_ip(
            client,
            registry,
            "console",
            "site",
            "user-id",
            "192.0.2.50",
            "network-id",
            precondition=precondition,
        )
    elif case == "remove_bad_selector":
        call = _remove_client_fixed_ip(
            client, registry, "console", "site", "bad/id", ownership=owner
        )
    elif case == "remove_bad_user_id":
        bad_owner = owner.model_copy(update={"user_id": "bad id"})
        call = _remove_client_fixed_ip(
            client, registry, "console", "site", "bad id", ownership=bad_owner
        )
    elif case == "remove_resolve_site":
        registry.resolve_site_slug.side_effect = RuntimeError("site lookup failed")
        call = _remove_client_fixed_ip(
            client, registry, "console", "site", "user-id", ownership=owner
        )
    elif case == "create_bad_mac":
        call = _create_client_reservation(
            client,
            registry,
            "console",
            "site",
            "not-a-mac",
            name=None,
            note=None,
            fixed_ip=None,
            network=None,
            fields=None,
            expected_route=("console", "site"),
        )
    elif case == "create_bad_network_selector":
        call = _create_client_reservation(
            client,
            registry,
            "console",
            "site",
            "00:00:5e:00:53:42",
            name=None,
            note=None,
            fixed_ip=None,
            network="bad/net",
            fields=None,
            expected_route=("console", "site"),
        )
    elif case == "create_resolve_site":
        registry.resolve_site_slug.side_effect = RuntimeError("site lookup failed")
        call = _create_client_reservation(
            client,
            registry,
            "console",
            "site",
            "00:00:5e:00:53:42",
            name=None,
            note=None,
            fixed_ip=None,
            network=None,
            fields=None,
            expected_route=("console", "site"),
        )
    else:
        call = _create_client_reservation(
            client,
            registry,
            "console",
            "site",
            "00:00:5e:00:53:42",
            name=None,
            note=None,
            fixed_ip=None,
            network="UnknownLAN",
            fields=None,
            expected_route=("console", "site"),
        )

    with pytest.raises(WriteNotSentError):
        await call
    client.post.assert_not_awaited()
    client.put.assert_not_awaited()
    client.request.assert_not_awaited()


@pytest.mark.parametrize(
    "tool",
    ["forget_client", "set_client_fixed_ip", "remove_client_fixed_ip", "create_client_reservation"],
)
@pytest.mark.parametrize("where", ["pre_send", "in_client"])
async def test_guarded_client_write_denied_preserves_flag(tool, where):
    from unifi_fabric.client import WriteNotSentError
    from unifi_fabric.families.clients.client_records import (
        _create_client_reservation,
        _forget_client,
        _remove_client_fixed_ip,
        _set_client_fixed_ip,
    )
    from unifi_fabric.read_only import ReadOnlyModeError, is_write_denied

    owner, precondition = _guard_fixtures()
    client, registry = _mock_client_and_registry()
    denied = ReadOnlyModeError("writes denied")
    if where == "pre_send":
        registry.resolve_site_slug.side_effect = denied
    else:
        client.request.side_effect = denied
        client.put.side_effect = denied
        client.post.side_effect = denied

    if tool == "forget_client":
        call = _forget_client(
            client, registry, "console", "site", "00:00:5e:00:53:42", ownership=owner
        )
    elif tool == "set_client_fixed_ip":
        call = _set_client_fixed_ip(
            client,
            registry,
            "console",
            "site",
            "user-id",
            "192.0.2.50",
            "network-id",
            precondition=precondition,
        )
    elif tool == "remove_client_fixed_ip":
        call = _remove_client_fixed_ip(
            client, registry, "console", "site", "user-id", ownership=owner
        )
    else:
        call = _create_client_reservation(
            client,
            registry,
            "console",
            "site",
            "00:00:5e:00:53:42",
            name=None,
            note=None,
            fixed_ip=None,
            network=None,
            fields=None,
            expected_route=("console", "site"),
        )

    with pytest.raises(WriteNotSentError, match="writes denied") as exc_info:
        await call
    assert is_write_denied(exc_info.value)


@pytest.mark.parametrize(
    "tool",
    ["forget_client", "set_client_fixed_ip", "remove_client_fixed_ip", "create_client_reservation"],
)
async def test_guarded_pre_send_connection_error_becomes_unsent_through_mcp(monkeypatch, tool):
    from unifi_fabric import server
    from unifi_fabric.client import UNSENT_META_KEY, UniFiConnectionError
    from unifi_fabric.config import Settings

    monkeypatch.setenv("UNIFI_WRITE_POLICY", "allow")
    client, registry = _mock_client_and_registry()
    pre_send_err = UniFiConnectionError("blocked before send", request_sent=False)
    client.request.side_effect = pre_send_err
    client.put.side_effect = pre_send_err
    client.post.side_effect = pre_send_err
    monkeypatch.setattr(server, "_client", client)
    monkeypatch.setattr(server, "_registry", registry)
    monkeypatch.setattr(server, "_settings", Settings(api_key="k-test"))

    owner = {
        "console_id": "console",
        "site_slug": "site",
        "user_id": "user-id",
        "mac": "00005e005342",
        "name": "name",
        "note": "note",
    }
    args = {"host": "console", "site": "site"}
    if tool == "forget_client":
        args.update(mac="00:00:5e:00:53:42", ownership=owner)
    elif tool == "remove_client_fixed_ip":
        args.update(client="user-id", ownership=owner)
    elif tool == "set_client_fixed_ip":
        condition = {
            **owner,
            "site_id": "site-id",
            "network_id": "network-id",
            "fixed_ip": "192.0.2.50",
            "network_digest": "a" * 64,
        }
        args.update(
            client="user-id",
            network="network-id",
            fixed_ip="192.0.2.50",
            precondition=condition,
        )
    else:
        args.update(mac="00:00:5e:00:53:42", expected_route=["console", "site"])

    result = await server.mcp.call_tool(tool, args)
    assert result.is_error
    assert result.meta[UNSENT_META_KEY] == "unsent"
    text = "".join(getattr(block, "text", "") for block in result.content)
    assert "blocked before send" in text
    assert "-- Hint:" not in text


@pytest.mark.parametrize("tool", ["set_client_fixed_ip", "create_client_reservation"])
async def test_guarded_post_send_upstream_failure_keeps_hint(tool):
    from unifi_fabric.client import UniFiConnectionError
    from unifi_fabric.families.clients.client_records import (
        _create_client_reservation,
        _set_client_fixed_ip,
    )

    _, precondition = _guard_fixtures()
    client, registry = _mock_client_and_registry()
    post_send_err = UniFiConnectionError("upstream rejected write", request_sent=True)
    client.put.side_effect = post_send_err
    client.post.side_effect = post_send_err

    if tool == "set_client_fixed_ip":
        call = _set_client_fixed_ip(
            client,
            registry,
            "console",
            "site",
            "user-id",
            "192.0.2.50",
            "network-id",
            precondition=precondition,
        )
    else:
        call = _create_client_reservation(
            client,
            registry,
            "console",
            "site",
            "00:00:5e:00:53:42",
            name=None,
            note=None,
            fixed_ip="192.0.2.50",
            network=None,
            fields=None,
            expected_route=("console", "site"),
        )

    with pytest.raises(UniFiConnectionError, match="-- Hint:") as exc_info:
        await call
    assert exc_info.value.request_sent is True


async def test_unguarded_create_reservation_keeps_existing_errors():
    from unifi_fabric.client import UniFiConnectionError, WriteNotSentError
    from unifi_fabric.families.clients.client_records import _create_client_reservation

    client, registry = _mock_client_and_registry()
    with pytest.raises(ValueError, match="Not a MAC address") as exc_info:
        await _create_client_reservation(
            client,
            registry,
            "console",
            "site",
            "not-a-mac",
            name=None,
            note=None,
            fixed_ip=None,
            network=None,
            fields=None,
        )
    assert not isinstance(exc_info.value, WriteNotSentError)

    client.post.side_effect = UniFiConnectionError("blocked before send", request_sent=False)
    with pytest.raises(UniFiConnectionError, match="blocked before send"):
        await _create_client_reservation(
            client,
            registry,
            "console",
            "site",
            "00:00:5e:00:53:42",
            name=None,
            note=None,
            fixed_ip=None,
            network=None,
            fields=None,
        )
