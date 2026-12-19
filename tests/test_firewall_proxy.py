"""Tests for firewall_proxy tools — policies, zones, and ACL rules via connector proxy."""

from __future__ import annotations

import logging
from unittest.mock import AsyncMock

import pytest

from unifi_fabric import server
from unifi_fabric.families.network.firewall_proxy import (
    create_acl_rule,
    create_firewall_policy,
    create_firewall_zone,
    delete_acl_rule,
    delete_firewall_policy,
    delete_firewall_zone,
    get_acl_rule,
    get_acl_rule_ordering,
    get_firewall_policy,
    get_firewall_policy_ordering,
    get_firewall_zone,
    list_acl_rules,
    list_firewall_policies,
    list_firewall_zones,
    patch_firewall_policy,
    set_acl_rule_ordering,
    set_firewall_policy_ordering,
    update_acl_rule,
    update_firewall_policy,
    update_firewall_zone,
)
from unifi_fabric.families.network.network import PROXY_BASE

HOST_ID = "host-001"
SITE_ID = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
BASE = PROXY_BASE.format(host_id=HOST_ID)


@pytest.fixture()
def client():
    c = AsyncMock()
    c.get = AsyncMock()
    c.paginate_max_pages = None
    c.post = AsyncMock()
    c.put = AsyncMock()
    c.patch = AsyncMock()
    c.delete = AsyncMock()
    return c


@pytest.fixture()
def registry():
    r = AsyncMock()
    r.resolve_key_for_host = AsyncMock(return_value=None)
    r.resolve_host_id = AsyncMock(return_value=HOST_ID)
    r.resolve_site_id = AsyncMock(return_value=SITE_ID)
    return r


# --- Firewall Policies ---


class TestListFirewallPolicies:
    async def test_drains_all_by_default(self, client, registry):
        rows = [{"id": "pol-1", "name": "Allow LAN"}, {"id": "pol-2"}]
        client.get.side_effect = [rows, []]
        result = await list_firewall_policies(client, registry, "h", "s")
        assert client.get.call_count == 2
        assert [call.kwargs["params"]["offset"] for call in client.get.call_args_list] == [0, 2]
        for request in client.get.call_args_list:
            assert request.args == (f"{BASE}/sites/{SITE_ID}/firewall/policies",)
            assert request.kwargs == {
                "key": None,
                "params": {"offset": request.kwargs["params"]["offset"], "limit": 200},
            }
        # Exact: upstream sent no totalCount (never invented) and the drain is not flagged.
        assert result == {"data": rows, "totalCount": None}

    async def test_resolves_names(self, client, registry):
        client.get.return_value = []
        await list_firewall_policies(client, registry, "MyHost", "Office")
        registry.resolve_host_id.assert_called_once_with("MyHost", key=None)
        registry.resolve_site_id.assert_called_once_with("Office", HOST_ID, key=None)

    async def test_requested_total_advances_by_records_returned(self, client, registry):
        # The old offset+limit batching assertion encoded extra requests for a manual page.
        # Keep the exact 50-record gather and all physical request checks with limit alone.
        rows = [{"id": f"pol-{i}"} for i in range(102)]

        async def get(path, *, key=None, params):
            offset = params.get("offset", 0)
            size = min(params["limit"], 2)
            return {"data": rows[offset : offset + size], "limit": size, "totalCount": 102}

        client.get.side_effect = get
        result = await list_firewall_policies(client, registry, "h", "s", limit=50)
        assert client.get.call_count == 25
        for index, request in enumerate(client.get.call_args_list):
            assert request.args == (f"{BASE}/sites/{SITE_ID}/firewall/policies",)
            assert request.kwargs == {
                "key": None,
                "params": {"limit": 50} if index == 0 else {"offset": index * 2, "limit": 2},
            }
        assert result == {
            "data": rows[:50],
            "totalCount": 102,
            "_pageSize": {"requested": 50, "sent": [50] + [2] * 24, "effective": 2, "returned": 50},
            "_nextOffset": 50,
        }
        client.get.reset_mock()
        next_page = await list_firewall_policies(
            client, registry, "h", "s", offset=result["_nextOffset"], limit=50
        )
        client.get.assert_awaited_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies",
            key=None,
            params={"offset": 50, "limit": 50},
        )
        assert next_page == {
            "data": rows[50:52],
            "limit": 2,
            "totalCount": 102,
            "_pageSize": {"requested": 50, "sent": [50], "effective": 2, "returned": 2},
        }
        assert result["data"] + next_page["data"] == rows[:52]

    async def test_explicit_zero_limit_and_offset_are_refused_before_any_request(
        self, client, registry
    ):
        # PAGING-VALIDATION-A1 rule 2 and condition 4: limit=0 is refused with the
        # caller's argument name, with or without offset, and nothing is sent.
        with pytest.raises(ValueError) as exc:
            await list_firewall_policies(client, registry, "h", "s", offset=0, limit=0)
        assert str(exc.value) == (
            "limit must be a positive integer (1 or more); got 0. "
            "Omit limit to read the whole collection."
        )
        client.get.assert_not_called()
        registry.resolve_key_for_host.assert_not_called()

    async def test_explicit_one_limit_and_zero_offset_are_sent(self, client, registry):
        client.get.return_value = {"data": [], "totalCount": 5}
        await list_firewall_policies(client, registry, "h", "s", offset=0, limit=1)
        client.get.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies",
            key=None,
            params={"offset": 0, "limit": 1},
        )

    async def test_cap_exceeded_marked_incomplete(self, client, registry):
        rows = [{"id": "pol-1"}] + [
            dict({"id": "pol-1"}, id=f"extra-{index}") for index in range(1, 2)
        ]
        client.paginate_max_pages = 2
        client.get.side_effect = [{"data": [row], "limit": 1} for row in rows]
        result = await list_firewall_policies(client, registry, "h", "s")
        assert result["incomplete"] is True
        assert result["data"] == rows
        assert "page cap of 2" in result["incompleteReason"]
        assert result["totalCount"] is None
        assert client.get.call_count == 2
        assert [call.kwargs["params"]["offset"] for call in client.get.call_args_list] == list(
            range(2)
        )

    async def test_filter_drains_with_exact_param(self, client, registry):
        client.get.return_value = []
        await list_firewall_policies(client, registry, "h", "s", filter="action.eq('ALLOW')")
        client.get.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies",
            key=None,
            params={"filter": "action.eq('ALLOW')", "offset": 0, "limit": 200},
        )

    async def test_filter_manual_page_exact_param(self, client, registry):
        client.get.return_value = {"data": [], "totalCount": 0}
        await list_firewall_policies(
            client, registry, "h", "s", offset=50, limit=50, filter="enabled.eq(true)"
        )
        client.get.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies",
            key=None,
            params={"filter": "enabled.eq(true)", "offset": 50, "limit": 50},
        )
        client.paginate_offset.assert_not_called()

    async def test_filter_none_omits_param_not_string(self, client, registry):
        client.get.return_value = []
        await list_firewall_policies(client, registry, "h", "s", filter=None)
        client.get.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies",
            key=None,
            params={"offset": 0, "limit": 200},
        )

    async def test_filter_threads_owning_key(self, client, registry):
        sentinel = object()
        registry.resolve_key_for_host.return_value = sentinel
        client.get.return_value = []
        await list_firewall_policies(client, registry, "h", "s", filter="action.eq('ALLOW')")
        client.get.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies",
            key=sentinel,
            params={"filter": "action.eq('ALLOW')", "offset": 0, "limit": 200},
        )


class TestCreateFirewallPolicy:
    # Every field below is required by the live controller (an empty body is rejected
    # naming all seven). The tool validates the same set before the request.
    _VALID = {
        "name": "Block Guest",
        "action": {"type": "BLOCK"},
        "enabled": True,
        "source": {"zoneId": "z1"},
        "destination": {"zoneId": "z2"},
        "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
        "loggingEnabled": False,
    }

    async def test_basic(self, client, registry):
        payload = dict(self._VALID)
        client.post.return_value = {"id": "pol-2", **payload}
        result = await create_firewall_policy(client, registry, "h", "s", payload)
        client.post.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies", key=None, json=payload
        )
        assert result["name"] == "Block Guest"

    async def test_tailscale_source_filter_sent_unchanged(self, client, registry):
        # Network 11.2 early access: TAILSCALE source filter, VPN zone only; no local check.
        payload = dict(self._VALID)
        payload["source"] = {
            "zoneId": "vpn-zone",
            "trafficFilter": {"type": "TAILSCALE", "portFilter": {"type": "PORTS"}},
        }
        client.post.return_value = {"id": "pol-3"}
        await create_firewall_policy(client, registry, "h", "s", payload)
        assert client.post.call_args.kwargs["json"] == payload

    async def test_missing_required_field_rejected(self, client, registry):
        payload = {k: v for k, v in self._VALID.items() if k != "source"}
        with pytest.raises(ValueError) as exc:
            await create_firewall_policy(client, registry, "h", "s", payload)
        assert str(exc.value) == "create_firewall_policy requires: source"
        client.post.assert_not_called()

    async def test_empty_payload_names_all_missing(self, client, registry):
        with pytest.raises(ValueError) as exc:
            await create_firewall_policy(client, registry, "h", "s", {})
        assert str(exc.value) == (
            "create_firewall_policy requires: action, destination, enabled, "
            "ipProtocolScope, loggingEnabled, name, source"
        )
        client.post.assert_not_called()


class TestGetFirewallPolicy:
    async def test_basic(self, client, registry):
        client.get.return_value = {"id": "pol-1", "name": "Allow LAN"}
        result = await get_firewall_policy(client, registry, "h", "s", "pol-1")
        client.get.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies/pol-1", key=None
        )
        assert result["id"] == "pol-1"


class TestUpdateFirewallPolicy:
    async def test_basic(self, client, registry):
        payload = {"name": "Updated Policy"}
        client.put.return_value = {"id": "pol-1", **payload}
        result = await update_firewall_policy(client, registry, "h", "s", "pol-1", payload)
        client.put.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies/pol-1", key=None, json=payload
        )
        assert result["name"] == "Updated Policy"

    async def test_strips_empty_strings_from_list_fields(self, client, registry):
        """a firewall policy read back with padded list fields (e.g.
        source IP groups) round-trips cleanly without the empties."""
        payload = {"name": "P", "source": {"ips": ["10.0.0.0/8", "", ""]}}
        client.put.return_value = {"id": "pol-1"}
        await update_firewall_policy(client, registry, "h", "s", "pol-1", payload)
        client.put.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies/pol-1",
            key=None,
            json={"name": "P", "source": {"ips": ["10.0.0.0/8"]}},
        )

    async def test_strips_readonly_fields_on_round_trip(self, client, registry):
        """A whole get_firewall_policy body PUT straight back must drop the
        server-managed fields the Integration API rejects — id, metadata, and the
        ordering index (verified live: a policy round-trip 400s on $.id, then
        $.index, until all three are gone). The writable edit survives."""
        body = {
            "id": "pol-1",
            "metadata": {"createdAt": 1},
            "index": 7,
            "name": "Renamed",
            "action": "ALLOW",
            "enabled": True,
        }
        client.put.return_value = {"id": "pol-1"}
        await update_firewall_policy(client, registry, "h", "s", "pol-1", body)
        client.put.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies/pol-1",
            key=None,
            json={"name": "Renamed", "action": "ALLOW", "enabled": True},
        )


class TestPatchFirewallPolicy:
    async def test_basic(self, client, registry):
        fields = {"enabled": False}
        client.patch.return_value = {"id": "pol-1", "enabled": False}
        result = await patch_firewall_policy(client, registry, "h", "s", "pol-1", fields)
        client.patch.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies/pol-1", key=None, json=fields
        )
        assert result["enabled"] is False


class TestDeleteFirewallPolicy:
    async def test_basic(self, client, registry):
        await delete_firewall_policy(client, registry, "h", "s", "pol-1")
        client.delete.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies/pol-1", key=None
        )


class TestFirewallPolicyOrdering:
    async def test_get_ordering(self, client, registry):
        src_zone_id = "3fa85f64-5717-4562-b3fc-000000001234"
        dst_zone_id = "3fa85f64-5717-4562-b3fc-000000005678"
        client.get.return_value = {"order": ["pol-1", "pol-2"]}
        result = await get_firewall_policy_ordering(
            client, registry, "h", "s", src_zone_id, dst_zone_id
        )
        client.get.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies/ordering",
            key=None,
            params={
                "sourceFirewallZoneId": src_zone_id,
                "destinationFirewallZoneId": dst_zone_id,
            },
        )
        assert result == {"order": ["pol-1", "pol-2"]}

    async def test_set_ordering(self, client, registry):
        src_zone_id = "3fa85f64-5717-4562-b3fc-000000001234"
        dst_zone_id = "3fa85f64-5717-4562-b3fc-000000005678"
        ordering = {"order": ["pol-2", "pol-1"]}
        client.put.return_value = ordering
        result = await set_firewall_policy_ordering(
            client, registry, "h", "s", src_zone_id, dst_zone_id, ordering
        )
        client.put.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/policies/ordering",
            key=None,
            params={
                "sourceFirewallZoneId": src_zone_id,
                "destinationFirewallZoneId": dst_zone_id,
            },
            json=ordering,
        )
        assert result == ordering

    async def test_set_ordering_forwards_zone_query_params(self, client, registry):
        """Regression for the ordering endpoint requires the zone ids as
        query params (sourceFirewallZoneId/destinationFirewallZoneId). Before this fix
        they were dropped and the controller returned HTTP 400 on every call."""
        client.put.return_value = {}
        await set_firewall_policy_ordering(
            client,
            registry,
            "h",
            "s",
            "3fa85f64-5717-4562-b3fc-00000000a5c0",
            "3fa85f64-5717-4562-b3fc-00000000d570",
            {"order": []},
        )
        _, kwargs = client.put.call_args
        assert kwargs["params"] == {
            "sourceFirewallZoneId": "3fa85f64-5717-4562-b3fc-00000000a5c0",
            "destinationFirewallZoneId": "3fa85f64-5717-4562-b3fc-00000000d570",
        }
        # zone ids must NOT be smuggled into the JSON body
        assert "sourceFirewallZoneId" not in kwargs["json"]
        assert "destinationFirewallZoneId" not in kwargs["json"]


class TestSourcePortFilterWarning:
    """Runtime warning for the source-portFilter placement footgun (public #17)."""

    @staticmethod
    def _policy(*, source_filter, action_type="ALLOW", dest_filter=None):
        source = {"zoneId": "z1"}
        if source_filter is not None:
            source["trafficFilter"] = source_filter
        destination = {"zoneId": "z2"}
        if dest_filter is not None:
            destination["trafficFilter"] = dest_filter
        return {
            "name": "p",
            "enabled": True,
            "action": {"type": action_type, "allowReturnTraffic": True},
            "source": source,
            "destination": destination,
            "ipProtocolScope": {"ipVersion": "IPV4"},
            "loggingEnabled": False,
        }

    async def test_create_warns_on_source_port_filter(self, client, registry, caplog):
        client.post.return_value = {}
        policy = self._policy(
            source_filter={"type": "PORT", "portFilter": {"items": [{"port": 443}]}}
        )
        with caplog.at_level(
            logging.WARNING, logger="unifi_fabric.families.network.firewall_proxy"
        ):
            await create_firewall_policy(client, registry, "h", "s", policy)
        msgs = [r.getMessage() for r in caplog.records]
        assert any("source.trafficFilter is a PORT filter" in m for m in msgs)
        # payload still forwarded verbatim (advisory only)
        client.post.assert_called_once()

    async def test_update_warns_on_source_port_filter(self, client, registry, caplog):
        client.put.return_value = {}
        policy = self._policy(
            source_filter={"type": "PORT", "portFilter": {"items": [{"port": 22}]}}
        )
        with caplog.at_level(
            logging.WARNING, logger="unifi_fabric.families.network.firewall_proxy"
        ):
            await update_firewall_policy(client, registry, "h", "s", "pol-1", policy)
        assert any(
            "source.trafficFilter is a PORT filter" in r.getMessage() for r in caplog.records
        )

    async def test_no_warn_when_destination_filter_present(self, client, registry, caplog):
        client.post.return_value = {}
        policy = self._policy(
            source_filter={"type": "PORT", "portFilter": {"items": [{"port": 443}]}},
            dest_filter={"type": "PORT", "portFilter": {"items": [{"port": 443}]}},
        )
        with caplog.at_level(
            logging.WARNING, logger="unifi_fabric.families.network.firewall_proxy"
        ):
            await create_firewall_policy(client, registry, "h", "s", policy)
        assert not any(
            "source.trafficFilter is a PORT filter" in r.getMessage() for r in caplog.records
        )

    async def test_no_warn_when_source_not_port(self, client, registry, caplog):
        client.post.return_value = {}
        policy = self._policy(
            source_filter={"type": "NETWORK", "networkFilter": {"networkIds": ["n1"]}}
        )
        with caplog.at_level(
            logging.WARNING, logger="unifi_fabric.families.network.firewall_proxy"
        ):
            await create_firewall_policy(client, registry, "h", "s", policy)
        assert not any(
            "source.trafficFilter is a PORT filter" in r.getMessage() for r in caplog.records
        )

    async def test_no_warn_when_action_not_allow(self, client, registry, caplog):
        client.post.return_value = {}
        policy = self._policy(
            source_filter={"type": "PORT", "portFilter": {"items": [{"port": 443}]}},
            action_type="BLOCK",
        )
        with caplog.at_level(
            logging.WARNING, logger="unifi_fabric.families.network.firewall_proxy"
        ):
            await create_firewall_policy(client, registry, "h", "s", policy)
        assert not any(
            "source.trafficFilter is a PORT filter" in r.getMessage() for r in caplog.records
        )


# --- Firewall Zones ---


class TestListFirewallZones:
    async def test_drains_all_by_default(self, client, registry):
        rows = [{"id": "zone-1", "name": "Internal"}]
        client.get.side_effect = [rows, []]
        result = await list_firewall_zones(client, registry, "h", "s")
        assert client.get.call_count == 2
        assert [call.kwargs["params"]["offset"] for call in client.get.call_args_list] == [0, 1]
        for request in client.get.call_args_list:
            assert request.args == (f"{BASE}/sites/{SITE_ID}/firewall/zones",)
            assert request.kwargs == {
                "key": None,
                "params": {"offset": request.kwargs["params"]["offset"], "limit": 200},
            }
        # Exact: upstream sent no totalCount (never invented) and the drain is not flagged.
        assert result == {"data": rows, "totalCount": None}

    async def test_requested_total_returns_all_available_zones(self, client, registry):
        # The old offset+limit batching assertion encoded extra requests for a manual page.
        # Limit alone keeps the original exact all-available-records and request-size checks.
        rows = [{"id": f"zone-{i}"} for i in range(1, 7)]

        async def get(path, *, key=None, params):
            offset = params.get("offset", 0)
            size = min(params["limit"], 2)
            return {"data": rows[offset : offset + size], "limit": size, "totalCount": 6}

        client.get.side_effect = get
        result = await list_firewall_zones(client, registry, "h", "s", limit=25)
        assert client.get.call_count == 3
        for index, request in enumerate(client.get.call_args_list):
            assert request.args == (f"{BASE}/sites/{SITE_ID}/firewall/zones",)
            assert request.kwargs == {
                "key": None,
                "params": {"limit": 25} if index == 0 else {"offset": index * 2, "limit": 2},
            }
        assert result == {
            "data": rows,
            "totalCount": 6,
            "_pageSize": {"requested": 25, "sent": [25, 2, 2], "effective": 2, "returned": 6},
        }
        client.get.reset_mock()
        manual_page = await list_firewall_zones(client, registry, "h", "s", offset=0, limit=25)
        client.get.assert_awaited_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/zones", key=None, params={"offset": 0, "limit": 25}
        )
        assert manual_page == {
            "data": rows[:2],
            "limit": 2,
            "totalCount": 6,
            "_pageSize": {"requested": 25, "sent": [25], "effective": 2, "returned": 2},
        }

    async def test_cap_exceeded_marked_incomplete(self, client, registry):
        rows = [{"id": "zone-1"}] + [
            dict({"id": "zone-1"}, id=f"extra-{index}") for index in range(1, 2)
        ]
        client.paginate_max_pages = 2
        client.get.side_effect = [{"data": [row], "limit": 1} for row in rows]
        result = await list_firewall_zones(client, registry, "h", "s")
        assert result["incomplete"] is True
        assert result["data"] == rows
        assert "page cap of 2" in result["incompleteReason"]
        assert client.get.call_count == 2
        assert [call.kwargs["params"]["offset"] for call in client.get.call_args_list] == list(
            range(2)
        )


class TestCreateFirewallZone:
    async def test_basic(self, client, registry):
        payload = {"name": "DMZ", "networkIds": ["n1", "n2"]}
        client.post.return_value = {"id": "zone-2", **payload}
        result = await create_firewall_zone(client, registry, "h", "s", payload)
        client.post.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/zones", key=None, json=payload
        )
        assert result["name"] == "DMZ"

    async def test_missing_network_ids_rejected(self, client, registry):
        with pytest.raises(ValueError) as exc:
            await create_firewall_zone(client, registry, "h", "s", {"name": "DMZ"})
        assert str(exc.value) == "create_firewall_zone requires: networkIds"
        client.post.assert_not_called()


class TestGetFirewallZone:
    async def test_basic(self, client, registry):
        client.get.return_value = {"id": "zone-1", "name": "Internal"}
        result = await get_firewall_zone(client, registry, "h", "s", "zone-1")
        client.get.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/zones/zone-1", key=None
        )
        assert result["id"] == "zone-1"


class TestUpdateFirewallZone:
    async def test_basic(self, client, registry):
        payload = {"name": "Updated Zone"}
        client.put.return_value = {"id": "zone-1", **payload}
        result = await update_firewall_zone(client, registry, "h", "s", "zone-1", payload)
        client.put.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/zones/zone-1", key=None, json=payload
        )
        assert result["name"] == "Updated Zone"

    async def test_strips_readonly_fields_on_round_trip(self, client, registry):
        """A whole get_firewall_zone body PUT back drops id and metadata (verified
        live: the round-trip 400s on $.id / $.metadata otherwise)."""
        body = {
            "id": "zone-1",
            "metadata": {"createdAt": 1},
            "name": "Renamed",
            "networkIds": ["n1"],
        }
        client.put.return_value = {"id": "zone-1"}
        await update_firewall_zone(client, registry, "h", "s", "zone-1", body)
        client.put.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/zones/zone-1",
            key=None,
            json={"name": "Renamed", "networkIds": ["n1"]},
        )


class TestDeleteFirewallZone:
    async def test_basic(self, client, registry):
        await delete_firewall_zone(client, registry, "h", "s", "zone-1")
        client.delete.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/firewall/zones/zone-1", key=None
        )


# --- ACL Rules ---


class TestListAclRules:
    async def test_basic(self, client, registry):
        rows = [{"id": "acl-1", "name": "Block SSH"}]
        client.get.side_effect = [rows, []]
        result = await list_acl_rules(client, registry, "h", "s")
        assert client.get.call_args.args[0] == f"{BASE}/sites/{SITE_ID}/acl-rules"
        assert result == {"data": [{"id": "acl-1", "name": "Block SSH"}], "totalCount": None}

        assert client.get.call_count == 2
        assert [call.kwargs["params"]["offset"] for call in client.get.call_args_list] == [0, 1]
        for request in client.get.call_args_list:
            assert request.args == (f"{BASE}/sites/{SITE_ID}/acl-rules",)
            assert request.kwargs == {
                "key": None,
                "params": {"offset": request.kwargs["params"]["offset"], "limit": 200},
            }
        assert result["data"] == rows
        assert result["totalCount"] is None
        assert "incomplete" not in result
        assert "_incomplete" not in result

    async def test_resolves_names(self, client, registry):
        client.get.return_value = []
        await list_acl_rules(client, registry, "UDM-Pro", "Main Office")
        registry.resolve_host_id.assert_called_once_with("UDM-Pro", key=None)
        registry.resolve_site_id.assert_called_once_with("Main Office", HOST_ID, key=None)


class TestCreateAclRule:
    async def test_basic(self, client, registry):
        # 'type' is the discriminator the controller validates first (Missing $.type).
        payload = {"type": "MAC", "name": "Allow HTTPS", "action": "accept"}
        client.post.return_value = {"id": "acl-2", **payload}
        result = await create_acl_rule(client, registry, "h", "s", payload)
        client.post.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/acl-rules", key=None, json=payload
        )
        assert result["name"] == "Allow HTTPS"

    async def test_missing_type_rejected(self, client, registry):
        with pytest.raises(ValueError) as exc:
            await create_acl_rule(client, registry, "h", "s", {"name": "Allow HTTPS"})
        assert str(exc.value) == "create_acl_rule requires: type"
        client.post.assert_not_called()


class TestGetAclRule:
    async def test_basic(self, client, registry):
        client.get.return_value = {"id": "acl-1", "name": "Block SSH"}
        result = await get_acl_rule(client, registry, "h", "s", "acl-1")
        client.get.assert_called_once_with(f"{BASE}/sites/{SITE_ID}/acl-rules/acl-1", key=None)
        assert result["id"] == "acl-1"


class TestUpdateAclRule:
    async def test_basic(self, client, registry):
        payload = {"name": "Updated Rule"}
        client.put.return_value = {"id": "acl-1", **payload}
        result = await update_acl_rule(client, registry, "h", "s", "acl-1", payload)
        client.put.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/acl-rules/acl-1", key=None, json=payload
        )
        assert result["name"] == "Updated Rule"

    async def test_strips_empty_strings_from_list_fields(self, client, registry):
        """an ACL rule read back with padded list fields round-trips
        cleanly without the empties."""
        payload = {"name": "R", "dst_networks": ["net-1", "", ""]}
        client.put.return_value = {"id": "acl-1"}
        await update_acl_rule(client, registry, "h", "s", "acl-1", payload)
        client.put.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/acl-rules/acl-1",
            key=None,
            json={"name": "R", "dst_networks": ["net-1"]},
        )


class TestDeleteAclRule:
    async def test_basic(self, client, registry):
        await delete_acl_rule(client, registry, "h", "s", "acl-1")
        client.delete.assert_called_once_with(f"{BASE}/sites/{SITE_ID}/acl-rules/acl-1", key=None)


class TestAclRuleOrdering:
    async def test_get_ordering(self, client, registry):
        client.get.return_value = {"order": ["acl-1", "acl-2"]}
        result = await get_acl_rule_ordering(client, registry, "h", "s")
        client.get.assert_called_once_with(f"{BASE}/sites/{SITE_ID}/acl-rules/ordering", key=None)
        assert result == {"order": ["acl-1", "acl-2"]}

    async def test_set_ordering(self, client, registry):
        ordering = {"order": ["acl-2", "acl-1"]}
        client.put.return_value = ordering
        result = await set_acl_rule_ordering(client, registry, "h", "s", ordering)
        client.put.assert_called_once_with(
            f"{BASE}/sites/{SITE_ID}/acl-rules/ordering", key=None, json=ordering
        )
        assert result == ordering


class TestFirewallPolicyDocsMatchSpec:
    """Docstrings must use the Network 11.1.61 enum values and filter shapes."""

    def _doc(self, name):
        from tests.test_spec_conformance import usage_section
        from unifi_fabric import server

        # Worked examples moved from shortened descriptions to docs/TOOL-USAGE.md.
        return (getattr(server, name).__doc__ or "") + "\n" + usage_section(name)

    def test_create_policy_uses_spec_enums(self):
        doc = self._doc("create_firewall_policy")
        assert "DENY" not in doc
        assert "'BOTH'" not in doc and "|BOTH" not in doc
        assert "BLOCK" in doc and "IPV4_AND_IPV6" in doc

    def test_filter_shapes_carry_type_and_match_opposite(self):
        for name in ("create_firewall_policy", "update_firewall_policy"):
            doc = self._doc(name)
            assert '"type": "PORTS", "matchOpposite": false' in doc, name
            assert '"type": "IP_ADDRESSES", "matchOpposite": false' in doc, name

    def test_patch_policy_documents_logging_enabled_only(self):
        from unifi_fabric import server

        tool = next(t for t in _list_tools(server) if t.name == "patch_firewall_policy")
        desc = tool.parameters["properties"]["fields"]["description"]
        assert "ONLY loggingEnabled" in desc
        assert "update_firewall_policy" in desc


def _list_tools(server):
    import asyncio
    import inspect

    result = server.mcp.list_tools()
    return asyncio.run(result) if inspect.isawaitable(result) else result


@pytest.mark.parametrize("method", ["create", "update"])
async def test_source_domain_filter_is_forwarded_verbatim(client, registry, method):
    policy = TestSourcePortFilterWarning._policy(
        source_filter={
            "type": "DOMAIN",
            "domainFilter": {"type": "DOMAINS", "domains": ["example.com"]},
            "portFilter": {"type": "PORTS", "items": [{"type": "PORT_NUMBER", "value": 443}]},
        }
    )
    if method == "create":
        client.post.return_value = {"source": policy["source"]}
        result = await create_firewall_policy(client, registry, "h", "s", policy)
        sent = client.post.call_args.kwargs["json"]
    else:
        client.put.return_value = {"source": policy["source"]}
        result = await update_firewall_policy(client, registry, "h", "s", "policy-1", policy)
        sent = client.put.call_args.kwargs["json"]
    assert sent == policy
    assert result == {"source": policy["source"]}


# ---------------------------------------------------------------------------
# Public firewall examples use an unmistakably synthetic network UUID.


@pytest.mark.asyncio
async def test_UV_21():
    tools = {tool.name: tool for tool in await server.mcp.list_tools()}
    assert (
        '"networkIds": ["00000000-0000-4000-8000-000000000001"]'
        in tools["create_firewall_zone_proxy"].description
    )
