"""Tests for cross-site aggregation tools."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastmcp import FastMCP

from unifi_fabric.client import UniFiClient, UniFiConnectionError
from unifi_fabric.config import APIKeyConfig, Settings
from unifi_fabric.families.site_manager.aggregation import (
    _fleet_summary,
    _get_all_host_site_pairs,
    _list_all_clients_fleet,
    _list_all_devices_fleet,
    _list_api_keys,
    _search_device,
    _unwrap_ea_devices,
)
from unifi_fabric.families.site_manager.registrar import register_2 as register
from unifi_fabric.registry import Registry


@pytest.fixture
def settings():
    return Settings(api_key="test-key")


@pytest.fixture
def client(settings):
    return UniFiClient(settings)


@pytest.fixture
def registry(client):
    return Registry(client, ttl_seconds=900)


_UUID_S1 = "11111111-0000-4000-8000-000000000001"
_UUID_S2 = "22222222-0000-4000-8000-000000000002"


class TestGetAllHostSitePairs:
    async def test_valid_pairs_included(self, registry):
        ea_sites = [
            {"hostId": "host-abc123", "hostname": "c1"},
            {"hostId": "aabbccdd:12345", "hostname": "c2"},
        ]
        registry.get_ea_sites = AsyncMock(return_value=ea_sites)

        async def mock_get_sites(host_id, **kwargs):
            if host_id == "host-abc123":
                return [{"id": _UUID_S1, "description": "Site 1"}]
            return [{"id": _UUID_S2, "description": "Site 2"}]

        registry.get_sites = AsyncMock(side_effect=mock_get_sites)

        pairs = await _get_all_host_site_pairs(registry)
        assert len(pairs) == 2

    async def test_malformed_host_id_skipped(self, registry):
        ea_sites = [
            {"hostId": "valid-host", "hostname": "c1"},
            {"hostId": "../bad", "hostname": "c2"},
        ]
        registry.get_ea_sites = AsyncMock(return_value=ea_sites)
        registry.get_sites = AsyncMock(return_value=[{"id": _UUID_S1, "description": "Site 1"}])

        skipped: list = []
        pairs = await _get_all_host_site_pairs(registry, skipped=skipped)
        assert len(pairs) == 1
        assert pairs[0]["hostId"] == "valid-host"
        assert skipped and skipped[0]["hostId"] == "../bad" and skipped[0]["reason"]

    async def test_non_uuid_site_id_skipped(self, registry):
        """Proxy sites with non-UUID IDs (e.g. Fabric ObjectIds) are skipped."""
        ea_sites = [
            {"hostId": "h1", "hostname": "c1"},
            {"hostId": "h2", "hostname": "c2"},
        ]
        registry.get_ea_sites = AsyncMock(return_value=ea_sites)

        async def mock_get_sites(host_id, **kwargs):
            if host_id == "h1":
                # ObjectId — not a valid UUID for proxy URLs
                return [{"id": "000000000000000000000502", "description": "Bad"}]
            return [{"id": _UUID_S2, "description": "Good"}]

        registry.get_sites = AsyncMock(side_effect=mock_get_sites)

        skipped: list = []
        pairs = await _get_all_host_site_pairs(registry, skipped=skipped)
        assert len(pairs) == 1
        assert pairs[0]["siteId"] == _UUID_S2
        assert skipped == [
            {
                "hostId": "h1",
                "hostName": "c1",
                "siteId": "000000000000000000000502",
                "reason": skipped[0]["reason"],
            }
        ]

    async def test_get_sites_failure_skips_host(self, registry):
        """If proxy /sites fetch fails for a host, that host is skipped gracefully."""
        ea_sites = [
            {"hostId": "h1", "hostname": "c1"},
            {"hostId": "h2", "hostname": "c2"},
        ]
        registry.get_ea_sites = AsyncMock(return_value=ea_sites)

        async def mock_get_sites(host_id, **kwargs):
            if host_id == "h1":
                raise RuntimeError("timeout")
            return [{"id": _UUID_S2, "description": "Good"}]

        registry.get_sites = AsyncMock(side_effect=mock_get_sites)

        skipped: list = []
        pairs = await _get_all_host_site_pairs(registry, skipped=skipped)
        assert len(pairs) == 1
        assert pairs[0]["hostId"] == "h2"
        assert skipped == [{"hostId": "h1", "hostName": "c1", "reason": "site list: timeout"}]


class TestListAllDevicesFleet:
    async def test_returns_all_devices(self, client):
        devices = [
            {"name": "switch-1", "state": "online", "mac": "aa:bb:cc:dd:ee:01"},
            {"name": "ap-1", "state": "offline", "mac": "aa:bb:cc:dd:ee:02"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _list_all_devices_fleet(client)

        assert result["_count"] == 2
        assert len(result["data"]) == 2
        client.paginate.assert_called_once_with("/v1/devices", key=None)

    async def test_filters_by_status(self, client):
        devices = [
            {"name": "switch-1", "state": "online"},
            {"name": "ap-1", "state": "offline"},
            {"name": "ap-2", "state": "offline"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _list_all_devices_fleet(client, status_filter="offline")

        assert result["_count"] == 2
        assert all(d["state"] == "offline" for d in result["data"])

    async def test_host_wrappers_unwrapped_filtered_and_counted(self, client):
        """Live /v1/devices shape: one wrapper per console. The filter and count apply to
        the devices inside, each annotated with its console."""
        client.paginate = AsyncMock(
            return_value=[
                {
                    "hostId": "h1",
                    "hostName": "gw-1",
                    "devices": [
                        {"name": "sw", "status": "online"},
                        {"name": "ap", "status": "offline"},
                    ],
                },
                {
                    "hostId": "h2",
                    "hostName": "gw-2",
                    "devices": [{"name": "ap2", "status": "offline"}],
                },
            ]
        )
        everything = await _list_all_devices_fleet(client)
        assert everything["_count"] == 3
        offline = await _list_all_devices_fleet(client, status_filter="offline")
        assert offline["_count"] == 2
        assert {(d["name"], d["_hostId"], d["_hostName"]) for d in offline["data"]} == {
            ("ap", "h1", "gw-1"),
            ("ap2", "h2", "gw-2"),
        }

    async def test_status_filter_case_insensitive(self, client):
        devices = [{"name": "switch-1", "status": "Online"}]
        client.paginate = AsyncMock(return_value=devices)

        result = await _list_all_devices_fleet(client, status_filter="online")

        assert result["_count"] == 1


class TestListAllClientsFleet:
    async def test_aggregates_clients_from_all_sites(self, client, registry):
        ea_sites = [
            {"hostId": "h1", "hostname": "console-1"},
            {"hostId": "h2", "hostname": "console-2"},
        ]
        registry.get_ea_sites = AsyncMock(return_value=ea_sites)

        async def mock_get_sites(host_id, **kwargs):
            if host_id == "h1":
                return [{"id": _UUID_S1, "description": "Site A"}]
            return [{"id": _UUID_S2, "description": "Site B"}]

        registry.get_sites = AsyncMock(side_effect=mock_get_sites)

        client_data_s1 = [{"id": "client-1", "mac": "aa:bb:01", "name": "laptop-1"}]
        client_data_s2 = [
            {"id": "client-2", "mac": "aa:bb:02", "name": "phone-1"},
            {"id": "client-3", "mac": "aa:bb:03", "name": "phone-2"},
        ]

        async def mock_get(path, **kwargs):
            if (kwargs.get("params") or {}).get("offset"):
                return []
            if _UUID_S1 in path:
                return client_data_s1
            return client_data_s2

        client.get = AsyncMock(side_effect=mock_get)

        result = await _list_all_clients_fleet(client, registry)

        assert result["_count"] == 3
        assert result["_sitesQueried"] == 2
        assert "errors" not in result
        # Check annotations
        assert result["data"][0]["_siteName"] == "Site A"

    async def test_handles_site_errors_gracefully(self, client, registry):
        ea_sites = [
            {"hostId": "h1", "hostname": "console-1"},
        ]
        registry.get_ea_sites = AsyncMock(return_value=ea_sites)
        registry.get_sites = AsyncMock(return_value=[{"id": _UUID_S1, "description": "Site A"}])
        client.get = AsyncMock(side_effect=Exception("Connection timeout"))

        with pytest.raises(RuntimeError, match="All 1 site"):
            await _list_all_clients_fleet(client, registry)


class TestListAllClientsReporting:
    async def test_reports_succeeded_failed_and_skipped(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "h1", "hostname": "console-1"},
                {"hostId": "../bad", "hostname": "broken"},
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[
                {"id": _UUID_S1, "description": "Site A"},
                {"id": _UUID_S2, "description": "Site B"},
            ]
        )

        async def get(path, **kwargs):
            if (kwargs.get("params") or {}).get("offset"):
                return {"data": []}
            if _UUID_S2 in path:
                raise RuntimeError("HTTP 500 boom")
            return {"data": [{"id": "c1"}]}

        client.get = AsyncMock(side_effect=get)
        result = await _list_all_clients_fleet(client, registry)
        assert result["_sitesQueried"] == 2
        assert result["_sitesSucceeded"] == 1
        assert result["_sitesFailed"] == 1
        assert "HTTP 500 boom" in result["errors"][0]
        assert result["_skipped"][0]["hostId"] == "../bad"


class TestFleetSummary:
    async def test_returns_summary(self, client, registry):
        hosts = [{"id": "h1"}, {"id": "h2"}]
        sites = [{"siteId": "s1"}, {"siteId": "s2"}, {"siteId": "s3"}]
        # Real EA API uses "state" for connectivity and "productLine" for product category
        devices = [
            {"state": "online", "productLine": "network"},
            {"state": "online", "productLine": "protect"},
            {"state": "offline", "productLine": "network"},
        ]

        call_count = 0

        async def mock_paginate(path, **kwargs):
            nonlocal call_count
            call_count += 1
            if "hosts" in path:
                return hosts
            if "sites" in path:
                return sites
            return devices

        client.paginate = AsyncMock(side_effect=mock_paginate)

        result = await _fleet_summary(client, registry)

        assert result["hosts"] == 2
        assert result["sites"] == 3
        assert result["devices"]["total"] == 3
        assert result["devices"]["byStatus"]["online"] == 2
        assert result["devices"]["byStatus"]["offline"] == 1
        assert result["devices"]["byType"]["network"] == 2
        assert result["devices"]["byType"]["protect"] == 1

    async def test_summary_falls_back_to_legacy_fields(self, client, registry):
        """Devices with legacy 'status'/'type' fields are still bucketed correctly."""
        hosts = [{"id": "h1"}]
        sites = [{"siteId": "s1"}]
        devices = [
            {"status": "online", "type": "usw"},
            {"status": "offline", "type": "uap"},
        ]

        async def mock_paginate(path, **kwargs):
            if "hosts" in path:
                return hosts
            if "sites" in path:
                return sites
            return devices

        client.paginate = AsyncMock(side_effect=mock_paginate)

        result = await _fleet_summary(client, registry)

        assert result["devices"]["total"] == 2
        assert result["devices"]["byStatus"]["online"] == 1
        assert result["devices"]["byStatus"]["offline"] == 1
        assert result["devices"]["byType"]["usw"] == 1
        assert result["devices"]["byType"]["uap"] == 1

    async def test_summary_unwraps_host_wrapper_objects(self, client, registry):
        """/v1/devices returns [{hostId, devices:[...]}, ...] — summary must unwrap."""
        hosts = [{"id": "h1"}]
        sites = [{"siteId": "s1"}]
        # Host-wrapper format returned by the real EA API
        wrapped_devices = [
            {
                "hostId": "h1",
                "devices": [
                    {"state": "online", "productLine": "network"},
                    {"state": "offline", "productLine": "network"},
                ],
            },
            {
                "hostId": "h2",
                "devices": [
                    {"state": "online", "productLine": "protect"},
                ],
            },
        ]

        async def mock_paginate(path, **kwargs):
            if "hosts" in path:
                return hosts
            if "sites" in path:
                return sites
            return wrapped_devices

        client.paginate = AsyncMock(side_effect=mock_paginate)

        result = await _fleet_summary(client, registry)

        assert result["devices"]["total"] == 3
        assert result["devices"]["byStatus"]["online"] == 2
        assert result["devices"]["byStatus"]["offline"] == 1
        assert result["devices"]["byType"]["network"] == 2
        assert result["devices"]["byType"]["protect"] == 1


class TestUnwrapEaDevices:
    def test_flat_list_passthrough(self):
        """Flat device objects (no wrapper) are returned as-is."""
        devices = [{"id": "d1"}, {"id": "d2"}]
        assert _unwrap_ea_devices(devices) == devices

    def test_host_wrapper_unwrapped(self):
        """Host-wrapper objects are unwrapped; each device keeps its console additively."""
        raw = [
            {"hostId": "h1", "hostName": "gw-1", "devices": [{"id": "d1"}, {"id": "d2"}]},
            {"hostId": "h2", "devices": [{"id": "d3"}]},
        ]
        result = _unwrap_ea_devices(raw)
        assert result == [
            {"id": "d1", "_hostId": "h1", "_hostName": "gw-1"},
            {"id": "d2", "_hostId": "h1", "_hostName": "gw-1"},
            {"id": "d3", "_hostId": "h2"},
        ]
        assert raw[0]["devices"][0] == {"id": "d1"}  # upstream objects not mutated

    def test_empty_inner_list(self):
        raw = [{"hostId": "h1", "devices": []}]
        assert _unwrap_ea_devices(raw) == []

    def test_empty_input(self):
        assert _unwrap_ea_devices([]) == []


class TestSearchDevice:
    async def test_search_by_name(self, client):
        devices = [
            {"name": "office-switch-1", "mac": "aa:bb:01", "model": "USW-24"},
            {"name": "lobby-ap", "mac": "aa:bb:02", "model": "U6-LR"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "switch")

        assert result["_count"] == 1
        assert result["data"][0]["name"] == "office-switch-1"

    async def test_search_by_mac(self, client):
        devices = [
            {"name": "ap-1", "mac": "aa:bb:cc:dd:ee:01", "model": "U6"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "aa:bb:cc")

        assert result["_count"] == 1

    async def test_search_by_model(self, client):
        devices = [
            {"name": "ap-1", "mac": "aa:01", "model": "U6-LR"},
            {"name": "ap-2", "mac": "aa:02", "model": "U6-Pro"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "U6")

        assert result["_count"] == 2

    async def test_search_no_matches(self, client):
        devices = [{"name": "ap-1", "mac": "aa:01", "model": "U6"}]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "nonexistent")

        assert result["_count"] == 0

    async def test_search_by_shortname(self, client):
        devices = [
            {"name": "device-1", "mac": "aa:01", "model": "UDMPRO", "shortname": "UDM Pro"},
            {"name": "device-2", "mac": "aa:02", "model": "U6-LR"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "UDM")

        assert result["_count"] == 1
        assert result["data"][0]["name"] == "device-1"

    async def test_search_case_insensitive(self, client):
        devices = [
            {"name": "device-1", "mac": "aa:01", "model": "UDMPRO", "shortname": "UDM Pro"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result_upper = await _search_device(client, "UDM")
        result_lower = await _search_device(client, "udm")

        assert result_upper["_count"] == 1
        assert result_lower["_count"] == 1

    async def test_search_by_hostname(self, client):
        devices = [
            {"name": "gw-1", "mac": "aa:01", "model": "UDR", "hostname": "gateway.local"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "gateway")

        assert result["_count"] == 1

    async def test_search_by_reported_state_hostname(self, client):
        devices = [
            {
                "name": "gw-2",
                "mac": "aa:02",
                "model": "UDR",
                "reportedState": {"hostname": "router.home"},
            },
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "router.home")

        assert result["_count"] == 1

    async def test_search_by_ip(self, client):
        devices = [
            {"name": "ap-1", "mac": "aa:01", "model": "U6", "ip": "192.168.1.50"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "192.168.1")

        assert result["_count"] == 1

    async def test_search_by_reported_state_model(self, client):
        """Model stored in reportedState (real EA API format) is still searchable."""
        devices = [
            {
                "name": "",
                "mac": "",
                "reportedState": {"hostname": "udm-pro", "model": "UDMPRO", "shortname": "UDM Pro"},
            },
            {
                "name": "",
                "mac": "",
                "reportedState": {"hostname": "ap-lr", "model": "U6-LR", "shortname": "U6 LR"},
            },
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "UDM")

        assert result["_count"] == 1
        assert result["data"][0]["reportedState"]["model"] == "UDMPRO"

    async def test_search_by_reported_state_ip(self, client):
        """IP stored in reportedState is still searchable."""
        devices = [
            {"name": "", "reportedState": {"ip": "10.0.0.1", "hostname": "gw"}},
            {"name": "", "reportedState": {"ip": "10.0.0.2", "hostname": "ap"}},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "10.0.0.1")

        assert result["_count"] == 1

    async def test_search_by_reported_state_mac(self, client):
        """MAC stored in reportedState is still searchable."""
        devices = [
            {"name": "", "reportedState": {"mac": "aa:bb:cc:dd:ee:01", "hostname": "sw"}},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "aa:bb:cc")

        assert result["_count"] == 1

    async def test_search_unwraps_host_wrapper(self, client):
        """When /v1/devices returns host-wrapper objects, inner devices are searchable."""
        wrapped = [
            {
                "hostId": "h1",
                "devices": [
                    {"name": "office-switch-1", "mac": "aa:bb:cc:dd:ee:01", "model": "USW-24"},
                    {"name": "lobby-ap", "mac": "aa:bb:cc:dd:ee:02", "model": "U6-LR"},
                ],
            },
            {
                "hostId": "h2",
                "devices": [
                    {"name": "remote-ap", "mac": "11:22:33:44:55:66", "model": "U6-Pro"},
                ],
            },
        ]
        client.paginate = AsyncMock(return_value=wrapped)

        result = await _search_device(client, "switch")

        assert result["_count"] == 1
        assert result["data"][0]["name"] == "office-switch-1"
        assert result["data"][0]["_hostId"] == "h1"

    async def test_search_unwrap_empty_devices_list(self, client):
        """Host wrapper with empty devices list contributes no results."""
        wrapped = [
            {"hostId": "h1", "devices": []},
            {"hostId": "h2", "devices": [{"name": "ap-1", "mac": "aa:01", "model": "U6"}]},
        ]
        client.paginate = AsyncMock(return_value=wrapped)

        result = await _search_device(client, "ap")

        assert result["_count"] == 1
        assert result["data"][0]["name"] == "ap-1"

    @pytest.mark.parametrize(
        "formatter",
        [
            lambda bare: ":".join(bare[i : i + 2] for i in range(0, 12, 2)).lower(),
            lambda bare: ":".join(bare[i : i + 2] for i in range(0, 12, 2)).upper(),
            lambda bare: "-".join(bare[i : i + 2] for i in range(0, 12, 2)).lower(),
            lambda bare: ".".join(bare[i : i + 4] for i in range(0, 12, 4)).lower(),
            str.lower,
            str.upper,
        ],
        ids=[
            "colon-lower",
            "colon-upper",
            "dash-lower",
            "dotted-lower",
            "bare-lower",
            "bare-upper",
        ],
    )
    async def test_search_recorded_v1_devices_by_mac_any_spelling(self, client, formatter):
        """Regression: recorded /v1/devices bare MAC matches any common MAC spelling."""
        fixture = Path(__file__).parent / "fixtures/recorded/site_manager/v1_devices.json"
        body = json.loads(fixture.read_text())["body"]
        first_device = body["data"][0]["devices"][0]
        query = formatter(first_device["mac"])
        client.paginate = AsyncMock(return_value=body["data"])

        result = await _search_device(client, query)

        assert result["_count"] == 1
        assert result["data"][0]["mac"] == first_device["mac"]
        assert result["data"][0]["name"] == first_device["name"]

    async def test_search_reported_state_mac_any_spelling(self, client):
        """Regression: reportedState.mac bare or formatted matches normalized MAC query."""
        devices = [
            {"name": "gw", "reportedState": {"mac": "02005E000130", "hostname": "gw"}},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, "02-00-5e-00-01-30")

        assert result["_count"] == 1
        assert result["data"][0]["name"] == "gw"

    async def test_search_padded_mac_not_normalized_and_non_mac_text_unchanged(self, client):
        """Caller whitespace is not silently stripped (macs.py rule); non-MAC text unchanged."""
        devices = [
            {"name": "lobby-ap", "mac": "02005E000017", "model": "G4 Instant"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        padded = await _search_device(client, " 02:00:5e:00:00:17 ")
        assert padded["_count"] == 0

        text = await _search_device(client, "G4 Instant")
        assert text["_count"] == 1
        assert text["data"][0]["name"] == "lobby-ap"

    @pytest.mark.parametrize(
        "query",
        [
            "02:00:5e",
            "02:00:5E:",
            "02:00:5e:0",
            "02-00-5e",
            "02-00-5E-",
            "0200.5e",
            "0200.5e00",
            "02005e",
            "02005E",
        ],
    )
    async def test_search_device_mac_prefix_any_spelling(self, client, query):
        """Regression: partial MAC prefix matches bare upstream MAC in any common spelling."""
        devices = [
            {"name": "ap-match", "mac": "02005E000017", "model": "U6-Pro"},
            {"name": "ap-other", "mac": "02005F000017", "model": "U6-Pro"},
        ]
        client.paginate = AsyncMock(return_value=devices)

        result = await _search_device(client, query)

        assert result["_count"] == 1
        assert result["data"][0]["name"] == "ap-match"

    async def test_search_device_mac_prefix_recorded_fixture_and_non_mac_safety(self, client):
        """Recorded /v1/devices bare MAC matches colon/dash/dotted prefixes; non-MACs stay safe."""
        fixture = Path(__file__).parent / "fixtures/recorded/site_manager/v1_devices.json"
        body = json.loads(fixture.read_text())["body"]
        first_device = body["data"][0]["devices"][0]
        bare = first_device["mac"]
        colon_prefix = ":".join(bare[i : i + 2] for i in range(0, 10, 2)).lower()
        client.paginate = AsyncMock(return_value=body["data"])

        result = await _search_device(client, colon_prefix)

        assert any(d["mac"] == bare for d in result["data"])

        # Non-MAC text (short hex word, padded prefix, IPv4) does not falsely match MACs.
        devices = [{"name": "ap-1", "mac": "CAFE00000001", "ip": "10.0.2.5"}]
        client.paginate = AsyncMock(return_value=devices)
        assert (await _search_device(client, " 02:00:5e "))["_count"] == 0
        assert (await _search_device(client, "10.0.2."))["_count"] == 1


# --- _list_api_keys / list_configured_api_keys (previously ZERO coverage) ---


class TestListApiKeys:
    """The only tool with no test at any layer. Covers single-, multi-, and zero-key."""

    async def test_single_key_returns_one_entry(self):
        client = UniFiClient(Settings(api_key="test-key"))
        result = await _list_api_keys(client)
        assert result["count"] == 1
        assert result["keys"] == [{"label": "default", "is_org_key": False}]

    async def test_multi_key_returns_both_with_correct_is_org_key(self, multikey_client):
        # multikey_client: alpha (personal) + beta (organization).
        result = await _list_api_keys(multikey_client)
        assert result["count"] == 2
        by_label = {k["label"]: k["is_org_key"] for k in result["keys"]}
        assert by_label == {"alpha": False, "beta": True}

    async def test_zero_key_returns_empty(self):
        client = UniFiClient(Settings())  # neither api_key nor api_keys set
        result = await _list_api_keys(client)
        assert result["count"] == 0
        assert result["keys"] == []

    async def test_never_exposes_key_values(self, multikey_client):
        """Only label + is_org_key are surfaced — never the secret key material
        (key values must not appear in tool responses)."""
        result = await _list_api_keys(multikey_client)
        assert result["keys"], "no key entry was listed (vacuous)"
        for entry in result["keys"]:
            assert set(entry) == {"label", "is_org_key"}

    async def test_wrapper_list_configured_api_keys(self, multikey_client, registry):
        """The registered MCP wrapper returns the same payload as the underlying helper."""
        mcp = FastMCP("test")
        register(mcp, lambda: (multikey_client, registry))
        tool = await mcp.get_tool("list_configured_api_keys")
        result = await tool.fn()
        assert result == await _list_api_keys(multikey_client)


# --- Cross-key / cross-site partial failure during fan-out (issue #19 semantics) ---


class TestListAllClientsFleetPartialFailure:
    """One target valid, another 401ing during fan-out.

    Intended contract (mirrors _list_all_clients_fleet): partial results are returned
    with an error surface; a RuntimeError is raised only if EVERY target fails.
    """

    async def test_partial_failure_returns_results_and_error_surface(self, client, registry):
        ea_sites = [
            {"hostId": "h1", "hostname": "console-1"},
            {"hostId": "h2", "hostname": "console-2"},
        ]
        registry.get_ea_sites = AsyncMock(return_value=ea_sites)

        async def mock_get_sites(host_id, **kwargs):
            if host_id == "h1":
                return [{"id": _UUID_S1, "description": "Healthy Site"}]
            return [{"id": _UUID_S2, "description": "Unauthorized Site"}]

        registry.get_sites = AsyncMock(side_effect=mock_get_sites)

        async def mock_get(path, **kwargs):
            if (kwargs.get("params") or {}).get("offset"):
                return []
            if _UUID_S1 in path:
                return [{"id": "client-1", "mac": "aa:bb:01", "name": "laptop-1"}]
            raise UniFiConnectionError("HTTP 401 from GET /clients")

        client.get = AsyncMock(side_effect=mock_get)

        result = await _list_all_clients_fleet(client, registry)

        # Partial results: only the healthy site's clients come back...
        assert result["_count"] == 1
        assert result["data"][0]["_siteName"] == "Healthy Site"
        # ...and the failure is surfaced rather than swallowed.
        assert "errors" in result
        assert len(result["errors"]) == 1
        assert "Unauthorized Site" in result["errors"][0]

    async def test_all_targets_fail_raises(self, client, registry):
        """Raise only when EVERY target fails — the all-or-nothing boundary."""
        registry.get_ea_sites = AsyncMock(return_value=[{"hostId": "h1", "hostname": "c1"}])
        registry.get_sites = AsyncMock(return_value=[{"id": _UUID_S1, "description": "Site A"}])
        client.get = AsyncMock(side_effect=UniFiConnectionError("HTTP 401"))

        with pytest.raises(RuntimeError, match="All 1 site"):
            await _list_all_clients_fleet(client, registry)


# --- Multi-key routing for a fleet tool that calls client.paginate directly ---


class TestListAllDevicesFleetMultiKey:
    """A tool calling client.paginate directly must ride the requested (non-first) key."""

    async def test_key_label_scopes_paginate_to_non_first_key(self, multikey_client):
        beta = multikey_client.get_key_by_label("beta")
        captured: dict[str, APIKeyConfig | None] = {}

        async def _paginate(path, *, key=None):
            captured["key"] = key
            return [{"name": "beta-switch", "state": "online"}]

        multikey_client.paginate = AsyncMock(side_effect=_paginate)

        result = await _list_all_devices_fleet(multikey_client, key_label="beta")

        # The request must ride the beta key — NOT the default (first/alpha) key.
        assert captured["key"] == beta
        assert captured["key"].label == "beta"
        assert result["_key_label"] == "beta"
        assert result["_count"] == 1


class TestNamespaceURLPinningAggregation:
    """Pin exact /v1/ Site Manager paths for aggregation call sites.

    aggregation.py fans out over the Site Manager hosts/sites/devices families;
    a namespace regression here would silently degrade fleet-wide reads. These
    tests pin the precise paths so a drift back to /ea/ fails at Tier 1.
    """

    async def test_fleet_summary_pins_v1_paths(self, client, registry):
        seen: list[str] = []

        async def mock_paginate(path, **kwargs):
            seen.append(path)
            if "hosts" in path:
                return [{"id": "h1"}]
            if "sites" in path:
                return [{"siteId": "s1"}]
            return [{"state": "online", "productLine": "network"}]

        client.paginate = AsyncMock(side_effect=mock_paginate)
        await _fleet_summary(client, registry)
        assert set(seen) == {"/v1/hosts", "/v1/sites", "/v1/devices"}
        assert not any(p.startswith("/ea/") for p in seen)

    async def test_search_device_pins_v1_devices(self, client):
        client.paginate = AsyncMock(return_value=[])
        await _search_device(client, "anything")
        path = client.paginate.call_args.args[0]
        assert path == "/v1/devices"
        assert not path.startswith("/ea/")
