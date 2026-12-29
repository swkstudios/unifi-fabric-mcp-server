"""Tests for Site Manager tools."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import respx

from unifi_fabric.client import UniFiClient, UniFiConnectionError
from unifi_fabric.config import Settings
from unifi_fabric.families.site_manager import aggregation
from unifi_fabric.families.site_manager.site_manager import (
    _resolve_ea_host_site,
    compare_site_performance,
    get_host,
    get_isp_metrics,
    get_sdwan_config,
    get_sdwan_config_status,
    get_site_health_summary,
    get_site_inventory,
    list_all_sites_aggregated,
    list_devices,
    list_hosts,
    list_sdwan_configs,
    list_sites,
    query_isp_metrics,
    search_across_sites,
)
from unifi_fabric.registry import FetchedRecords, Registry


def _paged(responses):
    """client.get side effect for a server that honours offset: each first page (offset 0
    or no offset) takes the next queued response; any later page (offset > 0) is empty,
    which is how a real drain without totalCount learns it reached the end."""
    queue = list(responses)

    async def _get(path, *, key=None, params=None, **kwargs):
        if params and params.get("offset"):
            return {"data": []}
        item = queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    return _get


@pytest.fixture
def settings():
    return Settings(api_key="test-key")


@pytest.fixture
def client(settings):
    return UniFiClient(settings)


@pytest.fixture
def registry(client):
    return Registry(client, ttl_seconds=900)


class TestGPSSurvival:
    """The server is a faithful pass-through: host records — including
    reportedState GPS coordinates — reach the caller unchanged. A deployment
    that wants coordinates hidden layers that policy on top of the response.
    """

    @pytest.mark.asyncio
    async def test_gps_survives_by_default(self, client, registry):
        mock_data = {
            "data": [
                {
                    "id": "h1",
                    "reportedState": {
                        "hostname": "console-1",
                        "latitude": 40.7128,
                        "longitude": -74.0060,
                        "geoInfo": {"city": "NYC"},
                        "firmware": "4.0.6",
                    },
                }
            ]
        }
        client.get = AsyncMock(return_value=mock_data)
        result = await list_hosts(client, registry)
        reported = result["data"][0]["reportedState"]
        assert reported["latitude"] == 40.7128
        assert reported["longitude"] == -74.0060
        assert reported["geoInfo"] == {"city": "NYC"}
        assert reported["firmware"] == "4.0.6"

    @pytest.mark.asyncio
    async def test_get_host_gps_survives(self, client, registry):
        client.get = AsyncMock(
            return_value={"data": {"id": "h1", "reportedState": {"latitude": 40.7128}}}
        )
        registry.resolve_host_id = AsyncMock(return_value="h1")
        result = await get_host(client, registry, "h1")
        assert result["data"]["reportedState"]["latitude"] == 40.7128


class TestListHosts:
    @pytest.mark.asyncio
    async def test_list_hosts_basic(self, client, registry):
        mock_data = {
            "data": [
                {
                    "id": "h1",
                    "reportedState": {
                        "hostname": "console-1",
                        "latitude": 40.0,
                        "longitude": -74.0,
                    },
                }
            ]
        }
        client.get = AsyncMock(return_value=mock_data)

        result = await list_hosts(client, registry)
        assert result["_count"] == 1
        # Host records pass through verbatim, coordinates included.
        assert result["data"][0]["reportedState"]["latitude"] == 40.0

    @pytest.mark.asyncio
    async def test_list_hosts_drains_all_pages(self, client, registry):
        # Default (no page_token): drain every page and return the complete set.
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {"data": [{"id": "h1"}], "nextToken": "t1"},
                    {"data": [{"id": "h2"}]},
                ]
            )
        )
        result = await list_hosts(client, registry)
        assert client.get.call_count == 2
        assert result["_count"] == 2
        assert [h["id"] for h in result["data"]] == ["h1", "h2"]
        # A complete drain surfaces no continuation cursor and no incomplete marker.
        assert "nextToken" not in result
        assert "incomplete" not in result
        # Page 2 carried page 1's cursor.
        assert client.get.call_args_list[1].kwargs["params"]["nextToken"] == "t1"

    @pytest.mark.asyncio
    async def test_list_hosts_sends_page_size_param(self, client, registry):
        client.get = AsyncMock(return_value={"data": []})

        await list_hosts(client, registry, page_size=50)

        _, kwargs = client.get.call_args
        assert kwargs["params"]["pageSize"] == 50

    @pytest.mark.asyncio
    async def test_list_hosts_page_token_returns_single_page(self, client, registry):
        # Explicit paging: one page only, continuation cursor surfaced for manual paging.
        client.get = AsyncMock(return_value={"data": [{"id": "h1"}], "nextToken": "n2"})

        result = await list_hosts(client, registry, page_token="tok1")

        assert client.get.call_count == 1
        _, kwargs = client.get.call_args
        assert kwargs["params"]["nextToken"] == "tok1"
        assert result["nextToken"] == "n2"
        assert "incomplete" not in result

    @pytest.mark.asyncio
    async def test_list_hosts_cap_exceeded_marked_incomplete(self):
        # A drain that hits the page cap returns the pages gathered so far, flagged.
        capped = UniFiClient(Settings(api_key="test-key", paginate_max_pages=2))
        capped.get = AsyncMock(
            side_effect=[
                {"data": [{"id": "h1"}], "nextToken": "t1"},
                {"data": [{"id": "h2"}], "nextToken": "t2"},
            ]
        )
        registry = Registry(capped, ttl_seconds=900)

        result = await list_hosts(capped, registry)

        assert result["incomplete"] is True
        assert "page cap of 2" in result["incompleteReason"]
        assert result["_count"] == 2
        assert [h["id"] for h in result["data"]] == ["h1", "h2"]
        assert "nextToken" not in result


class TestGetHost:
    @pytest.mark.asyncio
    async def test_get_host_by_id(self, client, registry):
        registry.resolve_host_id = AsyncMock(return_value="host-id-1")
        client.get = AsyncMock(
            return_value={"data": {"id": "host-id-1", "reportedState": {"hostname": "c1"}}}
        )

        result = await get_host(client, registry, "host-id-1")
        assert result == {"data": {"id": "host-id-1", "reportedState": {"hostname": "c1"}}}


class TestListSites:
    @pytest.mark.asyncio
    async def test_list_sites(self, client, registry):
        mock_data = {
            "data": [{"siteId": "s1", "siteName": "Main Office"}],
        }
        client.get = AsyncMock(return_value=mock_data)

        result = await list_sites(client, registry)
        assert result["_count"] == 1
        assert result["data"][0]["siteName"] == "Main Office"

    @pytest.mark.asyncio
    async def test_list_sites_drains_all_pages(self, client, registry):
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {"data": [{"siteId": "s1"}], "nextToken": "t1"},
                    {"data": [{"siteId": "s2"}]},
                ]
            )
        )
        result = await list_sites(client, registry)
        assert client.get.call_count == 2
        assert result["_count"] == 2
        assert "nextToken" not in result
        assert "incomplete" not in result

    @pytest.mark.asyncio
    async def test_list_sites_page_token_returns_single_page(self, client, registry):
        client.get = AsyncMock(return_value={"data": [{"siteId": "s1"}], "nextToken": "n2"})
        result = await list_sites(client, registry, page_token="p1")
        assert client.get.call_count == 1
        assert result["nextToken"] == "n2"

    @pytest.mark.asyncio
    async def test_list_sites_cap_exceeded_marked_incomplete(self):
        capped = UniFiClient(Settings(api_key="test-key", paginate_max_pages=1))
        capped.get = AsyncMock(return_value={"data": [{"siteId": "s1"}], "nextToken": "t1"})
        registry = Registry(capped, ttl_seconds=900)
        result = await list_sites(capped, registry)
        assert result["incomplete"] is True
        assert "page cap of 1" in result["incompleteReason"]
        assert result["_count"] == 1


class TestListDevices:
    @pytest.mark.asyncio
    async def test_list_devices(self, client, registry):
        mock_data = {
            "data": [{"id": "d1", "model": "U6-Pro", "status": "online"}],
        }
        client.get = AsyncMock(return_value=mock_data)

        result = await list_devices(client, registry)
        assert result["_count"] == 1
        assert result["data"][0]["model"] == "U6-Pro"

    @pytest.mark.asyncio
    async def test_list_devices_drains_all_pages(self, client, registry):
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {"data": [{"id": "d1"}], "nextToken": "t1"},
                    {"data": [{"id": "d2"}]},
                ]
            )
        )
        result = await list_devices(client, registry)
        assert client.get.call_count == 2
        assert result["_count"] == 2
        assert "incomplete" not in result

    @pytest.mark.asyncio
    async def test_list_devices_page_token_returns_single_page(self, client, registry):
        client.get = AsyncMock(return_value={"data": [{"id": "d1"}], "nextToken": "n2"})
        result = await list_devices(client, registry, page_token="p1")
        assert client.get.call_count == 1
        assert result["nextToken"] == "n2"

    @pytest.mark.asyncio
    async def test_list_devices_cap_exceeded_marked_incomplete(self):
        capped = UniFiClient(Settings(api_key="test-key", paginate_max_pages=1))
        capped.get = AsyncMock(return_value={"data": [{"id": "d1"}], "nextToken": "t1"})
        registry = Registry(capped, ttl_seconds=900)
        result = await list_devices(capped, registry)
        assert result["incomplete"] is True
        assert result["_count"] == 1


_REC = Path(__file__).parent / "fixtures" / "recorded" / "site_manager"
_ISP_GET_BODY = json.loads((_REC / "v1_isp_metrics_5m.json").read_text())["body"]
_ISP_QUERY_BODY = json.loads((_REC / "v1_isp_metrics_1h_query.json").read_text())["body"]


class TestISPMetrics:
    @pytest.mark.asyncio
    async def test_get_isp_metrics_returns_recorded_body_verbatim(self, client):
        client.get = AsyncMock(return_value=copy.deepcopy(_ISP_GET_BODY))

        result = await get_isp_metrics(client, "5m")
        # the real body, unchanged: data[i] is a per-site object with its own periods
        assert result == _ISP_GET_BODY
        assert result["data"][0]["periods"][0]["data"]["wan"]["avgLatency"] == 4
        assert "traceId" in result and "httpStatusCode" in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("body", [None, "<html>gateway</html>", [1, 2]])
    async def test_get_isp_metrics_non_object_body_raises_with_shape(self, client, body):
        client.get = AsyncMock(return_value=body)
        with pytest.raises(UniFiConnectionError, match="GET /v1/isp-metrics/5m"):
            await get_isp_metrics(client, "5m")

    @pytest.mark.asyncio
    async def test_get_isp_metrics_invalid_interval(self, client):
        with pytest.raises(ValueError, match="interval must be"):
            await get_isp_metrics(client, "wan")

    @pytest.mark.asyncio
    async def test_query_isp_metrics_returns_recorded_body_verbatim(self, client):
        client.post = AsyncMock(return_value=copy.deepcopy(_ISP_QUERY_BODY))

        result = await query_isp_metrics(
            client,
            "1h",
            sites=[{"hostId": "h1", "siteId": "s1"}],
            start_time="2026-01-01T00:00:00Z",
        )
        assert result == _ISP_QUERY_BODY
        assert result["data"]["metrics"][0]["periods"][0]["data"]["wan"]["uptime"] == 100

    @pytest.mark.asyncio
    async def test_query_isp_metrics_partial_success_status_kept(self, client):
        body = copy.deepcopy(_ISP_QUERY_BODY)
        body["data"]["status"] = "partialSuccess"
        body["data"]["message"] = "some sites returned no data"
        client.post = AsyncMock(return_value=copy.deepcopy(body))
        result = await query_isp_metrics(client, "1h", sites=[{"hostId": "h1", "siteId": "s1"}])
        assert result == body

    @pytest.mark.asyncio
    async def test_query_isp_metrics_body_shape(self, client):
        # The UniFi Site Manager API reads the time window from per-site
        # beginTimestamp/endTimestamp nested INSIDE each sites[] entry; a
        # top-level timestamp is silently ignored (verified live). The tool
        # must place the window inside each site entry, not at the top level.
        client.post = AsyncMock(return_value={"data": []})

        await query_isp_metrics(
            client,
            "1h",
            sites=[{"hostId": "h1", "siteId": "s1"}],
            start_time="2026-01-01T00:00:00Z",
            end_time="2026-01-02T00:00:00Z",
        )
        _, kwargs = client.post.call_args
        body = kwargs["json"]
        # Timestamps are nested per-site, NOT top-level.
        assert body["sites"] == [
            {
                "hostId": "h1",
                "siteId": "s1",
                "beginTimestamp": "2026-01-01T00:00:00Z",
                "endTimestamp": "2026-01-02T00:00:00Z",
            }
        ]
        assert "beginTimestamp" not in body
        assert "endTimestamp" not in body
        assert "siteIds" not in body

    @pytest.mark.asyncio
    async def test_query_isp_metrics_window_applied_to_every_site(self, client):
        # The window must be injected into every site entry (that is where the
        # API filters), and the caller's original list must not be mutated.
        client.post = AsyncMock(return_value={"data": []})
        sites_arg = [
            {"hostId": "h1", "siteId": "s1"},
            {"hostId": "h2", "siteId": "s2"},
        ]
        await query_isp_metrics(
            client,
            "5m",
            sites=sites_arg,
            start_time="2026-01-01T00:00:00Z",
            end_time="2026-01-02T00:00:00Z",
        )
        _, kwargs = client.post.call_args
        for entry in kwargs["json"]["sites"]:
            assert entry["beginTimestamp"] == "2026-01-01T00:00:00Z"
            assert entry["endTimestamp"] == "2026-01-02T00:00:00Z"
        # Caller's list was copied, not mutated in place.
        assert sites_arg == [
            {"hostId": "h1", "siteId": "s1"},
            {"hostId": "h2", "siteId": "s2"},
        ]

    @pytest.mark.asyncio
    async def test_query_isp_metrics_explicit_per_site_window_wins(self, client):
        # A caller may pin a per-entry window directly; the convenience params
        # must not override an explicit per-site value.
        client.post = AsyncMock(return_value={"data": []})
        await query_isp_metrics(
            client,
            "1h",
            sites=[
                {
                    "hostId": "h1",
                    "siteId": "s1",
                    "beginTimestamp": "2025-06-01T00:00:00Z",
                }
            ],
            start_time="2026-01-01T00:00:00Z",
            end_time="2026-01-02T00:00:00Z",
        )
        _, kwargs = client.post.call_args
        entry = kwargs["json"]["sites"][0]
        assert entry["beginTimestamp"] == "2025-06-01T00:00:00Z"  # explicit wins
        assert entry["endTimestamp"] == "2026-01-02T00:00:00Z"  # filled from param

    @pytest.mark.asyncio
    async def test_query_isp_metrics_no_window_leaves_sites_bare(self, client):
        # With no start/end, site entries carry no timestamp keys.
        client.post = AsyncMock(return_value={"data": []})
        await query_isp_metrics(client, "5m", sites=[{"hostId": "h1", "siteId": "s1"}])
        _, kwargs = client.post.call_args
        assert kwargs["json"]["sites"] == [{"hostId": "h1", "siteId": "s1"}]

    @pytest.mark.asyncio
    async def test_query_isp_metrics_invalid_interval(self, client):
        with pytest.raises(ValueError, match="interval must be"):
            await query_isp_metrics(client, "packetloss")

    @pytest.mark.asyncio
    async def test_query_isp_metrics_rejects_epoch_string_start_time(self, client):
        # A bare-epoch string slips past the str-typed signature but is a meaningless
        # timestamp to the API. The tool rejects it with the expected ISO 8601 format
        # rather than forwarding it, and never issues the request.
        client.post = AsyncMock()
        with pytest.raises(ValueError) as exc:
            await query_isp_metrics(
                client,
                "5m",
                sites=[{"hostId": "h1", "siteId": "s1"}],
                start_time="1690000000000",
            )
        msg = str(exc.value)
        assert "start_time" in msg
        assert "ISO 8601" in msg
        assert "2026-07-23T00:00:00Z" in msg
        client.post.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_query_isp_metrics_rejects_epoch_string_end_time(self, client):
        client.post = AsyncMock()
        with pytest.raises(ValueError) as exc:
            await query_isp_metrics(
                client,
                "5m",
                sites=[{"hostId": "h1", "siteId": "s1"}],
                end_time="1690000000",
            )
        assert "end_time" in str(exc.value)
        client.post.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_query_isp_metrics_accepts_iso_timestamp(self, client):
        # A real ISO 8601 string is accepted and forwarded as the per-site window.
        client.post = AsyncMock(return_value={"data": []})
        await query_isp_metrics(
            client,
            "5m",
            sites=[{"hostId": "h1", "siteId": "s1"}],
            start_time="2026-07-23T00:00:00Z",
        )
        _, kwargs = client.post.call_args
        assert kwargs["json"]["sites"][0]["beginTimestamp"] == "2026-07-23T00:00:00Z"


class TestSDWAN:
    @pytest.mark.asyncio
    async def test_list_sdwan_configs(self, client):
        client.get = AsyncMock(return_value={"data": [{"id": "cfg1", "name": "Mesh VPN"}]})

        result = await list_sdwan_configs(client)
        assert result["_count"] == 1

    @pytest.mark.asyncio
    async def test_list_sdwan_configs_drains_all_pages(self, client):
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {"data": [{"id": "cfg1"}], "nextToken": "t1"},
                    {"data": [{"id": "cfg2"}]},
                ]
            )
        )
        result = await list_sdwan_configs(client)
        assert client.get.call_count == 2
        assert result["_count"] == 2
        assert "incomplete" not in result

    @pytest.mark.asyncio
    async def test_list_sdwan_configs_page_token_returns_single_page(self, client):
        client.get = AsyncMock(return_value={"data": [{"id": "cfg1"}], "nextToken": "n2"})
        result = await list_sdwan_configs(client, page_token="p1")
        assert client.get.call_count == 1
        assert result["nextToken"] == "n2"

    @pytest.mark.asyncio
    async def test_list_sdwan_configs_cap_exceeded_marked_incomplete(self):
        capped = UniFiClient(Settings(api_key="test-key", paginate_max_pages=1))
        capped.get = AsyncMock(return_value={"data": [{"id": "cfg1"}], "nextToken": "t1"})
        result = await list_sdwan_configs(capped)
        assert result["incomplete"] is True
        assert result["_count"] == 1

    @pytest.mark.asyncio
    async def test_get_sdwan_config(self, client):
        body = {"data": {"id": "cfg1"}, "httpStatusCode": 200, "traceId": "t"}
        client.get = AsyncMock(return_value=body)

        result = await get_sdwan_config(client, "cfg1")
        assert result == body

    @pytest.mark.asyncio
    async def test_get_sdwan_config_status(self, client):
        body = {"data": {"status": "active"}, "httpStatusCode": 200, "traceId": "t"}
        client.get = AsyncMock(return_value=body)

        result = await get_sdwan_config_status(client, "cfg1")
        assert result == body


class TestListAllSitesAggregated:
    @pytest.mark.asyncio
    async def test_basic(self, client, registry):
        client.get = AsyncMock(
            return_value={
                "data": [
                    {"siteId": "s1", "siteName": "HQ", "deviceCount": 10, "alerts": 0},
                    {"siteId": "s2", "siteName": "Branch", "deviceCount": 5, "alerts": 2},
                ]
            }
        )

        result = await list_all_sites_aggregated(client, registry)
        assert result["_count"] == 2
        assert result["data"][0]["siteName"] == "HQ"

    @pytest.mark.asyncio
    async def test_empty_response(self, client, registry):
        client.get = AsyncMock(return_value={"data": []})

        result = await list_all_sites_aggregated(client, registry)
        assert result["_count"] == 0
        assert result["data"] == []

    @pytest.mark.asyncio
    async def test_list_response_without_data_wrapper(self, client, registry):
        client.get = AsyncMock(return_value=[{"siteId": "s1", "siteName": "HQ"}])

        result = await list_all_sites_aggregated(client, registry)
        assert result["_count"] == 1


class TestResolveEaHostSite:
    @pytest.mark.asyncio
    async def test_resolves_by_site_id(self, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-abc", "siteId": "site-xyz", "siteName": "HQ"},
            ]
        )
        host_id, site_id = await _resolve_ea_host_site(registry, "site-xyz")
        assert host_id == "host-abc"
        assert site_id == "site-xyz"

    @pytest.mark.asyncio
    async def test_resolves_by_site_name(self, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-abc", "siteId": "site-xyz", "siteName": "Main Office"},
            ]
        )
        host_id, site_id = await _resolve_ea_host_site(registry, "main office")
        assert host_id == "host-abc"

    @pytest.mark.asyncio
    async def test_resolves_by_name_field(self, registry):
        """Sites from /v1/sites data use 'name' field instead of 'siteName'."""
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-abc", "id": "uuid-site-1", "name": "Default"},
            ]
        )
        host_id, site_id = await _resolve_ea_host_site(registry, "Default")
        assert host_id == "host-abc"
        assert site_id == "uuid-site-1"

    @pytest.mark.asyncio
    async def test_resolves_by_meta_desc(self, registry):
        """/v1/sites data may nest the site name under meta.desc."""
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-abc", "id": "uuid-site-2", "meta": {"desc": "Branch Office"}},
            ]
        )
        host_id, site_id = await _resolve_ea_host_site(registry, "Branch Office")
        assert host_id == "host-abc"
        assert site_id == "uuid-site-2"

    @pytest.mark.asyncio
    async def test_resolves_by_meta_name(self, registry):
        """/v1/sites data may nest the site name under meta.name."""
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-abc", "id": "uuid-site-3", "meta": {"name": "Warehouse"}},
            ]
        )
        host_id, site_id = await _resolve_ea_host_site(registry, "warehouse")
        assert host_id == "host-abc"
        assert site_id == "uuid-site-3"

    @pytest.mark.asyncio
    async def test_raises_if_not_found(self, registry):
        registry.get_ea_sites = AsyncMock(return_value=[])
        with pytest.raises(ValueError, match="not found"):
            await _resolve_ea_host_site(registry, "ghost-site")

    @pytest.mark.asyncio
    async def test_not_found_lists_valid_sites(self, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[{"hostId": "host-h1", "siteId": "s1", "meta": {"name": "hq"}}]
        )
        with pytest.raises(ValueError, match=r"Site 'ghost' not found; valid: hq"):
            await _resolve_ea_host_site(registry, "ghost")

    @pytest.mark.asyncio
    async def test_same_name_on_two_consoles_is_ambiguous(self, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-h1", "siteId": "s1", "meta": {"name": "default"}},
                {"hostId": "host-h2", "siteId": "s2", "meta": {"name": "default"}},
            ]
        )
        with pytest.raises(ValueError) as exc:
            await _resolve_ea_host_site(registry, "Default")
        msg = str(exc.value)
        assert "ambiguous site 'Default'" in msg
        assert "siteId=s1, hostId=host-h1" in msg and "siteId=s2, hostId=host-h2" in msg
        assert await _resolve_ea_host_site(registry, "s2") == ("host-h2", "s2")

    @pytest.mark.asyncio
    async def test_raises_on_malformed_host_id(self, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "../bad", "siteId": "site-xyz", "siteName": "HQ"},
            ]
        )
        with pytest.raises(ValueError):
            await _resolve_ea_host_site(registry, "site-xyz")


_UUID_SITE = "aaaaaaaa-0000-4000-8000-000000000001"


class TestGetSiteHealthSummary:
    @pytest.mark.asyncio
    async def test_by_site_name(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h2",
                    "siteId": "objectid-abc",
                    "siteName": "My Site",
                    "meta": {"name": "default"},
                }
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        envelope = {"meta": {"rc": "ok"}, "data": [{"subsystem": "wlan", "num_user": 3}]}
        client.get = AsyncMock(return_value=dict(envelope))

        result = await get_site_health_summary(client, registry, "My Site")
        # the Classic {meta, data} envelope verbatim; the only addition is the
        # _-prefixed _healthSummary digest (a record without status counts as not ok)
        assert {k: v for k, v in result.items() if k != "_healthSummary"} == envelope
        assert result["_healthSummary"] == {
            "subsystems": {"wlan": None},
            "notOk": ["wlan"],
            "allOk": False,
        }
        # URL routes through Classic REST stat/health, not /v1/sites/{uuid}
        call_path = client.get.call_args[0][0]
        assert "/stat/health" in call_path
        assert "objectid-abc" not in call_path

    @pytest.mark.asyncio
    async def test_routes_through_classic_stat_health(self, client, registry):
        """Routes through Classic REST /stat/health using site_slug, not /v1/sites/{uuid}."""
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h1",
                    "siteId": "objectid-123",
                    "siteName": "Default",
                    "meta": {"name": "default"},
                }
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(return_value={"meta": {"rc": "ok"}, "data": {"numSta": 5}})

        result = await get_site_health_summary(client, registry, "Default")
        assert result == {"meta": {"rc": "ok"}, "data": {"numSta": 5}}
        registry.get_sites.assert_called_once_with("host-h1", key=None)
        call_path = client.get.call_args[0][0]
        assert "/stat/health" in call_path
        assert "host-h1" in call_path
        assert "default" in call_path

    @pytest.mark.asyncio
    async def test_envelope_meta_and_error_rc_passed_through(self, client, registry):
        """The upstream meta (rc, msg, count) is never dropped, even for rc=error."""
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h3",
                    "siteId": "s3",
                    "siteName": "Branch",
                    "meta": {"name": "branch"},
                }
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "branch"}]
        )
        health_list = [{"subsystem": "wan", "status": "ok"}, {"subsystem": "wlan", "status": "ok"}]
        envelope = {
            "meta": {"rc": "error", "msg": "api.err.Invalid", "count": 2},
            "data": health_list,
        }
        client.get = AsyncMock(return_value=dict(envelope))

        result = await get_site_health_summary(client, registry, "Branch")
        assert {k: v for k, v in result.items() if k != "_healthSummary"} == envelope
        assert result["_healthSummary"] == {
            "subsystems": {"wan": "ok", "wlan": "ok"},
            "notOk": [],
            "allOk": True,
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize("body", [None, "<html>gateway</html>", [{"subsystem": "wan"}]])
    async def test_non_object_body_raises_naming_request_and_shape(self, client, registry, body):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-h3", "siteId": "s3", "siteName": "B", "meta": {"name": "b"}}
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "b"}]
        )
        client.get = AsyncMock(return_value=body)
        with pytest.raises(UniFiConnectionError, match=r"GET .*/stat/health"):
            await get_site_health_summary(client, registry, "B")


class TestCompareSitePerformance:
    @pytest.mark.asyncio
    async def test_compare_two_sites(self, client, registry):
        health_a = {"meta": {"rc": "ok"}, "data": [{"subsystem": "wan", "status": "ok"}]}
        health_b = {"meta": {"rc": "ok"}, "data": [{"subsystem": "wlan", "status": "ok"}]}

        with patch(
            "unifi_fabric.families.site_manager.site_manager.get_site_health_summary",
            new_callable=AsyncMock,
            side_effect=[health_a, health_b],
        ):
            result = await compare_site_performance(client, registry, ["Site A", "Site B"])

        assert result["_count"] == 2
        assert result["_comparison"][0]["_siteLabel"] == "Site A"
        assert result["_comparison"][1]["_siteLabel"] == "Site B"
        # verify each result includes the health data
        assert result["_comparison"][0] == {**health_a, "_siteLabel": "Site A"}

    @pytest.mark.asyncio
    async def test_error_handled_per_site(self, client, registry):
        health_a = {"meta": {"rc": "ok"}, "data": [{"subsystem": "wan", "status": "ok"}]}

        with patch(
            "unifi_fabric.families.site_manager.site_manager.get_site_health_summary",
            new_callable=AsyncMock,
            side_effect=[health_a, Exception("connection refused")],
        ):
            result = await compare_site_performance(client, registry, ["Site A", "Site B"])

        assert result["_count"] == 2
        assert "error" in result["_comparison"][1]
        assert result["_comparison"][1]["_siteLabel"] == "Site B"

    @pytest.mark.asyncio
    async def test_uses_stat_health_not_v1_sites(self, client, registry):
        """Verify compare_site_performance routes through stat/health, not /v1/sites."""
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h1",
                    "siteId": "s1",
                    "siteName": "Site A",
                    "meta": {"name": "default"},
                }
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(return_value={"data": [{"subsystem": "wan", "status": "ok"}]})

        result = await compare_site_performance(client, registry, ["Site A"])
        assert result["_count"] == 1
        call_path = client.get.call_args[0][0]
        assert "/stat/health" in call_path
        assert "/v1/sites/" not in call_path
        # each entry carries the additive _healthSummary of get_site_health_summary
        assert result["_comparison"][0]["_healthSummary"] == {
            "subsystems": {"wan": "ok"},
            "notOk": [],
            "allOk": True,
        }
        assert result["_comparison"][0]["data"] == [{"subsystem": "wan", "status": "ok"}]


class TestSearchAcrossSitesReporting:
    """Sites that cannot be searched are reported with a reason, and counts are honest."""

    @pytest.mark.asyncio
    async def test_unresolvable_site_is_reported_not_counted_as_searched(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h1",
                    "siteId": "s1",
                    "siteName": "HQ",
                    "meta": {"name": "default"},
                },
                {
                    "hostId": "../bad",
                    "siteId": "s2",
                    "siteName": "Broken",
                    "meta": {"name": "default"},
                },
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(side_effect=_paged([{"data": []}, {"data": []}]))
        result = await search_across_sites(client, registry, "x")
        assert result["_sitesTotal"] == 2
        assert result["_sitesSearched"] == 1
        assert result["_sitesSucceeded"] == 1
        assert result["_sitesFailed"] == 0
        assert result["_skipped"][0]["siteId"] == "s2"
        assert result["_skipped"][0]["reason"]

    @pytest.mark.asyncio
    async def test_fetch_failure_counts_site_as_failed(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-h1", "siteId": "s1", "siteName": "HQ", "meta": {"name": "default"}}
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(
            side_effect=_paged([UniFiConnectionError("HTTP 500 boom"), {"data": []}])
        )
        result = await search_across_sites(client, registry, "x")
        assert result["_sitesSearched"] == 1
        assert result["_sitesFailed"] == 1
        assert result["_sitesSucceeded"] == 0
        assert "HTTP 500 boom" in result["errors"][0]["reason"]
        assert set(result["errors"][0]) == {"key", "siteId", "scope", "reason"}

    @pytest.mark.asyncio
    async def test_consoles_sharing_a_site_uuid_are_counted_apart(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": h, "siteId": s, "siteName": s, "meta": {"name": "default"}}
                for h, s in (("host-h1", "s1"), ("host-h2", "s2"))
            ]
        )
        registry.resolve_key_for_host = AsyncMock(return_value=None)
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )

        async def get(path, **kwargs):
            if "host-h1" in path:
                raise UniFiConnectionError("HTTP 500 boom")
            # offset ignored upstream: the drain stops short, so the site is incomplete
            return {"data": [{"name": "z"}], "totalCount": 5}

        client.get = AsyncMock(side_effect=get)
        result = await search_across_sites(client, registry, "z")
        assert result["_sitesFailed"] == 1
        assert result["_sitesIncomplete"] == 1
        assert result["_sitesSucceeded"] == 0

    @pytest.mark.asyncio
    async def test_multi_key_searches_every_keys_sites(self):
        from unifi_fabric.config import APIKeyConfig

        mk = UniFiClient(
            Settings(
                api_keys=[
                    APIKeyConfig(key="sk-a", label="alpha"),
                    APIKeyConfig(key="sk-b", label="beta"),
                ]
            )
        )
        reg = Registry(mk, ttl_seconds=900)

        async def sites_for(*, key=None):
            if key is not None and key.label == "beta":
                return [
                    {
                        "hostId": "host-b1",
                        "siteId": "sb",
                        "siteName": "Branch",
                        "meta": {"name": "default"},
                    }
                ]
            return [
                {"hostId": "host-a1", "siteId": "sa", "siteName": "HQ", "meta": {"name": "default"}}
            ]

        reg.get_ea_sites = AsyncMock(side_effect=sites_for)
        reg.resolve_key_for_host = AsyncMock(return_value=None)
        reg.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        mk.get = AsyncMock(return_value={"data": []})
        result = await search_across_sites(mk, reg, "x")
        assert result["_sitesTotal"] == 2
        assert result["_sitesSearched"] == 2


class TestSearchAcrossSites:
    @pytest.mark.asyncio
    async def test_null_field_never_matches_none(self, client, registry):
        # str(None) == "None": a null ipAddress/model must not make "none" match.
        registry.get_ea_sites = AsyncMock(
            return_value=[{"hostId": "host-h1", "siteId": "s1", "meta": {"name": "default"}}]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        device = {"name": "ap-1", "macAddress": None, "ipAddress": None, "model": None}
        client.get = AsyncMock(side_effect=_paged([{"data": [device]}, {"data": []}, {"data": []}]))
        result = await search_across_sites(client, registry, "none")
        assert result["_count"] == 0

    @pytest.mark.asyncio
    async def test_matches_integration_mac_and_ip_fields(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[{"hostId": "host-h1", "siteId": "s1", "meta": {"name": "default"}}]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        device = {"name": "ap-1", "macAddress": "02:00:5E:00:00:03", "ipAddress": "10.0.3.139"}
        client.get = AsyncMock(side_effect=_paged([{"data": [device]}, {"data": []}, {"data": []}]))
        by_mac = await search_across_sites(client, registry, "02:00:5e:00:00:03")
        assert [m["macAddress"] for m in by_mac["data"]] == ["02:00:5E:00:00:03"]

    @pytest.mark.asyncio
    async def test_finds_matching_device(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-h1", "siteId": "s1", "siteName": "HQ", "meta": {"name": "default"}}
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {
                        "data": [
                            {
                                "name": "AP-Living-Room",
                                "mac": "aa:bb:cc:dd:ee:ff",
                                "ip": "192.168.1.10",
                                "model": "U6-Pro",
                            }
                        ]
                    },
                    {"data": []},
                ]
            )
        )

        result = await search_across_sites(client, registry, "AP-Living")
        assert result["_count"] == 1
        assert result["data"][0]["name"] == "AP-Living-Room"
        assert result["data"][0]["_type"] == "device"
        assert result["_sitesSearched"] == 1

    @pytest.mark.asyncio
    async def test_finds_matching_client(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-h1", "siteId": "s1", "siteName": "HQ", "meta": {"name": "default"}}
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {"data": []},
                    {
                        "data": [
                            {
                                "id": "client-1",
                                "hostname": "my-laptop",
                                "mac": "11:22:33:44:55:66",
                                "ip": "10.0.0.5",
                                "name": "",
                            }
                        ]
                    },
                ]
            )
        )

        result = await search_across_sites(client, registry, "my-laptop")
        assert result["_count"] == 1
        assert result["data"][0]["_type"] == "client"

    @pytest.mark.asyncio
    async def test_no_matches(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-h1", "siteId": "s1", "siteName": "HQ", "meta": {"name": "default"}}
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {
                        "data": [
                            {
                                "name": "Switch-1",
                                "mac": "aa:bb:cc:00:00:01",
                                "ip": "10.0.0.1",
                                "model": "USW-8",
                            }
                        ]
                    },
                    {"data": []},
                ]
            )
        )

        result = await search_across_sites(client, registry, "nonexistent-xyz")
        assert result["_count"] == 0

    @pytest.mark.asyncio
    async def test_site_error_skipped(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h1",
                    "siteId": "s1",
                    "siteName": "Good",
                    "meta": {"name": "default"},
                },
                {
                    "hostId": "host-h2",
                    "siteId": "s2",
                    "siteName": "Bad",
                    "meta": {"name": "default"},
                },
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {
                        "data": [
                            {
                                "name": "Router-A",
                                "mac": "aa:00:00:00:00:01",
                                "ip": "10.0.0.1",
                                "model": "UDM",
                            }
                        ]
                    },
                    {"data": []},
                    UniFiConnectionError("site unreachable"),
                    UniFiConnectionError("site unreachable"),
                ]
            )
        )

        result = await search_across_sites(client, registry, "router")
        assert result["_sitesSearched"] == 2
        assert result["_count"] == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "query",
        [
            "02:00:5e:00:00:03",
            "02-00-5E-00-00-03",
            "0200.5e00.0003",
            "02005e000003",
            "02005E000003",
        ],
    )
    async def test_matches_device_and_client_mac_any_spelling(self, client, registry, query):
        """Regression: search_across_sites matches MACs in any common spelling."""
        registry.get_ea_sites = AsyncMock(
            return_value=[{"hostId": "host-h1", "siteId": "s1", "meta": {"name": "default"}}]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        device = {"name": "ap-1", "macAddress": "02:00:5E:00:00:03", "ipAddress": "10.0.3.139"}
        sta = {"id": "client-1", "name": "laptop", "mac": "02005E000003", "ip": "10.0.3.140"}
        client.get = AsyncMock(side_effect=_paged([{"data": [device]}, {"data": [sta]}]))

        result = await search_across_sites(client, registry, query)

        assert result["_count"] == 2
        assert {m["_type"] for m in result["data"]} == {"device", "client"}

    @pytest.mark.asyncio
    async def test_padded_mac_query_not_normalized_and_partial_text_unchanged(
        self, client, registry
    ):
        """Padded caller MAC is not normalized; partial MAC prefix and text search unchanged."""
        registry.get_ea_sites = AsyncMock(
            return_value=[{"hostId": "host-h1", "siteId": "s1", "meta": {"name": "default"}}]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        device = {"name": "ap-1", "macAddress": "02:00:5E:00:00:03", "ipAddress": "10.0.3.139"}
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {"data": [device]},
                    {"data": []},
                    {"data": [device]},
                    {"data": []},
                ]
            )
        )

        padded = await search_across_sites(client, registry, " 02-00-5e-00-00-03 ")
        assert padded["_count"] == 0

        prefix = await search_across_sites(client, registry, "02:00:5e")
        assert prefix["_count"] == 1
        assert prefix["data"][0]["name"] == "ap-1"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "query",
        [
            "02:00:5e",
            "02-00-5E",
            "0200.5e",
            "02005e",
            "02005E",
        ],
    )
    async def test_matches_device_and_client_mac_prefix_any_spelling(self, client, registry, query):
        """Regression: search_across_sites matches partial MAC prefixes in any spelling."""
        registry.get_ea_sites = AsyncMock(
            return_value=[{"hostId": "host-h1", "siteId": "s1", "meta": {"name": "default"}}]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        device = {"name": "ap-1", "macAddress": "02:00:5E:00:00:03", "ipAddress": "10.0.3.139"}
        sta = {"id": "client-1", "name": "laptop", "mac": "02005E000003", "ip": "10.0.3.140"}
        other = {"name": "ap-2", "macAddress": "02:00:5F:00:00:04", "ipAddress": "10.0.3.141"}
        client.get = AsyncMock(side_effect=_paged([{"data": [device, other]}, {"data": [sta]}]))

        result = await search_across_sites(client, registry, query)

        assert result["_count"] == 2
        assert {m["_type"] for m in result["data"]} == {"device", "client"}


class TestGetSiteInventory:
    @pytest.mark.asyncio
    async def test_returns_devices_and_clients(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h1",
                    "siteId": "objectid-abc",
                    "siteName": "HQ",
                    "meta": {"name": "default"},
                }
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {"data": [{"id": "d1", "model": "U6-Pro"}, {"id": "d2", "model": "USW-8"}]},
                    {
                        "data": [
                            {"id": "client-1", "mac": "aa:bb:cc:dd:ee:01"},
                            {"id": "client-2", "mac": "aa:bb:cc:dd:ee:02"},
                        ]
                    },
                ]
            )
        )

        result = await get_site_inventory(client, registry, "HQ")
        assert result["_siteId"] == _UUID_SITE
        assert result["_deviceCount"] == 2
        assert result["_clientCount"] == 2
        assert result["_devices"][0]["model"] == "U6-Pro"

    @pytest.mark.asyncio
    async def test_proxy_url_uses_uuid(self, client, registry):
        """Proxy URLs must use UUID from resolve_site_id, not ObjectId from EA sites."""
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h1",
                    "siteId": "objectid-123",
                    "siteName": "Default",
                    "meta": {"name": "default"},
                }
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(side_effect=_paged([{"data": []}, {"data": []}]))

        await get_site_inventory(client, registry, "Default")

        registry.get_sites.assert_called_once_with("host-h1", key=None)
        # Both proxy calls should use the UUID
        assert client.get.call_args_list, "no proxy call was made (vacuous)"
        for call in client.get.call_args_list:
            assert _UUID_SITE in call[0][0]
            assert "objectid-123" not in call[0][0]

    @pytest.mark.asyncio
    async def test_empty_inventory(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h1",
                    "siteId": "objectid-empty",
                    "siteName": "Empty",
                    "meta": {"name": "default"},
                }
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {"data": []},
                    {"data": []},
                ]
            )
        )

        result = await get_site_inventory(client, registry, "Empty")
        assert result["_deviceCount"] == 0
        assert result["_clientCount"] == 0

    @pytest.mark.asyncio
    async def test_unexpected_response_shape_raises_with_the_shape(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {
                    "hostId": "host-h1",
                    "siteId": "objectid-x",
                    "siteName": "X",
                    "meta": {"name": "default"},
                }
            ]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "x", "internalReference": "default"}]
        )
        client.get = AsyncMock(
            side_effect=_paged(
                [
                    {"error": "not found"},
                    {"error": "not found"},
                ]
            )
        )

        with pytest.raises(UniFiConnectionError, match=r"keys \['error'\]"):
            await get_site_inventory(client, registry, "X")


# --- MSP multi-key aggregation for the list tools (issue #19) ---
# The ``multikey_client`` / ``multikey_registry`` fixtures live in tests/conftest.py so
# every test module shares one multi-key substrate (two keys, disjoint host ownership).


class TestListHostsMultiKey:
    @pytest.mark.asyncio
    async def test_aggregates_hosts_across_all_keys(self, multikey_client, multikey_registry):
        async def _paginate(path, *, key=None):
            return {
                "alpha": [{"id": "h-a", "reportedState": {"hostname": "a"}}],
                "beta": [{"id": "h-b", "reportedState": {"hostname": "b"}}],
            }[key.label]

        multikey_client.paginate = AsyncMock(side_effect=_paginate)

        result = await list_hosts(multikey_client, multikey_registry)
        assert result["_count"] == 2
        assert result["_key_labels"] == ["alpha", "beta"]
        ids = {h["id"]: h["_keyLabel"] for h in result["data"]}
        assert ids == {"h-a": "alpha", "h-b": "beta"}
        assert "errors" not in result

    @pytest.mark.asyncio
    async def test_partial_failure_returns_healthy_key_and_errors(
        self, multikey_client, multikey_registry
    ):
        async def _paginate(path, *, key=None):
            if key.label == "beta":
                raise UniFiConnectionError("HTTP 401 from GET /v1/hosts")
            return [{"id": "h-a", "reportedState": {"hostname": "a"}}]

        multikey_client.paginate = AsyncMock(side_effect=_paginate)

        result = await list_hosts(multikey_client, multikey_registry)
        assert result["_count"] == 1
        assert result["data"][0]["_keyLabel"] == "alpha"
        assert "errors" in result
        assert any("beta" in e for e in result["errors"])

    @pytest.mark.asyncio
    async def test_all_keys_fail_raises(self, multikey_client, multikey_registry):
        multikey_client.paginate = AsyncMock(
            side_effect=UniFiConnectionError("HTTP 401 from GET /v1/hosts")
        )
        with pytest.raises(RuntimeError, match="All 2 API key"):
            await list_hosts(multikey_client, multikey_registry)

    @pytest.mark.asyncio
    async def test_gps_survives_in_multikey_mode(self, multikey_client, multikey_registry):
        async def _paginate(path, *, key=None):
            return [{"id": f"h-{key.label}", "reportedState": {"hostname": "x", "latitude": 1.0}}]

        multikey_client.paginate = AsyncMock(side_effect=_paginate)

        # Data-survival: aggregated host records carry coordinates through unchanged.
        result = await list_hosts(multikey_client, multikey_registry)
        assert all(h["reportedState"]["latitude"] == 1.0 for h in result["data"])


class TestListSitesMultiKey:
    @pytest.mark.asyncio
    async def test_aggregates_sites_across_all_keys(self, multikey_client, multikey_registry):
        async def _paginate(path, *, key=None):
            return {
                "alpha": [{"siteId": "s-a", "siteName": "Alpha HQ"}],
                "beta": [{"siteId": "s-b", "siteName": "Beta HQ"}],
            }[key.label]

        multikey_client.paginate = AsyncMock(side_effect=_paginate)

        result = await list_sites(multikey_client, multikey_registry)
        assert result["_count"] == 2
        assert result["_key_labels"] == ["alpha", "beta"]
        labels = {s["siteId"]: s["_keyLabel"] for s in result["data"]}
        assert labels == {"s-a": "alpha", "s-b": "beta"}


class TestListAllSitesAggregatedMultiKey:
    @pytest.mark.asyncio
    async def test_aggregates_across_all_keys(self, multikey_client, multikey_registry):
        async def _get(path, *, key=None, params=None):
            return {
                "alpha": {"data": [{"id": "s-a", "name": "Alpha"}]},
                "beta": {"data": [{"id": "s-b", "name": "Beta"}]},
            }[key.label]

        multikey_client.get = AsyncMock(side_effect=_get)

        result = await list_all_sites_aggregated(multikey_client, multikey_registry)
        assert result["_count"] == 2
        assert result["_key_labels"] == ["alpha", "beta"]
        labels = {s["id"]: s["_keyLabel"] for s in result["data"]}
        assert labels == {"s-a": "alpha", "s-b": "beta"}

    @pytest.mark.asyncio
    async def test_partial_failure_surfaces_errors(self, multikey_client, multikey_registry):
        async def _get(path, *, key=None, params=None):
            if key.label == "alpha":
                raise UniFiConnectionError("HTTP 500")
            return {"data": [{"id": "s-b", "name": "Beta"}]}

        multikey_client.get = AsyncMock(side_effect=_get)

        result = await list_all_sites_aggregated(multikey_client, multikey_registry)
        assert result["_count"] == 1
        assert result["data"][0]["_keyLabel"] == "beta"
        assert "errors" in result


@respx.mock
class TestNamespaceURLPinning:
    """Pin the EXACT Site Manager URL each tool builds.

    All five families were migrated /ea/ -> /v1/ in place. These tests assert
    the precise path (including the /v1/ prefix) so a future refactor that
    silently reverts a call site to /ea/ (or drifts the namespace any other
    way) fails at Tier 1 rather than in a live run. Each test also asserts the
    path does NOT start with /ea/ as a belt-and-suspenders guard.
    """

    @pytest.mark.asyncio
    async def test_list_hosts_calls_v1_hosts(self, client, registry):
        client.get = AsyncMock(return_value={"data": [], "nextToken": None})
        await list_hosts(client, registry)
        client.get.assert_awaited_once()
        path = client.get.call_args.args[0]
        assert path == "/v1/hosts"
        assert not path.startswith("/ea/")

    @pytest.mark.asyncio
    async def test_get_host_calls_v1_hosts_id(self, client, registry):
        registry.resolve_key_for_host = AsyncMock(return_value=None)
        registry.resolve_host_id = AsyncMock(return_value="host-xyz")
        client.get = AsyncMock(return_value={"data": {"id": "host-xyz"}})
        await get_host(client, registry, "host-xyz")
        path = client.get.call_args.args[0]
        assert path == "/v1/hosts/host-xyz"
        assert not path.startswith("/ea/")

    @pytest.mark.asyncio
    async def test_list_sites_calls_v1_sites(self, client, registry):
        client.get = AsyncMock(return_value={"data": [], "nextToken": None})
        await list_sites(client, registry)
        client.get.assert_awaited_once()
        path = client.get.call_args.args[0]
        assert path == "/v1/sites"
        assert not path.startswith("/ea/")

    @pytest.mark.asyncio
    async def test_list_devices_calls_v1_devices(self, client, registry):
        client.get = AsyncMock(return_value={"data": [], "nextToken": None})
        await list_devices(client, registry)
        client.get.assert_awaited_once()
        path = client.get.call_args.args[0]
        assert path == "/v1/devices"
        assert not path.startswith("/ea/")

    @pytest.mark.asyncio
    async def test_get_isp_metrics_calls_v1_isp_metrics(self, client):
        client.get = AsyncMock(return_value={"data": []})
        await get_isp_metrics(client, "5m")
        path = client.get.call_args.args[0]
        assert path == "/v1/isp-metrics/5m"
        assert not path.startswith("/ea/")

    @pytest.mark.asyncio
    async def test_query_isp_metrics_calls_v1_isp_metrics_query(self, client):
        client.post = AsyncMock(return_value={"data": []})
        await query_isp_metrics(client, "1h", sites=[{"hostId": "h1", "siteId": "s1"}])
        path = client.post.call_args.args[0]
        assert path == "/v1/isp-metrics/1h/query"
        assert not path.startswith("/ea/")

    @pytest.mark.asyncio
    async def test_list_sdwan_configs_calls_v1_sd_wan_configs(self, client):
        client.get = AsyncMock(return_value={"data": [], "nextToken": None})
        await list_sdwan_configs(client)
        client.get.assert_awaited_once()
        path = client.get.call_args.args[0]
        assert path == "/v1/sd-wan-configs"
        assert not path.startswith("/ea/")

    @pytest.mark.asyncio
    async def test_get_sdwan_config_calls_v1_sd_wan_configs_id(self, client):
        client.get = AsyncMock(return_value={"data": {"id": "cfg1"}})
        await get_sdwan_config(client, "cfg1")
        path = client.get.call_args.args[0]
        assert path == "/v1/sd-wan-configs/cfg1"
        assert not path.startswith("/ea/")

    @pytest.mark.asyncio
    async def test_get_sdwan_config_status_calls_v1_sd_wan_configs_id_status(self, client):
        client.get = AsyncMock(return_value={"data": {"status": "active"}})
        await get_sdwan_config_status(client, "cfg1")
        path = client.get.call_args.args[0]
        assert path == "/v1/sd-wan-configs/cfg1/status"
        assert not path.startswith("/ea/")

    @pytest.mark.asyncio
    async def test_no_ea_paths_remain_in_site_manager_module(self):
        """Source-level guard: the migrated module must contain no /ea/ call sites."""
        import inspect

        import unifi_fabric.families.site_manager.site_manager as sm_mod

        src = inspect.getsource(sm_mod)
        ea = "/ea/"
        for family in ("hosts", "sites", "devices", "isp-metrics", "sd-wan-configs"):
            assert (ea + family + '"') not in src
            assert (ea + family + "/") not in src


class TestProxySiteMappingNeverGuesses:
    """A Site Manager site maps to a console site only by internalReference or a unique
    label; otherwise it raises listing the console's sites (no single-site guess)."""

    @pytest.mark.asyncio
    async def test_single_site_console_without_a_match_raises_with_choices(self, client, registry):
        registry.get_ea_sites = AsyncMock(
            return_value=[{"hostId": "host-h1", "siteId": "s1", "meta": {"name": "branch"}}]
        )
        registry.get_sites = AsyncMock(
            return_value=[{"id": _UUID_SITE, "description": "HQ", "internalReference": "default"}]
        )
        with pytest.raises(ValueError) as exc:
            await get_site_inventory(client, registry, "s1")
        msg = str(exc.value)
        assert "does not map to exactly one site" in msg
        assert f"HQ (id={_UUID_SITE}, internalReference=default)" in msg

    @pytest.mark.asyncio
    async def test_health_summary_never_guesses_the_slug(self, client, registry):
        # Matched by label, but the console reports no internalReference: the Classic
        # REST slug is unknown and is not taken from the Site Manager meta.name.
        registry.get_ea_sites = AsyncMock(
            return_value=[
                {"hostId": "host-h1", "siteId": "s1", "meta": {"name": "default", "desc": "HQ"}}
            ]
        )
        registry.get_sites = AsyncMock(return_value=[{"id": _UUID_SITE, "description": "HQ"}])
        client.get = AsyncMock()
        with pytest.raises(ValueError) as exc:
            await get_site_health_summary(client, registry, "s1")
        msg = str(exc.value)
        assert "has no internalReference" in msg
        assert f"Console sites: HQ (id={_UUID_SITE}, internalReference=None)" in msg
        client.get.assert_not_called()


# ---------------------------------------------------------------------------
# list_all_clients' incompleteReason renders upstream host and site names through the
# redaction helper (upstream_error_value), so UNIFI_REDACT_SECRETS masks a credential pair an
# upstream name carries; with redaction off the names stay verbatim.


HOST_ID = "0000000000000000000000000000000000000000000000000000000000AA0001:0000000001"
SITE_ID = "00000000-0000-4000-8000-0000000000a1"
SECRET = "synthetic-hunter2"
HOST_NAME = f"edge password={SECRET}"
SITE_NAME = f"branch token={SECRET}"


class _CappedRegistry:
    def __init__(self, client: UniFiClient) -> None:
        self._client = client

    async def get_ea_sites(self, *, key: Any = None) -> list[dict[str, Any]]:
        return [{"hostId": HOST_ID, "siteId": "site-a"}]

    async def get_hosts(self, *, key: Any = None) -> list[dict[str, Any]]:
        return [{"id": HOST_ID, "reportedState": {"hostname": HOST_NAME}}]

    async def get_sites(self, host_id: str, *, key: Any = None) -> FetchedRecords:
        assert host_id == HOST_ID
        return FetchedRecords([{"id": SITE_ID, "name": SITE_NAME}], "page cap reached")


@pytest.fixture
def capped_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    async def collect_offset(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "items": [],
            "incomplete": True,
            "incompleteReason": "page cap reached",
            "envelope": {},
        }

    monkeypatch.setattr(aggregation, "collect_offset", collect_offset)


@pytest.mark.usefixtures("capped_clients")
async def test_incomplete_reason_masks_upstream_names_under_redaction() -> None:
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=True))
    result = await aggregation._list_all_clients_fleet(client, _CappedRegistry(client))
    reason = result["incompleteReason"]
    assert result["incomplete"] is True
    # Both interpolation sites: the console's capped site list and the site's capped drain.
    assert "site list: page cap reached" in reason
    assert reason.count("page cap reached") == 2
    assert SECRET not in reason, reason
    assert HOST_ID in reason


@pytest.mark.usefixtures("capped_clients")
async def test_incomplete_reason_keeps_upstream_names_without_redaction() -> None:
    client = UniFiClient(Settings(api_key="k" * 24, redact_secrets=False))
    result = await aggregation._list_all_clients_fleet(client, _CappedRegistry(client))
    reason = result["incompleteReason"]
    assert f"{HOST_ID} ({HOST_NAME}) site list: page cap reached" in reason
    assert f"{HOST_ID}/{SITE_NAME}: page cap reached" in reason
