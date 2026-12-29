"""Multi-key HTTP 403 fallback for Site Manager tools and resolve_key_for_host."""

from __future__ import annotations

import httpx
import pytest
import respx

from unifi_fabric.client import UniFiClient
from unifi_fabric.config import APIKeyConfig, Settings
from unifi_fabric.families.site_manager import aggregation
from unifi_fabric.families.site_manager.site_manager import (
    get_site_health_summary,
    get_site_inventory,
    search_across_sites,
)
from unifi_fabric.registry import Registry

HOST_ID = "0000000000000000000000000000000000000000000000000000000000AA0001:0000000001"
SITE_UUID = "00000000-0000-4000-8000-0000000000a1"
EA_SITE_ID = "ea-site-1"
KEY_A = "key-alpha-0000000000000000"
KEY_B = "key-beta-00000000000000000"


def _make_client() -> tuple[UniFiClient, Registry]:
    settings = Settings(
        api_keys=[
            APIKeyConfig(key=KEY_A, label="alpha"),
            APIKeyConfig(key=KEY_B, label="beta"),
        ]
    )
    client = UniFiClient(settings)
    registry = Registry(client, ttl_seconds=900)
    return client, registry


def _mock_two_key_console(router: respx.Router) -> dict[str, list[str]]:
    """Key A and Key B both see HOST_ID in /v1/hosts and /v1/sites.

    Key A returns HTTP 403 on all connector proxy routes; Key B succeeds.
    """
    proxy_keys: dict[str, list[str]] = {}

    def _hosts(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "id": HOST_ID,
                        "reportedState": {"hostname": "branch-gw"},
                    }
                ]
            },
        )

    def _ea_sites(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "hostId": HOST_ID,
                        "siteId": EA_SITE_ID,
                        "meta": {"name": "default", "desc": "Branch Office"},
                    }
                ]
            },
        )

    def _proxy_handler(route_name: str, payload: dict) -> callable:
        def _handle(req: httpx.Request) -> httpx.Response:
            used = "alpha" if req.headers.get("x-api-key") == KEY_A else "beta"
            proxy_keys.setdefault(route_name, []).append(used)
            if used == "alpha":
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json=payload)

        return _handle

    router.get("https://api.ui.com/v1/hosts").mock(side_effect=_hosts)
    router.get("https://api.ui.com/v1/sites").mock(side_effect=_ea_sites)
    router.get(
        f"https://api.ui.com/v1/connector/consoles/{HOST_ID}/proxy/network/integration/v1/sites"
    ).mock(
        side_effect=_proxy_handler(
            "sites",
            {
                "data": [
                    {
                        "id": SITE_UUID,
                        "internalReference": "default",
                        "name": "Branch Office",
                    }
                ],
                "totalCount": 1,
                "count": 1,
                "offset": 0,
            },
        )
    )
    router.get(
        f"https://api.ui.com/v1/connector/consoles/{HOST_ID}/proxy/network/api/s/default/stat/health"
    ).mock(
        side_effect=_proxy_handler(
            "health",
            {"meta": {"rc": "ok"}, "data": [{"subsystem": "wan", "status": "ok"}]},
        )
    )
    router.get(
        f"https://api.ui.com/v1/connector/consoles/{HOST_ID}/proxy/network/integration/v1/sites/{SITE_UUID}/devices"
    ).mock(
        side_effect=_proxy_handler(
            "devices",
            {
                "data": [{"id": "dev-1", "name": "AP-Lobby", "model": "U7-Pro"}],
                "totalCount": 1,
                "count": 1,
                "offset": 0,
            },
        )
    )
    router.get(
        f"https://api.ui.com/v1/connector/consoles/{HOST_ID}/proxy/network/integration/v1/sites/{SITE_UUID}/clients"
    ).mock(
        side_effect=_proxy_handler(
            "clients",
            {
                "data": [{"id": "cli-1", "name": "Alice-Laptop", "ipAddress": "10.0.0.5"}],
                "totalCount": 1,
                "count": 1,
                "offset": 0,
            },
        )
    )
    return proxy_keys


@pytest.mark.asyncio
async def test_resolve_key_for_host_records_console_owners() -> None:
    client, registry = _make_client()
    try:
        with respx.mock(assert_all_called=False) as router:
            _mock_two_key_console(router)
            key = await registry.resolve_key_for_host(HOST_ID)
            assert key is not None
            assert key.label == "alpha"
            owners = client.console_keys.owners(HOST_ID, client._key_configs())
            assert owners == ("alpha", "beta")
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_get_site_health_summary_falls_back_on_403() -> None:
    client, registry = _make_client()
    try:
        with respx.mock(assert_all_called=False) as router:
            calls = _mock_two_key_console(router)
            result = await get_site_health_summary(client, registry, EA_SITE_ID)
            assert result["data"] == [{"subsystem": "wan", "status": "ok"}]
            assert "beta" in calls["sites"]
            assert "beta" in calls["health"]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_get_site_inventory_falls_back_on_403() -> None:
    client, registry = _make_client()
    try:
        with respx.mock(assert_all_called=False) as router:
            calls = _mock_two_key_console(router)
            result = await get_site_inventory(client, registry, EA_SITE_ID)
            assert result["_deviceCount"] == 1
            assert result["_clientCount"] == 1
            assert "beta" in calls["sites"]
            assert "beta" in calls["devices"]
            assert "beta" in calls["clients"]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_search_across_sites_falls_back_on_403() -> None:
    client, registry = _make_client()
    try:
        with respx.mock(assert_all_called=False) as router:
            calls = _mock_two_key_console(router)
            result = await search_across_sites(client, registry, "AP-Lobby")
            assert result["_sitesSearched"] == 1
            assert result["_count"] == 1
            assert result["data"][0]["name"] == "AP-Lobby"
            assert "errors" not in result
            assert "_skipped" not in result
            assert "beta" in calls["sites"]
            assert "beta" in calls["devices"]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_list_all_clients_falls_back_on_403() -> None:
    client, registry = _make_client()
    try:
        with respx.mock(assert_all_called=False) as router:
            calls = _mock_two_key_console(router)
            result = await aggregation._list_all_clients_fleet(client, registry)
            assert result["_count"] == 1
            assert result["data"][0]["name"] == "Alice-Laptop"
            assert "errors" not in result
            assert "_skipped" not in result
            assert "beta" in calls["sites"]
            assert "beta" in calls["clients"]
    finally:
        await client.close()
