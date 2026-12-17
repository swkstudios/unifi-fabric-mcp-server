"""Multi-key routing tests for per-host tools (network / clients / device_mgmt / protect).

Why this file exists
--------------------
``Registry.resolve_key_for_host`` (issue #19) knows which configured API key OWNS a given
host. The **per-host** tools are now wired to it: each resolves the owning key first and
threads it through host/site resolution *and* the data request, so a host owned by a
non-first ("beta") key routes on the beta credential instead of silently riding the
default (first) key — the exact production bug an external user hit, and the exact bug a
single-key test can never see.

These tests assert the CORRECT end-state directly: a per-host tool acting on a host owned
by the non-first ("beta") key sends its data request on the beta key; a host owned by the
first ("alpha") key rides alpha. The registry's per-key host caches are seeded so
``resolve_key_for_host`` resolves the owner without any live ``/v1/hosts`` fetch, isolating
the assertion to *which key the data request carries*.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from tests.conftest import MULTIKEY_HOSTS_BY_LABEL
from unifi_fabric import client as client_module
from unifi_fabric.client import UniFiClient
from unifi_fabric.config import APIKeyConfig
from unifi_fabric.families.clients.clients import _list_clients
from unifi_fabric.families.devices.device_mgmt import _list_site_devices
from unifi_fabric.families.hotspot.hotspot import _list_hotspot_operators
from unifi_fabric.families.innerspace.innerspace import get_innerspace_project
from unifi_fabric.families.network.firewall_proxy import list_acl_rules
from unifi_fabric.families.network.network import list_networks
from unifi_fabric.families.network.network_services_proxy import list_traffic_matching_lists
from unifi_fabric.families.protect.protect import list_cameras
from unifi_fabric.families.protect.protect_private import clear_sensor_tamper
from unifi_fabric.families.protect.recognition import get_recognition_group_counts
from unifi_fabric.families.site_manager.site_manager import get_host
from unifi_fabric.families.statistics.statistics import _get_site_statistics
from unifi_fabric.families.vpn.vpn import _create_site_to_site_tunnel
from unifi_fabric.registry import FetchedRecords, Registry
from unifi_fabric.shared_shapes import _keys

# A host owned by the NON-FIRST (beta) key, and a synthetic UUID site on it.
_BETA_HOST_ID = "console-beta-1"
_BETA_SITE_UUID = "bbbbbbbb-0000-4000-8000-000000000001"
_ALPHA_HOST_ID = "console-alpha-1"


async def _seed_host_caches(client: UniFiClient, registry: Registry) -> None:
    """Prime each key's host cache so ``resolve_key_for_host`` resolves the owner offline."""
    for label, hosts in MULTIKEY_HOSTS_BY_LABEL.items():
        await registry.set_hosts(hosts, key=client.get_key_by_label(label))


def _capture_key_on_get(client: UniFiClient) -> dict[str, list[APIKeyConfig | None]]:
    """Replace client.get with a capturing stub; return the dict it records the key into."""
    captured: dict[str, list[APIKeyConfig | None]] = {}

    async def _get(path, *, key=None, params=None):
        captured.setdefault("key", []).append(key)
        return {"data": []}

    client.get = AsyncMock(side_effect=_get)
    return captured


def _capture_key_on(client: UniFiClient, method: str) -> dict[str, list[APIKeyConfig | None]]:
    """Replace an arbitrary client method with a capturing stub (records the ``key`` kwarg)."""
    captured: dict[str, list[APIKeyConfig | None]] = {}

    async def _call(path, *args, key=None, **kwargs):
        captured.setdefault("key", []).append(key)
        return {"data": []}

    setattr(client, method, AsyncMock(side_effect=_call))
    return captured


def _stub_resolution(registry: Registry, host_id: str) -> None:
    """Pin host/site resolution so the test isolates *which key* the data request rides."""
    registry.resolve_host_id = AsyncMock(return_value=host_id)
    registry.resolve_site_id = AsyncMock(return_value=_BETA_SITE_UUID)
    registry.resolve_site_slug = AsyncMock(return_value="default")


def _assert_rode(captured: dict[str, list[APIKeyConfig | None]], label: str) -> None:
    keys = captured.get("key", [])
    assert keys, "no data request was captured"
    assert all(key is not None and key.label == label for key in keys), keys


async def test_list_networks_routes_to_owning_key(multikey_client, multikey_registry):
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _BETA_HOST_ID)
    captured = _capture_key_on_get(multikey_client)
    await list_networks(multikey_client, multikey_registry, "Beta-Branch", "Default")
    _assert_rode(captured, "beta")


async def test_list_clients_routes_to_owning_key(multikey_client, multikey_registry):
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _BETA_HOST_ID)
    captured = _capture_key_on_get(multikey_client)
    await _list_clients(multikey_client, multikey_registry, "Beta-Branch", "Default")
    _assert_rode(captured, "beta")


async def test_list_site_devices_routes_to_owning_key(multikey_client, multikey_registry):
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _BETA_HOST_ID)
    captured = _capture_key_on_get(multikey_client)
    await _list_site_devices(multikey_client, multikey_registry, "Beta-Branch", "Default")
    _assert_rode(captured, "beta")


async def test_list_cameras_routes_to_owning_key(multikey_client, multikey_registry):
    # Protect cameras are per-host (no site), but the routing requirement is identical.
    await _seed_host_caches(multikey_client, multikey_registry)
    multikey_registry.resolve_host_id = AsyncMock(return_value=_BETA_HOST_ID)
    captured = _capture_key_on_get(multikey_client)
    await list_cameras(multikey_client, multikey_registry, "Beta-Branch")
    _assert_rode(captured, "beta")


async def test_guarded_tamper_read_and_post_use_the_same_owning_key(
    multikey_client, multikey_registry
):
    await _seed_host_caches(multikey_client, multikey_registry)
    sensor_id = "0000000000000000000000aa"

    def response(method, _url, **_kwargs):
        body = {"id": sensor_id, "isTampered": False} if method == "GET" else {"saved": True}
        return httpx.Response(200, json=body)

    multikey_client.request = AsyncMock(side_effect=response)
    result = await clear_sensor_tamper(
        multikey_client, multikey_registry, _BETA_HOST_ID, sensor_id, require_clear_state=True
    )
    sensor_url = f"/v1/connector/consoles/{_BETA_HOST_ID}/proxy/protect/api/sensors/{sensor_id}"
    requests = multikey_client.request.await_args_list
    assert [call.args for call in requests] == [
        ("GET", sensor_url),
        ("POST", sensor_url + "/clear-tamper-flag"),
        ("GET", sensor_url),
    ]
    beta = multikey_client.get_key_by_label("beta")
    assert all(call.kwargs["key"] is beta for call in requests)
    assert result["body"] == {"saved": True}


@pytest.mark.parametrize("guard", ["require_exact_target", "require_clear_state"])
@pytest.mark.parametrize("readback", ["moved-resolution", "wrong-record", "http-error"])
async def test_guarded_tamper_only_attaches_readback_from_the_post_target(
    multikey_client, multikey_registry, guard, readback
):
    sensor_id = "0000000000000000000000aa"
    sensor_url = f"/v1/connector/consoles/{_BETA_HOST_ID}/proxy/protect/api/sensors/{sensor_id}"
    beta = multikey_client.get_key_by_label("beta")
    alpha = multikey_client.get_key_by_label("alpha")
    posted = False

    async def resolve_console(_host, *, key):
        return _ALPHA_HOST_ID if key is alpha else _BETA_HOST_ID

    async def resolve_key(_host):
        return alpha if posted and readback == "moved-resolution" else beta

    def response(method, url, **kwargs):
        nonlocal posted
        if method == "POST":
            posted = True
            return httpx.Response(200, json={"saved": True})
        if posted and readback == "http-error":
            return httpx.Response(408, json={"error": "readback unavailable"})
        ident = "0000000000000000000000bb" if posted and readback == "wrong-record" else sensor_id
        return httpx.Response(200, json={"id": ident, "isTampered": False, "route": url})

    multikey_registry.resolve_host_id = AsyncMock(side_effect=resolve_console)
    multikey_registry.resolve_key_for_host = AsyncMock(side_effect=resolve_key)
    multikey_client.request = AsyncMock(side_effect=response)

    result = await clear_sensor_tamper(
        multikey_client, multikey_registry, _BETA_HOST_ID, sensor_id, **{guard: True}
    )

    requests = multikey_client.request.await_args_list
    expected = [("POST", sensor_url + "/clear-tamper-flag"), ("GET", sensor_url)]
    if guard == "require_clear_state":
        expected.insert(0, ("GET", sensor_url))
    assert [call.args for call in requests] == expected
    assert all(call.kwargs["key"] is beta for call in requests)
    assert result["status"] == 200 and result["body"] == {"saved": True}
    assert "_writeFailed" not in result
    if readback == "moved-resolution":
        assert result["_readAfter"]["body"]["route"] == sensor_url
        assert "readAfterError" not in result
    else:
        assert result["_readAfter"] is None
        assert result["_verified"] is None
        expected_error = "bound sensor record" if readback == "wrong-record" else "HTTP 408"
        assert expected_error in result["readAfterError"]


async def test_alpha_owned_host_routes_to_alpha(multikey_client, multikey_registry):
    # The first/default key still wins for a host it owns — routing is by ownership,
    # not a blanket "always use the last key".
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _ALPHA_HOST_ID)
    captured = _capture_key_on_get(multikey_client)
    await list_networks(multikey_client, multikey_registry, "Alpha-HQ", "Default")
    _assert_rode(captured, "alpha")


async def test_unknown_host_fails_fast_listing_every_key(multikey_client, multikey_registry):
    # A host no configured key claims fails fast BEFORE any upstream data call, listing
    # every console across all keys (not just the default key's consoles).
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, "console-unknown")
    captured = _capture_key_on_get(multikey_client)
    with pytest.raises(ValueError) as exc:
        await list_networks(multikey_client, multikey_registry, "Ghost-Console", "Default")
    msg = str(exc.value)
    assert "unknown host 'Ghost-Console'; valid (all API keys):" in msg
    assert "console-alpha-1" in msg and "console-beta-1" in msg
    assert "key" not in captured


async def test_unknown_host_error_names_each_keys_incomplete_console_list(
    multikey_client, multikey_registry
):
    # A key whose console list stopped at the opt-in page cap may own the host past the
    # cap: the unknown-host error says so for that key, so the choices are not read as
    # complete.
    await _seed_host_caches(multikey_client, multikey_registry)
    # The beta list stopped short: the list itself carries the reason.
    multikey_registry._hosts["beta"] = FetchedRecords(  # noqa: SLF001
        MULTIKEY_HOSTS_BY_LABEL["beta"], "page cap of 2 reached"
    )
    with pytest.raises(ValueError) as exc:
        await multikey_registry.resolve_key_for_host("Ghost-Console")
    msg = str(exc.value)
    assert "valid (all API keys):" in msg
    assert "API key 'beta' (the console list is incomplete: page cap of 2 reached)" in msg
    assert "API key 'alpha' (the console list" not in msg


# --- Remaining per-host modules ---------------------------------------------
# Each of the eight modules below now resolves the owning key first and threads it through
# its data request, exactly like the four modules fixed earlier. A beta-owned host must
# therefore ride the beta credential; a single-key deployment (resolve_key_for_host -> None)
# is structurally unaffected and is proven separately by every module's own unit suite.


async def test_list_acl_rules_routes_to_owning_key(multikey_client, multikey_registry):
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _BETA_HOST_ID)
    captured = _capture_key_on(multikey_client, "get")
    await list_acl_rules(multikey_client, multikey_registry, "Beta-Branch", "Default")
    _assert_rode(captured, "beta")


async def test_list_traffic_matching_lists_routes_to_owning_key(multikey_client, multikey_registry):
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _BETA_HOST_ID)
    captured = _capture_key_on(multikey_client, "get")
    await list_traffic_matching_lists(multikey_client, multikey_registry, "Beta-Branch", "Default")
    _assert_rode(captured, "beta")


async def test_create_site_to_site_tunnel_routes_to_owning_key(multikey_client, multikey_registry):
    # A write tool: the owning key must carry the mutating POST, not just reads.
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _BETA_HOST_ID)
    captured = _capture_key_on(multikey_client, "post")
    await _create_site_to_site_tunnel(
        multikey_client,
        multikey_registry,
        "Beta-Branch",
        "Default",
        {"name": "t", "vpn_type": "openvpn-vpn"},
    )
    _assert_rode(captured, "beta")


async def test_list_hotspot_operators_routes_to_owning_key(multikey_client, multikey_registry):
    # Classic-REST (site_slug) tool: routing requirement is identical.
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _BETA_HOST_ID)
    captured = _capture_key_on(multikey_client, "get")
    await _list_hotspot_operators(multikey_client, multikey_registry, "Beta-Branch", "Default")
    _assert_rode(captured, "beta")


async def test_recognition_counts_routes_to_owning_key(multikey_client, multikey_registry):
    # Recognition tools are per-host (no site), like Protect cameras.
    await _seed_host_caches(multikey_client, multikey_registry)
    multikey_registry.resolve_host_id = AsyncMock(return_value=_BETA_HOST_ID)
    captured = _capture_key_on(multikey_client, "get")
    await get_recognition_group_counts(multikey_client, multikey_registry, "Beta-Branch", "face")
    _assert_rode(captured, "beta")


async def test_site_statistics_routes_to_owning_key(multikey_client, multikey_registry):
    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _BETA_HOST_ID)
    captured = _capture_key_on(multikey_client, "get")
    await _get_site_statistics(multikey_client, multikey_registry, "Beta-Branch", "Default")
    _assert_rode(captured, "beta")


async def test_get_host_routes_to_owning_key(multikey_client, multikey_registry):
    # get_host reads Site Manager /v1/hosts/{id}, which only the owning key can see.
    await _seed_host_caches(multikey_client, multikey_registry)
    multikey_registry.resolve_host_id = AsyncMock(return_value=_BETA_HOST_ID)
    captured = _capture_key_on(multikey_client, "get")
    await get_host(multikey_client, multikey_registry, "Beta-Branch")
    _assert_rode(captured, "beta")


async def test_innerspace_project_routes_to_owning_key(multikey_client, multikey_registry):
    # InnerSpace is per-host (no site); the project fetch must ride the owning key.
    await _seed_host_caches(multikey_client, multikey_registry)
    multikey_registry.resolve_host_id = AsyncMock(return_value=_BETA_HOST_ID)
    captured: dict[str, list[APIKeyConfig | None]] = {}

    async def _get(path, *, key=None, params=None):
        captured.setdefault("key", []).append(key)
        return {"data": {"shapes": [], "plans": [], "products": [], "wallTypes": []}}

    multikey_client.get = AsyncMock(side_effect=_get)  # type: ignore[method-assign]
    await get_innerspace_project(multikey_client, multikey_registry, "Beta-Branch")
    _assert_rode(captured, "beta")


async def test_integration_device_tags_routes_to_owning_key(multikey_client, multikey_registry):
    from unifi_fabric.families.network.network import list_integration_device_tags

    await _seed_host_caches(multikey_client, multikey_registry)
    _stub_resolution(multikey_registry, _BETA_HOST_ID)
    captured = _capture_key_on_get(multikey_client)
    await list_integration_device_tags(multikey_client, multikey_registry, "Beta-Branch", "Default")
    _assert_rode(captured, "beta")


# ---------------------------------------------------------------------------
# Per-key failures of the multi-key helpers render through the shared ``key_error`` path.
#
# ``fan_out_scopes`` and ``first_success`` report each failed key's exception. They must
# render it as :func:`unifi_fabric.shared_shapes._keys.key_error` does (through
# ``upstream_error_text``), so a response body an exception carries has its credential
# fields masked under ``UNIFI_REDACT_SECRETS``, exactly like every other per-key error.


SENTINEL = "synthetic-per-key-SENTINEL"
BODY = json.dumps({"x_passphrase": SENTINEL})
SCOPES: list[tuple[str | None, Any]] = [("alpha", "key-a"), ("beta", "key-b")]


def _failure() -> Exception:
    return client_module.UniFiConnectionError(f"GET /v1/hosts: HTTP 500 {BODY}")


async def _alpha_fails(key: Any) -> str:
    if key == "key-a":
        raise _failure()
    return "ok"


async def _every_key_fails(_key: Any) -> str:
    raise _failure()


def _multi_key_client() -> Any:
    keys = {"alpha": "key-a", "beta": "key-b"}
    return SimpleNamespace(
        list_key_labels=lambda: list(keys), get_key_by_label=lambda label: keys[label]
    )


async def test_fan_out_scopes_masks_a_failed_keys_body(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    results, errors, multi = await _keys.fan_out_scopes(SCOPES, _alpha_fails)
    assert multi and results == [("beta", "ok")]
    assert errors == [_keys.key_error("alpha", _failure())]
    assert errors[0].startswith("alpha: GET /v1/hosts: HTTP 500 ")
    assert SENTINEL not in errors[0] and "REDACTED" in errors[0]


async def test_fan_out_scopes_masks_every_body_when_all_keys_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    with pytest.raises(RuntimeError) as caught:
        await _keys.fan_out_scopes(SCOPES, _every_key_fails)
    text = str(caught.value)
    assert text.startswith("All 2 API keys failed: alpha: GET /v1/hosts: HTTP 500 ")
    assert SENTINEL not in text and text.count("REDACTED") == 2


async def test_first_success_masks_every_body_when_no_key_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("UNIFI_REDACT_SECRETS", "1")
    with pytest.raises(RuntimeError) as caught:
        await _keys.first_success(_multi_key_client(), None, _every_key_fails)
    text = str(caught.value)
    assert text.startswith("No configured API key could serve this request (alpha: GET /v1/hosts")
    assert SENTINEL not in text and text.count("REDACTED") == 2


async def test_with_redaction_off_the_per_key_text_is_the_exception_text() -> None:
    _results, errors, _multi = await _keys.fan_out_scopes(SCOPES, _alpha_fails)
    assert errors == [f"alpha: {_failure()}"]
    with pytest.raises(RuntimeError) as caught:
        await _keys.first_success(_multi_key_client(), None, _every_key_fails)
    assert str(caught.value) == (
        f"No configured API key could serve this request (alpha: {_failure()}; beta: {_failure()})"
    )
