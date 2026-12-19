"""Records re-keyed by Network 11 still resolve by their earlier id, held as ``legacy_id``."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from tests import upstream_harness as uh
from unifi_fabric import header_credentials, policy, server
from unifi_fabric.client import UniFiConnectionError
from unifi_fabric.families.clients.client_records import _resolve_network_id
from unifi_fabric.families.devices import switch_port_overrides as spo
from unifi_fabric.families.network import network_routing_topology as topology
from unifi_fabric.families.network import network_services_proxy as proxy
from unifi_fabric.families.network.site_admin import _select_site
from unifi_fabric.registry import Registry
from unifi_fabric.shared_shapes._classic_objects import (
    native_legacy_id,
    require_listed_record,
    select_classic_record,
)

NATIVE = "1" * 24
LEGACY = "2" * 24
OTHER = "3" * 24
EXTERNAL = "00000000-0000-4000-9000-000000000001"
SITE_UUID = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
NET = {"_id": NATIVE, "legacy_id": LEGACY, "external_id": EXTERNAL, "name": "lab", "vlan": 20}
NET_B = {"_id": OTHER, "name": "guest", "vlan": 30}


def classic(*rows):
    return {"meta": {"rc": "ok"}, "data": [dict(r) for r in rows]}


def reader(*rows):
    client = AsyncMock()
    client.get = AsyncMock(return_value=classic(*rows))
    return client


async def _require(rows, wanted):
    record = await require_listed_record(
        reader(*rows), "/rest/networkconf", wanted, key=None, kind="Network", list_tool="list"
    )
    return record["_id"]


async def _selectors(rows, wanted):
    """``wanted`` resolved by every network selector."""
    return [
        await _resolve_network_id(reader(*rows), "h", "default", wanted, key=None),
        proxy._classic_networkconf_id(list(rows), "native_networkconf_id", wanted, set()),
        select_classic_record(list(rows), wanted, "Network", "list")["_id"],
        await topology._network_id(reader(*rows), None, "h", "default", wanted),
        await _require(rows, wanted),
    ]


async def test_every_network_selector_resolves_a_legacy_id_to_the_native_id():
    assert await _selectors([NET, NET_B], LEGACY) == [NATIVE] * 5


async def test_a_native_id_outranks_another_records_legacy_id():
    shadow = {"_id": OTHER, "legacy_id": NATIVE, "name": "shadow"}
    assert await _selectors([shadow, NET], NATIVE) == [NATIVE] * 5


async def test_an_external_id_outranks_a_legacy_id():
    rows = [{"_id": OTHER, "legacy_id": EXTERNAL, "name": "shadow"}, NET]
    assert select_classic_record(rows, EXTERNAL, "Network", "list")["_id"] == NATIVE
    assert proxy._match_networkconf(rows, EXTERNAL)["_id"] == NATIVE
    assert await topology._network_id(reader(*rows), None, "h", "default", EXTERNAL) == NATIVE


async def test_a_shared_legacy_id_is_ambiguous_and_an_unknown_id_fails():
    twin = {"_id": OTHER, "legacy_id": LEGACY, "name": "twin"}
    with pytest.raises(ValueError, match="ambiguous"):
        await _require([NET, twin], LEGACY)
    with pytest.raises(ValueError, match="ambiguous"):
        proxy._match_networkconf([NET, twin], LEGACY)
    with pytest.raises(ValueError, match="not found"):
        await _require([NET], "4" * 24)


def test_a_body_legacy_id_is_respelt_and_other_bodies_are_kept():
    assert native_legacy_id({"_id": LEGACY, "name": "x"}, NET) == {"_id": NATIVE, "name": "x"}
    for body in ({"_id": EXTERNAL}, {"_id": NATIVE}, {"name": "x"}):
        assert native_legacy_id(body, NET) is body
    assert native_legacy_id({"name": "x"}, NET_B) == {"name": "x"}


async def test_update_wlan_config_writes_the_native_id():
    client = reader(NET)
    client.put = AsyncMock(return_value=classic())
    registry = AsyncMock()
    registry.resolve_host_id.return_value = "h"
    registry.resolve_site_slug.return_value = "default"
    await proxy.update_wlan_config(client, registry, "h", "s", LEGACY, {"_id": LEGACY})
    assert client.put.await_args.args[0].endswith("/rest/wlanconf/" + NATIVE)
    assert client.put.await_args.kwargs["json"] == {"_id": NATIVE}


def test_stored_legacy_references_count_as_their_network_once():
    name_map = proxy._name_map_from_docs([NET, NET_B])
    assert proxy._render_networkconf_id(LEGACY, name_map)["name"] == "lab"
    for field in ("native_networkconf_id", "excluded_networkconf_ids"):
        value = [LEGACY] if field.startswith("excluded") else LEGACY
        tagged = proxy._derive_tagged_networks({field: value}, name_map)
        assert [n["id"] for n in tagged] == [OTHER]
    assert [n["id"] for n in proxy._derive_tagged_networks({}, name_map)] == [NATIVE, OTHER]


@pytest.mark.parametrize(
    ("stored", "exclude", "written"),
    [
        ([LEGACY, OTHER], False, [OTHER]),
        ([LEGACY, OTHER], True, [NATIVE, OTHER]),
        ([OTHER, LEGACY, NATIVE], True, [OTHER, NATIVE]),
        ([OTHER], True, [OTHER, NATIVE]),
    ],
)
async def test_port_profile_exclusion_treats_a_legacy_entry_as_the_network(
    stored, exclude, written
):
    profile = {"_id": "profile-a", "excluded_networkconf_ids": stored}

    async def get(path, **_kw):
        return classic(NET, NET_B) if path.endswith("/networkconf") else classic(profile)

    client = AsyncMock()
    client.get = AsyncMock(side_effect=get)
    client.put = AsyncMock(return_value=classic({**profile, "excluded_networkconf_ids": written}))
    registry = AsyncMock()
    registry.resolve_host_id.return_value = "h"
    registry.resolve_site_slug.return_value = "default"
    tool = proxy.exclude_network_on_port_profile if exclude else proxy.allow_network_on_port_profile
    await tool(client, registry, "h", "s", "profile-a", LEGACY)
    sent = client.put.await_args.kwargs["json"]
    assert sent.get("excluded_networkconf_ids", []) == written


def test_port_override_legacy_ids_are_respelt_without_duplicates():
    updates = {
        1: {"native_networkconf_id": LEGACY, "excluded_networkconf_ids": [LEGACY, NATIVE, OTHER]},
        2: {"native_networkconf_id": "", "name": LEGACY},
    }
    spo._respell_legacy_networks(updates, {NATIVE: "lab", OTHER: "guest"}, [NET, NET_B])
    assert updates == {
        1: {"native_networkconf_id": NATIVE, "excluded_networkconf_ids": [NATIVE, OTHER]},
        2: {"native_networkconf_id": "", "name": LEGACY},
    }


async def test_port_override_write_sends_the_native_network_id(monkeypatch):
    up = uh.FakeUpstream(replay_recordings=False)
    up.overlay.update({"legacy_id": LEGACY, "port_table": [{"port_idx": 2}], "port_overrides": []})
    client = uh.install(monkeypatch, up)
    try:
        await spo._update_switch_port_overrides(
            client,
            server._registry,
            uh.HOST,
            uh.SITE,
            uh.ARG_MAC,
            [{"port_idx": 2, "native_networkconf_id": LEGACY}],
            None,
        )
    finally:
        await client.close()
    [put] = [s for s in up.served if s.method == "PUT"]
    [port] = put.sent_json["port_overrides"]
    assert port["native_networkconf_id"] != LEGACY


def test_select_site_accepts_a_legacy_id_below_native_ids():
    sites = [{"_id": NATIVE, "legacy_id": LEGACY, "name": "default", "desc": "HQ"}]
    assert _select_site(sites, LEGACY, "site_to_delete")["_id"] == NATIVE
    shadow = {"_id": OTHER, "legacy_id": NATIVE, "name": "b", "desc": "B"}
    assert _select_site([shadow, *sites], NATIVE, "site_to_delete")["_id"] == NATIVE


def site_registry(classic_sites, *, slug="default"):
    client = AsyncMock()
    client.list_key_labels = MagicMock(return_value=["default"])
    client.paginate_offset = AsyncMock(
        return_value=[{"id": SITE_UUID, "name": "HQ", "internalReference": slug}]
    )
    if isinstance(classic_sites, BaseException):
        client.get = AsyncMock(side_effect=classic_sites)
    else:
        client.get = AsyncMock(return_value=classic(*classic_sites))
    return Registry(client), client


@pytest.mark.parametrize(
    "row",
    [
        {"_id": NATIVE, "legacy_id": LEGACY, "external_id": SITE_UUID, "name": "other"},
        {"_id": NATIVE, "legacy_id": LEGACY, "name": "default"},
    ],
)
async def test_a_pre_network_11_site_id_resolves_through_the_classic_list(row):
    registry, client = site_registry([row])
    assert await registry.resolve_site_id(LEGACY, "host-a") == SITE_UUID
    assert await registry.resolve_site_slug(LEGACY, "host-a") == "default"
    assert client.get.await_args.args[0].endswith("/proxy/network/api/self/sites")


async def test_a_normal_site_lookup_makes_no_classic_read():
    registry, client = site_registry([])
    assert await registry.resolve_site_id("HQ", "host-a") == SITE_UUID
    assert await registry.resolve_site_slug(SITE_UUID, "host-a") == "default"
    with pytest.raises(ValueError, match="not found"):
        await registry.resolve_site_id("nowhere", "host-a")
    client.get.assert_not_awaited()


async def test_a_failed_or_empty_site_lookup_stays_not_found():
    registry, _ = site_registry(UniFiConnectionError("boom"))
    with pytest.raises(ValueError, match="not found.*lookup failed"):
        await registry.resolve_site_id(LEGACY, "host-a")
    registry, _ = site_registry([])
    with pytest.raises(ValueError, match="not found"):
        await registry.resolve_site_slug(LEGACY, "host-a")
    registry, _ = site_registry([{"_id": LEGACY, "name": "elsewhere"}])
    with pytest.raises(ValueError, match="matched 0 of the console sites"):
        await registry.resolve_site_id(LEGACY, "host-a")
    registry, _ = site_registry(asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        await registry.resolve_site_id(LEGACY, "host-a")


EXCLUDING = [
    "unofficial",
    "source:network",
    "source:network/private",
    "source:network/private.classic",
    "source:network/read",
    "source:*/private",
]


async def _assert_no_classic_read(monkeypatch):
    registry, client = site_registry([{"_id": NATIVE, "legacy_id": LEGACY, "name": "default"}])
    for resolve in (registry.resolve_site_id, registry.resolve_site_slug):
        with pytest.raises(ValueError, match="not found.*lookup was skipped"):
            await resolve(LEGACY, "host-a")
    client.get.assert_not_awaited()


@pytest.mark.parametrize("exclude", EXCLUDING)
async def test_an_operator_exclusion_skips_the_classic_site_read(monkeypatch, exclude):
    monkeypatch.setenv("UNIFI_EXCLUDE", exclude)
    await _assert_no_classic_read(monkeypatch)


@pytest.mark.parametrize("exclude", EXCLUDING)
async def test_a_request_header_exclusion_skips_the_classic_site_read(monkeypatch, exclude):
    monkeypatch.delenv("UNIFI_EXCLUDE", raising=False)
    effective, _ = policy.request_policy(
        policy.current(), policy.Catalog.for_names(()), exclude=exclude
    )
    context = SimpleNamespace(effective_policy=effective)
    monkeypatch.setattr(header_credentials, "current_request_context", lambda: context)
    await _assert_no_classic_read(monkeypatch)


@pytest.mark.parametrize("exclude", ["source:protect", "source:network/write", "source:relay"])
async def test_an_unrelated_exclusion_keeps_the_classic_site_read(monkeypatch, exclude):
    monkeypatch.setenv("UNIFI_EXCLUDE", exclude)
    registry, _ = site_registry([{"_id": NATIVE, "legacy_id": LEGACY, "name": "default"}])
    assert await registry.resolve_site_id(LEGACY, "host-a") == SITE_UUID
