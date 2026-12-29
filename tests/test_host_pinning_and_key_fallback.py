"""One host snapshot per operation, cache recency, the HTTP 403 key fallback and id tiers."""

from __future__ import annotations

import ast
import asyncio
import base64
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from unifi_fabric import header_credentials as hc
from unifi_fabric import registry as registry_module
from unifi_fabric.audit import audit_call
from unifi_fabric.client import UniFiClient, UniFiConnectionError, WriteNotSentError
from unifi_fabric.config import APIKeyConfig, Settings
from unifi_fabric.families.connector.connector import connector_get, connector_write
from unifi_fabric.families.innerspace import innerspace_internal as innerspace_writes
from unifi_fabric.families.network import (
    network,
    network_nat_qos_traffic,
    network_routing_topology,
    network_security_diagnostics,
    network_switching_power,
    network_wifi_radio,
)
from unifi_fabric.families.protect import protect_private
from unifi_fabric.families.protect import protect_recognition_search as recognition
from unifi_fabric.families.site_manager import aggregation, site_manager
from unifi_fabric.read_only import AreaOptOutError, ReadOnlyModeError
from unifi_fabric.registry import Registry
from unifi_fabric.shared_shapes._rmw_guard import RmwGuard

SRC = Path(registry_module.__file__).parent
OID = "0123456789abcdef01234567"
OTHER = "abcdefabcdefabcdefabcdef"
PLAN = "3fa85f64-5717-4562-b3fc-2c963f66afa6"
SITE = {"id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890", "name": "Default"}
SITE["internalReference"] = "default"
CONSOLE = "/v1/connector/consoles/"
_LOCAL_SITES = f"{CONSOLE}shared-1/proxy/network/integration/v1/sites"
READ = f"{CONSOLE}shared-1/proxy/network/api/s/default/stat/health"
WRITE = f"{CONSOLE}shared-1/proxy/network/api/s/default/rest/networkconf/{OID}"


def _host(host_id: str, name: str = "hq", permissions: Any = None) -> dict[str, Any]:
    record: dict[str, Any] = {"id": host_id, "reportedState": {"hostname": name}}
    if permissions is not None:
        record["userData"] = {"permissions": permissions}
    return record


class Upstream:
    """A synthetic Fabric: host lists per key, and one ``answer`` for connector routes."""

    def __init__(self) -> None:
        self.lists: dict[str, Callable[[str], Any]] = {
            "/v1/hosts": lambda _key: [_host("shared-1")]
        }
        self.answer: Callable[[httpx.Request, str], Any] = lambda _request, _key: {"data": []}
        self.calls: list[tuple[str, str, str]] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        key, path = request.headers["X-API-KEY"], request.url.path
        self.calls.append((request.method, path, key))
        if path in self.lists:
            body = self.lists[path](key)
            body = await body if asyncio.iscoroutine(body) else body
            if not isinstance(body, httpx.Response):
                page = {"offset": 0, "limit": 25, "count": len(body), "totalCount": len(body)}
                body = {"data": body, **(page if path == _LOCAL_SITES else {})}
        elif path.endswith("/integration/v1/sites"):
            body = {"data": [SITE], "offset": 0, "limit": 25, "count": 1, "totalCount": 1}
        else:
            body = self.answer(request, key)
        return body if isinstance(body, httpx.Response) else httpx.Response(200, json=body)

    def connector(self) -> list[tuple[str, str]]:
        return [(method, key) for method, path, key in self.calls if path.startswith(CONSOLE)]

    def consoles(self) -> set[str]:
        return {p.split("/")[4] for _m, p, _k in self.calls if p.startswith(CONSOLE)}


@pytest.fixture
def upstream(monkeypatch: pytest.MonkeyPatch) -> Upstream:
    fabric = Upstream()
    monkeypatch.setattr(
        UniFiClient,
        "_new_http_client",
        lambda self, key: httpx.AsyncClient(
            transport=httpx.MockTransport(fabric),
            base_url="https://api.ui.com",
            headers={"X-API-KEY": key.key},
        ),
    )
    return fabric


def _refuse(*keys: str) -> Callable[[httpx.Request, str], Any]:
    def answer(_request: httpx.Request, key: str) -> Any:
        if key in keys:
            return httpx.Response(403, json={"message": f"refused for {key[2:]}"})
        return {"data": [{"_id": OID}], "meta": {"rc": "ok"}}

    return answer


async def _owner(registry: Registry, host: str = "hq") -> APIKeyConfig:
    key, _host_id = await registry_module.resolve_host_target(registry, host)
    assert key is not None
    return key


# ------------------------------------------------------------- one host snapshot


async def test_key_and_host_id_come_from_one_host_snapshot(upstream, multikey_client) -> None:
    """The console list changes between the two halves of the old key-then-id resolution."""
    reads: list[str] = []

    def hosts(key: str) -> list[dict[str, Any]]:
        reads.append(key)
        return [_host("console-new" if reads.count(key) > 1 else "console-old")]

    upstream.lists["/v1/hosts"] = hosts
    upstream.answer = lambda *_: {"applicationVersion": "11.0.0"}
    registry = Registry(multikey_client, ttl_seconds=0)
    await network.get_network_application_info(multikey_client, registry, "hq")
    assert upstream.consoles() == {"console-old"}
    assert sorted(reads) == ["k-alpha", "k-beta"]


async def test_snapshot_lists_every_owner_in_configuration_order(upstream, multikey_client) -> None:
    upstream.lists["/v1/hosts"] = lambda key: [_host("AB:1" if key == "k-alpha" else "ab:1")]
    registry = Registry(multikey_client)
    keys, host_id = await registry._resolve_host_snapshot("hq")
    assert ([key.label for key in keys], host_id) == (["alpha", "beta"], "AB:1")


async def test_snapshot_with_one_key_keeps_the_default_key(upstream) -> None:
    client = UniFiClient(Settings(api_key="k-only"))
    registry = Registry(client)
    assert await registry._resolve_host_snapshot("hq") == ((), "shared-1")
    assert await registry_module.resolve_host_target(registry, "hq") == (None, "shared-1")


@pytest.mark.parametrize("double", ["namespace", "spec", "instance", "class"])
async def test_replaced_two_step_methods_are_still_used(double, monkeypatch, multikey_client):
    key = multikey_client.get_key_by_label("beta")
    steps = {
        "resolve_key_for_host": AsyncMock(return_value=key),
        "resolve_host_id": AsyncMock(return_value="stubbed"),
    }
    registry: Any = Registry(multikey_client)
    if double == "namespace":
        registry = SimpleNamespace(**steps)
    elif double == "spec":
        registry = AsyncMock(spec=Registry, **steps)
    for name, stub in steps.items():
        if double in ("instance", "class"):
            monkeypatch.setattr(registry if double == "instance" else Registry, name, stub)
    assert await registry_module.resolve_host_target(registry, "hq") == (key, "stubbed")


def test_no_module_resolves_the_key_and_the_host_id_apart() -> None:
    """Only the key-only Site Manager reads ask for a key without the host id."""
    found = [
        (path.name, node.func.attr)
        for path in SRC.rglob("*.py")
        if path.name != "registry.py"
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"resolve_key_for_host", "resolve_host_id"}
    ]
    assert found == [("site_manager.py", "resolve_key_for_host")] * 3


# ---------------------------------------------------- one console per write workflow

_PLAN_ROW = {"id": PLAN, "name": "Ground"}
_CAMERA = {"id": OID, "name": "Door", "smartDetectZones": [{"id": 1, "name": "Old"}]}
_WAN = {"_id": OID, "purpose": "wan", "name": "WAN", "x_wan_password": "synthetic"}
_PIXEL = base64.b64encode(b"synthetic").decode()


def _workflow_answer(request: httpx.Request, _key: str) -> Any:
    path = request.url.path
    if path.endswith("/rest/networkconf") or "/rest/networkconf/" in path:
        return {"data": [_WAN], "meta": {"rc": "ok"}}
    if path.endswith("/project"):
        return {"data": {"plans": [_PLAN_ROW], "shapes": [], "products": [], "wallTypes": []}}
    if path.endswith("/groups"):
        return {"groups": [{"id": "face_90", "name": "Old"}], "links": {}}
    if path.endswith(("/cameras", "/sensors")):
        return [_CAMERA]
    return dict(_CAMERA)


_PRIVATE: dict[str, tuple[Any, ...]] = {
    "update_camera_private": ("Door", {"name": "New"}),
    "rename_camera_detection_zone": ("Door", "smartDetectZones", 1, "New"),
    "update_nvr": ({"name": "New"},),
    "update_sensor_private": ("Door", {"name": "New"}),
    "reboot_protect_device": ("camera", "Door"),
    "adopt_protect_device": ("camera", "Door"),
    "unadopt_protect_device": ("camera", "Door"),
    "clear_sensor_tamper": ("Door",),
}
_WORKFLOWS: dict[str, tuple[Any, tuple[Any, ...]]] = {
    **{name: (getattr(protect_private, name), args) for name, args in _PRIVATE.items()},
    "delete_innerspace_plan": (innerspace_writes.delete_innerspace_plan, (PLAN,)),
    "update_innerspace_plan_map": (
        innerspace_writes.update_innerspace_plan_map,
        (PLAN, {"scale": 2}),
    ),
    "update_innerspace_plan": (innerspace_writes.update_innerspace_plan, (PLAN, {"name": "New"})),
    "update_recognition_group": (
        recognition._update_recognition_group,
        ("face", "face_90", {"name": "New"}),
    ),
    "delete_recognition_group": (recognition._delete_recognition_group, ("face", "face_90")),
    "set_recognition_group_image": (
        recognition._set_recognition_group_image,
        ("face", "face_90", "a.png", _PIXEL, "image/png"),
    ),
    "configure_wifi_wan": (
        network_wifi_radio.configure_wifi_wan,
        ("Default", True, True, 1, "uplink", "OPEN", "RADIO_NA"),
    ),
}


@pytest.mark.parametrize("tool", _WORKFLOWS)
async def test_a_write_workflow_stays_on_the_console_it_started_on(
    tool, upstream, multikey_client
) -> None:
    """``hq`` names another console, seen by the other key, after the first resolution."""
    reads: list[str] = []

    def hosts(key: str) -> list[dict[str, Any]]:
        reads.append(key)
        first = reads.count(key) == 1
        if first == (key == "k-beta"):
            return [_host("console-start" if first else "console-later")]
        return [_host("unrelated", "unrelated")]

    upstream.lists["/v1/hosts"] = hosts
    upstream.answer = _workflow_answer
    call, args = _WORKFLOWS[tool]
    await call(multikey_client, Registry(multikey_client, ttl_seconds=0), "hq", *args)
    assert upstream.consoles() == {"console-start"}
    assert {key for _method, key in upstream.connector()} == {"k-beta"}
    assert any(method != "GET" for method, _key in upstream.connector())


# ----------------------------------------------------------------- cache recency


async def _names(registry: Registry) -> list[str]:
    return [host["id"] for host in await registry.get_hosts()]


@pytest.fixture
def single(upstream: Upstream) -> tuple[UniFiClient, Registry]:
    client = UniFiClient(Settings(api_key="k-only"))
    return client, Registry(client)


async def _overtaken(
    upstream: Upstream, call: Any, meanwhile: Callable[[], Any], route: str = "/v1/hosts"
) -> None:
    """Run ``call`` with its first ``route`` fetch held open while ``meanwhile`` completes."""
    started, release = asyncio.Event(), asyncio.Event()

    async def answer() -> list[dict[str, Any]]:
        if started.is_set():
            return [_host("new")]
        started.set()
        await release.wait()
        return [_host("stale")]

    upstream.lists[route] = lambda _key: answer()
    task = asyncio.create_task(call())
    await started.wait()
    done = meanwhile()
    if asyncio.iscoroutine(done):
        await done
    release.set()
    await task


_LISTS: dict[str, tuple[Any, str, str, tuple[str, ...]]] = {
    "list_hosts": (site_manager.list_hosts, "/v1/hosts", "hosts", ()),
    "list_sites": (site_manager.list_sites, "/v1/sites", "ea_sites", ()),
    "list_all_sites": (site_manager.list_all_sites_aggregated, "/v1/sites", "ea_sites", ()),
    "fleet_hosts": (aggregation._fleet_summary, "/v1/hosts", "hosts", ()),
    "fleet_sites": (aggregation._fleet_summary, "/v1/sites", "ea_sites", ()),
    "list_local_sites": (network.list_local_sites, _LOCAL_SITES, "sites", ("shared-1",)),
}


@pytest.mark.parametrize("keys", [1, 2])
@pytest.mark.parametrize("tool", _LISTS)
async def test_a_slow_list_does_not_replace_a_newer_one(
    tool, keys, upstream, single, multikey_client
) -> None:
    client = single[0] if keys == 1 else multikey_client
    registry = Registry(client)
    key = client.get_key_by_label(client.list_key_labels()[0])
    call, route, kind, prefix = _LISTS[tool]
    args = ("shared-1",) if prefix else ()
    newer = getattr(registry, f"set_{kind}")
    await _overtaken(
        upstream,
        lambda: call(client, registry, *args),
        lambda: newer(*prefix, [_host("new")], key=key),
        route,
    )
    cached = await getattr(registry, f"get_{kind}")(*prefix, key=key)
    assert [record["id"] for record in cached] == ["new"]


@pytest.mark.parametrize("reader", ["list_hosts", "get_hosts"])
@pytest.mark.parametrize("by_key", [False, True])
async def test_a_fetch_in_flight_does_not_undo_an_invalidation(
    reader, by_key, upstream, single
) -> None:
    client, registry = single
    call = (
        registry.get_hosts
        if reader == "get_hosts"
        else lambda: site_manager.list_hosts(client, registry)
    )
    key = client.get_key_by_label("default") if by_key else None
    await _overtaken(upstream, call, lambda: registry.invalidate(key=key))
    assert await _names(registry) == ["new"]


@pytest.mark.parametrize("kind", ["hosts", "ea_sites", "sites"])
async def test_every_setter_drops_an_older_snapshot(kind, single) -> None:
    _client, registry = single
    prefix = ("shared-1",) if kind == "sites" else ()
    setter, getter = getattr(registry, f"set_{kind}"), getattr(registry, f"get_{kind}")
    older, newer = registry.snapshot_token(), registry.snapshot_token()
    assert older < newer
    await setter(*prefix, [{"id": "new"}], started_at=newer)
    await setter(*prefix, [{"id": "stale"}], started_at=older)
    assert await getter(*prefix) == [{"id": "new"}]
    await setter(*prefix, [{"id": "latest"}])
    assert await getter(*prefix) == [{"id": "latest"}]


async def test_a_forgotten_floor_still_refuses_older_snapshots(upstream) -> None:
    client = UniFiClient(Settings(api_key="k-only"))
    registry = Registry(client, cache_max_hosts=1, cache_max_sites=1)
    older = registry.snapshot_token()
    for number in range(8):
        await registry.set_sites(f"console-{number}", [{"id": "new"}])
    assert len(registry._floors) <= registry._floors.maxsize
    await registry.set_sites("console-0", [{"id": "stale"}], started_at=older)
    assert ("default", "console-0") not in registry._sites


async def test_a_zero_ttl_registry_still_resolves(upstream) -> None:
    client = UniFiClient(Settings(api_key="k-only"))
    registry = Registry(client, ttl_seconds=0)
    assert await registry.resolve_host_id("hq") == "shared-1"


# --------------------------------------------------------------- 403 key fallback


@pytest.fixture(params=["alpha-first", "beta-first"])
def shared(request, upstream: Upstream) -> tuple[UniFiClient, Registry]:
    """Two keys that both list console ``shared-1``, configured in either order."""
    keys = [APIKeyConfig(key="k-alpha", label="alpha"), APIKeyConfig(key="k-beta", label="beta")]
    client = UniFiClient(Settings(api_keys=keys if request.param == "alpha-first" else keys[::-1]))
    return client, Registry(client)


@pytest.mark.parametrize("method", ["GET", "PUT"])
async def test_an_upstream_403_falls_through_to_the_next_owning_key(
    method, upstream, shared
) -> None:
    client, registry = shared
    upstream.answer = _refuse("k-alpha")
    key = await _owner(registry)
    body = {} if method == "GET" else {"json": {"name": "New"}}
    path = READ if method == "GET" else WRITE
    response = await client.request(method, path, key=key, **body)
    assert response.status_code == 200
    assert upstream.connector()[-1] == (method, "k-beta")
    assert len(upstream.connector()) == (2 if key.label == "alpha" else 1)
    assert upstream.consoles() == {"shared-1"}
    # The key that worked is remembered: the next call goes straight to it.
    upstream.calls.clear()
    await client.request(method, path, key=key, **body)
    assert upstream.connector() == [(method, "k-beta")]


async def test_a_tool_works_whatever_the_key_order(upstream, shared) -> None:
    client, registry = shared
    upstream.answer = _refuse("k-alpha")
    await network.get_network_application_info(client, registry, "hq")
    assert upstream.connector()[-1] == ("GET", "k-beta")


async def test_the_working_key_is_kept_per_console_application_and_direction(
    upstream, multikey_client
) -> None:
    registry = Registry(multikey_client)
    upstream.answer = lambda request, key: (
        _refuse("k-alpha")(request, key) if request.method == "PUT" else {"data": []}
    )
    key = await _owner(registry)
    await multikey_client.put(WRITE, key=key, json={"name": "New"})
    upstream.calls.clear()
    await multikey_client.get(READ, key=key)
    await multikey_client.get(READ.replace("/network/", "/protect/"), key=key)
    await multikey_client.put(WRITE, key=key, json={"name": "New"})
    assert upstream.connector() == [("GET", "k-alpha"), ("GET", "k-alpha"), ("PUT", "k-beta")]


async def test_invalidate_forgets_the_working_key(upstream, multikey_client) -> None:
    registry = Registry(multikey_client)
    upstream.answer = _refuse("k-alpha")
    key = await _owner(registry)
    await multikey_client.get(READ, key=key)
    upstream.answer = _refuse()
    registry.invalidate()
    upstream.calls.clear()
    await multikey_client.get(READ, key=await _owner(registry))
    assert upstream.connector() == [("GET", "k-alpha")]


async def test_a_revoked_working_key_is_forgotten(upstream, multikey_client) -> None:
    key = await _owner(Registry(multikey_client))
    upstream.answer = _refuse("k-alpha")
    await multikey_client.get(READ, key=key)
    upstream.answer = lambda _request, used: (
        httpx.Response(401, json={"message": "revoked"}) if used == "k-beta" else {"data": []}
    )
    with pytest.raises(UniFiConnectionError, match="401"):
        await multikey_client.get(READ, key=key)
    await multikey_client.get(READ, key=key)
    assert upstream.connector()[-1] == ("GET", "k-alpha")


async def test_a_remembered_key_that_is_refused_later_falls_back_again(
    upstream, multikey_client
) -> None:
    registry = Registry(multikey_client)
    key = await _owner(registry)
    for refused, answered in (("k-alpha", "k-beta"), ("k-beta", "k-alpha")):
        upstream.answer = _refuse(refused)
        await multikey_client.get(READ, key=key)
        assert upstream.connector()[-1] == ("GET", answered)


async def test_every_refused_key_is_named(upstream, multikey_client) -> None:
    registry = Registry(multikey_client)
    upstream.answer = _refuse("k-alpha", "k-beta")
    with pytest.raises(UniFiConnectionError) as caught:
        await multikey_client.get(READ, key=await _owner(registry))
    assert caught.value.status == 403
    assert "refused for alpha" in str(caught.value)
    assert "API key 'beta' was refused too" in str(caught.value)
    assert "refused for beta" in str(caught.value)
    assert [key for _method, key in upstream.connector()] == ["k-alpha", "k-beta"]


@pytest.mark.parametrize("status", [400, 401, 404, 409, 429, 500, 502])
async def test_only_an_upstream_403_tries_another_key(status, upstream, multikey_client) -> None:
    registry = Registry(multikey_client)
    upstream.answer = lambda *_: httpx.Response(status, json={"message": "no"})
    with pytest.raises(Exception, match=str(status)):
        await multikey_client.put(WRITE, key=await _owner(registry), json={"name": "New"})
    assert upstream.connector() == [("PUT", "k-alpha")]


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("UNIFI_WRITE_POLICY", "deny"),
        ("UNIFI_WRITE_EXCEPTIONS", "family:network=deny"),
        ("UNIFI_WRITE_EXCEPTIONS", "tool:update_wan_interface=deny"),
    ],
)
async def test_a_local_write_refusal_never_reaches_any_key(
    variable, value, upstream, multikey_client, monkeypatch
) -> None:
    key = await _owner(Registry(multikey_client))
    with audit_call("update_wan_interface"):
        # The fallback is armed and beta is the working key for this very scope.
        upstream.answer = _refuse("k-alpha")
        await multikey_client.put(WRITE, key=key, json={"name": "New"})
        upstream.calls.clear()
        monkeypatch.setenv(variable, value)
        with pytest.raises((ReadOnlyModeError, AreaOptOutError)):
            await multikey_client.put(WRITE, key=key, json={"name": "New"})
    assert upstream.calls == []


@pytest.mark.parametrize("policy", ["dry-run", "confirm"])
async def test_a_previewed_write_reaches_no_key(
    policy, upstream, multikey_client, monkeypatch
) -> None:
    key = await _owner(Registry(multikey_client))
    upstream.calls.clear()
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    assert (await multikey_client.put(WRITE, key=key, json={"name": "New"}))["dryRun"] is True
    assert upstream.calls == []


async def test_the_guards_run_again_before_the_second_key(
    upstream, multikey_client, monkeypatch
) -> None:
    """Writes turned off while the first key's answer was on its way: nothing more is sent."""
    registry = Registry(multikey_client)
    key = await _owner(registry)

    def answer(request: httpx.Request, used: str) -> Any:
        monkeypatch.setenv("UNIFI_WRITE_POLICY", "deny")
        return _refuse("k-alpha")(request, used)

    upstream.answer = answer
    with pytest.raises(Exception, match="UNIFI_WRITE_POLICY"):
        await multikey_client.put(WRITE, key=key, json={"name": "New"})
    assert upstream.connector() == [("PUT", "k-alpha")]


@pytest.mark.parametrize("edited", [False, True])
async def test_a_guarded_write_reads_again_before_the_second_key(
    edited, upstream, multikey_client
) -> None:
    """An edit made while the first key was being refused is not undone by the second key."""
    key = await _owner(Registry(multikey_client))
    stored = {"_id": OID, "name": "Old"}

    def answer(request: httpx.Request, used: str) -> Any:
        if request.method == "GET":
            return dict(stored)
        if edited:
            stored["name"] = "Edited"
        return _refuse("k-alpha")(request, used)

    upstream.answer = answer
    async with RmwGuard(multikey_client) as guard:
        await guard.read(WRITE, lambda: multikey_client.get(READ, key=key))
        upstream.calls.clear()
        write = multikey_client.put(WRITE, key=key, json={"name": "New"}, **guard.send)
        if edited:
            with pytest.raises(WriteNotSentError) as caught:
                await write
            assert caught.value.reason == "conflict"
        else:
            await write
    second = [] if edited else [("PUT", "k-beta")]
    assert upstream.connector() == [("PUT", "k-alpha"), ("GET", "k-alpha"), *second]


async def test_a_key_that_does_not_see_the_console_is_never_tried(
    upstream, multikey_client
) -> None:
    upstream.lists["/v1/hosts"] = lambda key: [
        _host("shared-1" if key == "k-alpha" else "other", key[2:])
    ]
    registry = Registry(multikey_client)
    upstream.answer = _refuse("k-alpha")
    with pytest.raises(UniFiConnectionError, match="403"):
        await multikey_client.get(READ, key=await _owner(registry, "alpha"))
    assert upstream.connector() == [("GET", "k-alpha")]


@pytest.mark.parametrize(
    ("alpha", "beta", "first"),
    [
        ({"protect.management": ["admin"]}, {"network.management": ["admin"]}, "k-beta"),
        ({"network.management": ["viewer"]}, {"network.management": ["admin"]}, "k-beta"),
        ({"protect.management": ["admin"]}, None, "k-beta"),
        (None, {"network.management": ["admin"]}, "k-alpha"),
        ({"network.management": ["admin"]}, {"network.management": ["admin"]}, "k-alpha"),
        ({"protect.management": ["admin"]}, {"protect.management": ["admin"]}, "k-alpha"),
        ("malformed", {"network.management": "admin"}, "k-alpha"),
    ],
)
async def test_host_permissions_only_order_the_keys(
    alpha, beta, first, upstream, multikey_client
) -> None:
    grants = {"k-alpha": alpha, "k-beta": beta}
    upstream.lists["/v1/hosts"] = lambda key: [_host("shared-1", permissions=grants[key])]
    registry = Registry(multikey_client)
    key = await _owner(registry)
    upstream.answer = _refuse()
    await multikey_client.put(WRITE, key=key, json={"name": "New"})
    assert upstream.connector() == [("PUT", first)]
    # A wrong hint costs one refused request, never the call.
    upstream.calls.clear()
    upstream.answer = _refuse(first)
    await multikey_client.put(WRITE, key=key, json={"name": "New"})
    assert len(upstream.connector()) == 2


async def test_the_connector_relay_falls_through_too(upstream, multikey_client) -> None:
    registry = Registry(multikey_client)
    upstream.answer = lambda request, key: (
        _refuse("k-alpha")(request, key)
        if key == "k-alpha" or request.method != "GET"
        else dict(_CAMERA)
    )
    path = f"protect/api/cameras/{OID}"
    assert (await connector_get(multikey_client, registry, "hq", path))["status"] == 200
    upstream.calls.clear()
    result = await connector_write(
        multikey_client, registry, "hq", "PATCH", path, body={"name": "New"}
    )
    assert result["status"] == 200
    assert ("PATCH", "k-beta") in upstream.connector()


async def test_the_connector_relay_reports_a_refusal_by_every_key(
    upstream, multikey_client
) -> None:
    upstream.answer = _refuse("k-alpha", "k-beta")
    result = await connector_get(
        multikey_client, Registry(multikey_client), "hq", "protect/api/cameras"
    )
    assert result["status"] == 403
    assert result["body"] == {"message": "refused for alpha"}
    assert "'beta' was refused too" in json.dumps(result)


async def test_a_multipart_upload_is_complete_on_the_second_key(upstream, multikey_client) -> None:
    bodies: list[bytes] = []

    def answer(request: httpx.Request, key: str) -> Any:
        if request.method == "POST":
            bodies.append(request.read())
            return _refuse("k-alpha")(request, key)
        return _workflow_answer(request, key)

    upstream.answer = answer
    await recognition._set_recognition_group_image(
        multikey_client,
        Registry(multikey_client),
        "hq",
        "face",
        "face_90",
        "a.png",
        _PIXEL,
        "image/png",
    )
    assert [b"synthetic" in body for body in bodies] == [True, True]


@pytest.fixture
def header_registry(upstream: Upstream, monkeypatch: pytest.MonkeyPatch) -> Iterator[Registry]:
    monkeypatch.setenv("UNIFI_KEY_MODE", "header")
    hc.set_process_key_mode(None)
    yield Registry(UniFiClient(Settings()))
    hc.set_process_key_mode(None)


def _request(**keys: str) -> Any:
    """One header-mode request that carries ``keys`` (label to key)."""
    header = json.dumps(keys)
    context, transport = hc.evaluate_call(
        tool_name="list_local_sites",
        arguments={},
        header_mode=True,
        headers=lambda name: [header] if name.lower() == "x-unifi-api-key" else [],
        environment_configs=list,
    )
    return hc.bind_request(context, transport, header_mode=True)


async def test_header_mode_keeps_one_tenants_working_key_from_another(
    upstream, header_registry
) -> None:
    """Two callers use the same labels with different keys; each only ever sends its own."""
    upstream.answer = _refuse("k-1", "k-3")

    async def call(a: str, b: str) -> list[str]:
        upstream.calls.clear()
        with _request(a=a, b=b):
            await network.get_network_application_info(
                header_registry._client, header_registry, "hq"
            )
        return [key for _method, key in upstream.connector()]

    assert await call("k-1", "k-2") == ["k-1", "k-2"]
    assert await call("k-3", "k-4") == ["k-3", "k-4"]
    assert await call("k-1", "k-2") == ["k-2"]
    with pytest.raises(UniFiConnectionError, match="403"):
        await call("k-1", "k-3")


def _sites_need(upstream: Upstream, key: str) -> None:
    """The console's site list answers ``key`` only."""
    upstream.lists[_LOCAL_SITES] = lambda used: (
        [SITE] if used == key else httpx.Response(403, json={"message": "refused"})
    )


async def _read_sites(registry: Registry, reader: str) -> None:
    if reader == "list_local_sites":
        await network.list_local_sites(registry._client, registry, "hq")
    else:
        key, host_id = await registry_module.resolve_host_target(registry, "hq")
        await registry.get_sites(host_id, key=key)


@pytest.mark.parametrize("reader", ["list_local_sites", "get_sites"])
async def test_header_mode_never_serves_sites_another_key_set_unlocked(
    reader, upstream, header_registry
) -> None:
    """``rw`` answers after ``ro`` got a 403; a request with only ``ro`` must be refused."""
    _sites_need(upstream, "k-rw")
    with _request(ro="k-ro", rw="k-rw"):
        await _read_sites(header_registry, reader)
        assert header_registry.cache_counts()["consoleSiteListsCached"] == 1
        upstream.calls.clear()
        await _read_sites(header_registry, "get_sites")
        assert upstream.connector() == []
    with _request(ro="k-ro"):
        assert header_registry.cache_counts()["consoleSiteListsCached"] == 0
        with pytest.raises(UniFiConnectionError, match="403"):
            await _read_sites(header_registry, "get_sites")
        assert header_registry.cache_counts()["consoleSiteListsCached"] == 0
    assert upstream.connector() == [("GET", "k-ro")]


@pytest.mark.parametrize("invalidated", ["ro", "rw"])
async def test_invalidating_any_key_of_a_request_drops_its_sites(
    invalidated, upstream, header_registry
) -> None:
    _sites_need(upstream, "k-rw")
    with _request(ro="k-ro", rw="k-rw"):
        await _read_sites(header_registry, "get_sites")
        assert header_registry.cache_counts()["consoleSiteListsCached"] == 1
        header_registry.invalidate(key=header_registry._client.get_key_by_label(invalidated))
        assert header_registry.cache_counts()["consoleSiteListsCached"] == 0


@pytest.mark.parametrize("invalidated", ["alpha", "beta"])
async def test_invalidating_a_fallback_key_drops_the_sites_it_answered(
    invalidated, upstream, multikey_client
) -> None:
    """Both during the fetch and after it."""
    registry = Registry(multikey_client)
    key = multikey_client.get_key_by_label(invalidated)

    def sites(used: str) -> Any:
        if used == "k-alpha":
            return httpx.Response(403, json={"message": "refused"})
        if upstream.connector().count(("GET", "k-beta")) == 1:
            registry.invalidate(key=key)
        return [SITE]

    upstream.lists[_LOCAL_SITES] = sites
    await _read_sites(registry, "get_sites")
    assert ("alpha", "shared-1") not in registry._sites
    await _read_sites(registry, "get_sites")
    assert ("alpha", "shared-1") in registry._sites
    registry.invalidate(key=key)
    assert ("alpha", "shared-1") not in registry._sites


async def test_invalidating_a_key_keeps_the_sites_of_consoles_it_cannot_see(
    upstream, multikey_client
) -> None:
    upstream.lists["/v1/hosts"] = lambda key: [
        _host("shared-1" if key == "k-alpha" else "other", key[2:])
    ]
    registry = Registry(multikey_client)
    key, host_id = await registry_module.resolve_host_target(registry, "alpha")
    await registry.get_sites(host_id, key=key)
    registry.invalidate(key=multikey_client.get_key_by_label("beta"))
    assert ("alpha", "shared-1") in registry._sites


# ------------------------------------------------------------------- id field tiers

_DELETES: dict[str, tuple[Any, tuple[str, ...]]] = {
    "nat": (network_nat_qos_traffic.delete_nat_rule, ()),
    "content_filter": (network_nat_qos_traffic.delete_content_filter, ()),
    "energy": (network_switching_power.delete_energy_saving_policy, ()),
    "port_automation": (network_switching_power.delete_port_automation, ()),
    "power_supervisor": (network_switching_power.delete_power_supervisor, ()),
    "ssl_certificate": (network_security_diagnostics.delete_ssl_inspection_certificate, ()),
    "ssl_profile": (network_security_diagnostics.delete_ssl_inspection_profile, ()),
    "ospf": (network_routing_topology.delete_ospf_router, ()),
}


async def _delete(upstream: Upstream, client: UniFiClient, tool: str, rows: Any) -> list[str]:
    """Delete ``OID`` with ``rows`` listed; the record ids the DELETE requests addressed."""
    sent: list[str] = []

    def answer(request: httpx.Request, _key: str) -> Any:
        if request.method == "DELETE":
            sent.append(request.url.path.rsplit("/", 1)[1])
            return {}
        return [] if sent else rows

    upstream.answer = answer
    call, args = _DELETES[tool]
    await call(client, Registry(client), "hq", "Default", OID, *args)
    return sent


@pytest.mark.parametrize("tool", _DELETES)
async def test_a_native_id_outranks_an_earlier_rows_alias(tool, upstream, single) -> None:
    rows = [{"_id": OTHER, "id": OID}, {"_id": OID, "id": "second"}]
    assert await _delete(upstream, single[0], tool, rows) == [OID]


@pytest.mark.parametrize("tool", _DELETES)
async def test_an_alias_addresses_the_records_native_id(tool, upstream, single) -> None:
    rows = [{"_id": OTHER, "id": OID.upper()}]
    assert await _delete(upstream, single[0], tool, rows) == [OTHER]


@pytest.mark.parametrize("tool", _DELETES)
async def test_an_alias_of_two_records_is_refused(tool, upstream, single) -> None:
    rows = [{"_id": OTHER, "id": OID}, {"_id": "f" * 24, "id": OID}]
    with pytest.raises(ValueError, match="ambiguous id"):
        await _delete(upstream, single[0], tool, rows)
    assert all(method == "GET" for method, _key in upstream.connector())


@pytest.mark.parametrize(
    "rows",
    [
        [{"_id": OID, "id": "one"}, {"_id": OTHER, "id": OID}],
        [{"_id": OID, "id": OTHER}, {"_id": OTHER, "id": "two"}],
    ],
)
async def test_a_deleted_qos_rule_is_not_confused_with_another_rules_alias(
    rows, upstream, single
) -> None:
    sent: list[Any] = []

    def answer(request: httpx.Request, _key: str) -> Any:
        if request.method == "POST":
            sent.append(json.loads(request.content))
            return {}
        return rows[1:] if sent else rows

    upstream.answer = answer
    client, registry = single
    result = await network_nat_qos_traffic.delete_qos_rule(client, registry, "hq", "Default", [OID])
    assert sent == [[OID]]
    assert result["deleted"] is True
