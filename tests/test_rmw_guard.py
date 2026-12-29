"""Read-merge-write updates: per-resource lock and conditional pre-send conflict check.

Every tool runs against a mock console. A hook edits the stored record right after the tool
has read it, as another client of this process would, so the merged body is stale.
"""

from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import Awaitable, Callable
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from tools.harness import _stagel
from unifi_fabric import pacing
from unifi_fabric.client import UniFiClient, UniFiConnectionError, WriteNotSentError
from unifi_fabric.config import Settings
from unifi_fabric.families.devices import device_radios, scheduled_tasks, switch_port_overrides
from unifi_fabric.families.innerspace import innerspace_internal
from unifi_fabric.families.network import (
    network_clients_guests,
    network_controller_admin,
    network_dpi_policy,
    network_mobile_wan,
    network_nat_qos_traffic,
    network_proav_sandbox,
    network_routing_topology,
    network_security_diagnostics,
    network_services_proxy,
    network_switching_power,
    network_wifi_radio,
    site_config,
)
from unifi_fabric.families.protect import (
    protect_automation_backup,
    protect_events_cases,
    protect_private,
    protect_ptz_doorbell,
    protect_users_assets,
)
from unifi_fabric.families.vpn import handlers as vpn_handlers
from unifi_fabric.families.vpn import network_vpn_dns
from unifi_fabric.shared_shapes._site_config_shared import _update_config_record

HOST = "AABBCCDDEEFF:1"
BASE = f"/v1/connector/consoles/{HOST}/proxy/network/api/s/default/rest/"
ID = "000000000000000000000001"
UUID = "3fa85f64-5717-4562-b3fc-2c963f66afa6"
MAC = "aa:bb:cc:dd:ee:01"
RECORD = {
    "_id": ID,
    "id": ID,
    "name": "before",
    "keep": "stored",
    "mac": MAC,
    "purpose": "wan",
    "vpn_type": "wireguard-server",
    "excluded_networkconf_ids": [],
    "port_table": [{"port_idx": n} for n in (1, 2)],
    "port_overrides": [{"port_idx": 1, "name": "one"}, {"port_idx": 2, "name": "two"}],
    "radio_table": [{"radio": "ng", "channel": 1, "ht": 20}, {"radio": "na", "channel": 36}],
    "config_network": {"type": "dhcp", "dns1": ""},
    "smartDetectZones": [{"id": 1, "name": "porch"}, {"id": 2, "name": "road"}],
    "ledSettings": {"isEnabled": True, "blinkRate": 0},
    "notificationSnoozeSettings": {"validUntil": 1, "keep": 1},
    "slot": 1,
}
NAME = {"name": "after"}


class Console:
    """One mock console: every GET answers ``record``, every write is recorded, not applied."""

    def __init__(self) -> None:
        self.record: dict[str, Any] = copy.deepcopy(RECORD)
        self.requests: list[tuple[str, str]] = []
        self.bodies: list[Any] = []
        self.after_read: tuple[str, Callable[[], None]] | None = None
        self.on_write: Callable[[str, Any], httpx.Response | None] = lambda _path, _body: None
        http = httpx.AsyncClient(
            base_url="https://api.ui.com", transport=httpx.MockTransport(self._serve)
        )
        self.client = UniFiClient(Settings(api_key="k" * 24))
        self.client._get_client = AsyncMock(return_value=http)  # type: ignore[method-assign]
        self.registry = AsyncMock()
        self.registry.resolve_key_for_host.return_value = None
        self.registry.resolve_host_id.return_value = HOST
        self.registry.resolve_site_slug.return_value = "default"
        self.registry.resolve_site_id.return_value = UUID

    def _body(self, path: str) -> Any:
        record = copy.deepcopy(self.record)
        if path.endswith("/setting/ips"):
            record = {"key": "ips", "suppression": {"alerts": [], "keep": record["keep"]}}
        if path.endswith("/bootstrap"):
            return {"users": [record]}
        if path.endswith("/v1/project"):
            others = dict.fromkeys(("shapes", "products", "wallTypes"), [])
            return {**others, "plans": [{**record, "id": UUID}]}
        if path.endswith("/networkconf"):
            vpn = {**record, "purpose": "remote-user-vpn"}
            return {"meta": {"rc": "ok"}, "data": [record, vpn]}
        if "/api/s/" in path or path.endswith("/api/self"):
            return {"meta": {"rc": "ok"}, "data": [record]}
        singles = ("/configuration", "/global", "/ipsec", "/layout", "/setting", UUID)
        return record if path.endswith((*singles, f"/cameras/{ID}")) else [record]

    async def _serve(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.requests.append((request.method, path))
        await asyncio.sleep(0)
        if request.method != "GET":
            body = json.loads(request.content)
            self.bodies.append(body)
            answer = self.on_write(path, body)
            return answer or httpx.Response(200, json={"meta": {"rc": "ok"}, "data": []})
        answer = httpx.Response(200, json=self._body(path))
        if self.after_read is not None and self.after_read[0] in path:
            edit, self.after_read = self.after_read[1], None
            edit()
        return answer

    def other_write(self) -> None:
        """Another write to the console was sent and settled."""
        limiter = pacing.limiter_for(HOST.lower(), self.client._settings.connector_max_rpm)
        limiter.begin_mutation()
        limiter.settle_mutation()

    @property
    def reads_before_write(self) -> int:
        methods = [method for method, _path in self.requests]
        return next(i for i, method in enumerate(methods) if method != "GET")


@pytest.fixture
def console(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "allow")
    for name in ("UNIFI_WRITE_EXCEPTIONS", "UNIFI_STAGEL_SEND_STATE"):
        monkeypatch.delenv(name, raising=False)
    pacing.reset_registry()
    yield Console()
    pacing.reset_registry()
    pacing.set_time_source()


Tool = Callable[[UniFiClient, Any], Awaitable[Any]]
S = ("host", "Default")


def _edit(field: str, value: Any = "edited") -> Callable[[dict[str, Any]], None]:
    return lambda record: record.update({field: value})


def _radio_edit(record: dict[str, Any]) -> None:
    record["radio_table"][1]["channel"] = 44


ports = switch_port_overrides._update_switch_port_overrides
classic = network_clients_guests
nc = network_nat_qos_traffic
routing = network_routing_topology
sec = network_security_diagnostics
power = network_switching_power
KEEP = _edit("keep")
WIFI = (True, True, 1, "guest", "OPEN", "RADIO_NA")

# tool -> (call, part of the path of the read its write is based on, another writer's edit)
TOOLS: dict[str, tuple[Tool, str, Callable[[dict[str, Any]], None]]] = {
    "dhcp_option": (
        lambda c, r: classic.update_dhcp_option(c, r, *S, ID, NAME),
        "/dhcpoption",
        KEEP,
    ),
    "hotspot_package": (
        lambda c, r: classic.update_hotspot_package(c, r, *S, ID, NAME),
        "/hotspotpackage",
        KEEP,
    ),
    "my_admin_profile": (
        lambda c, r: network_controller_admin.update_my_admin_profile(
            c, r, "host", {"ledSettings": {"isEnabled": False}}
        ),
        "/api/self",
        _edit("ledSettings", {"isEnabled": True, "blinkRate": 5}),
    ),
    "policy_engine_rule": (
        lambda c, r: network_dpi_policy.update_policy_engine_rule(c, r, *S, ID, NAME),
        "/object-oriented-network-config",
        KEEP,
    ),
    "network_members_group": (
        lambda c, r: network_dpi_policy.update_network_members_group(c, r, *S, ID, NAME),
        "/network-members-group",
        KEEP,
    ),
    "firewall_policy": (
        lambda c, r: network_dpi_policy.update_predefined_firewall_policy(c, r, *S, UUID, NAME),
        "/firewall/policies",
        KEEP,
    ),
    "wan_load_balancing": (
        lambda c, r: network_mobile_wan.update_wan_load_balancing(c, r, *S, NAME),
        "/load-balancing",
        KEEP,
    ),
    "wan_sla": (
        lambda c, r: network_mobile_wan.update_wan_sla(c, r, *S, ID, NAME),
        "/wan-slas",
        KEEP,
    ),
    "nat_rule": (lambda c, r: nc.update_nat_rule(c, r, *S, ID, NAME), "/nat", KEEP),
    "digital_twin": (
        lambda c, r: network_proav_sandbox.update_digital_twin_layout(c, r, *S, NAME),
        "/layout",
        KEEP,
    ),
    "bgp": (lambda c, r: routing.update_bgp_config(c, r, *S, ID, NAME), "/bgp", KEEP),
    "ospf": (lambda c, r: routing.update_ospf_router(c, r, *S, ID, NAME), "/ospf", KEEP),
    "global_network": (
        lambda c, r: routing.update_global_network_config(c, r, *S, NAME),
        "/global",
        KEEP,
    ),
    "ssl_profile": (
        lambda c, r: sec.update_ssl_inspection_profile(c, r, *S, ID, NAME),
        "/ssl-inspection",
        KEEP,
    ),
    "ssl_settings": (
        lambda c, r: sec.update_ssl_inspection_settings(c, r, *S, NAME),
        "/ssl-inspection/setting",
        KEEP,
    ),
    "ips_suppression": (
        lambda c, r: sec.create_ips_suppression(c, r, *S, 2000001),
        "setting/ips",
        KEEP,
    ),
    "port_profile_exclusion": (
        lambda c, r: network_services_proxy._mutate_port_profile_exclusion(
            c, r, *S, ID, ID, exclude=True
        ),
        "/portconf",
        KEEP,
    ),
    "energy_saving": (
        lambda c, r: power.update_energy_saving_policy(c, r, *S, ID, NAME),
        "energy",
        KEEP,
    ),
    "radius_account": (
        lambda c, r: site_config._update_batch_record(
            c, r, *S, site_config.RADIUS_ACCOUNTS, ID, "account_id", NAME
        ),
        "/radius/users",
        KEEP,
    ),
    "ap_group": (
        lambda c, r: _update_config_record(
            c, r, *S, site_config.AP_GROUPS, ID, "group_id", NAME, merge=True
        ),
        "/apgroups",
        KEEP,
    ),
    "wifi_wan": (
        lambda c, r: network_wifi_radio.configure_wifi_wan(c, r, *S, *WIFI),
        "/networkconf",
        KEEP,
    ),
    "scheduled_task": (
        lambda c, r: scheduled_tasks._update_scheduled_task(c, r, *S, ID, NAME),
        "/scheduletask",
        KEEP,
    ),
    "device_radio": (
        lambda c, r: device_radios._update_device_radio(c, r, *S, MAC, {"ng": {"channel": 6}}),
        f"/device/{MAC}",
        _radio_edit,
    ),
    "device_ip_settings": (
        lambda c, r: device_radios._update_device_ip_settings(
            c, r, *S, MAC, {"type": "dhcp", "dns1": "192.0.2.53"}
        ),
        f"/device/{MAC}",
        _edit("config_network", {"type": "dhcp", "dns1": "", "dns2": "192.0.2.54"}),
    ),
    "switch_ports": (
        lambda c, r: ports(c, r, *S, MAC, [{"port_idx": 1, "name": "after"}], None),
        f"/device/{MAC}",
        _edit("port_overrides", [{"port_idx": 1, "name": "one"}, {"port_idx": 2, "name": "x"}]),
    ),
    "static_dns": (
        lambda c, r: vpn_handlers.update_static_dns_record(c, r, *S, ID, {"value": "192.0.2.9"}),
        "/static-dns",
        KEEP,
    ),
    "ipsec": (
        lambda c, r: network_vpn_dns.update_ipsec_settings(c, r, *S, NAME),
        "/settings/ipsec",
        KEEP,
    ),
    "wireguard_users": (
        lambda c, r: network_vpn_dns.update_wireguard_users(c, r, *S, ID, [{"_id": ID, **NAME}]),
        "/users",
        KEEP,
    ),
    "innerspace_plan": (
        lambda c, r: innerspace_internal.update_innerspace_plan(c, r, "host", UUID, NAME),
        "/v1/project",
        KEEP,
    ),
    "protect_automation": (
        lambda c, r: protect_automation_backup._update_protect_automation(c, r, "host", ID, NAME),
        "/automations",
        KEEP,
    ),
    "protect_case": (
        lambda c, r: protect_events_cases.update_protect_case(
            c, r, "host", ID, fields={"ledSettings": {"isEnabled": False}}
        ),
        "/cases",
        _edit("ledSettings", {"isEnabled": True, "blinkRate": 5}),
    ),
    "ptz_preset": (
        lambda c, r: protect_ptz_doorbell._update_ptz_slot(
            c, r, "host", ID, "preset", 1, {"ledSettings": {"isEnabled": False}}
        ),
        "/ptz/preset",
        _edit("ledSettings", {"isEnabled": True, "blinkRate": 5}),
    ),
    "device_tag": (
        lambda c, r: protect_users_assets.update_protect_device_tag(c, r, "host", ID, NAME),
        "/device-tags",
        KEEP,
    ),
    "notifications_muted": (
        lambda c, r: protect_users_assets.set_protect_notifications_muted(
            c, r, "host", ID, True, 5
        ),
        "/bootstrap",
        _edit("notificationSnoozeSettings", {"validUntil": 1, "keep": 2}),
    ),
    "camera_private": (
        lambda c, r: protect_private._update(
            c, r, "host", f"protect/api/cameras/{ID}", {"ledSettings": {"isEnabled": False}}
        ),
        f"/cameras/{ID}",
        _edit("ledSettings", {"isEnabled": True, "blinkRate": 5}),
    ),
    "detection_zone": (
        lambda c, r: protect_private.rename_camera_detection_zone(
            c, r, "host", ID, "smartDetectZones", 1, "gate"
        ),
        f"/cameras/{ID}",
        _edit("smartDetectZones", [{"id": 1, "name": "porch"}, {"id": 2, "name": "lane"}]),
    ),
}


@pytest.mark.parametrize("name", TOOLS)
async def test_an_edit_between_the_read_and_the_write_refuses_the_write(name, console) -> None:
    call, target, edit = TOOLS[name]

    def other_writer() -> None:
        edit(console.record)
        console.other_write()

    console.after_read = (target, other_writer)
    with pytest.raises(WriteNotSentError, match="changed after it was read"):
        await call(console.client, console.registry)
    assert console.after_read is None
    assert console.bodies == []


@pytest.mark.parametrize("name", TOOLS)
async def test_only_a_contested_write_reads_again_and_an_unrelated_edit_passes(
    name, console
) -> None:
    call, target, _edit = TOOLS[name]
    await call(console.client, console.registry)
    uncontested, bodies = console.reads_before_write, list(console.bodies)

    console.requests.clear()
    console.after_read = (target, console.other_write)
    await call(console.client, console.registry)
    assert console.reads_before_write == uncontested + 1
    assert console.bodies == bodies * 2


async def test_a_write_waits_for_a_pending_write_and_then_reads_again(console) -> None:
    call, target, _edit = TOOLS["dhcp_option"]
    pacing.set_time_source(clock=lambda: 1000.0, sleep=lambda _seconds: asyncio.sleep(0))
    limiter = pacing.limiter_for(HOST, console.client._settings.connector_max_rpm)
    console.after_read = (target, limiter.begin_mutation)
    edit = asyncio.create_task(call(console.client, console.registry))
    for _ in range(200):
        await asyncio.sleep(0)
    assert console.bodies == [] and not edit.done()
    console.record["keep"] = "edited"
    limiter.settle_mutation()
    with pytest.raises(WriteNotSentError, match="changed after it was read"):
        await edit
    assert console.bodies == []


async def test_concurrent_edits_of_one_record_are_both_kept(console) -> None:
    console.on_write = lambda _path, body: console.record.update(body)

    def group(fields: dict[str, Any]) -> Awaitable[Any]:
        return _update_config_record(
            console.client,
            console.registry,
            *S,
            site_config.AP_GROUPS,
            ID,
            "group_id",
            fields,
            merge=True,
        )

    await asyncio.gather(group({"name": "after"}), group({"keep": "after"}))
    assert (console.record["name"], console.record["keep"]) == ("after", "after")


async def test_device_edits_by_different_tools_share_one_lock(console) -> None:
    console.on_write = lambda _path, body: console.record.update(body)
    names = ("device_radio", "device_ip_settings", "switch_ports")
    await asyncio.gather(*(TOOLS[name][0](console.client, console.registry) for name in names))
    item = [method for method, path in console.requests if f"/device/{MAC}" in path or ID in path]
    assert item == ["GET", "PUT", "GET"] * 3


async def test_many_concurrent_edits_of_different_records_all_succeed(console) -> None:
    """Contention on one console is not a conflict on one record."""
    ids = [f"{n:024x}" for n in range(1, 13)]
    records = [{"_id": i, "name": "before", "keep": i} for i in ids]
    console._body = lambda _path: {"meta": {"rc": "ok"}, "data": records}

    await asyncio.gather(
        *(
            network_clients_guests.update_dhcp_option(console.client, console.registry, *S, i, NAME)
            for i in ids
        )
    )
    assert sorted(body["keep"] for body in console.bodies) == ids


@pytest.mark.parametrize("name", ["dhcp_option", "ap_group", "switch_ports", "camera_private"])
async def test_a_dry_run_preview_is_never_checked_or_refused(name, console, monkeypatch) -> None:
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "dry-run")
    call, target, edit = TOOLS[name]
    await call(console.client, console.registry)
    requests = list(console.requests)

    def other_writer() -> None:
        edit(console.record)
        console.other_write()

    console.requests.clear()
    console.after_read = (target, other_writer)
    await call(console.client, console.registry)
    assert console.requests == requests
    assert console.bodies == []


async def test_a_failed_write_does_not_block_or_refuse_the_next_edit(console) -> None:
    call, _target, _edit = TOOLS["ap_group"]
    console.on_write = lambda _path, _body: httpx.Response(502, text="bad gateway")
    with pytest.raises(UniFiConnectionError):
        await call(console.client, console.registry)
    console.on_write = lambda _path, _body: None
    console.requests.clear()
    await call(console.client, console.registry)
    assert [method for method, _path in console.requests] == ["GET", "PUT"]
    assert len(console.bodies) == 2


@pytest.mark.parametrize("verb", ["put", "post", "patch"])
async def test_client_verbs_check_before_send_only_when_the_baseline_may_be_stale(
    verb, console
) -> None:
    write = getattr(console.client, verb)
    checks: list[str] = []
    path = BASE + "dhcpoption/x"

    async def check() -> None:
        checks.append(verb)
        await console.client.get(path)

    with pacing.ExitStack() as lease:
        version = console.client.mutation_version(path, lease)
        await write(path, json={}, before_send=check, baseline_version=version)
        assert checks == []
        await write(path, json={}, before_send=check, baseline_version=version)
        assert checks == [verb]
        await write(path, json={}, before_send=check)
        assert checks == [verb, verb]


async def test_a_write_that_waited_for_send_budget_reads_again(console) -> None:
    now = [1000.0]

    async def sleep(seconds: float) -> None:
        now[0] += max(seconds, 0.0)
        await asyncio.sleep(0)

    pacing.set_time_source(clock=lambda: now[0], sleep=sleep)
    console.client._settings.connector_max_rpm = 1
    path = BASE + "dhcpoption/x"

    async def check() -> None:
        await console.client.get(path)

    with pacing.ExitStack() as lease:
        version = console.client.mutation_version(path, lease)
        await console.client.get(path)
        await console.client.put(path, json={}, before_send=check, baseline_version=version)
    assert [method for method, _path in console.requests] == ["GET", "GET", "PUT"]


async def test_a_stage_l_run_always_checks(console, monkeypatch, tmp_path) -> None:
    state = tmp_path / "state.json"
    _stagel.provision_stagel_state(state)
    monkeypatch.setenv("UNIFI_STAGEL_SEND_STATE", str(state))
    call, _target, _edit = TOOLS["dhcp_option"]
    await call(console.client, console.registry)
    assert console.reads_before_write == 2


def test_snapshots_ignore_only_restamped_and_added_fields() -> None:
    from unifi_fabric.shared_shapes._results import leaf_equal
    from unifi_fabric.shared_shapes._rmw_guard import _snapshot

    before = {"_id": ID, "on": True, "tags": ["a", "b"], "nested": {"last_seen": 1, "x": 1}}
    same = {**before, "_note": "added", "updatedAt": 9, "nested": {"last_seen": 2, "x": 1}}
    assert leaf_equal(_snapshot(before), _snapshot(same))
    for edit in (
        {"_id": UUID},
        {"on": 1},
        {"tags": ["b", "a"]},
        {"nested": {"last_seen": 1, "x": 2}},
        {"new": None},
    ):
        assert not leaf_equal(_snapshot(before), _snapshot({**before, **edit})), edit


def test_a_resource_lock_is_shared_while_in_use_and_then_dropped() -> None:
    from unifi_fabric.shared_shapes import _rmw_guard

    lock = _rmw_guard.resource_lock(BASE + "device/A")
    assert _rmw_guard.resource_lock(BASE + "device/a") is lock
    assert _rmw_guard.resource_lock(BASE + "device/b") is not lock
    del lock
    assert not [path for path in _rmw_guard._locks if path.endswith("device/a")]
