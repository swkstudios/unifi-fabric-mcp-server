"""Focused regressions for Protect, device and connector results."""

import inspect
from unittest.mock import AsyncMock

import pytest
import respx

from unifi_fabric import read_only
from unifi_fabric.client import UniFiConnectionError
from unifi_fabric.families.connector import connector
from unifi_fabric.families.devices import wifi_diagnosis as wifi
from unifi_fabric.families.protect import protect
from unifi_fabric.families.protect import protect_users_assets as assets


def test_cd_l23_empty_types_hint():
    assert protect._smart_detect_hint(["person"], []) is not None


def test_cd_l24_poll_cap():
    with pytest.raises(ValueError, match="poll_count"):
        protect._validate_collector_controls(101, 0)


def test_cd_l24_default_event_cap():
    # CD-L24 ruling: preserve uncapped defaults; the poll count bounds the call.
    assert (
        inspect.signature(protect.collect_protect_events).parameters["max_events"].default is None
    )


@pytest.mark.parametrize(
    "route", ["edge-recording/camera-001/prepare", "cases/case-001/export/prepare"]
)
def test_cd_l25_prepare_is_write(route):
    path = "/v1/connector/consoles/host-001/proxy/protect/api/" + route
    assert read_only.is_write_request("GET", path)


@pytest.mark.parametrize("field", ["filename", "content_type"])
@pytest.mark.parametrize("control", ["\r", "\n"])
async def test_cd_l27_ringtone_headers(field, control):
    args = dict(filename="ring.mp3", content_base64="YQ==", content_type="audio/mpeg")
    args[field] += control + "injected"
    with pytest.raises(ValueError, match=field):
        await assets.upload_ringtone(AsyncMock(), AsyncMock(), "example", **args)


@pytest.mark.parametrize("value", [True, 42, "na", {"na": True}])
def test_cd_m3_non_list_wlan_bands(value):
    assert wifi._wlan_bands({"wlan_bands": value}) == set()


def test_cd_l11_no_wireless_clients():
    result = wifi.analyse(wifi.Inputs(devices=[], clients=[], now=0), wifi.DEFAULTS)
    for rule in ("client_retries", "band_load"):
        assert rule in result["notAssessed"]
        assert rule not in result["summary"]["byRule"]


async def test_cd_l12_optional_reason_drops_body():
    unavailable = {}
    await wifi._optional(
        unavailable,
        "rest/wlanconf",
        AsyncMock(
            side_effect=UniFiConnectionError("HTTP 500 from GET /example: upstream-private-body")
        ),
    )
    assert "upstream-private-body" not in unavailable["rest/wlanconf"]
    assert "UniFiConnectionError" in unavailable["rest/wlanconf"]


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_cd_l8_failed_read_before_reason(method):
    verdict, reason = connector._no_op_verdict(
        method,
        200,
        {"status": None, "error": "read failed"},
        {"status": 200, "body": {}},
        {"name": "example"},
    )
    assert verdict is None
    assert reason and "read-before" in reason


async def test_cd_g109_relay_preserves_transport_marker():
    client, registry = AsyncMock(), AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "host-001"
    client.request.side_effect = UniFiConnectionError(
        "transport failed", request_sent=True, status=502
    )
    with pytest.raises(UniFiConnectionError) as caught:
        await connector.connector_write(
            client, registry, "example", "POST", "protect/api/example", write_enabled=True
        )
    assert caught.value.request_sent is True
    assert caught.value.status == 502


async def test_cd_l10_device_read_error_uses_formatter(monkeypatch):
    from unifi_fabric.families.devices import _device_config as config

    client = AsyncMock()
    client.dry_run = False
    monkeypatch.setattr(config, "upstream_error_text", lambda *args: "formatted error")
    result = await config.update_device_config(
        client,
        "/example",
        {},
        {"name": "new"},
        {"name": "new"},
        AsyncMock(side_effect=RuntimeError("raw error")),
        lambda a, b: {},
        key=None,
    )
    assert result["readAfterError"] == "formatted error"


async def test_cd_l9_dry_run_checks_tool_policy(monkeypatch):
    from unifi_fabric.families.devices import _device_config as config

    def denied(*args, **kwargs):
        raise read_only.AreaOptOutError("tool:example=deny", "PUT refused")

    monkeypatch.setattr(read_only, "guard_tool_write", denied)
    # Also patch a directly imported alias if the implementation uses one.
    if hasattr(config, "guard_tool_write"):
        monkeypatch.setattr(config, "guard_tool_write", denied)
    client = AsyncMock()
    client.dry_run = True
    with pytest.raises(read_only.AreaOptOutError, match="PUT refused"):
        await config.update_device_config(
            client, "/example", {}, {}, {}, AsyncMock(), lambda a, b: {}, key=None
        )


async def test_cd_g112_switch_refusal_method(monkeypatch):
    from unifi_fabric.families.devices import switch_port_overrides as ports

    monkeypatch.setenv("UNIFI_WRITE_POLICY", "deny")
    with pytest.raises(read_only.ReadOnlyModeError, match="PUT refused"):
        await ports._update_switch_port_overrides(
            __import__("unittest.mock", fromlist=["MagicMock"]).MagicMock(),
            AsyncMock(),
            "example",
            "example",
            "example",
        )


def test_cd_g121_shortcut_error_formatter(monkeypatch):
    from unifi_fabric.families.protect import protect_ptz_doorbell as ptz

    monkeypatch.setattr(ptz, "upstream_error_value", lambda value: "<formatted>", raising=False)
    with pytest.raises(ValueError) as caught:
        ptz._require_shortcuts([{"id": "shortcut-001"}], ["missing"], "camera-001")
    assert "shortcut-001" not in str(caught.value)
    assert "<formatted>" in str(caught.value)


@pytest.mark.parametrize(
    "requested,after",
    [
        ({"alarm_ids": None}, {"alarm_ids": []}),
        (
            {
                "schedule": {
                    "mon": {
                        "type": "intervals",
                        "entries": [
                            {"start": {"hour": 1, "minute": 0}, "end": {"hour": 24, "minute": 0}}
                        ],
                    }
                }
            },
            {
                "schedule": {
                    "mon": {
                        "type": "intervals",
                        "entries": [
                            {"start": {"hour": 1, "minute": 0}, "end": {"hour": 23, "minute": 59}}
                        ],
                    }
                }
            },
        ),
    ],
)
async def test_cd_m7_external_profile_normalization(monkeypatch, requested, after):
    monkeypatch.setattr(protect, "_require_mutations", lambda: None)
    client, registry = AsyncMock(), AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "host-001"
    client.get.side_effect = [{}, after]
    from httpx import Response

    client.request.return_value = Response(200, json={})
    result = await protect.update_external_arm_profile(
        client, registry, "example", "profile-001", **requested
    )
    assert result["verified"] is True


async def test_cd_l26_listed_id_is_encoded():
    from unifi_fabric.families.protect import protect_events_cases as cases

    client = AsyncMock()
    client.dry_run = False
    client.get.return_value = [{"id": "case/001", "name": "before"}]
    client.patch.return_value = {}
    await cases._verified_patch(
        client, None, "/cases", "/cases/case%2F001", "case/001", {"name": "after"}, "case"
    )
    assert client.patch.call_args.args[0] == "/cases/case%2F001"


async def test_cd_g111_restart_preview_consequence(monkeypatch):
    from unifi_fabric.families.devices import device_mgmt as dm

    monkeypatch.setattr(dm, "_device_mac", AsyncMock(return_value="02:00:00:00:00:01"))
    monkeypatch.setattr(dm, "checked_classic_response", lambda *a, **k: {"status": "dry_run"})
    monkeypatch.setattr(dm, "is_dry_run_preview", lambda value: True)
    client, registry = AsyncMock(), AsyncMock()
    registry.resolve_site_id.return_value = "00000000-0000-0000-0000-000000000001"
    result = await dm._restart_device(
        client, registry, "example", "example", "device-001", reboot_type="soft"
    )
    assert "reboot" in result["_consequence"].lower()


@pytest.mark.parametrize(
    "module,forbidden",
    [
        ("protect", "Integration-API capabilities"),
        ("protect", "Returns NVR hardware info, storage status"),
        ("protect", "the value is passed through as given"),
        ("connector", "family:protect=deny (protect/ paths) or an unclassified"),
    ],
)
def test_description_corrections(module, forbidden):
    from importlib import import_module

    registrar = import_module(f"unifi_fabric.families.{module}.registrar")
    assert forbidden not in inspect.getsource(registrar)


async def test_cd_l22_limit_docs_match_wrapper():
    assert "limit without offset" in inspect.getdoc(protect.list_protect_events)


@pytest.mark.parametrize(
    "route", ["edge-recording/camera-001/prepare", "cases/case-001/export/prepare"]
)
@pytest.mark.parametrize("mode", ["deny", "dry-run"])
@respx.mock(assert_all_called=False)
async def test_prepare_policy_sends_no_request(monkeypatch, route, mode):
    from unifi_fabric.client import UniFiClient, is_dry_run_preview
    from unifi_fabric.config import APIKeyConfig, Settings

    monkeypatch.setenv("UNIFI_WRITE_POLICY", mode)
    client = UniFiClient(Settings(api_keys=[APIKeyConfig(key="synthetic-key", label="test")]))
    try:
        path = "/v1/connector/consoles/host-001/proxy/protect/api/" + route
        if mode == "deny":
            with pytest.raises(read_only.ReadOnlyModeError):
                await client.get(path)
        else:
            assert is_dry_run_preview(await client.get(path))

    finally:
        await client.close()


@respx.mock(assert_all_called=False)
async def test_device_preview_real_tool_deny(monkeypatch):
    from unifi_fabric.audit import audit_call
    from unifi_fabric.client import UniFiClient
    from unifi_fabric.config import APIKeyConfig, Settings
    from unifi_fabric.families.devices import _device_config as config

    monkeypatch.setenv("UNIFI_WRITE_EXCEPTIONS", "tool:update_device_radio_settings=deny")
    client = UniFiClient(Settings(api_keys=[APIKeyConfig(key="synthetic-key", label="test")]))
    try:
        with audit_call("update_device_radio_settings"):
            with pytest.raises(read_only.AreaOptOutError, match="PUT refused"):
                await config.update_device_config(
                    client,
                    "/v1/connector/consoles/host-001/proxy/network/api/s/default/rest/device/device-001",
                    {},
                    {},
                    {},
                    AsyncMock(),
                    lambda a, b: {},
                    key=None,
                    dry_run=True,
                )

    finally:
        await client.close()


async def test_limited_events_result_and_empty_types_warning():
    client, registry = AsyncMock(), AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "host-001"
    client.paginate_max_pages = None
    client.get.return_value = [{"id": "event-001"}]
    result = await protect.list_protect_events(
        client,
        registry,
        "example",
        1700000000,
        1700000100,
        limit=2,
        types=[],
        smart_detect_types=["person"],
    )
    assert result["data"] == [{"id": "event-001"}]
    assert result["_count"] == 1
    assert "_pageSize" in result
    assert result["_warnings"][0]["code"] == "SMART_DETECT_TYPES_WITHOUT_TYPES"


def test_external_profile_read_shapes_leave_write_unchanged():
    fields = {
        "alarm_ids": None,
        "schedule": {
            "mon": {
                "entries": [{"start": {"hour": 24, "minute": 0}, "end": {"hour": 24, "minute": 1}}]
            }
        },
    }
    readable = protect._readable_leaves(fields)
    assert fields["alarm_ids"] is None
    assert readable["alarm_ids"] == []
    assert readable["schedule"] == fields["schedule"]


async def test_cd_l29_false_path_safe_categories_pass_through():
    client, registry = AsyncMock(), AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "host-001"
    client.get.return_value = []
    await protect.list_protect_files(client, registry, "example", "other-category")
    assert client.get.call_args.args[0].endswith("/files/other-category")


@pytest.mark.parametrize(
    "module,name",
    [
        ("protect_camera_recording", "export_edge_recording"),
        ("protect_events_cases", "export_protect_case"),
    ],
)
def test_prepare_tools_are_classified_as_actions(module, name):
    from importlib import import_module

    from unifi_fabric._read_only_audit import STATE_CHANGING_GET_ATTR

    function = getattr(import_module(f"unifi_fabric.families.protect.{module}"), name)
    assert getattr(function, STATE_CHANGING_GET_ATTR, False)


@pytest.mark.parametrize("body", [None, {}, {"name": "example"}])
def test_relay_device_twin_failed_before_always_explains_unknown(body):
    verdict, reason = connector._device_twin_verdict(
        200, body, {"status": None, "error": "read failed"}, {"status": 200, "body": {"data": []}}
    )
    assert verdict is None
    assert reason and "read-before" in reason


def test_diagnose_analysis_survives_non_list_wlan_bands():
    inputs = wifi.Inputs(
        devices=[],
        clients=[
            {
                "is_wired": False,
                "rssi": 10,
                "radio": "na",
                "essid": "example",
                "wlanconf_id": "wlan-001",
            }
        ],
        now=0,
        wlans=[{"_id": "wlan-001", "name": "example", "wlan_bands": True}],
    )
    report = wifi.analyse(inputs, wifi.DEFAULTS)
    assert report["summary"]["wirelessClientsChecked"] == 1


@pytest.mark.parametrize("body", [None, [], "accepted", False])
async def test_case_prepare_retains_non_object_write_response(body):
    from unifi_fabric.families.protect import protect_events_cases as cases

    client, registry = AsyncMock(), AsyncMock()
    registry.resolve_key_for_host.return_value = None
    registry.resolve_host_id.return_value = "host-001"
    client.get.return_value = body
    assert (
        await cases.export_protect_case(client, registry, "example", "prepare", case_id="case-001")
        == body
    )
