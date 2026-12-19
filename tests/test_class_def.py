"""Class-definition invariants: tools of one class refuse or wrap the same way (one section per
tool class).
"""

from __future__ import annotations

import re
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import parse_qsl

import pytest
from fastmcp.exceptions import ToolError

from tests import test_cross_tool_invariants as cti
from tests import tool_args
from tests import upstream_harness as uh
from unifi_fabric.families.network import network_services_proxy as nsp

# ---- Folded from tests/test_class_def_alpha01.py: N01: advertised text matches the code, and no
#   argument is silently overridden or dropped.
VERIFIED_UPDATES = ["update_my_admin_profile"]


@pytest.mark.parametrize("name", VERIFIED_UPDATES)
def test_verified_update_text_states_the_non_object_wrapping(name):
    """A non-object update body comes back under ``response`` beside _verified; the advertised
    description and the docstring say so."""
    description = cti.TOOLS[name].description or ""
    assert "under response" in description, description


# ---- Folded from tests/test_class_def_alpha03.py: N03: a required list that names nothing is
#   refused before any request.
@pytest.mark.parametrize(
    ("name", "argument"),
    [
        ("control_device_battery", "battery_ids"),
        ("update_device_battery_settings", "battery_ids"),
        ("bulk_update_objects", "payload"),
    ],
)
async def test_an_empty_required_list_is_refused_before_any_request(monkeypatch, name, argument):
    up = uh.FakeUpstream()
    args = tool_args.generated_args(cti.TOOLS[name])
    args[argument] = []
    with pytest.raises(ToolError, match=argument):
        await cti._call(monkeypatch, name, up, args=args)
    assert up.served == [], [s.path for s in up.served]


# ---- Folded from tests/test_class_def_alpha04.py: N04: a required MAC list that names nothing is
#   refused before any request.
async def test_get_lte_subscription_status_refuses_an_empty_macs_list(monkeypatch):
    up = uh.FakeUpstream()
    args = tool_args.generated_args(cti.TOOLS["get_lte_subscription_status"])
    args["macs"] = []
    with pytest.raises(ToolError, match="macs"):
        await cti._call(monkeypatch, "get_lte_subscription_status", up, args=args)
    assert up.served == [], [s.path for s in up.served]


@pytest.mark.parametrize(
    ("tool", "override"),
    [
        ("set_lte_apn_profile", {"profile": {"mac": "02:00:5e:00:53:99", "apn": "internet"}}),
        ("verify_sim_pin", {"params": {"pin": "9999"}}),
        ("verify_sim_pin", {"mac": "02:00:5e:00:53:01", "params": {"mac": "02:00:5e:00:53:99"}}),
    ],
)
async def test_a_free_form_key_a_typed_argument_sets_is_refused(monkeypatch, tool, override):
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(cti.TOOLS[tool]), **override}
    with pytest.raises(ToolError, match="must not contain"):
        await cti._call(monkeypatch, tool, up, args=args)
    assert up.served == [], [s.path for s in up.served]


# ---- Folded from tests/test_class_def_alpha05.py: N05: advertised text matches the code; no
#   argument is silently dropped.
@pytest.mark.parametrize("name", ["update_dhcp_option", "update_hotspot_package"])
def test_verified_update_text_states_the_non_object_wrapping_alpha05(name):
    assert "under response" in (cti.TOOLS[name].description or "")


@pytest.mark.parametrize(
    "override",
    [
        {"view": "topology", "timestamp": 1760003000, "start": 1760000000},
        {"view": "topology", "timestamp": 1760003000, "end": 1760003600},
        {"view": "logs-all", "timestamp": 1760003000},
        {"view": "timeline", "timestamp": 1760003000},
        {"view": "timestamps", "timestamp": 1760003000},
    ],
)
async def test_get_client_observability_refuses_an_argument_its_view_ignores(monkeypatch, override):
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(cti.TOOLS["get_client_observability"]), **override}
    with pytest.raises(ToolError, match="Client observability view"):
        await cti._call(monkeypatch, "get_client_observability", up, args=args)
    assert up.served == [], [s.path for s in up.served]


@pytest.mark.parametrize(
    "override,suffix,query",
    [
        # the generated baseline is a window view, so the snapshot view clears it
        (
            {"view": "topology", "timestamp": 1760003000, "start": None, "end": None},
            "/topology/at/1760003000000",
            [],
        ),
        (
            {"view": "timeline", "start": 1760000000, "end": 1760003600},
            "/timeline",
            [("start", "1760000000000"), ("end", "1760003600000")],
        ),
    ],
)
async def test_get_client_observability_still_sends_the_arguments_its_view_uses(
    monkeypatch, override, suffix, query
):
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(cti.TOOLS["get_client_observability"]), **override}
    await cti._call(monkeypatch, "get_client_observability", up, args=args)
    (served,) = [s for s in up.served if "/observability/client/" in s.path]
    # The arguments reach the upstream in epoch milliseconds: the topology snapshot in
    # the path, the timeline window as its query.
    assert served.path.endswith(suffix), served.path
    assert sorted(parse_qsl(served.query, keep_blank_values=True)) == sorted(query)


# ---- Folded from tests/test_class_def_alpha06.py: N06: the advertised delete descriptions state
#   the deletion_result dry-run shape.
@pytest.mark.parametrize("name", ["delete_policy_engine_rule", "delete_network_members_group"])
def test_delete_description_states_the_deletion_result_dry_run_shape(name):
    # The advertised text is the docstring; compare across its line wraps.
    description = " ".join((cti.TOOLS[name].description or "").split())
    assert "deleted: false" in description, description
    assert "response" in description, description
    # the bare client preview is no longer the advertised dry-run result
    assert "message, preview:" not in description.split("dry-run policy", 1)[1].split("response")[0]


# ---- Folded from tests/test_class_def_alpha07.py: N07: advertised text matches the code; empty
#   lists and doubly named keys are refused.
@pytest.mark.parametrize(
    "name", ["update_ipsec_settings", "update_static_dns_record", "update_wireguard_users"]
)
def test_verified_update_text_states_the_non_object_wrapping_alpha07(name):
    assert re.search(r"under\s+response", cti.TOOLS[name].description or "")


async def _refused(monkeypatch, tool, **override):
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(cti.TOOLS[tool]), **override}
    with pytest.raises(ToolError):
        await cti._call(monkeypatch, tool, up, args=args)
    assert up.served == [], [s.path for s in up.served]


@pytest.mark.parametrize(
    "name", ["create_wireguard_users", "update_wireguard_users", "delete_wireguard_users"]
)
async def test_an_empty_users_list_is_refused_before_any_request(monkeypatch, name):
    await _refused(monkeypatch, name, users=[])


@pytest.mark.parametrize(
    "override",
    [
        {"name": "a", "params": {"name": "b"}},
        {"vpn_site": "a", "params": {"site": "b"}},
    ],
)
async def test_control_site_vpn_refuses_a_key_named_twice(monkeypatch, override):
    await _refused(monkeypatch, "control_site_vpn", action="enable", **override)


# ---- Folded from tests/test_class_def_alpha08.py: N08: advertised text matches the code; an
#   empty reservations list is refused.
VERIFIED_UPDATES_alpha08 = [
    "update_ospf_router",
    "update_bgp_config",
    "update_global_network_config",
    "update_switch_stack",
    "manage_mclag_group",
]


@pytest.mark.parametrize("name", VERIFIED_UPDATES_alpha08)
def test_verified_update_text_states_the_non_object_wrapping_alpha08(name):
    assert re.search(r"under\s+response", cti.TOOLS[name].description or "")


async def test_import_dhcp_reservations_refuses_an_empty_list(monkeypatch):
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(cti.TOOLS["import_dhcp_reservations"]), "reservations": []}
    with pytest.raises(ToolError, match="reservations"):
        await cti._call(monkeypatch, "import_dhcp_reservations", up, args=args)
    assert up.served == [], [s.path for s in up.served]


# ---- Folded from tests/test_class_def_alpha09.py: N09: advertised text matches the code.
@pytest.mark.parametrize(
    "name",
    [
        "update_energy_saving_policy",
        "update_port_automation",
        "update_power_supervisor",
        "update_power_supervisor_link",
    ],
)
def test_verified_update_text_states_the_non_object_wrapping_alpha09(name):
    assert re.search(r"under\s+response", cti.TOOLS[name].description or "")


# ---- Folded from tests/test_class_def_alpha10.py: N10: advertised text matches the code.
def test_configure_wifi_wan_text_states_the_non_object_wrapping():
    assert re.search(r"under\s+response", cti.TOOLS["configure_wifi_wan"].description or "")


# ---- Folded from tests/test_class_def_alpha12.py: N12: advertised text matches the code.
def test_update_digital_twin_layout_text_states_the_non_object_wrapping():
    assert re.search(r"under\s+response", cti.TOOLS["update_digital_twin_layout"].description or "")


# ---- Folded from tests/test_class_def_beta01.py: P01: an empty camera list is refused before any
#   request.
async def test_set_ai_port_pairing_refuses_an_empty_camera_list(monkeypatch):
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(cti.TOOLS["set_ai_port_pairing"]), "camera_ids": []}
    with pytest.raises(ToolError, match="camera_ids"):
        await cti._call(monkeypatch, "set_ai_port_pairing", up, args=args)
    assert up.served == [], [s.path for s in up.served]


# ---- Folded from tests/test_class_def_beta03.py: P03: an argument the chosen action ignores is
#   refused before any request.
async def test_export_edge_recording_refuses_a_window_with_download(monkeypatch):
    up = uh.FakeUpstream()
    args = {
        **tool_args.generated_args(cti.TOOLS["export_edge_recording"]),
        "action": "download",
        "filename": "edge-export.mp4",
        "start": 1760227200,
    }
    with pytest.raises(ToolError, match="start and end"):
        await cti._call(monkeypatch, "export_edge_recording", up, args=args)
    assert up.served == [], [s.path for s in up.served]


async def test_export_edge_recording_prepare_sends_the_filename(monkeypatch):
    up = uh.FakeUpstream()
    args = {
        **tool_args.generated_args(cti.TOOLS["export_edge_recording"]),
        "action": "prepare",
        "filename": "edge-export.mp4",
        "start": 1760227200,
        "end": 1760227260,
    }
    await cti._call(monkeypatch, "export_edge_recording", up, args=args)
    assert any(
        "filename=edge-export.mp4" in s.query and "start=1760227200000" in s.query
        for s in up.served
    ), [s.query for s in up.served]


async def test_export_edge_recording_download_still_sends_the_filename(monkeypatch):
    up = uh.FakeUpstream()
    args = {
        **tool_args.generated_args(cti.TOOLS["export_edge_recording"]),
        "action": "download",
        "filename": "edge-export.mp4",
    }
    await cti._call(monkeypatch, "export_edge_recording", up, args=args)
    assert any("filename=edge-export.mp4" in s.query for s in up.served), [
        s.query for s in up.served
    ]


# ---- Folded from tests/test_class_def_beta04.py: P04: arguments a form ignores, and an empty
#   event list, are refused before any request.
async def _refused_beta04(monkeypatch, tool, **override):
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(cti.TOOLS[tool]), **override}
    with pytest.raises(ToolError, match="Protect events and cases arguments"):
        await cti._call(monkeypatch, tool, up, args=args)
    assert up.served == [], [s.path for s in up.served]


async def test_favorite_refuses_an_empty_event_list(monkeypatch):
    await _refused_beta04(monkeypatch, "set_protect_event_favorite", event_ids=[])


async def test_favorite_refuses_objects_with_one_event_id(monkeypatch):
    await _refused_beta04(
        monkeypatch,
        "set_protect_event_favorite",
        event_ids=uh.ARG_ID,
        objects=[{"eventId": uh.ARG_ID, "objectId": uh.ARG_ID}],
    )


async def test_favorite_refuses_object_id_with_a_list(monkeypatch):
    await _refused_beta04(
        monkeypatch, "set_protect_event_favorite", event_ids=[uh.ARG_ID], object_id=uh.ARG_ID
    )


async def test_export_prepare_refuses_export_id(monkeypatch):
    await _refused_beta04(
        monkeypatch, "export_protect_case", action="prepare", case_id=uh.ARG_ID, export_id=uh.ARG_ID
    )


async def test_export_download_refuses_case_id(monkeypatch):
    await _refused_beta04(
        monkeypatch,
        "export_protect_case",
        action="download",
        case_id=uh.ARG_ID,
        export_id=uh.ARG_ID,
    )


@pytest.mark.parametrize(
    ("tool", "override"),
    [
        ("create_protect_case", {"summary": "typed", "fields": {"summary": "free"}}),
        ("update_protect_case", {"name": "typed", "fields": {"name": "free"}}),
        ("update_protect_case", {"active": True, "fields": {"active": False}}),
        ("add_protect_case_asset", {"fields": {"camera": uh.ARG_ID}}),
        ("add_protect_case_asset", {"fields": {"start": 1}}),
        ("add_protect_case_asset", {"note": "typed", "fields": {"note": "free"}}),
        ("update_protect_case_asset", {"note": "typed", "fields": {"note": "free"}}),
        ("update_protect_case_asset", {"asset_type": "clip", "fields": {"type": "snapshot"}}),
    ],
)
async def test_a_fields_key_a_typed_argument_sets_is_refused(monkeypatch, tool, override):
    await _refused_beta04(monkeypatch, tool, **override)


# ---- Folded from tests/test_class_def_beta05.py: P05: advertised text matches the code.
def test_update_protect_automation_text_states_the_non_object_wrapping():
    assert re.search(r"under\s+response", cti.TOOLS["update_protect_automation"].description or "")


# ---- Folded from tests/test_class_def_beta07.py: P07: an empty thumbnail list is refused before
#   any request.
async def test_report_ai_false_positive_refuses_an_empty_thumbnail_list(monkeypatch):
    up = uh.FakeUpstream()
    args = {
        **tool_args.generated_args(cti.TOOLS["report_ai_false_positive"]),
        "reported_thumbnails": [],
    }
    with pytest.raises(ToolError, match="reported_thumbnails"):
        await cti._call(monkeypatch, "report_ai_false_positive", up, args=args)
    assert up.served == [], [s.path for s in up.served]


# ---- Folded from tests/test_class_def_inv.py: A non-object update body keeps its verdict keys
#   under ``response``.
def _registry() -> MagicMock:
    reg = MagicMock()
    reg.resolve_key_for_host = AsyncMock(return_value=None)
    reg.resolve_host_id = AsyncMock(return_value="00000000-0000-4000-8000-0000000000a1")
    reg.resolve_site_slug = AsyncMock(return_value="default")
    return reg


async def test_update_setting_keeps_a_non_object_write_body_under_response():
    state = {"_id": "s1", "key": "mgmt", "x": 1}
    reads = [
        {"meta": {"rc": "ok"}, "data": [state]},
        {"meta": {"rc": "ok"}, "data": [{**state, "x": 2}]},
    ]
    api = MagicMock()
    api.get = AsyncMock(side_effect=reads)
    api.put = AsyncMock(return_value=["written"])
    out = await nsp.update_setting(api, _registry(), "h", "s", "mgmt", {"x": 2})
    assert out["response"] == ["written"]
    assert out["_verified"] is True


async def test_update_setting_read_after_failure_keeps_the_body_under_response():
    state = {"_id": "s1", "key": "mgmt", "x": 1}
    api = MagicMock()
    api.get = AsyncMock(
        side_effect=[{"meta": {"rc": "ok"}, "data": [state]}, RuntimeError("read-after 500")]
    )
    api.put = AsyncMock(return_value=["written"])
    out = await nsp.update_setting(api, _registry(), "h", "s", "mgmt", {"x": 2})
    assert out["response"] == ["written"]
    assert out["_verified"] is None
    assert "read-after 500" in out["_readAfterError"]


async def test_annotate_auto_exclusions_wraps_a_non_object_body():
    api = MagicMock()
    api.get = AsyncMock()
    out = await nsp.annotate_auto_exclusions(api, _registry(), "h", "s", ["x"])
    assert out["response"] == ["x"]
    assert out["_warnings"][0]["code"] == "D12_CHECK_FAILED"
    api.get.assert_not_called()


# ---- Folded from tests/test_class_def_is2.py: IS2: an empty list and a doubly named mode are
#   refused before any request.
async def _refused_is2(monkeypatch, tool, **override):
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(cti.TOOLS[tool]), **override}
    with pytest.raises(ToolError, match="InnerSpace arguments"):
        await cti._call(monkeypatch, tool, up, args=args)
    assert up.served == [], [s.path for s in up.served]


async def test_import_innerspace_captures_refuses_an_empty_list(monkeypatch):
    await _refused_is2(monkeypatch, "import_innerspace_captures", captures=[])


async def test_reorder_innerspace_plans_refuses_an_empty_list(monkeypatch):
    await _refused_is2(monkeypatch, "reorder_innerspace_plans", plans=[])


async def test_transform_innerspace_shapes_refuses_mode_given_twice(monkeypatch):
    await _refused_is2(
        monkeypatch,
        "transform_innerspace_shapes",
        transform={"ids": ["shape-1"], "mode": "2D"},
        mode="3D",
    )


# ---- Folded from tests/test_class_def_nc.py: NC: an empty QoS batch list is refused before any
#   request.
@pytest.mark.parametrize("name", ["delete_qos_rule", "reorder_qos_rules"])
async def test_an_empty_batch_list_is_refused_before_any_request(monkeypatch, name):
    up = uh.FakeUpstream()
    args = {**tool_args.generated_args(cti.TOOLS[name]), "body": []}
    with pytest.raises(ToolError, match="empty list"):
        await cti._call(monkeypatch, name, up, args=args)
    assert up.served == [], [s.path for s in up.served]
