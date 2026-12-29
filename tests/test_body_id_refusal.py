"""A free-form update body naming another object is refused before any write."""

from __future__ import annotations

import pytest
from fastmcp.exceptions import ToolError

from tests import tool_args
from tests import upstream_harness as uh
from tests._cross_tool_invariants_support import _call, _lz_TOOLS

OTHER = "1111111111111111111111bb"

# (tool, body argument, body identity field, id argument, extra arguments)
CASES = [
    ("update_nat_rule", "rule", "_id", "rule_id", {}),
    ("update_qos_rule", "rule", "id", "rule_id", {}),
    ("update_content_filter", "content_filter", "_id", "filter_id", {}),
    ("update_energy_saving_policy", "policy", "_id", "policy_id", {}),
    ("update_port_automation", "automation", "id", "automation_id", {}),
    ("update_power_supervisor", "supervisor", "_id", "supervisor_id", {}),
    ("update_power_supervisor_link", "link", "id", "link_id", {}),
    ("update_bgp_config", "config", "_id", "config_id", {}),
    ("update_ospf_router", "router", "id", "router_id", {}),
    ("manage_mclag_group", "group", "_id", "group_id", {}),
    ("update_switch_stack", "stack", "id", "stack_id", {}),
    ("manage_virtual_network", "virtual_network", "id", "virtual_network_id", {}),
    ("update_ssl_inspection_profile", "changes", "_id", "profile_id", {}),
    ("update_dhcp_option", "fields", "_id", "option_id", {}),
    ("update_hotspot_package", "fields", "_id", "package_id", {}),
    ("update_wan_sla", "changes", "id", "sla_id", {}),
    ("update_policy_engine_rule", "rule", "_id", "rule_id", {}),
    ("update_network_members_group", "group", "id", "group_id", {}),
    ("update_predefined_firewall_policy", "policy", "id", "policy_id", {}),
    ("update_proav_group", "group", "_id", "group_id", {}),
    ("update_port_forward", "payload", "_id", "forward_id", {}),
    ("update_user", "payload", "_id", "user_id", {}),
    ("update_traffic_route", "payload", "_id", "route_id", {}),
    ("update_dynamic_dns", "payload", "_id", "ddns_id", {}),
    ("update_port_profile", "payload", "_id", "profile_id", {}),
    ("update_wlan_config", "payload", "_id", "wlan_id", {}),
    ("update_hotspot_operator", "fields", "_id", "operator_id", {}),
    ("update_site_to_site_tunnel", "tunnel", "_id", "tunnel_id", {}),
    ("update_vpn_server", "fields", "_id", "server_id", {}),
    ("update_vpn_client", "fields", "_id", "vpn_client_id", {}),
    ("update_wan_interface", "wan", "_id", "wan_id", {}),
    ("migrate_network_to_layer3", "request", "_id", "network_id", {}),
    ("update_static_dns_record", "record", "_id", "record_id", {}),
    ("update_scheduled_task", "task", "_id", "task_id", {}),
    ("update_protect_device_tag", "changes", "id", "tag_id", {}),
    ("update_protect_user", "changes", "id", "user_id", {}),
    ("update_protect_user_group", "changes", "id", "group_id", {}),
    ("update_protect_device_settings", "settings", "id", "device_id", {}),
    ("update_protect_device_settings", "settings", "id", "device_id", {"device_type": "camera"}),
    ("update_protect_ai_policy", "settings", "id", "policy_id", {}),
    ("update_recognition_group", "changes", "id", "group_id", {}),
    ("update_edge_recording_settings", "settings", "id", "camera_id", {}),
    ("update_camera", "settings", "id", "camera_id", {}),
    ("update_arm_profile", "settings", "id", "arm_profile_id", {}),
    ("update_external_arm_profile", "settings", "id", "arm_profile_id", {}),
    ("update_protect_automation", "changes", "id", "automation_id", {}),
    ("update_protect_case", "fields", "id", "case_id", {}),
    ("update_protect_case_asset", "fields", "id", "asset_id", {}),
    ("update_camera_private", "settings", "id", "camera_id", {}),
    ("update_sensor_private", "settings", "id", "sensor_id", {}),
    ("update_ptz_patrol", "fields", "id", None, {}),
    ("update_ptz_preset", "fields", "id", None, {}),
    ("update_innerspace_plan", "fields", "id", "plan_id", {}),
    ("update_innerspace_plan_map", "fields", "planId", "plan_id", {}),
]


@pytest.mark.parametrize(("tool", "body_arg", "field", "id_arg", "extra"), CASES)
async def test_body_naming_another_object_is_refused(
    monkeypatch, tool, body_arg, field, id_arg, extra
):
    args = tool_args.generated_args(_lz_TOOLS()[tool]) | extra
    body = args.get(body_arg, {})
    args[body_arg] = body | {field: OTHER}
    up = uh.FakeUpstream()
    with pytest.raises(ToolError, match=f"body {field} .*No write was sent"):
        await _call(monkeypatch, tool, up, args)
    assert up.writes() == []
    if id_arg is None:  # addressed by slot: the body has no id argument to match
        return
    # The addressed id in another spelling is still accepted and the write is sent.
    # The harness swaps a placeholder id argument for the recorded one at call time.
    addressed = tool_args.resolve_placeholders(tool, args)[id_arg]
    args[body_arg] = body | {field: addressed.upper()}
    up = uh.FakeUpstream()
    await _call(monkeypatch, tool, up, args)
    assert up.writes()
