"""Dry-run shape: the listed tools return the deletion_result dry-run shape.

Under dry-run policy each listed tool returns ``{status: "dry_run", deleted: false, message,
response: <client preview>}`` - never the bare client preview - and sends no write.
"""

from __future__ import annotations

import pytest

from tests import test_cross_tool_invariants as cti
from tests import upstream_harness as uh
from unifi_fabric.client import is_dry_run_preview

DELETE_TOOLS = [
    "delete_controller_backup",
    "delete_wan_sla",
    "delete_dhcp_option",
    "delete_hotspot_package",
    "delete_guest_portal_file",
    "revoke_guest_access",
    "delete_policy_engine_rule",
    "delete_network_members_group",
    "delete_static_dns_record",
    "delete_wireguard_users",
    "revoke_teleport_invitation",
    "remove_teleport_client",
    "delete_site_vpn",
    "delete_bgp_config",
    "delete_ospf_router",
    "delete_energy_saving_policy",
    "delete_port_automation",
    "delete_power_supervisor",
    "delete_power_supervisor_link",
    "delete_proav_group",
    "delete_test_config",
    "delete_digital_twin_layout",
    "delete_recordings",
    "delete_protect_automation",
    "delete_protect_backup",
    "delete_protect_device_tag",
    "delete_protect_user_group",
    "delete_protect_file",
    "delete_ringtone",
    "delete_liveview",
    "delete_recognition_group",
    "delete_scheduled_task",
    "remove_client_fixed_ip",
    "delete_innerspace_plan",
    "remove_matter_node",
    "delete_nat_rule",
    "delete_qos_rule",
    "delete_content_filter",
]


@pytest.mark.parametrize("name", DELETE_TOOLS)
async def test_delete_dry_run_is_the_deletion_result_shape(monkeypatch, name):
    up = uh.FakeUpstream()
    payload = uh.result_payload(
        await cti._call(monkeypatch, name, up, env={"UNIFI_WRITE_POLICY": "dry-run"})
    )
    assert up.writes() == [], name
    assert isinstance(payload, dict), payload
    assert payload["status"] == "dry_run", payload
    assert payload["deleted"] is False, payload
    assert isinstance(payload["message"], str) and payload["message"], payload
    assert is_dry_run_preview(payload["response"]), payload
