"""The devices family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = (
    "device_commands",
    "device_mgmt",
    "device_radios",
    "scheduled_tasks",
    "switch_port_overrides",
    "wifi_diagnosis",
)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "adopt_device": "device_mgmt:_adopt_device",
    "advanced_adopt_device": "device_commands:_advanced_adopt_device",
    "approve_pending_device": "device_mgmt:_approve_pending_device",
    "cancel_rolling_upgrade": "device_commands:_cancel_rolling_upgrade",
    "create_backup": "device_commands:_create_backup",
    "create_device_tag": "device_mgmt:_create_device_tag",
    "create_scheduled_task": "scheduled_tasks:_create_scheduled_task",
    "delete_device_tag": "device_mgmt:_delete_device_tag",
    "delete_scheduled_task": "scheduled_tasks:_delete_scheduled_task",
    "diagnose_wifi": "wifi_diagnosis:_diagnose_wifi",
    "execute_device_action": "device_mgmt:_execute_device_action",
    "execute_port_action": "device_mgmt:_execute_port_action",
    "export_site": "device_commands:_export_site",
    "forget_device": "device_mgmt:_forget_device",
    "get_device": "device_mgmt:_get_device",
    "get_device_radios": "device_radios:_get_device_radios",
    "get_device_statistics": "device_mgmt:_get_device_statistics",
    "get_speedtest_status": "device_commands:_get_speedtest_status",
    "get_switch_port_overrides": "switch_port_overrides:_get_switch_port_overrides",
    "list_backups": "device_commands:_list_backups",
    "list_device_firmware": "device_commands:_list_device_firmware",
    "list_pending_devices": "device_mgmt:_list_pending_devices",
    "list_site_devices": "device_mgmt:_list_site_devices",
    "locate_device": "device_mgmt:_locate_device",
    "migrate_device": "device_commands:_migrate_device",
    "move_device_to_site": "device_commands:_move_device_to_site",
    "provision_device": "device_commands:_provision_device",
    "restart_device": "device_mgmt:_restart_device",
    "run_speedtest": "device_commands:_run_speedtest",
    "set_ap_outdoor_mode": "device_radios:_set_ap_outdoor_mode",
    "set_device_led": "device_radios:_set_device_led",
    "start_rolling_upgrade": "device_commands:_start_rolling_upgrade",
    "unadopt_device": "device_mgmt:_unadopt_device",
    "update_device_ip_settings": "device_radios:_update_device_ip_settings",
    "update_device_radio": "device_radios:_update_device_radio",
    "update_device_tag": "device_mgmt:_update_device_tag",
    "update_scheduled_task": "scheduled_tasks:_update_scheduled_task",
    "update_switch_port_overrides": "switch_port_overrides:_update_switch_port_overrides",
    "upgrade_all_devices": "device_commands:_upgrade_all_devices",
    "upgrade_device": "device_mgmt:_upgrade_device",
}
# --- end of the generated handler index ---
