"""Tools removed in past releases, and what to call instead (each release's migration guide).

A call naming one of them gets a coded ``tool_removed`` error that names the replacement,
instead of a bare unknown-tool error. No request is sent.
"""

from __future__ import annotations

import json

from fastmcp.exceptions import ToolError

TOOL_REMOVED = "tool_removed"

#: The default release and migration guide for the original 0.7.2 removals.
#: Fixed: a later release must not claim them or point them at a guide of its own.
REMOVED_IN = "0.7.2"
MIGRATION_GUIDE = "docs/MIGRATING-0.7.2.md"

_NO_QR = "Protect 7.3.74 has no QR route"
_NO_ROUTE = "Protect 7.3.74 has no matching route"
_NO_TRAFFIC = "the console does not implement {} traffic rules"
_EVENT_STREAM_REPLACEMENTS = (
    "the Fabric cloud connector does not carry WebSocket upgrades; poll "
    "list_network_events, get_system_log or list_ips_events for Network, or "
    "list_protect_events, collect_protect_events or collect_protect_device_changes for Protect"
)

#: removed tool name -> the guidance returned with the error.
REMOVED_TOOLS: dict[str, str] = {
    "get_camera_adoption_qr": f"it has no replacement; {_NO_QR}",
    "calibrate_door_lock": f"it has no replacement; {_NO_ROUTE}",
    "set_door_lock_auto_close": f"it has no replacement; {_NO_ROUTE}",
    "get_protect_case_asset_snapshot": (
        "use list_protect_case_assets, then get_thumbnail with the asset's snapshot "
        "thumbnail id (snapshot on a presentation asset, thumbnail on a clip)"
    ),
    "reboot_nvr": "use reboot_unifi_os_console",
    "update_protect_user_notifications": (
        "it has no direct replacement; set_protect_notification_receivers and "
        "set_protect_notifications_muted cover notification receivers and muting"
    ),
    "create_traffic_rule": (
        "use create_firewall_policy, create_qos_rule or create_traffic_route, depending on "
        "whether the rule blocks or allows, limits rate or sends traffic through a WAN or VPN"
    ),
    "update_traffic_rule": f"it has no replacement; {_NO_TRAFFIC.format('changing')}",
    "delete_traffic_rule": f"it has no replacement; {_NO_TRAFFIC.format('deleting')}",
    "get_event_stream_status": _EVENT_STREAM_REPLACEMENTS,
    "read_recent_events": _EVENT_STREAM_REPLACEMENTS,
}

#: Per-tool (release, migration guide) for tools removed after 0.7.2.
REMOVED_RELEASES: dict[str, tuple[str, str]] = {
    "get_event_stream_status": ("0.8.1", "docs/MIGRATING-0.8.1.md"),
    "read_recent_events": ("0.8.1", "docs/MIGRATING-0.8.1.md"),
}


def removal_info(name: str) -> tuple[str, str]:
    """Return ``(release, migration_guide)`` for a removed tool name."""
    return REMOVED_RELEASES.get(name, (REMOVED_IN, MIGRATION_GUIDE))


def removed_tool_error(name: str) -> ToolError | None:
    """The coded error for a call to a removed tool, or ``None`` for any other name."""
    guidance = REMOVED_TOOLS.get(name)
    if guidance is None:
        return None
    removed_in, guide = removal_info(name)
    message = f"{name!r} was removed in {removed_in}: {guidance}. No request was sent. See {guide}."
    return ToolError(json.dumps({"error": {"code": TOOL_REMOVED, "message": message}}))
