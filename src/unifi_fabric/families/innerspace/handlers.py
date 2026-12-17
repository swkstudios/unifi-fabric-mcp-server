"""The innerspace family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = (
    "innerspace",
    "innerspace_internal",
    "placement_snapshot",
)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "clean_innerspace_storage": "innerspace_internal:clean_innerspace_storage",
    "create_innerspace_plan": "innerspace_internal:create_innerspace_plan",
    "create_innerspace_support_dump": "innerspace_internal:create_innerspace_support_dump",
    "delete_innerspace_plan": "innerspace_internal:delete_innerspace_plan",
    "export_innerspace_backup": "innerspace_internal:export_innerspace_backup",
    "get_innerspace_asset": "innerspace:get_innerspace_asset",
    "get_innerspace_health": "innerspace_internal:get_innerspace_health",
    "get_innerspace_project": "innerspace:get_innerspace_project",
    "get_innerspace_stats": "innerspace_internal:get_innerspace_stats",
    "get_innerspace_summary": "innerspace:get_innerspace_summary",
    "get_innerspace_ucore_manifest": "innerspace_internal:get_innerspace_ucore_manifest",
    "get_innerspace_ucore_status": "innerspace_internal:get_innerspace_ucore_status",
    "get_unifi_placement_snapshot": "placement_snapshot:get_unifi_placement_snapshot",
    "import_innerspace_backup": "innerspace_internal:import_innerspace_backup",
    "import_innerspace_captures": "innerspace_internal:import_innerspace_captures",
    "import_innerspace_dc_shapes": "innerspace_internal:import_innerspace_dc_shapes",
    "import_innerspace_shared_project": "innerspace_internal:import_innerspace_shared_project",
    "list_innerspace_access_points": "innerspace:list_innerspace_access_points",
    "list_innerspace_devices": "innerspace:list_innerspace_devices",
    "list_innerspace_doors": "innerspace_internal:list_innerspace_doors",
    "list_innerspace_floor_plans": "innerspace:list_innerspace_floor_plans",
    "list_innerspace_inventory": "innerspace:list_innerspace_inventory",
    "list_innerspace_switches": "innerspace:list_innerspace_switches",
    "reorder_innerspace_plans": "innerspace_internal:reorder_innerspace_plans",
    "retry_innerspace_plan_maps": "innerspace_internal:retry_innerspace_plan_maps",
    "transform_innerspace_shapes": "innerspace_internal:transform_innerspace_shapes",
    "update_innerspace_attenuation_type": "innerspace_internal:update_innerspace_attenuation_type",
    "update_innerspace_plan": "innerspace_internal:update_innerspace_plan",
    "update_innerspace_plan_map": "innerspace_internal:update_innerspace_plan_map",
    "update_innerspace_project": "innerspace_internal:update_innerspace_project",
    "update_innerspace_wall_type": "innerspace_internal:update_innerspace_wall_type",
    "upload_innerspace_plan_asset": "innerspace_internal:upload_innerspace_plan_asset",
}
# --- end of the generated handler index ---
