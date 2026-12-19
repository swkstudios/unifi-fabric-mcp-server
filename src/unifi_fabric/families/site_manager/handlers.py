"""The site_manager family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = (
    "aggregation",
    "registrar",
    "shared_shapes._site_manager_shared",
    "site_manager",
)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "compare_site_performance": "site_manager:compare_site_performance",
    "get_api_key_access": "site_manager:get_api_key_access",
    "get_fleet_summary": "aggregation:_fleet_summary",
    "get_host": "site_manager:get_host",
    "get_isp_metrics": "site_manager:get_isp_metrics",
    "get_sdwan_config": "site_manager:get_sdwan_config",
    "get_sdwan_config_status": "site_manager:get_sdwan_config_status",
    "get_server_diagnostic_bundle": "registrar:register_2.get_server_diagnostic_bundle",
    "get_site_health_summary": "site_manager:get_site_health_summary",
    "get_site_inventory": "site_manager:get_site_inventory",
    "list_all_clients": "aggregation:_list_all_clients_fleet",
    "list_all_devices": "aggregation:_list_all_devices_fleet",
    "list_all_sites_aggregated": "site_manager:list_all_sites_aggregated",
    "list_configured_api_keys": "aggregation:_list_api_keys",
    "list_devices": "shared_shapes._site_manager_shared:list_devices",
    "list_hosts": "site_manager:list_hosts",
    "list_sdwan_configs": "site_manager:list_sdwan_configs",
    "list_sites": "site_manager:list_sites",
    "query_isp_metrics": "site_manager:query_isp_metrics",
    "search_across_sites": "site_manager:search_across_sites",
    "search_device_fleet": "aggregation:_search_device",
}
# --- end of the generated handler index ---
