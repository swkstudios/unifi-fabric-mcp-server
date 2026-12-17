"""The statistics family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = (
    "event_streams",
    "statistics",
    "system_log",
)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "collect_network_incident_evidence": "system_log:_collect_network_incident_evidence",
    "get_client_link_diagnostics": "statistics:_get_client_link_diagnostics",
    "get_device_port_state": "statistics:_get_device_port_state",
    "get_device_stp_state": "statistics:_get_device_stp_state",
    "get_event_stream_status": "event_streams:event_stream_status",
    "get_historical_stats": "statistics:_get_historical_stats",
    "get_scoped_system_log": "system_log:_get_scoped_system_log",
    "get_site_statistics": "statistics:_get_site_statistics",
    "get_system_info": "statistics:_get_system_info",
    "get_system_log": "system_log:_read_system_log",
    "list_active_clients_stats": "statistics:_list_active_clients_stats",
    "list_client_sessions": "statistics:_list_client_sessions",
    "list_controller_stat_schemas": "statistics:_list_controller_stat_schemas",
    "list_device_stats": "statistics:_list_device_stats",
    "list_ips_events": "system_log:_window",
    "list_known_clients": "statistics:_list_known_clients",
    "list_network_events": "system_log:_list_network_events",
    "list_speedtest_results": "statistics:_list_speedtest_results",
    "read_recent_events": "event_streams:read_recent_event_buffer",
}
# --- end of the generated handler index ---
