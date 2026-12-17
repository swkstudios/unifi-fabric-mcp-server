"""The mobility family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = ("mobility",)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "get_mobility_device": "mobility:get_mobility_device",
    "list_mobility_admins": "mobility:list_mobility_admins",
    "list_mobility_clients": "mobility:list_mobility_clients",
    "list_mobility_devices": "mobility:list_mobility_devices",
    "list_mobility_workspaces": "mobility:list_mobility_workspaces",
    "update_mobility_device_name": "mobility:update_mobility_device_name",
    "update_mobility_device_network": "mobility:update_mobility_device_network",
    "update_mobility_device_wireless": "mobility:update_mobility_device_wireless",
}
# --- end of the generated handler index ---
