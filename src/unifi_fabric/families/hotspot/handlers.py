"""The hotspot family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = ("hotspot",)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "create_hotspot_operator": "hotspot:_create_hotspot_operator",
    "delete_hotspot_operator": "hotspot:_delete_hotspot_operator",
    "list_hotspot_operators": "hotspot:_list_hotspot_operators",
    "update_hotspot_operator": "hotspot:_update_hotspot_operator",
}
# --- end of the generated handler index ---
