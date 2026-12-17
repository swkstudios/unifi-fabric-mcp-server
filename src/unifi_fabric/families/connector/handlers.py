"""The connector family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = ("connector",)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "fabric_connector_delete": "connector:connector_write",
    "fabric_connector_get": "connector:connector_get",
    "fabric_connector_patch": "connector:connector_write",
    "fabric_connector_post": "connector:connector_write",
    "fabric_connector_put": "connector:connector_write",
}
# --- end of the generated handler index ---
