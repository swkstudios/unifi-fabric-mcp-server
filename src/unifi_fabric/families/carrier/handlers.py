"""The carrier family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = ("carrier_fabric",)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "assign_carrier_subscriber_plan": "carrier_fabric:assign_carrier_subscriber_plan",
    "attach_carrier_subscriber_host": "carrier_fabric:attach_carrier_subscriber_host",
    "create_carrier_subscriber": "carrier_fabric:create_carrier_subscriber",
    "detach_carrier_subscriber_host": "carrier_fabric:detach_carrier_subscriber_host",
    "get_carrier_service_plan": "carrier_fabric:get_carrier_service_plan",
    "get_carrier_subscriber": "carrier_fabric:get_carrier_subscriber",
    "list_carrier_service_plans": "carrier_fabric:list_carrier_service_plans",
    "list_carrier_subscribers": "carrier_fabric:list_carrier_subscribers",
    "resume_carrier_subscriber": "carrier_fabric:resume_carrier_subscriber",
    "suspend_carrier_subscriber": "carrier_fabric:suspend_carrier_subscriber",
    "update_carrier_subscriber": "carrier_fabric:update_carrier_subscriber",
}
# --- end of the generated handler index ---
