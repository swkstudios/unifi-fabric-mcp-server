"""The clients family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = (
    "client_records",
    "clients",
)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "block_client": "clients:_block_client",
    "create_client_reservation": "client_records:_create_client_reservation",
    "execute_client_action": "clients:_execute_client_action",
    "extend_guest": "client_records:_extend_guest",
    "forget_client": "client_records:_forget_client",
    "get_client": "clients:_get_client",
    "list_active_clients": "clients:_list_active_clients",
    "list_clients": "clients:_list_clients",
    "list_guests": "client_records:_list_guests",
    "reconnect_client": "clients:_reconnect_client",
    "remove_client_fixed_ip": "client_records:_remove_client_fixed_ip",
    "set_client_fixed_ap": "client_records:_set_client_fixed_ap",
    "set_client_fixed_ip": "client_records:_set_client_fixed_ip",
    "set_client_name": "client_records:_put_user",
    "set_client_note": "client_records:_put_user",
    "unblock_client": "clients:_unblock_client",
    "wake_client": "clients:_wake_client",
}
# --- end of the generated handler index ---
