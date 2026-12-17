"""The firewall family's handlers (the family-owned layout).

The implementations live in the family's modules, whose import paths stay (other families and the
tests import them); this index names, for every tool, the handler its wrapper in ``registrar.py``
calls.
"""

from __future__ import annotations

# --- the handler index (tests/_family_scan.handler_index checks it) ---
#: The family's handler modules (they keep their import paths).
HANDLER_MODULES: tuple[str, ...] = ("registrar",)

#: Each tool of the family and the ``module:function`` its wrapper calls
#: (``registrar:<register>.<wrapper>`` when the wrapper is the handler itself).
HANDLERS: dict[str, str] = {
    "batch_delete_acl_rules": "registrar:register_2.batch_delete_acl_rules",
    "batch_delete_firewall_policies": "registrar:register_2.batch_delete_firewall_policies",
    "batch_delete_firewall_zones": "registrar:register_2.batch_delete_firewall_zones",
    "create_acl_rule": "registrar:register.create_acl_rule",
    "create_firewall_policy": "registrar:register.create_firewall_policy",
    "create_firewall_rule": "registrar:register_3.create_firewall_rule",
    "create_firewall_zone_proxy": "registrar:register.create_firewall_zone_proxy",
    "delete_acl_rule": "registrar:register.delete_acl_rule",
    "delete_firewall_policy": "registrar:register.delete_firewall_policy",
    "delete_firewall_zone_proxy": "registrar:register.delete_firewall_zone_proxy",
    "get_acl_rule": "registrar:register.get_acl_rule",
    "get_acl_rule_ordering": "registrar:register.get_acl_rule_ordering",
    "get_firewall_group": "registrar:register_3.get_firewall_group",
    "get_firewall_policy": "registrar:register.get_firewall_policy",
    "get_firewall_policy_ordering": "registrar:register.get_firewall_policy_ordering",
    "get_firewall_rule": "registrar:register_3.get_firewall_rule",
    "get_firewall_zone_matrix": "registrar:register_2.get_firewall_zone_matrix",
    "get_firewall_zone_proxy": "registrar:register.get_firewall_zone_proxy",
    "list_acl_rules": "registrar:register.list_acl_rules",
    "list_firewall_app_blocks": "registrar:register_2.list_firewall_app_blocks",
    "list_firewall_groups": "registrar:register_3.list_firewall_groups",
    "list_firewall_policies": "registrar:register.list_firewall_policies",
    "list_firewall_rules": "registrar:register_3.list_firewall_rules",
    "list_firewall_zones_proxy": "registrar:register.list_firewall_zones_proxy",
    "patch_firewall_policy": "registrar:register.patch_firewall_policy",
    "preview_firewall_group": "registrar:register_2.preview_firewall_group",
    "set_acl_rule_ordering": "registrar:register.set_acl_rule_ordering",
    "set_firewall_app_blocks": "registrar:register_2.set_firewall_app_blocks",
    "set_firewall_policy_ordering": "registrar:register.set_firewall_policy_ordering",
    "update_acl_rule": "registrar:register.update_acl_rule",
    "update_firewall_policy": "registrar:register.update_firewall_policy",
    "update_firewall_zone_proxy": "registrar:register.update_firewall_zone_proxy",
    "update_predefined_firewall_policy": "registrar:register_2.update_predefined_firewall_policy",
}
# --- end of the generated handler index ---
