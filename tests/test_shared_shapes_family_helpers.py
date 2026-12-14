"""The common helper modules the family moves create in shared_shapes (public #42 step 5).

A helper two or more families use goes to a shared_shapes/_<family>_shared.py module (the
move tool, scripts/move_family.py). Each must import on its own, define what it holds, and keep
every function it defines under its own module name, so a family module that re-exports a name
points at the one definition.
"""

from __future__ import annotations

import importlib
import inspect

import pytest

from unifi_fabric.shared_shapes import (
    _clients_shared,
    _network_services_proxy_shared,
    _network_shared,
    _protect_shared,
    _site_config_shared,
    _site_manager_shared,
    _statistics_shared,
)

MODULES = [
    (_clients_shared, "unifi_fabric.families.clients.clients"),
    (_network_services_proxy_shared, "unifi_fabric.families.network.network_services_proxy"),
    (_network_shared, "unifi_fabric.families.network.network"),
    (_protect_shared, "unifi_fabric.families.protect.protect"),
    (_site_config_shared, "unifi_fabric.families.network.site_config"),
    (_site_manager_shared, "unifi_fabric.families.site_manager.site_manager"),
    (_statistics_shared, "unifi_fabric.families.statistics.statistics"),
]


@pytest.mark.parametrize(
    ("module", "family_name"),
    MODULES,
    ids=[module.__name__.rsplit(".", 1)[-1] for module, _ in MODULES],
)
def test_a_common_helper_module_owns_and_reexports_its_functions(module, family_name) -> None:
    assert module.__doc__
    family = importlib.import_module(family_name)
    owned = {
        name: member
        for name, member in inspect.getmembers(module, inspect.isfunction)
        if member.__module__ == module.__name__
    }
    assert owned, f"{module.__name__} defines no function"
    reexports = {
        name: member
        for name, member in inspect.getmembers(family, inspect.isfunction)
        if name in owned
    }
    assert reexports, f"{family_name} re-exports none of {module.__name__}"
    for name, member in reexports.items():
        assert member is owned[name], f"{family_name}.{name} lost shared helper identity"
