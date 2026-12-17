"""The network family in the family-owned layout.

The loader map runs
the family's registrar at each step's place, every tool keeps its ``MODULE_INDEX`` stem
(the step's origin), the handler index resolves, the family's shapes are the same objects where they
were and in ``schemas.py``, and no family module
imports another family (the shared code is in the common package).
"""

from __future__ import annotations

import ast
import asyncio
import importlib
import importlib.util
import inspect
from pathlib import Path

from tests._family_scan import family_imports
from unifi_fabric import server
from unifi_fabric.catalog import META_FAMILY, load_catalog
from unifi_fabric.catalog.loaders import COMMON_PACKAGE, LOADERS
from unifi_fabric.families import build_family_index, build_module_index, tool_function_module
from unifi_fabric.families.network import handlers, registrar

FAMILY = "network"
ROOT = Path(__file__).resolve().parents[1]
DIRECTORY = ROOT / "src" / "unifi_fabric" / "families" / FAMILY

#: The family's loader steps, in order: (module, function, deps, origin).
STEPS = (
    ("registrar", "register", "late", "network"),
    ("registrar", "register_2", "bound", "network_wifi_radio"),
    ("registrar", "register_3", "bound", "network_nat_qos_traffic"),
    ("registrar", "register_4", "bound", "network_clients_guests"),
    ("registrar", "register_5", "bound", "network_switching_power"),
    ("registrar", "register_6", "bound", "network_controller_admin"),
    ("registrar", "register_7", "bound", "network_routing_topology"),
    ("registrar", "register_8", "bound", "matter"),
    ("registrar", "register_9", "late", "network_services_proxy"),
    ("registrar", "register_10", "late", "network_services_proxy"),
    ("registrar", "register_11", "bound", "site_config"),
    ("registrar", "register_12", "bound", "network_controller_insights"),
    ("registrar", "register_13", "late", "network_dpi_policy"),
    ("registrar", "register_14", "bound", "network_security_diagnostics"),
    ("registrar", "register_15", "bound", "network_proav_sandbox"),
    ("registrar", "register_16", "bound", "network_mobile_wan"),
    ("registrar", "register_17", "bound", "network_device_operations"),
    ("registrar", "register_18", "bound", "site_admin"),
    ("registrar", "register_19", "late", "network_services_proxy"),
    ("registrar", "register_20", "late", "network_services_proxy"),
)


def _tools():
    return {t.name: t for t in asyncio.run(server.mcp.list_tools(run_middleware=False))}


def test_loader_steps_run_the_registrar():
    own = [e for e in LOADERS if e.family == FAMILY]
    assert [(e.module, e.function, e.deps, e.origin) for e in own] == list(STEPS)
    for entry in own:
        assert callable(getattr(registrar, entry.function))


def test_tools_are_registered_by_the_registrar_and_keep_their_index():
    tools = _tools()
    catalog = load_catalog().by_name()
    families, modules = build_family_index(), build_module_index()
    origins = {origin for _m, _f, _d, origin in STEPS}
    registered = {
        name
        for name, tool in tools.items()
        if inspect.unwrap(tool.fn).__module__ == registrar.__name__
    }
    assert registered == set(handlers.HANDLERS)
    for name in sorted(registered):
        fn = inspect.unwrap(tools[name].fn)
        # The discovery vocabulary keys on the step's origin, never on "registrar".
        assert tool_function_module(fn) in origins, name
        assert modules[name] == tool_function_module(fn), name
        if catalog[name].family != META_FAMILY:  # a legacy selection meta tool keeps its family
            assert families[name] == catalog[name].family, name
        assert catalog[name].id == f"{catalog[name].family}.{name}", name


def test_server_keeps_each_origin_module():
    # server.<origin> stays bound to the origin module while that module exists.
    for _m, _f, _d, origin in STEPS:
        if (DIRECTORY / f"{origin}.py").exists():
            module = importlib.import_module(f"unifi_fabric.families.{FAMILY}.{origin}")
            assert getattr(server, origin) is module, origin


def test_handler_index_resolves():
    for tool, ref in handlers.HANDLERS.items():
        module, _, attr = ref.partition(":")
        assert module in handlers.HANDLER_MODULES or module == "registrar", (tool, ref)
        if module == "registrar":
            continue
        # A handler another family's move took to the common package is named there.
        shared = module.startswith("shared_shapes.")
        dotted = module if shared else f"families.{FAMILY}.{module}"
        target = importlib.import_module(f"unifi_fabric.{dotted}")
        assert callable(getattr(target, attr)), (tool, ref)


def test_constants_are_shared_with_schemas():
    schemas = importlib.import_module(f"unifi_fabric.families.{FAMILY}.schemas")
    for path in sorted(DIRECTORY.glob("*.py")):
        tree = ast.parse(path.read_text())
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module == "schemas":
                module = importlib.import_module(f"unifi_fabric.families.{FAMILY}.{path.stem}")
                for alias in node.names:
                    assert getattr(module, alias.asname or alias.name) is getattr(
                        schemas, alias.name
                    ), (path.name, alias.name)


#: Imports of other families the move kept (``--keep-cross-family``: hand work left).
KEPT_CROSS_FAMILY: set[tuple[str, str]] = {
    ("families/network/matter.py", "connector"),
    ("families/network/network_clients_guests.py", "clients"),
    ("families/network/network_controller_admin.py", "devices"),
    ("families/network/network_controller_admin.py", "site_manager"),
    ("families/network/network_wifi_radio.py", "connector"),
}


def test_no_cross_family_import_but_the_kept_ones():
    found = {(file, other) for file, _line, other in family_imports(FAMILY)}
    assert found == KEPT_CROSS_FAMILY, f"move these to {COMMON_PACKAGE}: {found}"
