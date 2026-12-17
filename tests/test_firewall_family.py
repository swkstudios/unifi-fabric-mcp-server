"""The firewall family in the family-owned layout.

The loader map runs
the family's registrar at each step's place, every tool keeps its ``MODULE_INDEX`` stem
(the step's origin), the handler index resolves, and no family module
imports another family (the shared code is in the common package).
"""

from __future__ import annotations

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
from unifi_fabric.families.firewall import handlers, registrar

FAMILY = "firewall"
ROOT = Path(__file__).resolve().parents[1]
DIRECTORY = ROOT / "src" / "unifi_fabric" / "families" / FAMILY

#: The family's loader steps, in order: (module, function, deps, origin).
STEPS = (
    ("registrar", "register", "late", "firewall_proxy"),
    ("registrar", "register_2", "late", "network_dpi_policy"),
    ("registrar", "register_3", "late", "network_services_proxy"),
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


#: Imports of other families the move kept (``--keep-cross-family``: hand work left).
KEPT_CROSS_FAMILY: set[tuple[str, str]] = {
    ("families/firewall/registrar.py", "network"),
}


def test_no_cross_family_import_but_the_kept_ones():
    found = {(file, other) for file, _line, other in family_imports(FAMILY)}
    assert found == KEPT_CROSS_FAMILY, f"move these to {COMMON_PACKAGE}: {found}"


def test_policy_descriptions_explain_source_domain_filters():
    class Capture:
        def tool(self, **kwargs):
            return lambda fn: fn

    wrappers = registrar.register(Capture(), lambda: None)
    for name in ("create_firewall_policy", "update_firewall_policy"):
        doc = wrappers[name].__doc__ or ""
        assert "source" in doc and "DOMAIN" in doc and "domainFilter" in doc


def test_current_network_spec_excerpt_covers_source_domain_and_wan():
    import json

    fixture = ROOT / "tests/fixtures/firewall/network-11.1.61-excerpt.json"
    schemas = json.loads(fixture.read_text())["components"]["schemas"]
    pinned = json.loads((ROOT / "tests/fixtures/openapi/network-11.1.61.json").read_text())
    for name, schema in schemas.items():
        assert pinned["components"]["schemas"][name] == schema
    source = schemas["Firewall policy source traffic filter"]
    mapping = source["discriminator"]["mapping"]
    assert mapping["DOMAIN"].endswith("/IntegrationFirewallPolicySourceDomainFilterDto")
    domain = schemas["IntegrationFirewallPolicySourceDomainFilterDto"]
    assert domain["required"] == ["domainFilter"]
    assert "portFilter" in domain["allOf"][1]["properties"]
    reference = schemas["Network reference resource"]["properties"]["resourceType"]
    assert "WAN" in reference["enum"]
