"""The family handler index names the handler a registrar wrapper calls, not a helper.

``scripts/move_family.py`` indexes each tool's handler: the family function named like the
tool, else the first family function the wrapper itself calls (not one a function it
defines calls), else the wrapper. Every family's committed index must equal the generator's.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _move_family():
    alias = "_r073_p08_move_family"
    if alias in sys.modules:
        return sys.modules[alias]
    spec = importlib.util.spec_from_file_location(alias, ROOT / "scripts" / "move_family.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module  # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(module)
    return module


_INDEX_REGISTRAR = """from __future__ import annotations

from typing import Any

from ... import diagnostic_bundle
from . import aggregation, site_manager


def register(mcp: Any, deps_fn: Any) -> None:
    @mcp.tool()
    async def query_isp_metrics(interval: str) -> Any:
        site_manager.validate_isp_query(interval, None, None)
        entries = site_manager.validate_isp_sites(None, None, None)

        async def _query(owner: Any) -> Any:
            return await site_manager.query_isp_metrics(deps_fn(), interval, sites=entries)

        return await _query(None)

    @mcp.tool()
    async def get_server_diagnostic_bundle() -> Any:
        async def hosts(label: str) -> Any:
            return await site_manager.list_hosts(deps_fn(), None, key_label=label)

        return await diagnostic_bundle.build_bundle(deps_fn(), fetchers={"hosts": hosts})

    @mcp.tool()
    async def list_sites() -> Any:
        return await site_manager.list_sites(deps_fn(), None)

    @mcp.tool(name="get_fleet_summary")
    async def _summary() -> Any:
        return await aggregation._fleet_summary(deps_fn(), None)
"""


def test_the_handler_index_names_the_tool_handler_not_a_helper_call():
    mf = _move_family()
    registrar = mf.FAMILIES / "site_manager" / "registrar.py"
    index = mf._handler_index("site_manager", None, {registrar: _INDEX_REGISTRAR})
    assert index == {
        # The family function named like the tool, even when a validator is called first
        # and the call sits in a nested closure.
        "query_isp_metrics": "site_manager:query_isp_metrics",
        # A fetcher defined inside the wrapper is not the wrapper's handler; the handler is
        # outside the family, so the wrapper is indexed as the handler itself.
        "get_server_diagnostic_bundle": "registrar:register.get_server_diagnostic_bundle",
        "list_sites": "site_manager:list_sites",
        "get_fleet_summary": "aggregation:_fleet_summary",
    }


FAMILY_INDEXES = (
    "carrier", "clients", "connector", "devices", "firewall", "hotspot", "innerspace",
    "mobility", "network", "protect", "site_manager", "statistics", "vpn",
)  # fmt: skip


@pytest.mark.parametrize("family", FAMILY_INDEXES)
def test_every_committed_handler_index_is_what_the_generator_writes(family):
    # Also covers a family whose full move is still refused for hand work (network), which
    # move_family.py --check never reaches.
    handlers = importlib.import_module(f"unifi_fabric.families.{family}.handlers")
    assert _move_family()._handler_index(family, None, {}) == handlers.HANDLERS


def test_the_misindexed_tools_name_their_real_handlers():
    from unifi_fabric.families.network import handlers as network
    from unifi_fabric.families.site_manager import handlers as site_manager

    assert site_manager.HANDLERS["query_isp_metrics"] == "site_manager:query_isp_metrics"
    assert site_manager.HANDLERS["get_server_diagnostic_bundle"] == (
        "registrar:register_2.get_server_diagnostic_bundle"
    )
    assert network.HANDLERS["query_switch_mac_tables"] == (
        "network_switching_power:query_switch_mac_tables"
    )
