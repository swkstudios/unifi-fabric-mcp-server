"""The family handler index names the handler a registrar wrapper calls, not a helper.

Each family's ``handlers.HANDLERS`` indexes each tool's handler: the family function named like the
tool, else the first family function the wrapper itself calls (not one a function it
defines calls), else the wrapper. Every family's committed index must equal the one
``tests/_family_scan.handler_index`` recomputes from its registrar.
"""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path

import pytest

from tests._family_scan import handler_index

ROOT = Path(__file__).resolve().parents[1]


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
    index = handler_index("site_manager", _INDEX_REGISTRAR)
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
def test_every_committed_handler_index_is_what_the_registrar_calls(family):
    handlers = importlib.import_module(f"unifi_fabric.families.{family}.handlers")
    assert handler_index(family) == handlers.HANDLERS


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
