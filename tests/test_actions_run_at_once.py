"""No-gates: the device and client action tools act immediately, with no confirm gate."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest
from fastmcp import FastMCP
from pydantic import SecretStr

from tests._family_steps import register_module
from unifi_fabric import server
from unifi_fabric.families.clients import clients
from unifi_fabric.families.devices import device_mgmt
from unifi_fabric.families.network import matter

_VERBS = ("get", "post", "put", "patch", "delete", "request")


def _mock_client() -> MagicMock:
    client = MagicMock()
    for verb in _VERBS:
        setattr(client, verb, AsyncMock())
    return client


# name, module, impl_attr, positional args
REGISTER_CASES = [
    (
        "commission_matter_node",
        matter,
        "_commission_matter_node",
        ("h", "s", SecretStr("34970112332")),
    ),
    (
        "rename_matter_node",
        matter,
        "_rename_matter_node",
        ("h", "s", "999999999999999999", "probe-name"),
    ),
    ("remove_matter_node", matter, "_remove_matter_node", ("h", "s", "999999999999999999")),
    ("adopt_device", device_mgmt, "_adopt_device", ("h", "s", {"mac": "aa:bb:cc:dd:ee:ff"})),
    ("unadopt_device", device_mgmt, "_unadopt_device", ("h", "s", "dev-uuid")),
    (
        "execute_device_action",
        device_mgmt,
        "_execute_device_action",
        ("h", "s", "dev-uuid", {"action": "restart"}),
    ),
    (
        "execute_port_action",
        device_mgmt,
        "_execute_port_action",
        ("h", "s", "dev-uuid", 1, {"action": "power-cycle"}),
    ),
    ("restart_device", device_mgmt, "_restart_device", ("h", "s", "dev-uuid")),
    ("locate_device", device_mgmt, "_locate_device", ("h", "s", "dev-uuid")),
    ("upgrade_device", device_mgmt, "_upgrade_device", ("h", "s", "dev-uuid")),
    (
        "approve_pending_device",
        device_mgmt,
        "_approve_pending_device",
        ("h", "s", "aa:bb:cc:dd:ee:ff", False),
    ),
    ("forget_device", device_mgmt, "_forget_device", ("h", "s", "aa:bb:cc:dd:ee:ff")),
    (
        "execute_client_action",
        clients,
        "_execute_client_action",
        ("h", "s", "cli-uuid", {"action": "block"}),
    ),
]


async def _register_tool(module, name, deps):
    mcp = FastMCP("test")
    register_module(mcp, module, deps)  # the module's steps, wherever they live
    return await mcp.get_tool(name)


def _assert_ran(name, result, sentinel):
    if name == "unadopt_device":
        # wrapper returns a deletion result carrying the upstream response verbatim
        assert result == {
            "deleted": True,
            "message": "Device dev-uuid unadopted.",
            "response": sentinel,
        }
    else:
        assert result == sentinel
    assert not (isinstance(result, dict) and result.get("status") == "not_executed")


@pytest.mark.parametrize("name,module,impl,args", REGISTER_CASES)
async def test_action_runs_at_once(monkeypatch, name, module, impl, args):
    sentinel = {"handler": name}
    impl_mock = AsyncMock(return_value=sentinel)
    monkeypatch.setattr(module, impl, impl_mock)
    tool = await _register_tool(module, name, lambda: (_mock_client(), MagicMock()))

    result = await tool.fn(*args)

    impl_mock.assert_awaited_once()
    _assert_ran(name, result, sentinel)


async def test_bulk_delete_runs_at_once(monkeypatch):
    """bulk_delete_hotspot_vouchers runs and returns the success summary."""
    impl_mock = AsyncMock()
    monkeypatch.setattr(server, "_client", MagicMock())
    monkeypatch.setattr(server, "_registry", MagicMock())
    monkeypatch.setattr(server.network_services_proxy, "bulk_delete_hotspot_vouchers", impl_mock)

    result = await server.bulk_delete_hotspot_vouchers("h", "s", {"k": "v"})

    impl_mock.assert_awaited_once()
    assert result == {
        "deleted": True,
        "message": "Hotspot vouchers deleted.",
        "response": impl_mock.return_value,
    }
