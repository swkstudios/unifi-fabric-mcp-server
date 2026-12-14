"""Regression contracts for network command and response handling."""

import inspect
from unittest.mock import AsyncMock, Mock

import pytest

from unifi_fabric import server
from unifi_fabric.families.network import network_clients_guests as guests
from unifi_fabric.families.network import network_device_operations as devices
from unifi_fabric.families.network import network_dpi_policy as dpi
from unifi_fabric.families.network import network_nat_qos_traffic as traffic
from unifi_fabric.families.network import network_routing_topology as routing
from unifi_fabric.families.network import network_wifi_radio as radio


async def test_CD_G1_18():
    assert callable(server.list_integration_device_tags)


def test_CD_G1_14():
    assert list(inspect.signature(guests._revoked).parameters) == ["response"]


def test_CD_G1_15():
    assert "update" not in inspect.signature(dpi._body).parameters


async def test_CD_G1_16(monkeypatch):
    post = AsyncMock()
    monkeypatch.setattr(routing, "_post", post)
    await routing.manage_mclag_group(
        Mock(),
        Mock(),
        "my-console",
        "Default",
        "create",
        group={"_id": "000000000000000000000107", "name": "core-pair"},
    )
    assert post.call_args.args[-1] == {"name": "core-pair"}


async def test_CD_G1_17(monkeypatch):
    guard = Mock(side_effect=RuntimeError("guard"))
    monkeypatch.setattr(radio, "guard_action", guard)
    with pytest.raises(RuntimeError, match="guard"):
        await radio._post(
            Mock(), Mock(), "my-console", "Default", "/scan", None, "start_spectrum_scan", False
        )
    guard.assert_called_once_with("POST")


async def test_CD_L15(monkeypatch):
    monkeypatch.setattr(
        guests,
        "collect_offset",
        AsyncMock(return_value={"incomplete": False, "items": [{"id": "client-record"}]}),
    )
    with pytest.raises(ValueError, match="^client id .*UUID"):
        await guests._write_client_target(
            Mock(),
            "host-001",
            "00000000-0000-4000-8000-000000000001",
            "default",
            "client-record",
            None,
        )


async def test_CD_L16(monkeypatch):
    mac = "02:00:5e:00:53:01"
    monkeypatch.setattr(
        guests, "resolve_site_slug", AsyncMock(return_value=(None, "host-001", "default"))
    )
    monkeypatch.setattr(guests, "_write_client_mac_for", AsyncMock(return_value=mac))
    client = AsyncMock()
    body = {"mac": "02:00:5e:00:53:02", "name": "example"}
    await guests.set_client_fingerprint_override(client, Mock(), "my-console", "Default", mac, body)
    assert client.put.call_args.kwargs["json"]["mac"] == mac
    assert body["mac"] == "02:00:5e:00:53:02"


async def test_CD_L17():
    client = Mock(dry_run=False)
    result = await dpi._batch_delete_firewall_policies(client, Mock(), "my-console", "Default", [])
    assert result["deleted"] is False


async def test_CD_L18(monkeypatch):
    monkeypatch.setattr(traffic, "_nc_site", AsyncMock(return_value=(None, "host-001", "default")))
    client = AsyncMock()
    client.get.side_effect = [
        {"data": [{"_id": "000000000000000000000107"}]},
        RuntimeError("read failed"),
    ]
    client.post.return_value = {}
    result = await traffic.delete_qos_rule(
        client, Mock(), "my-console", "Default", ["000000000000000000000107"]
    )
    assert result["deleted"] is None
    assert result["readAfterError"]


def test_CD_L19():
    with pytest.raises(ValueError, match="window must be"):
        traffic._traffic_flow_body(None, "9" * 400 + "d", None, None, None)


def test_CD_L21():
    with pytest.raises(ValueError, match="window must be"):
        traffic._traffic_flow_body(None, "yesterday", None, None, None)


async def test_CD_M4(monkeypatch):
    post = AsyncMock()
    monkeypatch.setattr(radio, "_post", post)
    radios = [{"mac": "02:00:5e:00:53:01"}]
    await radio.apply_radio_ai_optimization(
        Mock(), Mock(), "my-console", "Default", radios, "000000000000000000000107"
    )
    assert post.call_args.args[5] == {"radios": radios}


@pytest.mark.parametrize(
    "action", ["restart", "upgrade", "force-provision", "set-inform", "reboot", "delete-device"]
)
@pytest.mark.parametrize(
    "setting",
    [
        "tool:restart_device=deny",
        "tool:upgrade_device=deny",
        "family:network=deny",
        "family:devices=deny",
        "family:connector=deny",
    ],
)
async def test_CD_M6(monkeypatch, action, setting):
    monkeypatch.setenv("UNIFI_WRITE_EXCEPTIONS", setting)
    cmd = AsyncMock()
    monkeypatch.setattr(devices, "classic_command", cmd)
    monkeypatch.setattr(devices, "_site", AsyncMock(return_value=(None, "host-001", "default")))
    monkeypatch.setattr(devices, "guard_action", Mock())
    with pytest.raises(ValueError, match="action must be"):
        await devices.manage_device_ssh_session(Mock(), Mock(), "my-console", "Default", action)
    cmd.assert_not_called()


@pytest.mark.parametrize(
    "row,tool,expected",
    [
        ("CD_G1_19", "get_topology_snapshot", "array bodies carry no _warnings"),
        ("CD_G1_20", "manage_mclag_group", "deleted is true/false/null"),
        ("CD_L20", "update_wan_interface", "setting_preference is not added"),
        ("CD_M5", "get_controller_stats", "converted from seconds to milliseconds"),
    ],
)
async def test_served_descriptions(row, tool, expected):
    tools = {t.name: t for t in await server.mcp.list_tools()}
    description = (
        tools[tool].parameters["properties"]["wan"]["description"]
        if tool == "update_wan_interface"
        else tools[tool].description
    )
    assert expected in description, row
