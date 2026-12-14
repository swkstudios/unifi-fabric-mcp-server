"""get_openvpn_client_config refuses a server that is not OpenVPN before the configuration request.

A server listed with another string ``vpn_type`` (WireGuard, L2TP) has no OpenVPN client
configuration, so the tool fails naming that type and sends no configuration request. A
server listed as ``openvpn-server`` (any letter case) or without a string ``vpn_type`` is
asked as before.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_network_vpn_dns import HOST, NETWORKCONF, SERVER, SITE, Client, Registry
from unifi_fabric.families.vpn import network_vpn_dns as vd


class Typed(Client):
    """The synthetic upstream, with the VPN server listed under a chosen ``vpn_type``."""

    def __init__(self, server_type: Any = None) -> None:
        super().__init__()
        self.server_type = server_type

    async def get(self, path: str, *, key: None, params: Any = None) -> Any:
        body = await super().get(path, key=key, params=params)
        if path == NETWORKCONF and self.server_type is not None:
            for row in body["data"]:
                if row["_id"] == SERVER:
                    row["vpn_type"] = self.server_type
        return body


@pytest.mark.parametrize("server_type", ["wireguard-server", "L2TP-Server"])
async def test_openvpn_config_refuses_another_server_type_before_configuration_request(
    server_type: str,
) -> None:
    client = Typed(server_type)
    with pytest.raises(ValueError, match=f"'{server_type}'.*No configuration request was sent"):
        await vd.get_openvpn_client_config(client, Registry(), HOST, SITE, SERVER)
    assert not any(path.endswith("/configuration") for _m, path, _b in client.calls)


@pytest.mark.parametrize("server_type", ["openvpn-server", "OpenVPN-Server", None, 7])
async def test_openvpn_config_asks_an_openvpn_or_untyped_server(server_type: Any) -> None:
    client = Typed(server_type)
    result = await vd.get_openvpn_client_config(client, Registry(), HOST, SITE, SERVER)
    assert result == {"openvpn_configuration": "cfg"}


def test_the_openvpn_type_is_the_one_create_vpn_server_sends() -> None:
    from unifi_fabric.families.vpn.schemas import _VPN_SERVER_TYPES

    assert vd._OPENVPN == _VPN_SERVER_TYPES["openvpn"]
