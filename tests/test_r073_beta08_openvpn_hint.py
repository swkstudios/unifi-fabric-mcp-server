"""get_openvpn_client_config: the 404 handler hints and re-raises once; other errors pass.

The handler is written so each path has one ``raise`` (no redundant outer re-raise). The
behaviour is unchanged by that, so these tests pass before and after it: they pin it.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_network_vpn_dns import HOST, SERVER, SITE, V2, Client, Registry
from unifi_fabric.client import UniFiConnectionError
from unifi_fabric.families.vpn import network_vpn_dns as vd


class Failing(Client):
    """The configuration route answers an HTTP error."""

    def __init__(self, status: int) -> None:
        super().__init__()
        self.status = status
        self.error = UniFiConnectionError(f"HTTP {status}", status=status)

    async def request(self, method: str, path: str, *, key: None, json: Any = None) -> Any:
        self.calls.append((method, path, None))
        raise self.error


async def test_openvpn_config_404_is_hinted_and_reraised_once() -> None:
    client = Failing(404)
    with pytest.raises(UniFiConnectionError) as error:
        await vd.get_openvpn_client_config(client, Registry(), HOST, SITE, SERVER)
    assert error.value is client.error
    assert "select an OpenVPN server configured on this site" in str(error.value)
    assert [p for _m, p, _b in client.calls if p.endswith("/configuration")] == [
        f"{V2}/vpn/openvpn/{SERVER}/configuration"
    ]


@pytest.mark.parametrize("status", [400, 403, 500])
async def test_openvpn_config_other_errors_pass_through_without_a_hint(status: int) -> None:
    client = Failing(status)
    with pytest.raises(UniFiConnectionError) as error:
        await vd.get_openvpn_client_config(client, Registry(), HOST, SITE, SERVER)
    assert error.value is client.error
    assert str(error.value) == f"HTTP {status}"
