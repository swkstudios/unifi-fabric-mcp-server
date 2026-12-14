"""v0.7.3 e-pre review (vpn/firewall/connector slice): read-after wording and relay denies.

A read-back that runs after a write was sent must never say "No write was sent.": an
agent reading that would retry a write that already happened, or report it as never
applied. The connector relay's write descriptions must name every per-area deny the
relay enforces, not only connector and protect.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from tests import _tool_catalog
from tests import test_network_switching_power as sp
from tests import test_network_vpn_dns as nv
from tests import test_protect_automation_backup as pab
from tests import test_protect_recognition_search as prs
from unifi_fabric import switches
from unifi_fabric.families.network import network_switching_power as power
from unifi_fabric.families.protect import protect_automation_backup as automations
from unifi_fabric.families.protect import protect_recognition_search as recognition
from unifi_fabric.families.vpn import network_vpn_dns as vd

SENT = "The write was sent; read-back could not find the record."
NOT_SENT = "No write was sent."


def _assert_sent_wording(result: dict[str, Any]) -> None:
    error = result["_readAfterError"]
    assert SENT in error
    assert NOT_SENT not in error
    assert result["_verified"] is None


# --------------------------------------------------------------------------- vpn family


class _VpnEmptiedAfterWrite(nv.Client):
    """A console whose list reads answer an empty list once a write was sent."""

    async def get(self, path: str, *, key: None, params: Any = None) -> Any:
        body = await super().get(path, key=key, params=params)
        wrote = any(method != "GET" for method, *_ in self.calls)
        if wrote and path.endswith(("/static-dns", "/users")):
            return []
        return body


async def test_wireguard_update_read_back_missing_user_says_the_write_was_sent() -> None:
    client = _VpnEmptiedAfterWrite()
    result = await vd.update_wireguard_users(
        client, nv.Registry(), nv.HOST, nv.SITE, nv.SERVER, [{"_id": nv.USER, "name": "a2"}]
    )
    assert [m for m, *_ in client.calls if m != "GET"] == ["PUT"]
    _assert_sent_wording(result)


async def test_wireguard_unknown_user_before_the_write_still_says_no_write() -> None:
    client = nv.Client()
    with pytest.raises(ValueError, match=NOT_SENT):
        await vd.update_wireguard_users(
            client, nv.Registry(), nv.HOST, nv.SITE, nv.SERVER, [{"_id": nv.OTHER, "name": "x"}]
        )
    assert [m for m, *_ in client.calls if m != "GET"] == []


async def test_static_dns_update_read_back_missing_record_says_the_write_was_sent() -> None:
    client = _VpnEmptiedAfterWrite()
    result = await vd.update_static_dns_record(
        client, nv.Registry(), nv.HOST, nv.SITE, nv.RECORD, {"value": "192.0.2.11"}
    )
    assert [m for m, *_ in client.calls if m != "GET"] == ["PUT"]
    _assert_sent_wording(result)


async def test_static_dns_unknown_record_before_the_write_still_says_no_write() -> None:
    client = nv.Client()
    with pytest.raises(ValueError, match=NOT_SENT):
        await vd.update_static_dns_record(
            client, nv.Registry(), nv.HOST, nv.SITE, nv.OTHER, {"value": "192.0.2.11"}
        )
    assert [m for m, *_ in client.calls if m != "GET"] == []


# --------------------------------------------------------------------------- siblings


class _PowerEmptiedAfterWrite(sp.Client):
    """A console whose list reads answer an empty list once the PUT was sent."""

    async def get(self, path: str, *, key: None, params: Any = None) -> Any:
        body = await super().get(path, key=key, params=params)
        return [] if any(call[0] == "PUT" for call in self.calls) else body


async def test_switching_power_update_read_back_missing_says_the_write_was_sent() -> None:
    client = _PowerEmptiedAfterWrite()
    result = await power.update_power_supervisor(
        client, sp.Registry(), sp.HOST, sp.SITE, sp.IDENTIFIER, {"name": "x"}
    )
    assert [call[0] for call in client.calls] == ["GET", "PUT", "GET"]
    _assert_sent_wording(result)


async def test_switching_power_unknown_id_before_the_write_still_says_no_write() -> None:
    client = sp.Client()
    with pytest.raises(ValueError, match=NOT_SENT):
        await power.update_power_supervisor(
            client, sp.Registry(), sp.HOST, sp.SITE, sp.OTHER, {"name": "x"}
        )
    assert [call[0] for call in client.calls] == ["GET"]


async def test_protect_automation_update_read_back_missing_says_the_write_was_sent() -> None:
    client = pab.client_for({"ok": True})
    client.get.side_effect = [copy.deepcopy(pab.fixture("automations.json")), []]
    result = await automations._update_protect_automation(
        client, pab.Registry(), "console", pab.AUTOMATION_ID, {"enabled": False}
    )
    client.patch.assert_awaited_once()
    _assert_sent_wording(result)


async def test_protect_automation_unknown_before_the_write_still_says_no_write() -> None:
    client = pab.client_for({"ok": True})
    with pytest.raises(ValueError, match=NOT_SENT):
        await automations._update_protect_automation(
            client, pab.Registry(), "console", "unknown-id", {"enabled": False}
        )
    client.patch.assert_not_awaited()


async def test_recognition_group_update_read_back_missing_says_the_write_was_sent() -> None:
    client = prs.client_for({"id": prs.GROUP_ID})
    client.recognition_pages.side_effect = [prs.fixture("groups.json"), []]
    result = await recognition._update_recognition_group(
        client, prs.Registry(), "console", "face", prs.GROUP_ID, {"name": "renamed"}
    )
    client.patch.assert_awaited_once()
    _assert_sent_wording(result)


async def test_recognition_group_unknown_before_the_write_still_says_no_write() -> None:
    client = prs.client_for({"id": prs.GROUP_ID})
    with pytest.raises(ValueError, match=NOT_SENT):
        await recognition._update_recognition_group(
            client, prs.Registry(), "console", "face", "face_404", {"name": "renamed"}
        )
    client.patch.assert_not_awaited()


# --------------------------------------------------------------------------- connector

RELAY_WRITES = [
    "fabric_connector_post",
    "fabric_connector_put",
    "fabric_connector_patch",
    "fabric_connector_delete",
]


@pytest.mark.parametrize("name", RELAY_WRITES)
def test_relay_write_descriptions_name_every_area_deny(name: str) -> None:
    description = _tool_catalog.tools_by_name()[name].description
    areas = "/".join(switch.family for switch in switches.AREA_WRITE_SWITCHES)
    assert areas == "network/protect/mobility/carrier/innerspace"
    assert f"family:{areas}=deny" in description
    assert "family:connector=deny" in description
