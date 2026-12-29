"""A non-object write body keeps its verdict keys under response (one section per tool class)."""

from __future__ import annotations

from typing import Any

from unifi_fabric.families.network import network_clients_guests as mod_alpha05
from unifi_fabric.families.network import network_controller_admin as mod
from unifi_fabric.families.network import network_proav_sandbox as mod_alpha12
from unifi_fabric.families.network import network_routing_topology as mod_alpha08
from unifi_fabric.families.network import network_switching_power as mod_alpha09
from unifi_fabric.families.network import network_wifi_radio as mod_alpha10
from unifi_fabric.families.protect import protect_automation_backup as mod_beta05
from unifi_fabric.families.vpn import network_vpn_dns as mod_alpha07


class _VersionedClient:
    dry_run = False

    def mutation_version(self, *_: Any) -> int:
        return 0


# ---- Folded from tests/test_verdict_non_object_alpha01.py: N01: a non-object write body keeps
#   the additive ``_verified`` verdict under ``response``.
def test_verified_wraps_a_non_object_body():
    assert mod._verified("ok", True, None) == {"response": "ok", "_verified": True}
    assert mod._verified(None, None, "boom") == {
        "response": None,
        "_verified": None,
        "_readAfterError": "boom",
    }


def test_verified_keeps_an_object_body_verbatim():
    assert mod._verified({"a": 1}, False, None) == {"a": 1, "_verified": False}


# ---- Folded from tests/test_verdict_non_object_alpha05.py: N05: a non-object PUT body keeps the
#   additive verdict keys under ``response``.
def test_classic_update_result_wraps_a_non_object_body():
    result = mod_alpha05._classic_update_result("ok", {"name": "x"}, {"name": "x"}, None)
    assert result["response"] == "ok"
    assert result["_verified"] is True


def test_classic_update_result_reports_an_unverified_non_object_body():
    result = mod_alpha05._classic_update_result([1], {"name": "x"}, {"name": "y"}, None)
    assert result["response"] == [1]
    assert result["_verified"] is False


# ---- Folded from tests/test_verdict_non_object_alpha07.py: N07: a non-object write body keeps
#   ``_verified`` / ``_readAfter`` under ``response``.
def test_with_verdict_wraps_a_non_object_body():
    result = mod_alpha07._with_verdict("ok", {"name": "x"}, True, None)
    assert result["response"] == "ok"
    assert result["_verified"] is True
    assert result["_readAfter"] == {"name": "x"}


def test_with_verdict_keeps_an_object_body_verbatim():
    result = mod_alpha07._with_verdict({"a": 1}, {"a": 1}, True, None)
    assert result["a"] == 1 and "response" not in result


# ---- Folded from tests/test_verdict_non_object_alpha08.py: N08: a non-object write body keeps
#   ``_verified`` under ``response``.
def test_with_verdict_wraps_a_non_object_body_alpha08():
    result = mod_alpha08._with_verdict("ok", {"name": "x"}, {"name": "x"}, None)
    assert result["response"] == "ok"
    assert result["_verified"] is True


def test_with_verdict_keeps_an_object_body_verbatim_alpha08():
    result = mod_alpha08._with_verdict({"a": 1}, {"a": 1}, {"a": 1}, None)
    assert result["a"] == 1 and "response" not in result


# ---- Folded from tests/test_verdict_non_object_alpha09.py: N09: a non-object write body keeps
#   ``_verified`` under ``response``.
class _Client(_VersionedClient):
    def __init__(self, put_body: Any) -> None:
        self.put_body = put_body

    async def get(self, path: str, **_: Any) -> Any:
        return [{"_id": "abc", "name": "old"}]

    async def put(self, path: str, **_: Any) -> Any:
        return self.put_body


async def test_verified_update_wraps_a_non_object_body():
    result = await mod_alpha09._verified_update(
        _Client("ok"), "/c", None, "abc", {"name": "new"}, "policy"
    )
    assert result["response"] == "ok"
    assert result["_verified"] is False


# ---- Folded from tests/test_verdict_non_object_alpha10.py: N10: configure_wifi_wan keeps
#   ``_verified`` / ``_readAfter`` for a non-object write body.
_WAN = {"_id": "0123456789abcdef01234567", "purpose": "wan", "name": "WAN"}


class _Client_alpha10(_VersionedClient):
    dry_run = False


async def test_configure_wifi_wan_wraps_a_non_object_body(monkeypatch):
    async def site(*_: Any) -> Any:
        return None, "host", "default"

    async def records(*_: Any, **__: Any) -> Any:
        return [dict(_WAN)]

    async def update(*_: Any, **__: Any) -> Any:
        return "ok"

    monkeypatch.setattr(mod_alpha10, "_site", site)
    monkeypatch.setattr(mod_alpha10, "networkconf_records", records)
    monkeypatch.setattr(mod_alpha10.network, "update_wan_interface", update)
    monkeypatch.setattr(mod_alpha10, "guard_action", lambda *_: None)
    result = await mod_alpha10.configure_wifi_wan(
        _Client_alpha10(), None, "h", "s", True, True, 1, "ssid", "OPEN", "RADIO_NA"
    )
    assert result["response"] == "ok"
    assert "_verified" in result and "_readAfter" in result


# ---- Folded from tests/test_verdict_non_object_alpha12.py: N12: update_digital_twin_layout keeps
#   ``_verified`` for a non-object write body.
class _Client_alpha12(_VersionedClient):
    async def get(self, path: str, **_: Any) -> Any:
        return {"a": 1}

    async def put(self, path: str, **_: Any) -> Any:
        return "ok"


async def test_update_digital_twin_layout_wraps_a_non_object_body(monkeypatch):
    async def site(*_: Any) -> Any:
        return None, "host", "default"

    monkeypatch.setattr(mod_alpha12, "_site", site)
    result = await mod_alpha12.update_digital_twin_layout(
        _Client_alpha12(), None, "h", "s", {"a": 2}
    )
    assert result["response"] == "ok"
    assert result["_verified"] is False


# ---- Folded from tests/test_verdict_non_object_beta05.py: P05: update_protect_automation keeps
#   ``_verified`` for a non-object write body.
class _Client_beta05(_VersionedClient):
    async def get(self, path: str, **_: Any) -> Any:
        return [{"id": "abc", "name": "old"}]

    async def patch(self, path: str, **_: Any) -> Any:
        return "ok"


async def test_update_protect_automation_wraps_a_non_object_body(monkeypatch):
    async def resolve(*_: Any) -> Any:
        return None, "host"

    async def known(*_: Any, read_after: bool = False) -> Any:
        return {"id": "abc", "name": "old"}

    monkeypatch.setattr(mod_beta05, "_resolve", resolve)
    monkeypatch.setattr(mod_beta05, "_known", known)
    monkeypatch.setattr(mod_beta05, "_require_mutations", lambda: None)
    monkeypatch.setattr(mod_beta05, "guard_action", lambda *_: None)
    result = await mod_beta05._update_protect_automation(
        _Client_beta05(), None, "h", "abc", {"name": "new"}
    )
    assert result["response"] == "ok"
    assert result["_verified"] is False
