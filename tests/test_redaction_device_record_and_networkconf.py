"""Opt-in redaction of device adoption keys and the WireGuard server private key.

Two tools carried these credentials verbatim on an instance without
``UNIFI_REDACT_SECRETS``: ``get_device_port_state`` (the selected /stat/device record
under ``_device_record``: ``x_adopt_password``, ``x_authkey``, ``x_vwirekey``) and
``fabric_connector_get`` on ``rest/networkconf`` (the WireGuard VPN server record's
``x_wireguard_private_key``, the field name in the recorded networkconf capture).

Each tool runs through the registered server handler against the real client and
registry with only HTTP mocked. With the opt-in on, every fake credential is absent from
both result channels and its field reads ``***REDACTED***``; with it off the record stays
verbatim (strict pass-through), so the opt-in is the only switch.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
import pytest

from tests import test_cross_tool_invariants as cti
from tests import upstream_harness as uh
from unifi_fabric.redaction import REDACTION_MASK

#: The /stat/device credentials of an adopted device (a U-AirWire carries all three).
DEVICE_FIELDS = ("x_adopt_password", "x_authkey", "x_vwirekey")
#: The networkconf WireGuard server key (purpose remote-user-vpn, vpn_type wireguard-server).
NETWORKCONF_FIELD = "x_wireguard_private_key"


def _fake(tag: str) -> str:
    """A fresh synthetic value per run, never a literal in the repository."""
    return f"synth-{tag}-{uuid.uuid4()}"


class _InjectingUpstream(uh.FakeUpstream):
    """Write ``fields`` into every record ``route`` serves and append ``extra`` records."""

    def __init__(
        self, route: str, fields: dict[str, str], extra: tuple[dict[str, Any], ...] = ()
    ) -> None:
        super().__init__()
        self._route = route
        self._fields = fields
        self._extra = extra

    def __call__(self, req: httpx.Request) -> httpx.Response:
        response = super().__call__(req)
        served = self.served[-1]
        if not req.url.path.endswith(self._route) or not isinstance(served.body, dict):
            return response
        rows = served.body.get("data")
        if not isinstance(rows, list):
            return response
        body = {
            **served.body,
            "data": [
                *({**row, **self._fields} if isinstance(row, dict) else row for row in rows),
                *self._extra,
            ],
        }
        served.body = body
        return httpx.Response(response.status_code, json=body)


def _channels(result: Any) -> str:
    """Structured payload and every text block, as one searchable string."""
    texts = [getattr(block, "text", None) or "" for block in result.content]
    return json.dumps(uh.result_payload(result)) + "\n".join(texts)


def _env(enabled: bool) -> dict[str, str]:
    return {"UNIFI_REDACT_SECRETS": "1" if enabled else "0"}


@pytest.mark.parametrize("enabled", [False, True], ids=["redaction-off", "redaction-on"])
async def test_get_device_port_state_device_record_masks_adoption_keys(monkeypatch, enabled):
    fakes = {field: _fake(field) for field in DEVICE_FIELDS}
    upstream = _InjectingUpstream("/stat/device", fakes)
    result = await cti._call(monkeypatch, "get_device_port_state", upstream, env=_env(enabled))
    assert any(s.path.endswith("/stat/device") for s in upstream.served)
    record = uh.result_payload(result)["_device_record"]
    text = _channels(result)
    for field, value in fakes.items():
        if enabled:
            assert record[field] == REDACTION_MASK, field
            assert value not in text, field
        else:
            assert record[field] == value, field


def _is_wireguard_server(record: dict[str, Any]) -> bool:
    return record.get("vpn_type") == "wireguard-server"


def _wireguard_server(private_key: str) -> dict[str, Any]:
    """A networkconf WireGuard VPN server record, keyed as in the recorded capture."""
    return {
        "_id": uh.ARG_ID,
        "name": "WireGuard Server",
        "purpose": "remote-user-vpn",
        "vpn_type": "wireguard-server",
        "enabled": True,
        "wireguard_id": 1,
        "wireguard_interface": "wg0",
        "wireguard_local_wan_ip": "any",
        NETWORKCONF_FIELD: private_key,
    }


@pytest.mark.parametrize("enabled", [False, True], ids=["redaction-off", "redaction-on"])
async def test_connector_get_networkconf_masks_wireguard_private_key(monkeypatch, enabled):
    fake = _fake(NETWORKCONF_FIELD)
    upstream = _InjectingUpstream("/rest/networkconf", {}, extra=(_wireguard_server(fake),))
    result = await cti._call(
        monkeypatch,
        "fabric_connector_get",
        upstream,
        args={"host": uh.HOST, "site": uh.SITE, "path": "network/api/s/{site}/rest/networkconf"},
        env=_env(enabled),
    )
    payload = uh.result_payload(result)
    assert payload["status"] == 200
    servers = [row for row in payload["body"]["data"] if _is_wireguard_server(row)]
    assert len(servers) == 1
    # Only the private key is a credential: the rest of the record stays verbatim.
    expected = _wireguard_server(REDACTION_MASK if enabled else fake)
    assert servers[0] == expected
    assert (fake in _channels(result)) is not enabled
