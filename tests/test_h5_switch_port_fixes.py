"""v0.7.3 H5: Network 11.1.65 port reset and port override shapes."""

from __future__ import annotations

import httpx
import pytest
from fastmcp import FastMCP

from tests import upstream_harness as uh
from tests.test_network_device_operations import (
    DEVICES,
    HOST,
    OK,
    SITE,
    SLUG,
    SWITCH_ID,
    SWITCH_MAC,
    V2S,
    Upstream,
    client,
    registry,
)
from tests.test_switch_port_overrides import OVERRIDES, install, puts, switch_upstream, update
from unifi_fabric.families.network import registrar as network_registrar
from unifi_fabric.macs import normalize_mac
from unifi_fabric.shared_shapes._switch_port_precondition import (
    OverridePortPrecondition,
    SwitchPortPrecondition,
)

#: The entry Network 11.1.65 read back for a submitted {port_idx: 14, name} override.
CAPTURED = {
    "port_idx": 14,
    "forward": "all",
    "native_networkconf_id": "0a8bb8db-3f65-4670-82c0-344068ed3ee6",
    "name": "l73b-l31-probe",
}
NAME = CAPTURED["name"]
OTHERS = [{"port_idx": 1, "name": "uplink"}, {"port_idx": 2, "poe_mode": "off"}]


@pytest.mark.parametrize(
    ("response", "accepted"),
    [
        (httpx.Response(204), True),
        (httpx.Response(204, content=b'{"meta":{"rc":"error"}}'), False),
        (httpx.Response(200, json=OK), True),
        (httpx.Response(200), False),
        (httpx.Response(200, text="not json"), False),
        (httpx.Response(200, json={**OK, "errors": [{"message": "rejected"}]}), False),
    ],
    ids=["204-empty", "204-body", "200-ok", "200-empty", "200-malformed", "200-error"],
)
async def test_guarded_reset_acknowledgement(response, accepted):
    route = f"{V2S}/ports/{SWITCH_MAC}/reset"
    record = {**DEVICES["data"][0], "port_table": [{"port_idx": 5, "up": False}]}
    up = Upstream(
        {("POST", route): lambda _: response}, devices={"meta": {"rc": "ok"}, "data": [record]}
    )
    c = client(up)
    mcp = FastMCP("guarded-reset")
    network_registrar.register_17(mcp, lambda: (c, registry()))
    tool = await mcp.get_tool("reset_switch_port")
    condition = SwitchPortPrecondition(
        console_id=HOST,
        site_slug=SLUG,
        switch_id=SWITCH_ID,
        mac=normalize_mac(SWITCH_MAC),
        port_idx=5,
    )
    try:
        result = await tool.fn(
            HOST, SITE, device=SWITCH_MAC, ports=[{"port_idx": 5}], precondition=condition
        )
    finally:
        await c.close()
    assert result["_resetAccepted"] is accepted
    assert len(up.writes()) == 1
    if response.status_code == 204 and accepted:
        assert result == {"_response": None, "_resetAccepted": True}


def _restore_precondition(name: str = NAME) -> OverridePortPrecondition:
    return OverridePortPrecondition(
        console_id=HOST,
        site_slug=SLUG,
        switch_id=SWITCH_ID,
        mac=normalize_mac(SWITCH_MAC),
        port_idx=14,
        probe_name=name,
    )


@pytest.mark.parametrize("probe", [CAPTURED, {"port_idx": 14, "name": NAME}])
def test_restore_accepts_the_probe_entry(probe):
    _restore_precondition().require_overrides([*OTHERS, probe])


@pytest.mark.parametrize(
    "rows",
    [
        [{**CAPTURED, "name": "someone-else"}],
        [CAPTURED, CAPTURED],
        [],
        [{**CAPTURED, "forward": "native"}],
        [{**CAPTURED, "native_networkconf_id": "not-a-network"}],
        [{**CAPTURED, "native_networkconf_id": None}],
        [{**CAPTURED, "poe_mode": "off"}],
        [{"port_idx": 14, "name": NAME, "forward": "all"}],
        [{**CAPTURED, "port_idx": 14.0}],
    ],
    ids=[
        "name",
        "duplicate",
        "missing",
        "forward",
        "network-shape",
        "network-null",
        "extra-setting",
        "partial-defaults",
        "port-type",
    ],
)
def test_restore_refuses_any_other_entry(rows):
    with pytest.raises(ValueError, match="port override state changed"):
        _restore_precondition().require_overrides([*OTHERS, *rows])


async def test_served_restore_removes_the_entry_with_controller_defaults(monkeypatch):
    up = switch_upstream()
    up.overlay["port_overrides"] = [*OVERRIDES, {**CAPTURED, "port_idx": 4}]
    c, r = install(monkeypatch, up)
    try:
        precondition = OverridePortPrecondition(
            console_id=uh.HOST_ID,
            site_slug="default",
            switch_id="0" * 24,
            mac=normalize_mac(uh.ARG_MAC),
            port_idx=4,
            probe_name=NAME,
        )
        from unifi_fabric.families.devices.switch_port_overrides import (
            _get_switch_port_overrides,
        )

        read = await _get_switch_port_overrides(c, r, uh.HOST, uh.SITE, uh.ARG_MAC)
        precondition = precondition.model_copy(
            update={**read["_switchTarget"], "switch_id": read["_device"]["_id"]}
        )
        result = await update(c, r, remove_ports=[4], precondition=precondition)
        assert result["_outcome"] == "verified"
        assert puts(up)[0].sent_json == {"port_overrides": OVERRIDES}
    finally:
        await c.close()
