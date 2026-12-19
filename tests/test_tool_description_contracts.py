"""Descriptions stay aligned with returned identifiers and conditional results."""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import re
from pathlib import Path
from typing import Any

import pytest

from tests import _tool_catalog
from tests import test_invariants_carrier_devices_and_relay_writes as relay_tests
from tests import test_network_switching_power as sp
from tests import test_network_vpn_dns as nv
from tests import test_protect_automation_backup as pab
from tests import test_protect_recognition_search as prs
from tests._tool_catalog import is_read, lazy_parametrize, tools_by_name
from tests._tool_catalog import tools as tools_epre_net1
from tests.test_spec_conformance import usage_section
from unifi_fabric import server, switches
from unifi_fabric.catalog_descriptions import DELETION_RESULT
from unifi_fabric.client import UniFiConnectionError
from unifi_fabric.families.carrier import carrier_fabric
from unifi_fabric.families.connector import connector
from unifi_fabric.families.innerspace import innerspace_internal
from unifi_fabric.families.network import network_clients_guests as ncg
from unifi_fabric.families.network import network_switching_power as power
from unifi_fabric.families.protect import protect_automation_backup as automations
from unifi_fabric.families.protect import protect_recognition_search as recognition
from unifi_fabric.families.statistics.schemas import EVIDENCE_READ_CLASSES
from unifi_fabric.families.statistics.system_log import require_read_class
from unifi_fabric.families.vpn import network_vpn_dns as vd


@pytest.mark.parametrize(
    "name",
    [
        "list_mobility_admins",
        "list_mobility_devices",
        "get_mobility_device",
        "list_mobility_clients",
        "update_mobility_device_name",
        "update_mobility_device_network",
        "update_mobility_device_wireless",
    ],
)
def test_workspace_identifier_description(name):
    assert "list_mobility_workspaces (workspace_id)" in getattr(server, name).__doc__


@pytest.mark.parametrize(
    "name", ["allow_network_on_port_profile", "exclude_network_on_port_profile"]
)
def test_profile_note_description_is_conditional(name):
    description = getattr(server, name).__doc__
    assert "_profileNote" in description
    assert "only when" in description


@pytest.mark.parametrize(
    "function", [server.update_carrier_subscriber, carrier_fabric.update_carrier_subscriber]
)
def test_carrier_metadata_null_alone_is_documented_no_op(function):
    assert "metadata=null alone is a no-op" in function.__doc__


async def test_relay_audit_helper_resets_logging_cache_and_restores_level(monkeypatch):
    log = logging.getLogger(connector.__name__)
    original = log.level
    try:
        log.setLevel(logging.ERROR)
        assert not log.isEnabledFor(logging.INFO)

        async def call(*args):
            log.info("connector-relay-audit synthetic")
            return {}

        monkeypatch.setattr(relay_tests, "_call", call)
        monkeypatch.setattr(relay_tests.sc, "conformance_args", lambda tool: {})
        monkeypatch.setattr(relay_tests.uh, "result_payload", lambda result: result)
        _, audit = await relay_tests._relay(monkeypatch, "synthetic", None)
        assert len(audit) == 1
        assert log.level == logging.ERROR
        assert not log.isEnabledFor(logging.INFO)
    finally:
        log.setLevel(original)


def test_changelog_discloses_sibling_key_name_resolution_rule():
    section = (Path(__file__).resolve().parents[1] / "docs" / "MIGRATING-0.7.md").read_text()
    assert "Host-name selectors" in section
    assert "every configured key" in section
    assert "exact console id" in section


# ---------------------------------------------------------------------------
# Review regressions for served contracts and route-source provenance.


@pytest.mark.parametrize(
    ("tool", "sentence"),
    [
        pytest.param(
            "set_client_fingerprint_override",
            "mac (always set to the resolved client MAC; a mac in override is replaced)",
            id="CD_L16_F2",
        ),
        pytest.param(
            "apply_radio_ai_optimization",
            "With calculation_id POSTs radios to radio-ai/optimize/apply/{calculation_id}",
            id="CD_M4_F3",
        ),
        pytest.param(
            "batch_delete_firewall_policies",
            "An empty ids list sends nothing and returns deleted false.",
            id="CD_L17_F4",
        ),
    ],
)
async def test_served_review_contract(tool, sentence):
    tools = {item.name: item for item in await server.mcp.list_tools()}
    assert sentence in tools[tool].description


# ---------------------------------------------------------------------------
# Served tool descriptions that must match what the handler does (small families).


def _flat(text: str | None) -> str:
    return " ".join((text or "").split())


@pytest.fixture(scope="module")
def tools() -> dict[str, Any]:
    return {t.name: t for t in asyncio.run(server.mcp.list_tools(run_middleware=False))}


def test_ucore_manifest_403_guidance_matches_the_handler(tools, monkeypatch) -> None:
    async def refused(*args: Any, **kwargs: Any) -> Any:
        raise UniFiConnectionError("HTTP 403: errors.ucore.access", status=403)

    monkeypatch.setattr(innerspace_internal, "_read", refused)
    with pytest.raises(UniFiConnectionError) as error:
        asyncio.run(innerspace_internal.get_innerspace_ucore_manifest(None, None, "h"))
    assert "the key is not the cause" in str(error.value)
    text = _flat(tools["get_innerspace_ucore_manifest"].description)
    assert "check console permissions" not in text
    assert "errors.ucore.access" in text
    assert "the API key is not the cause" in text
    assert "get_innerspace_ucore_status" in text


def test_mobility_network_update_names_the_network_route(tools) -> None:
    text = _flat(tools["update_mobility_device_network"].description)
    assert "PUT /v1/mobility/workspaces/{workspaceID}/devices/{deviceID}/network" in text
    assert "/devices/{deviceID}." not in text


def test_list_network_events_view_lists_the_nine_read_classes(tools) -> None:
    view = _flat(tools["list_network_events"].parameters["properties"]["view"]["description"])
    assert len(EVIDENCE_READ_CLASSES) == 9
    for log_class in EVIDENCE_READ_CLASSES:
        assert f'"{log_class}"' in view, log_class
    assert "refused before any request" in view
    with pytest.raises(ValueError, match="read-allowlisted"):
        require_read_class("view", "triggers")


def test_incident_evidence_accepts_every_read_allowlisted_class(tools) -> None:
    tool = tools["collect_network_incident_evidence"]
    text = _flat(tool.description)
    arg = _flat(tool.parameters["properties"]["log_classes"]["description"])
    assert 'other than "all" is refused' not in text
    assert 'Only the read-allowlisted class "all"' not in arg
    for log_class in EVIDENCE_READ_CLASSES:
        require_read_class("log_classes", log_class)  # the collector's own gate accepts it
        assert f'"{log_class}"' in arg, log_class


def test_list_guests_text_states_the_write_class_without_process_wording(tools) -> None:
    text = _flat(tools["list_guests"].description)
    assert "separately approved" not in text
    assert " PR" not in text
    assert "read-POST allowlist" in text


# ---------------------------------------------------------------------------
# Protect import tool description accurately describes its read-only operation.


def test_dw_g6_13_shared_drives_description() -> None:
    root = Path(__file__).resolve().parents[1]
    source = (root / "src/unifi_fabric/families/protect/registrar.py").read_text()
    doc = (root / "docs/TOOLS.md").read_text()
    description = "List only shared drives offered by a connected UniFi Video server or NAS."
    assert description in source
    assert description in doc
    tool = tools_by_name()["import_unifi_video_cameras"]
    assert description in tool.description
    assert is_read(tool)


# ---- Folded from tests/test_r073_epre_net1.py: e-pre slice e-net1 findings 1, 3 and 4:
#   description and usage-reference accuracy.
ROOT = Path(__file__).resolve().parents[1]
#: The network tools whose v0.7.2 "Example call" blocks left their descriptions in 0.7.3.
EXAMPLE_TOOLS = (
    "update_wan_interface",
    "authorize_guest",
    "revoke_guest_access",
    "get_client_observability",
    "set_client_icon",
    "set_client_fingerprint_override",
    "update_dhcp_option",
    "create_hotspot_package",
    "update_hotspot_package",
)


def _flat_epre_net1(text: str) -> str:
    return " ".join(text.split())


def _required_line(description: str) -> list[str] | None:
    match = re.search(r"Required arguments: ([^.(;]*)", description)
    if match is None:
        return None
    text = match.group(1).replace(" and either ", ", ")
    return [part.strip() for part in text.split(",") if part.strip()]


# Finding 1 -------------------------------------------------------------------------------


def test_delete_qos_rule_lists_body_as_required():
    tool = tools_by_name()["delete_qos_rule"]
    assert tool.parameters["required"] == ["host", "site", "body"]
    assert _required_line(tool.description) == ["host", "site", "body"]


def test_delete_qos_rule_states_one_consistent_deleted_contract():
    description = _flat_epre_net1(tools_by_name()["delete_qos_rule"].description)
    # The shared sentence is embedded once, not appended after a contradicting one.
    assert description.count(DELETION_RESULT) == 1
    assert "read-back sets deleted true" not in description
    assert "deleted false if a rule is still listed" in description
    assert "null if the read-back failed" in description


@lazy_parametrize("name", lambda: sorted(tools_by_name()))
def test_every_required_argument_is_in_the_required_arguments_line(name):
    """Class check: the published "Required arguments:" line names every required argument."""
    tool = tools_by_name()[name]
    listed = _required_line(_flat_epre_net1(tool.description))
    if listed is None:
        return
    missing = [arg for arg in tool.parameters.get("required", []) if arg not in listed]
    assert not missing, (name, listed, missing)


# Finding 3 -------------------------------------------------------------------------------


@pytest.mark.parametrize("name", EXAMPLE_TOOLS)
def test_tool_whose_example_left_the_description_links_a_usage_section(name):
    tool = tools_by_name()[name]
    assert f"docs/TOOL-USAGE.md#{name}" in tool.description
    section = usage_section(name)
    assert f"Example call ({name}):" in section, f"no TOOL-USAGE.md example for {name}"
    text = section.split(f"Example call ({name}):", 1)[1].lstrip()
    arguments = json.JSONDecoder().raw_decode(text)[0]
    properties = tool.parameters["properties"]
    assert set(arguments) <= set(properties), (name, set(arguments) - set(properties))
    assert set(tool.parameters.get("required", [])) <= set(arguments), name


def test_every_usage_link_in_a_description_resolves_to_a_section():
    missing = []
    for tool in tools_epre_net1():
        for anchor in re.findall(r"docs/TOOL-USAGE\.md#([A-Za-z0-9_-]+)", tool.description or ""):
            if f"\n## {anchor}\n" not in (ROOT / "docs/TOOL-USAGE.md").read_text():
                missing.append((tool.name, anchor))
    assert not missing


# Finding 4 -------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fingerprint_override_replaces_a_caller_supplied_mac(monkeypatch):
    async def site(*_args):
        return "key", "host", "default"

    async def resolved_mac(*_args):
        return "aa:bb:cc:dd:ee:01"

    class Client:
        body = None

        async def put(self, path, key=None, json=None):
            self.body = json
            return {"ok": True}

    monkeypatch.setattr(ncg, "resolve_site_slug", site)
    monkeypatch.setattr(ncg, "_write_client_mac_for", resolved_mac)
    client = Client()
    await ncg.set_client_fingerprint_override(
        client,
        None,
        "host",
        "default",
        "aa:bb:cc:dd:ee:01",
        {"dev_id_override": 4, "mac": "aa:bb:cc:dd:ee:02"},
    )
    assert client.body == {"dev_id_override": 4, "mac": "aa:bb:cc:dd:ee:01"}


def test_the_mac_replacement_is_announced_in_the_release_notes():
    notes = (ROOT / "CHANGELOG.md").read_text() + "".join(
        path.read_text() for path in (ROOT / "changelog.d").glob("*.md")
    )
    announced = [
        line
        for line in notes.splitlines()
        if "set_client_fingerprint_override" in line and "mac" in line
    ]
    assert announced, "no release-note entry for the fingerprint override MAC replacement"


@pytest.mark.parametrize("name", EXAMPLE_TOOLS)
def test_usage_example_is_an_indented_code_block(name: str) -> None:
    section = usage_section(name)
    assert re.search(rf"Example call \({name}\):\n\n    \{{", section)


def test_fingerprint_routes_capture_set_and_restore() -> None:
    manifest_path = ROOT / "src/unifi_fabric/generated_api_facts/route_manifest.json"
    manifest = json.loads(manifest_path.read_text())
    routes = manifest["tools"]["set_client_fingerprint_override"]
    assert {route["method"] for route in routes} >= {"PUT", "DELETE"}


# ---- Folded from tests/test_r073_epre_vpnfw.py: v0.7.3 e-pre review (vpn/firewall/connector
#   slice): read-after wording and relay denies.
#
# A read-back that runs after a write was sent must never say "No write was sent.": an
# agent reading that would retry a write that already happened, or report it as never
# applied. The connector relay's write descriptions must name every per-area deny the
# relay enforces, not only connector and protect.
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
