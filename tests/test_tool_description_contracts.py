"""Descriptions stay aligned with returned identifiers and conditional results."""

import asyncio
import logging
from pathlib import Path
from typing import Any

import pytest

from tests import test_invariants_carrier_devices_and_relay_writes as relay_tests
from tests._tool_catalog import is_read, tools_by_name
from unifi_fabric import server
from unifi_fabric.client import UniFiConnectionError
from unifi_fabric.families.carrier import carrier_fabric
from unifi_fabric.families.connector import connector
from unifi_fabric.families.innerspace import innerspace_internal
from unifi_fabric.families.statistics.schemas import EVIDENCE_READ_CLASSES
from unifi_fabric.families.statistics.system_log import require_read_class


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
