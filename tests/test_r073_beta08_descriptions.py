"""Served tool descriptions that must match what the handler does (small families)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from unifi_fabric import server
from unifi_fabric.client import UniFiConnectionError
from unifi_fabric.families.innerspace import innerspace_internal
from unifi_fabric.families.statistics.schemas import EVIDENCE_READ_CLASSES
from unifi_fabric.families.statistics.system_log import require_read_class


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
