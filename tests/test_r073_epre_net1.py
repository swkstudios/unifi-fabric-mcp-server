"""e-pre slice e-net1 findings 1, 3 and 4: description and usage-reference accuracy."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tests._tool_catalog import lazy_parametrize, tools, tools_by_name
from tests.test_spec_conformance import usage_section
from unifi_fabric.catalog_descriptions import DELETION_RESULT
from unifi_fabric.families.network import network_clients_guests as ncg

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


def _flat(text: str) -> str:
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
    description = _flat(tools_by_name()["delete_qos_rule"].description)
    # The shared sentence is embedded once, not appended after a contradicting one.
    assert description.count(DELETION_RESULT) == 1
    assert "read-back sets deleted true" not in description
    assert "deleted false if a rule is still listed" in description
    assert "null if the read-back failed" in description


@lazy_parametrize("name", lambda: sorted(tools_by_name()))
def test_every_required_argument_is_in_the_required_arguments_line(name):
    """Class check: the published "Required arguments:" line names every required argument."""
    tool = tools_by_name()[name]
    listed = _required_line(_flat(tool.description))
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
    for tool in tools():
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
