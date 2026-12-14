"""Dry-run wording on write-classed tools that also have a plain GET view.

Under UNIFI_WRITE_POLICY=dry-run the client previews writes only. A tool whose GET view
still reads live must not say, unscoped, that dry-run sends nothing: an assistant would
expect a preview and get live data. Every "nothing sent" dry-run sentence on such a tool
names the POST it covers.

Hermetic: synthetic client only, no controller is contacted.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import unifi_fabric
from tests.test_network_proav_sandbox import HOST, MAC, SITE, V2, Client, Registry
from unifi_fabric.families.network import network_proav_sandbox as sandbox

#: Write-classed tools with a GET view that dry-run does not intercept (handler returns
#: ``client.get``): get_multicast_insights view=client, get_rolling_upgrade_plan default.
READ_VIEW_WRITE_TOOLS = ("get_multicast_insights", "get_rolling_upgrade_plan")
_NOTHING_SENT = re.compile(r"without sending|sends nothing|nothing (?:is )?sent", re.IGNORECASE)
_SENTENCE = re.compile(r"[^.]*\.")


def _unscoped_claims(description: str) -> list[str]:
    sentences = (s.strip() for s in _SENTENCE.findall(" ".join(description.split())))
    return [
        s
        for s in sentences
        if "dry-run" in s.lower() and _NOTHING_SENT.search(s) and "POST" not in s
    ]


@pytest.mark.parametrize("name", READ_VIEW_WRITE_TOOLS)
async def test_read_view_tools_scope_every_nothing_sent_dry_run_claim_to_the_post(
    name: str,
) -> None:
    from unifi_fabric import server

    tools = {tool.name: tool for tool in await server.mcp.list_tools()}
    assert _unscoped_claims(tools[name].description or "") == [], name


async def test_multicast_client_view_still_reads_live_under_dry_run() -> None:
    """The behaviour the description must match: view=client sends its GET under dry-run."""
    client = Client(dry_run=True)
    result = await sandbox.get_multicast_insights(client, Registry(), HOST, SITE, "client", MAC)
    assert client.calls == [("GET", f"{V2}/insights/multicast/client/{MAC}", None, None)]
    assert result == {"path": f"{V2}/insights/multicast/client/{MAC}"}
    preview = await sandbox.get_multicast_insights(client, Registry(), HOST, SITE, "clients")
    assert preview["status"] == "dry_run"


_FAMILY_CLAIM = re.compile(r"\b(?:the|a|an)\s+[`\"]?([\w-]+)[`\"]?\s+family\b", re.IGNORECASE)


async def test_no_description_names_a_family_that_does_not_exist() -> None:
    """A family named in prose must be one search_tools and UNIFI_FAMILY_ALLOW accept.

    list_hotspot_vouchers once said "in the list_hotspot_vouchers family"; an assistant
    passing that to search_tools got "Unknown or unavailable family".
    """
    from unifi_fabric import server

    catalog = Path(unifi_fabric.__file__).parent / "_generated" / "catalog.json"
    families = {row["family"] for row in json.loads(catalog.read_text())["tools"]}
    assert "network" in families
    wrong = [
        (tool.name, match.group(1))
        for tool in await server.mcp.list_tools()
        for match in _FAMILY_CLAIM.finditer(tool.description or "")
        if match.group(1).lower() not in families
    ]
    assert wrong == []
