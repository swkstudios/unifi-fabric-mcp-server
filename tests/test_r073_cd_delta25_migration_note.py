"""CD-L25: MIGRATING-0.7 names the two Protect export-prepare tools that became writes in
0.7.3, and its change-073 annotation counts match the generated catalog.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from unifi_fabric.discovery import META_TOOLS

ROOT = Path(__file__).resolve().parents[1]
MIGRATING_07 = ROOT / "docs" / "MIGRATING-0.7.md"
CATALOG = ROOT / "src" / "unifi_fabric" / "_generated" / "catalog.json"
EXPORT_TOOLS = ("export_edge_recording", "export_protect_case")


def _change_073() -> str:
    text = MIGRATING_07.read_text(encoding="utf-8")
    return text[text.index("### change-073") : text.index("### change-074")]


def _domain_tools() -> dict[str, bool]:
    tools = json.loads(CATALOG.read_text(encoding="utf-8"))["tools"]
    return {
        t["name"]: t["annotations"]["readOnlyHint"] for t in tools if t["name"] not in META_TOOLS
    }


def test_cd_l25_export_tools_are_named_as_writes_since_073() -> None:
    sec = " ".join(_change_073().split())
    note = sec[sec.index("Since 0.7.3") :]
    for tool in EXPORT_TOOLS:
        assert f"`{tool}`" in note, tool
    assert "are write tools" in note
    assert "`readOnlyHint: false`" in note and "`destructiveHint: true`" in note
    assert "`UNIFI_WRITE_POLICY`" in note and "`UNIFI_WRITE_EXCEPTIONS`" in note


def test_cd_l25_export_tools_are_writes_in_the_catalog() -> None:
    hints = _domain_tools()
    for tool in EXPORT_TOOLS:
        assert hints[tool] is False, tool


def test_cd_l25_change_073_counts_match_the_catalog() -> None:
    sec = " ".join(_change_073().split())
    reads = int(re.search(r"the (\d+) read-only tools advertise", sec).group(1))
    writes = int(re.search(r"the (\d+) write tools advertise", sec).group(1))
    hints = list(_domain_tools().values())
    assert (reads, writes) == (hints.count(True), hints.count(False))
    assert f"The {writes} write tools above count them" in sec
