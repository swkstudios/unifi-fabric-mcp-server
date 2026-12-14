"""Regression checks for three small documentation and tooling rows.

* every ``path#anchor`` link in ``llms.txt`` names a heading that exists in the target file;
* the published incident schema describes the ``|n:K`` suffix the builder appends;
* no tracked file is also matched by ``.gitignore`` (the root ``.mcp.json`` holds an internal
  development URL, is ignored and is stripped from the public tree).
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_markdown as markdown  # noqa: E402

LINK = re.compile(r"\]\(([^)#\s]+)#([^)\s]+)\)")


def test_every_anchor_link_in_llms_txt_names_an_existing_heading() -> None:
    text = (ROOT / "llms.txt").read_text(encoding="utf-8")
    links = LINK.findall(text)
    assert links, "llms.txt names no anchors any more"
    for target, anchor in links:
        found = markdown.anchors((ROOT / target).read_text(encoding="utf-8"))
        assert anchor in found, f"llms.txt links {target}#{anchor}, which is not a heading"


def test_llms_txt_client_setup_line_links_the_connect_section() -> None:
    text = (ROOT / "llms.txt").read_text(encoding="utf-8")
    line = next(row for row in text.splitlines() if row.startswith("- Client setup"))
    assert "Quick Start" not in line  # the README has no such section
    assert "](README.md#2-connect-your-assistant)" in line


def test_incident_schema_describes_the_repeat_suffix() -> None:
    from unifi_fabric.shared_shapes import _incident_document as incident

    schema = json.loads((ROOT / incident.SCHEMA_PATH).read_text(encoding="utf-8"))
    description = schema["$defs"]["EvidenceRecord"]["properties"]["evidence_id"]["description"]
    assert "|n:K" in description and "|v:DIGEST" in description


def test_no_tracked_file_is_also_ignored() -> None:
    if not (ROOT / ".git").exists():
        pytest.skip("not a git checkout (sdist)")
    result = subprocess.run(
        ["git", "ls-files", "-i", "-c", "--exclude-standard"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip("git is not usable here")
    assert result.stdout.split() == [], "tracked files that .gitignore also matches"


def test_link_text_names_the_page_the_link_opens() -> None:
    """The Codex README sends desktop-app users to the client setup guide, not the main README."""
    text = (ROOT / "plugins/codex/README.md").read_text(encoding="utf-8")
    for label, target in re.findall(r"\[([^\]]+)\]\(([^)]+)\)", text):
        if target.startswith("../../docs/CLIENT-SETUP.md"):
            assert "main README" not in label, f"{label!r} links {target}"
            assert "CLIENT-SETUP" in label
