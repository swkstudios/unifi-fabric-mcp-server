"""The fork-profile documentation of public #42 matches the code it describes.

The acceptance checklist asks for documentation of profile configuration that "explicitly
explains why typed-family selection does not restrict generic relay routes". The text is in
``docs/CONFIGURATION.md`` (Fork profiles) and ``docs/FORKING.md``; no test pinned it, so the
section could be deleted or its relay list could drift from the registered relay tools
without a failure.
"""

from __future__ import annotations

import re
from pathlib import Path

from unifi_fabric.catalog import membership

ROOT = Path(__file__).resolve().parents[1]
CONFIGURATION = (ROOT / "docs" / "CONFIGURATION.md").read_text()
FORKING = (ROOT / "docs" / "FORKING.md").read_text()

HEADING = "### Family selection is not a route restriction"


def _section() -> str:
    start = CONFIGURATION.index(HEADING)
    rest = CONFIGURATION[start + len(HEADING) :]
    end = re.search(r"^#{1,3} ", rest, re.MULTILINE)
    return rest[: end.start()] if end else rest


def _relay_tools() -> set[str]:
    return {m.name for m in membership.MEMBERS if m.name.startswith("fabric_connector_")}


def test_the_relay_caveat_section_exists_under_fork_profiles() -> None:
    assert "## Fork profiles" in CONFIGURATION
    assert CONFIGURATION.index("## Fork profiles") < CONFIGURATION.index(HEADING)


def test_the_relay_caveat_names_every_registered_relay_tool_and_no_other() -> None:
    named = set(re.findall(r"`(fabric_connector_\w+)`", _section()))
    assert named == _relay_tools()
    assert len(named) == 5


def test_the_relay_caveat_says_selection_is_not_a_route_boundary() -> None:
    text = " ".join(_section().split())
    assert "does not restrict which upstream API routes the server can reach" in text
    assert "`connector`" in text


def test_forking_points_at_the_fork_profiles_section_and_the_caveat() -> None:
    text = " ".join(FORKING.split())
    assert "(CONFIGURATION.md#fork-profiles)" in text
    assert "does not restrict the generic relay's routes" in text
