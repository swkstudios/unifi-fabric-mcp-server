"""The per-tool budget must follow the completed description pass."""

import re
from pathlib import Path


def test_documented_per_tool_budget_is_lowered():
    text = (Path(__file__).resolve().parents[1] / "docs" / "TOOL-USAGE.md").read_text()
    match = re.search(r"within ([\d,]+) characters", text)
    assert match is not None
    assert int(match[1].replace(",", "")) <= 1200
