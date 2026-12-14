"""Every controller-insights capture follows its documented payload alternatives."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RECORDED = ROOT / "tests/fixtures/recorded"
CAPTURES = sorted((RECORDED / "network/controller_insights").rglob("*.json"))


@pytest.mark.parametrize("path", CAPTURES, ids=lambda path: path.stem)
def test_controller_insights_has_exactly_one_documented_payload(path):
    from tests.upstream_harness import entry_content_type

    capture = json.loads(path.read_text())
    assert ("body" in capture) != ("text" in capture), path.name
    assert "content_type" not in capture, path.name
    if "body" in capture:
        assert capture["body"] is None or isinstance(
            capture["body"], (dict, list, str, int, float, bool)
        ), path.name
        assert entry_content_type(capture) == "application/json", path.name
    else:
        assert isinstance(capture["text"], str), path.name
        assert 400 <= capture["status"] < 600, path.name
        assert entry_content_type(capture) == "text/plain", path.name


def test_controller_insights_documentation_covers_json_and_text():
    assert CAPTURES, "the contract must enumerate real captures"
    paragraph = (
        (RECORDED / "README.md")
        .read_text()
        .split("`network/controller_insights/`", 1)[1]
        .split("\n\n", 1)[0]
    )
    assert "`body`" in paragraph and "`text`" in paragraph
    assert "exactly one" in paragraph
    assert all(kind in paragraph for kind in ("object", "array", "scalar", "null"))
