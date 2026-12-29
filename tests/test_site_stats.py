"""docs/site-stats.json follows the website contract and equals the generated figures."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from tests._tool_catalog import tools
from tests.tool_reference_tree import write_tool_reference

ROOT = Path(__file__).resolve().parents[1]

_spec = importlib.util.spec_from_file_location("site_stats", ROOT / "scripts" / "site_stats.py")
assert _spec and _spec.loader
site_stats = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = site_stats
_spec.loader.exec_module(site_stats)

COVERAGE = "<!-- live-evidence: passed=2 writes=1 total=3 build=abc123 date=2026-01-02 -->\n"
TOOLS = {"network": {"a_tool": "read", "b_tool": "write"}, "vpn": {"c_tool": "read"}}


def _tree(tmp_path: Path, stats: object | None = None) -> Path:
    (tmp_path / "docs").mkdir()
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "9.9.9"\n')
    write_tool_reference(tmp_path / "docs", TOOLS)
    (tmp_path / "docs" / "COVERAGE.md").write_text(COVERAGE)
    if stats is not None:
        text = stats if isinstance(stats, str) else json.dumps(stats) + "\n"
        (tmp_path / "docs" / "site-stats.json").write_text(text)
    return tmp_path


def test_an_incomplete_tool_reference_is_a_problem_not_a_smaller_count(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    assert site_stats.main(["--root", str(root)]) == 0
    (root / "docs" / "tools" / "vpn.md").unlink()
    (problem,) = site_stats.check(root)
    assert "docs/tools/ has no vpn" in problem


def test_committed_file_is_current() -> None:
    assert site_stats.check(ROOT) == []


def test_committed_file_matches_the_registered_catalog() -> None:
    data = json.loads((ROOT / "docs" / "site-stats.json").read_text())
    assert data["tools"] == len(tools())
    assert data["live_verified"] + data["unit_tested"] == data["tools"]


def test_render_follows_the_contract() -> None:
    data = json.loads(site_stats.render("9.9.9", 3, COVERAGE))
    assert data == {
        "schema": 1,
        "version": "v9.9.9",
        "tools": 3,
        "live_verified": 2,
        "unit_tested": 1,
        "live_verified_note": "historical: 2 of 3 passed on build abc123, 2026-01-02",
    }
    assert site_stats.validate(data, "9.9.9") == []


def test_write_then_check(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    assert site_stats.main(["--root", str(root)]) == 0
    assert site_stats.check(root) == []
    assert site_stats.main(["--check", "--root", str(root)]) == 0


@pytest.mark.parametrize(
    ("stats", "problem"),
    [
        (None, "missing"),
        ("{not json", "not valid JSON"),
        ([1], "not a JSON object"),
        (
            {
                "schema": 1,
                "version": "v9.9.8",
                "tools": 3,
                "live_verified": 2,
                "unit_tested": 1,
                "live_verified_note": "historical: 2 of 3 passed on build abc123, 2026-01-02",
            },
            "is not the release tag v9.9.9",
        ),
        (
            {
                "schema": 1,
                "version": "9.9.9",
                "tools": 3,
                "live_verified": 2,
                "unit_tested": 1,
                "live_verified_note": "historical: 2 of 3 passed on build abc123, 2026-01-02",
            },
            "is not a vX.Y.Z tag",
        ),
        (
            {
                "schema": 1,
                "version": "v9.9.9",
                "tools": 3,
                "live_verified": 2,
                "unit_tested": 2,
                "live_verified_note": "historical: 2 of 3 passed on build abc123, 2026-01-02",
            },
            "must equal tools",
        ),
        (
            {
                "schema": 1,
                "version": "v9.9.9",
                "tools": 3,
                "live_verified": "2",
                "unit_tested": 1,
                "live_verified_note": "historical: 2 of 3 passed on build abc123, 2026-01-02",
            },
            "non-negative integers",
        ),
        (
            {
                "schema": 1,
                "version": "v9.9.9",
                "tools": 3,
                "live_verified": True,
                "unit_tested": 2,
                "live_verified_note": "historical: 2 of 3 passed on build abc123, 2026-01-02",
            },
            "non-negative integers",
        ),
        (
            {
                "schema": 2,
                "version": "v9.9.9",
                "tools": 3,
                "live_verified": 2,
                "unit_tested": 1,
                "live_verified_note": "historical: 2 of 3 passed on build abc123, 2026-01-02",
            },
            "schema is 2",
        ),
        (
            {
                "schema": 1,
                "version": "v9.9.9",
                "tools": 3,
                "live_verified": 2,
                "unit_tested": 1,
                "live_verified_note": "historical: 2 of 3 passed on build abc123, 2026-01-02",
                "extra": 0,
            },
            "keys are",
        ),
        (
            {
                "schema": 1,
                "version": "v9.9.9",
                "tools": 4,
                "live_verified": 3,
                "unit_tested": 1,
                "live_verified_note": "historical: 2 of 3 passed on build abc123, 2026-01-02",
            },
            "is stale",
        ),
        (
            {
                "schema": 1,
                "version": "v9.9.9",
                "tools": 3,
                "live_verified": 2,
                "unit_tested": 1,
            },
            "keys are",
        ),
        (
            {
                "schema": 1,
                "version": "v9.9.9",
                "tools": 3,
                "live_verified": 2,
                "unit_tested": 1,
                "live_verified_note": "2 of 3 passed",
            },
            "does not start with 'historical: '",
        ),
    ],
    ids=[
        "missing",
        "invalid-json",
        "not-object",
        "version-not-tag",
        "version-format",
        "sum-rule",
        "string-count",
        "bool-count",
        "schema",
        "extra-key",
        "stale",
        "no-historical-note",
        "unqualified-note",
    ],
)
def test_check_failures(tmp_path: Path, stats: object | None, problem: str) -> None:
    problems = site_stats.check(_tree(tmp_path, stats))
    assert problems and problem in problems[0], problems


def test_missing_coverage_marker_is_an_error() -> None:
    with pytest.raises(ValueError, match="live-evidence marker"):
        site_stats.render("9.9.9", 3, "no marker\n")


def test_live_count_above_catalog_is_an_error() -> None:
    with pytest.raises(ValueError, match="outside"):
        site_stats.render("9.9.9", 1, COVERAGE)


def test_committed_live_figure_carries_its_historical_run() -> None:
    """0.7.1 gate S4: the live figure never ships under a release label without its run,
    worded as the README verification block and docs/COVERAGE.md word it."""
    data = json.loads((ROOT / "docs" / "site-stats.json").read_text())
    coverage = (ROOT / "docs" / "COVERAGE.md").read_text()
    readme = (ROOT / "README.md").read_text()
    note = data["live_verified_note"]
    assert note == site_stats.live_verified_note(coverage)
    assert note.startswith("historical: ")
    assert "## Live evidence (historical: build" in coverage
    run = note.removeprefix("historical: ").replace("build ", "build `").replace(", 20", "`, 20")
    assert run in readme, run
