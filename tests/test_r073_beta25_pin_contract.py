"""During a release train the docs pin the newest dated release; dating flips them to the record."""

import re

from scripts import prepare_release
from tests._tracked_tree import copy_tracked_tree

CONFIGURATION = "docs/CONFIGURATION.md"
CLIENT_SETUP = "docs/CLIENT-SETUP.md"
LLMS = "llms.txt"
BUG_REPORT = ".github/ISSUE_TEMPLATE/bug_report.md"


def _tree(tmp_path):
    tree = tmp_path / "tree"
    copy_tracked_tree(prepare_release.ROOT, tree)
    return tree


def _set_dated(tree, version, dated):
    path = tree / "CHANGELOG.md"
    heading = rf"^## \[{re.escape(version)}\](?: - \d{{4}}-\d{{2}}-\d{{2}})?\s*$"
    replacement = f"## [{version}] - 2026-11-17" if dated else f"## [{version}]"
    text, count = re.subn(heading, replacement, path.read_text(), count=1, flags=re.M)
    assert count == 1, f"CHANGELOG.md has no [{version}] section"
    path.write_text(text)


def _write(tree):
    current = prepare_release.current_version(tree)
    assert prepare_release.main([current, "--root", str(tree), "--write"]) == 0


def _pinned(tree, version):
    configuration = (tree / CONFIGURATION).read_text()
    bug = (tree / BUG_REPORT).read_text()
    return (
        f"-e UNIFI_WRITE_POLICY=deny -- uvx --from unifi-fabric-mcp-server=={version}"
        in configuration
        and f"v{version} or ghcr.io/swkstudios/unifi-fabric-mcp-server:{version}" in bug
        and f"unifi-fabric-mcp-server=={version} unifi-fabric-mcp" in (tree / LLMS).read_text()
        and f"unifi-fabric-mcp-server=={version}" in (tree / CLIENT_SETUP).read_text()
        and f"releases/download/v{version}/unifi-fabric-{version}.mcpb"
        in (tree / "README.md").read_text()
    )


def test_undated_record_pins_the_dated_baseline_and_dating_flips_the_pins(tmp_path):
    tree = _tree(tmp_path)
    published = (tree / prepare_release.PUBLISHED_FILE).read_text().strip()
    record = prepare_release.current_version(tree)
    assert prepare_release.parse_version(published) <= prepare_release.parse_version(record)
    # Model the dating commit, which advances the record before deciding its effective pin.
    (tree / prepare_release.PUBLISHED_FILE).write_text(record + "\n")
    _set_dated(tree, record, dated=False)
    baseline = prepare_release.published_version(tree)
    assert baseline is not None
    assert prepare_release.parse_version(baseline) < prepare_release.parse_version(record)
    _write(tree)
    assert _pinned(tree, baseline)
    assert not _pinned(tree, record)

    _set_dated(tree, record, dated=True)
    assert prepare_release.published_version(tree) == record
    _write(tree)
    assert _pinned(tree, record)
    assert not _pinned(tree, baseline)
