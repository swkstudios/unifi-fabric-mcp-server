"""Generated reference blocks in the docs match the code.

``scripts/gen_reference_blocks.py`` writes the environment-variable, write-switch, tool-mode
and family facts between ``<!-- BEGIN GENERATED: name -->`` markers. This test regenerates
every block and fails on any diff, naming the file, the block and the fix command.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from unifi_fabric import audit_remote
from unifi_fabric.config import Settings

ROOT = Path(__file__).resolve().parents[1]


def _generator():
    spec = importlib.util.spec_from_file_location(
        "gen_reference_blocks", ROOT / "scripts" / "gen_reference_blocks.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, module)
    spec.loader.exec_module(module)
    return sys.modules[spec.name]


gen = _generator()


def test_reference_blocks_are_current() -> None:
    findings = gen.check_all()
    assert not findings, "\n".join([*map(str, findings), f"fix: {gen.FIX_COMMAND}"])


def test_every_expected_block_is_present_once() -> None:
    for path, names in gen.BLOCKS.items():
        text = path.read_text()
        for name in names:
            assert text.count(f"<!-- BEGIN GENERATED: {name} -->") == 1, (path.name, name)


def test_a_stale_block_is_reported_with_its_name_and_the_fix_command() -> None:
    path = next(p for p, names in gen.BLOCKS.items() if "family-names" in names)
    stale = path.read_text().replace("The 13 families", "The 99 families", 1)
    assert gen.stale_blocks(path, stale) == ["family-names"]
    finding = gen.Finding(path, "family-names", f"block is stale; run {gen.FIX_COMMAND}")
    assert "family-names" in str(finding) and gen.FIX_COMMAND in str(finding)


def test_a_wrong_default_cell_is_reported() -> None:
    path = gen.CONFIGURATION
    text = path.read_text().replace(
        "| `UNIFI_CACHE_TTL_SECONDS` | No | `900` |",
        "| `UNIFI_CACHE_TTL_SECONDS` | No | `901` |",
        1,
    )
    assert [f.block for f in gen.default_findings(path, text)] == ["UNIFI_CACHE_TTL_SECONDS"]


def test_the_regeneration_fixes_a_wrong_default_cell_and_only_that_cell() -> None:
    """A changed code default is one regeneration away from agreeing: the Default cell of the
    hand-written table is rewritten; the Required and Description cells stay as written."""
    path = gen.CONFIGURATION
    current = path.read_text()
    row = "| `UNIFI_CACHE_MAX_HOSTS` | No | `512` | Max entries in the hosts TTLCache"
    assert row in current
    stale = current.replace(row, row.replace("`512`", "`999`"), 1)
    assert gen.default_findings(path, stale)
    fixed = gen.fix_default_cells(path, stale)
    assert fixed == current
    assert not gen.default_findings(path, fixed)
    assert gen.fix_default_cells(path, current) == current, "agreeing cells keep their wording"


def test_numeric_default_does_not_match_substring() -> None:
    field = gen.Settings.model_fields["cache_ttl_seconds"]
    assert gen._default_agrees(field, "`900`")
    assert not gen._default_agrees(field, "`1900`")


def _row(env: str) -> str:
    text = gen.CONFIGURATION.read_text()
    return next(line for line in text.splitlines() if line.startswith(f"| `{env}` |"))


def test_every_row_of_the_hand_written_table_is_compared_with_the_code() -> None:
    """No row is skipped: each variable of the table has a code default to compare with, the
    five that are not ``Settings`` fields included."""
    text = gen.CONFIGURATION.read_text()
    start, end, _column = gen._table_rows(gen.CONFIGURATION, text)
    rows = [m.group(1) for m in gen._ROW_RE.finditer(text[start:end])]
    targets = gen.default_targets()
    assert len(rows) >= 47 and not [r for r in rows if r not in targets], rows
    for env in (
        "UNIFI_KEY_MODE",
        "FASTMCP_HOST",
        "FASTMCP_PORT",
        "MCP_HEALTH_ROUTE",
        "UNIFI_MCP_CACHE_TTL",
    ):
        assert env in rows and env in targets, env
    assert gen.default_findings(gen.CONFIGURATION, text) == []


def test_a_row_with_no_code_default_is_a_finding() -> None:
    text = gen.CONFIGURATION.read_text()
    row = _row("UNIFI_CACHE_TTL_SECONDS")
    extra = row.replace("UNIFI_CACHE_TTL_SECONDS", "UNIFI_NOT_A_SETTING")
    findings = gen.default_findings(gen.CONFIGURATION, text.replace(row, row + "\n" + extra, 1))
    assert [f.block for f in findings] == ["UNIFI_NOT_A_SETTING"]


def test_a_changed_health_route_default_is_caught_and_fixed_in_the_tables_wording() -> None:
    """The documented ``off`` against a code default of on (and the other way round) was never
    compared: MCP_HEALTH_ROUTE is a transport setting, not a ``Settings`` field."""
    path, text = gen.CONFIGURATION, gen.CONFIGURATION.read_text()
    row = _row("MCP_HEALTH_ROUTE")
    assert "| `off` |" in row
    seeded_doc = text.replace(row, row.replace("| `off` |", "| `on` |", 1), 1)
    assert [f.block for f in gen.default_findings(path, seeded_doc)] == ["MCP_HEALTH_ROUTE"]
    assert gen.fix_default_cells(path, seeded_doc) == text, "a regeneration restores `off`"
    field = gen.config.MCPTransportSettings.model_fields["health_route"]
    original = field.default
    field.default = True  # the code default moves, the document still says off
    try:
        assert [f.block for f in gen.default_findings(path, text)] == ["MCP_HEALTH_ROUTE"]
        fixed = gen.fix_default_cells(path, text)
        assert _row_of(fixed, "MCP_HEALTH_ROUTE").count("| `on` |") == 1
        assert gen.default_findings(path, fixed) == []
    finally:
        field.default = original


def _row_of(text: str, env: str) -> str:
    return next(line for line in text.splitlines() if line.startswith(f"| `{env}` |"))


def test_the_other_rows_outside_settings_are_compared_too() -> None:
    path, text = gen.CONFIGURATION, gen.CONFIGURATION.read_text()
    for env, old, new in (
        ("UNIFI_KEY_MODE", "| `environment` |", "| `header` |"),
        ("UNIFI_MCP_CACHE_TTL", "| `300` |", "| `301` |"),
        ("FASTMCP_PORT", "`8000` from source", "`8001` from source"),
        ("FASTMCP_HOST", "`0.0.0.0` in the image", "`0.0.0.1` in the image"),
    ):
        row = _row(env)
        assert old in row, (env, row[:100])
        seeded = text.replace(row, row.replace(old, new, 1), 1)
        assert [f.block for f in gen.default_findings(path, seeded)] == [env], env
        assert gen.fix_default_cells(path, seeded) == text, env


# ---------------------------------------------------------------------------
# Reference table default and singleton rendering regressions.


@pytest.mark.parametrize(
    "cell", ["alligator", "offline", "none of these", "no longer supported", "n,one"]
)
def test_unset_default_requires_exact_cell(cell):
    assert not gen._value_agrees(None, cell)


@pytest.mark.parametrize("names", [[], ["sample"]])
def test_filter_tools_zero_and_one(monkeypatch, names):
    from unifi_fabric import server

    tools = [SimpleNamespace(name=n, parameters={"properties": {"filter": {}}}) for n in names]
    monkeypatch.setattr(server.mcp, "list_tools", AsyncMock(return_value=tools))
    text = gen.filter_tools()
    assert " and " not in text
    assert "`sample`" in text if names else "No Network tools" in text


# ---------------------------------------------------------------------------
# The generated parts of docs/CONFIGURATION.md state the code's limits (v0.7.3 redo, package D1).
#
# DF-M6: the settings reference gives ``UNIFI_AUDIT_REMOTE_BATCH_MAX_BYTES`` its real floor.
# DW-G3.09: the first-sentence cut does not split at ``e.g.``.
# DF-M8: the write-tool counts sentence under the opt-out table is written from the same figures
# as the table.


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, module)
    spec.loader.exec_module(module)
    return sys.modules[spec.name]


refs = _load("gen_reference_blocks")
figures = _load("gen_catalog_figures")


def test_batch_max_bytes_is_documented_with_its_real_minimum() -> None:
    field = Settings.model_fields["audit_remote_batch_max_bytes"]
    assert refs._accepted(field, "audit_remote_batch_max_bytes") == (
        f"integer, {audit_remote.MIN_BATCH_BYTES} or more"
    )
    assert audit_remote.MIN_BATCH_BYTES == 1024
    row = next(
        line
        for line in refs.settings_reference().splitlines()
        if line.startswith("| `UNIFI_AUDIT_REMOTE_BATCH_MAX_BYTES`")
    )
    assert "integer, 1024 or more" in row


def test_other_integer_settings_keep_their_generated_minimum() -> None:
    field = Settings.model_fields["audit_remote_batch_max_records"]
    assert refs._accepted(field, "audit_remote_batch_max_records") == "integer, 1 or more"


def test_the_first_sentence_does_not_end_at_an_abbreviation() -> None:
    assert refs._first_sentence("Targets, e.g. family:x=deny. Then more.") == (
        "Targets, e.g. family:x=deny."
    )
    assert refs._first_sentence("Targets, i.e. one list. Then more.") == "Targets, i.e. one list."
    assert refs._first_sentence("First. Second.") == "First."
    assert refs._first_sentence("No stop") == "No stop"


def test_no_generated_settings_row_ends_in_an_abbreviation() -> None:
    for line in refs.settings_reference().splitlines()[2:]:
        meaning = line.rsplit("|", 2)[-2].strip()
        assert not re.search(r"\b(e\.g|i\.e)\.$", meaning), line


def test_the_write_exceptions_row_is_a_whole_sentence() -> None:
    row = next(
        line
        for line in refs.settings_reference().splitlines()
        if line.startswith("| `UNIFI_WRITE_EXCEPTIONS`")
    )
    assert "tool:<public-name>, e.g. family:protect=deny;tool:fabric_connector_post=dry-run." in row


def test_the_deny_sentence_follows_the_figures() -> None:
    fig = SimpleNamespace(
        family_counts={"a": (10, 4), "b": (6, 3)},
        hidden={"UNIFI_WRITE_POLICY=deny": 6},
    )
    stale = "Under `UNIFI_WRITE_POLICY=deny`, 455 of the 456 write-annotated tools are hidden."
    assert figures.render_deny_sentence(stale, fig) == (
        "Under `UNIFI_WRITE_POLICY=deny`, 6 of the 7 write-annotated tools are hidden."
    )
    text = "Under `UNIFI_WRITE_POLICY=deny`,\n6 of the\n7 write-annotated\ntools are hidden."
    assert figures.render_deny_sentence(text, fig) == text


def test_the_page_sentence_matches_its_own_tables() -> None:
    doc = (ROOT / "docs" / "CONFIGURATION.md").read_text()
    hidden = int(re.search(r"\| `UNIFI_WRITE_POLICY=deny` \| (\d+) \|", doc).group(1))
    writes = sum(
        int(m.group(1)) for m in re.finditer(r"^\| `\w+` \| \d+ \| (\d+) \| .+ \|$", doc, re.M)
    )
    assert f"{hidden} of the {writes} write-annotated tools are hidden" in doc
    assert writes == hidden + 1  # the mixed fabric_connector_get relay stays listed
