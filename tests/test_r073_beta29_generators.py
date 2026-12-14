"""The generated parts of docs/CONFIGURATION.md state the code's limits (v0.7.3 redo, package D1).

DF-M6: the settings reference gives ``UNIFI_AUDIT_REMOTE_BATCH_MAX_BYTES`` its real floor.
DW-G3.09: the first-sentence cut does not split at ``e.g.``.
DF-M8: the write-tool counts sentence under the opt-out table is written from the same figures
as the table.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import SimpleNamespace

from unifi_fabric import audit_remote
from unifi_fabric.config import Settings

ROOT = Path(__file__).resolve().parents[1]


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
