"""The catalog generators document the complete catalog, whatever the caller's settings."""

from __future__ import annotations

import functools
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import gen_tools_doc as gen
from tests.runtime_catalog import runtime_tool_count

ROOT = Path(__file__).resolve().parents[1]


@functools.cache
def _tool_count() -> int:
    """The runtime tool count, computed on first use (never at import: see test_collect_guard)."""
    return runtime_tool_count()


#: Each setting shrinks the registered catalog when the server imports under it.
NARROWING = {
    "UNIFI_EXCLUDE": "family:protect",
    "UNIFI_FAMILY_ALLOW": "network",
    "UNIFI_TOOL_MODE": "discovery",
}


def _run(script: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, **NARROWING}
    return subprocess.run(  # noqa: S603 - fixed repo-local script
        [sys.executable, str(ROOT / "scripts" / script), *args],
        cwd=ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )


def test_catalog_environ_drops_catalog_settings_and_keeps_the_rest():
    env = gen.catalog_environ({**NARROWING, "MCP_X": "1", "FASTMCP_Y": "2", "PATH": "/bin"})
    assert env == {
        "PATH": "/bin",
        "UNIFI_API_KEY": "catalog-generator-placeholder-key",
        "UNIFI_TOOL_MODE": "full",
        "UNIFI_FAMILY_ALLOW": "all",
    }


def test_runtime_tools_restore_the_caller_environment(monkeypatch):
    import asyncio

    for name, value in NARROWING.items():
        monkeypatch.setenv(name, value)
    before = dict(os.environ)
    assert len(asyncio.run(gen._runtime_tools())) == _tool_count()
    assert dict(os.environ) == before


def test_tools_doc_and_schema_checks_pass_under_narrowing_settings():
    for script in ("gen_tools_doc.py", "gen_tool_input_schemas.py"):
        result = _run(script, "--check")
        assert result.returncode == 0, (script, result.stderr)


def test_api_source_counts_report_the_complete_catalog():
    result = _run("api_source_counts.py", "--json")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["total"] == _tool_count()


def test_discovery_queries_cover_the_complete_catalog():
    program = (
        "import asyncio, sys; "
        f"sys.path.insert(0, {str(ROOT / 'scripts')!r}); "
        "import gen_discovery_queries as g; "
        "print(len(asyncio.run(g.generate())['tools']))"
    )
    result = subprocess.run(  # noqa: S603 - fixed program, repo-local path
        [sys.executable, "-c", program],
        cwd=ROOT,
        env={**os.environ, **NARROWING},
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert int(result.stdout) == _tool_count()


def test_full_mode_catalog_ignores_narrowing_settings(monkeypatch):
    sys.path.insert(0, str(ROOT / "scripts"))
    from mcp_navigation import full_mode_catalog

    for name, value in NARROWING.items():
        monkeypatch.setenv(name, value)
    assert len(full_mode_catalog(str(ROOT / "src"))) == _tool_count()


@pytest.fixture
def coverage_copy(tmp_path, monkeypatch):
    """A stand-in for docs/COVERAGE.md whose release-count phrase is stale."""
    coverage = tmp_path / "COVERAGE.md"
    coverage.write_text("Covers this release's 1 tools.\n")
    monkeypatch.setattr(gen, "RELEASE_COUNT_FILES", (coverage,))
    monkeypatch.setattr(gen, "DOCS_PATH", tmp_path / "TOOLS.md")
    return coverage


def test_preview_output_leaves_the_release_counts_alone(coverage_copy, tmp_path, monkeypatch):
    """Nor does it touch the family pages of the real output it is written beside."""
    obsolete = tmp_path / "tools" / "retired.md"
    obsolete.parent.mkdir()
    obsolete.write_text(f"# Old\n\n{gen.GENERATED_HEADER}\n")
    preview = tmp_path / "preview.md"
    monkeypatch.setattr(sys, "argv", ["gen_tools_doc.py", "--output", str(preview)])
    assert gen.main() == 0
    assert preview.read_text().startswith("#")
    assert coverage_copy.read_text() == "Covers this release's 1 tools.\n"
    assert [p.name for p in obsolete.parent.iterdir()] == ["retired.md"]
    pages = tmp_path / "preview-tools"
    assert {p.stem for p in pages.iterdir()} == set(gen.FAMILIES)
    assert "](preview-tools/vpn.md)" in preview.read_text()
    assert "](../preview.md)" in (pages / "vpn.md").read_text()

    # A second preview deletes nothing either, its own obsolete page included.
    (pages / "retired.md").write_text(obsolete.read_text())
    assert gen.main() == 0
    assert (pages / "retired.md").is_file()


@pytest.mark.parametrize(
    "output",
    [
        "TOOLS.md",
        "tools.md",  # the same file where the file system ignores case
        "tools",
        "tools/retired.md",
        "tools/new.md",
        "nested/../TOOLS.md",
        "linked/TOOLS.md",
        "linked.md",
        "clash.md",  # its pages directory, clash-tools/, is a link to tools/
        "root.md",  # its pages directory, root-tools/, is a link to the directory of them all
        "COVERAGE.md",
        ".",
    ],
)
def test_a_preview_over_the_canonical_output_is_refused(
    coverage_copy, tmp_path, monkeypatch, capsys, output
):
    """Naming the real output is not a default run: it prunes and rewrites nothing."""
    page = f"# Old\n\n{gen.GENERATED_HEADER}\n"
    (tmp_path / "tools").mkdir()
    (tmp_path / "nested").mkdir()
    (tmp_path / "tools" / "retired.md").write_text(page)
    (tmp_path / "TOOLS.md").write_text("the index\n")
    (tmp_path / "linked").symlink_to(tmp_path)
    (tmp_path / "linked.md").symlink_to(tmp_path / "TOOLS.md")
    (tmp_path / "clash-tools").symlink_to(tmp_path / "tools")
    (tmp_path / "root-tools").symlink_to(tmp_path)
    before = {p: p.read_text() for p in sorted(tmp_path.rglob("*")) if p.is_file()}
    for relative in (True, False):
        monkeypatch.chdir(tmp_path)
        target = output if relative else str(tmp_path / output)
        for mode in ((), ("--check",), ("--standalone",)):
            monkeypatch.setattr(sys, "argv", ["gen_tools_doc.py", "--output", target, *mode])
            with pytest.raises(SystemExit) as stopped:
                gen.main()
            assert stopped.value.code == 2
            assert "only a run without --output writes" in capsys.readouterr().err
    assert {p: p.read_text() for p in sorted(tmp_path.rglob("*")) if p.is_file()} == before


@pytest.mark.parametrize("output", [".", "previews", "/"])
def test_a_preview_named_as_a_directory_is_refused(tmp_path, monkeypatch, capsys, output):
    """Even one far from the real output: a directory has no name to write the index under."""
    (tmp_path / "docs").mkdir()
    (tmp_path / "work" / "previews").mkdir(parents=True)
    monkeypatch.setattr(gen, "DOCS_PATH", tmp_path / "docs" / "TOOLS.md")
    monkeypatch.setattr(gen, "RELEASE_COUNT_FILES", ())
    monkeypatch.chdir(tmp_path / "work")
    monkeypatch.setattr(sys, "argv", ["gen_tools_doc.py", "--output", output])
    with pytest.raises(SystemExit) as stopped:
        gen.main()
    assert stopped.value.code == 2
    assert "--output" in capsys.readouterr().err
    assert not list((tmp_path / "work" / "previews").iterdir())


@pytest.mark.parametrize("linked", ["docs", "docs/tools"])
def test_a_write_prunes_nothing_through_a_symlinked_directory(
    tmp_path, monkeypatch, capsys, linked
):
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    pages = outside if linked == "docs/tools" else outside / "tools"
    pages.mkdir(parents=True)
    (repo / linked).parent.mkdir(parents=True)
    (repo / linked).symlink_to(outside)
    (pages / "retired.md").write_text(f"# Old\n\n{gen.GENERATED_HEADER}\n")
    monkeypatch.setattr(gen, "DOCS_PATH", repo / "docs" / "TOOLS.md")
    monkeypatch.setattr(sys, "argv", ["gen_tools_doc.py", "--standalone"])
    assert gen.main() == 0
    assert (pages / "retired.md").is_file()
    kept = repo / "docs" / "tools" / "retired.md"
    assert f"Kept {kept}: {repo / linked} is a symlink" in capsys.readouterr().err


def test_default_output_rewrites_the_release_counts(coverage_copy, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["gen_tools_doc.py"])
    assert gen.main() == 0
    assert coverage_copy.read_text() == f"Covers this release's {_tool_count()} tools.\n"


def test_check_reports_and_a_write_prunes_only_obsolete_generated_pages(
    coverage_copy, tmp_path, monkeypatch, capsys
):
    def run(*args: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["gen_tools_doc.py", *args])
        return gen.main(), capsys.readouterr().err

    pages = tmp_path / "tools"
    code, err = run("--check", "--standalone")
    assert code == 1 and f"{pages / 'vpn.md'} is missing" in err

    pages.mkdir()
    page = f"# Old\n\n{gen.GENERATED_HEADER}\n"
    outside = tmp_path / "elsewhere.md"
    outside.write_text(page)
    (pages / "retired.md").write_text(page)
    (pages / "notes.md").write_text("# Written by hand\n")
    (pages / "backup.md.bak").write_text(page)
    (pages / "linked.md").symlink_to(outside)
    (pages / "nested").mkdir()
    (pages / "nested" / "retired.md").write_text(page)
    code, err = run()
    assert code == 0
    assert not (pages / "retired.md").exists() and f"Removed {pages / 'retired.md'}" in err
    kept = {"notes.md", "backup.md.bak", "linked.md", "nested"}
    assert {p.name for p in pages.iterdir()} == {f"{f}.md" for f in gen.FAMILIES} | kept
    assert outside.is_file() and (pages / "nested" / "retired.md").is_file()

    code, err = run("--check", "--standalone")
    assert code == 1
    assert {line for line in err.splitlines() if "is not a family page" in line} == {
        f"{pages / name} is not a family page" for name in kept
    }
    for name in ("notes.md", "backup.md.bak", "linked.md"):
        (pages / name).unlink()
    (pages / "nested" / "retired.md").unlink()
    (pages / "nested").rmdir()
    assert run("--check", "--standalone")[0] == 0
    (pages / "vpn.md").write_text(page)
    code, err = run("--check", "--standalone")
    assert code == 1 and f"{pages / 'vpn.md'} is stale" in err


def _scope_tools(markdown: str) -> list[str]:
    paragraph = next(line for line in markdown.splitlines() if line.startswith("**Scope.**"))
    typed = paragraph[paragraph.index("these typed tools: ") : paragraph.index(". Each typed")]
    return re.findall(r"`([a-z_]+)`", typed)


def test_connector_scope_lists_exactly_the_typed_writes_the_switch_hides(monkeypatch):
    import asyncio

    from unifi_fabric import families
    from unifi_fabric.read_only_tools import _is_read_tool

    tools = asyncio.run(gen._runtime_tools())
    index = families.build_family_index()
    hidden = sorted(
        tool.name
        for tool in tools
        if tool.name in families.connector_write_tools()
        and not _is_read_tool(tool)
        and tool.name != "fabric_connector_get"
        and index.get(tool.name) != "connector"
    )
    assert hidden and sorted(_scope_tools((ROOT / "docs" / "TOOLS.md").read_text())) == hidden

    # The list follows the generated table, not prose kept by hand.
    narrowed = families.connector_write_tools() - {hidden[0]}
    monkeypatch.setattr(families, "connector_write_tools", lambda: narrowed)
    assert _scope_tools(gen.render_markdown(tools)) == hidden[1:]


# ---------------------------------------------------------------------------
# C4c: generator-authored scope prose points to the complete action-GET registry.


def test_generated_connector_scope_points_to_all_action_gets(monkeypatch):
    monkeypatch.setattr(gen, "_family_index", lambda: {})
    monkeypatch.setattr(
        gen, "_connector_typed_writes", lambda tools, families: ["sample_typed_write"]
    )
    before = gen.DOCS_PATH.read_bytes()
    rendered = gen.render_markdown([])
    scope = next(line for line in rendered.splitlines() if line.startswith("**Scope.**"))
    assert "see `fabric_connector_get` for all four registered action GETs" in scope
    assert "Protect camera `enable-control` / `disable-control`" not in scope
    assert gen.DOCS_PATH.read_bytes() == before


# ---------------------------------------------------------------------------
# Read-access prose must preserve the generic relay caveat.


def test_read_access_prose_excludes_mixed_relay(monkeypatch):
    monkeypatch.setattr(gen, "_family_index", lambda: {})
    text = "\n".join(gen._access_index_section([]))
    assert "state-changing GET routes" in text
    assert "readOnlyHint" in text
