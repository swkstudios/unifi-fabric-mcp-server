"""The generated tool reference: docs/TOOLS.md, the index, and docs/tools/<family>.md.

``scripts/tool_reference.py`` is the one reader of these files. It must refuse an incomplete
or inconsistent set, because every script behind it would otherwise report a smaller catalog.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import gen_tools_doc as gen
from scripts import tool_reference
from tests.runtime_catalog import runtime_tool_count
from tests.tool_reference_tree import tool_entry, write_tool_reference
from unifi_fabric.families import ALL_FAMILIES, build_family_index

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))  # check_markdown imports a sibling script
import check_markdown  # noqa: E402

INDEX = ROOT / tool_reference.INDEX
#: GitHub stops rendering Markdown past 512 KiB and shows the raw file.
MAX_BYTES = 512 * 1024
CATEGORIES = (
    "Client Management",
    "Configuration",
    "Create",
    "Delete",
    "Device Control",
    "Device Management",
    "Execute & Actions",
    "Listing & Discovery",
    "Other",
    "Reading & Inspection",
    "Search",
    "Update",
)
TREE = {
    "network": {"get_site": "read", "delete_site": "write"},
    "vpn": {"get_vpn": "read"},
}


@pytest.fixture
def index(tmp_path: Path) -> Path:
    return write_tool_reference(tmp_path / "docs", TREE)


def _replace(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert text.count(old) == 1, (path, old)
    path.write_text(text.replace(old, new))


# --------------------------------------------------------------------- the generated files


def test_the_declared_pages_are_the_registered_families():
    """GENERATED_OUTPUTS is a literal (the manifest reads it without importing the server), so
    a new family fails here until its page is declared."""
    expected = ("docs/TOOLS.md", *(f"docs/tools/{family}.md" for family in ALL_FAMILIES))
    assert gen.GENERATED_OUTPUTS == expected == tool_reference.declared_outputs(ROOT)
    assert len(expected) == 14


def test_every_tool_is_on_the_page_of_its_registered_family():
    reference = tool_reference.load(INDEX)
    assert len(reference.families) == runtime_tool_count()
    families = build_family_index()
    assert reference.families == {name: families[name] for name in reference.families}


@pytest.mark.parametrize("path", gen.GENERATED_OUTPUTS)
def test_every_reference_file_is_small_enough_for_github_to_render(path):
    size = (ROOT / path).stat().st_size
    assert size <= MAX_BYTES, (
        f"{path} is {size} bytes, over the {MAX_BYTES} GitHub renders. Shorten the entries "
        "scripts/gen_tools_doc.py writes; rendering each tool's annotations on one line "
        "instead of as a table (_annotation_table) is the first saving to take."
    )


def test_every_category_heading_stays_in_the_index_and_links_to_the_pages_that_have_it():
    text = INDEX.read_text()
    pages = tool_reference.load(INDEX).pages
    assert set(CATEGORIES) <= set(re.findall(r"^## (.+)$", text, re.M))
    for category in CATEGORIES:
        section = text.split(f"\n## {category}\n", 1)[1].split("\n## ", 1)[0]
        slug = check_markdown.github_slug(category)
        linked = re.findall(r"^- \[`(\w+)`\]\(tools/\1\.md#([\w-]+)\) \((\d+)\)$", section, re.M)
        in_pages = []
        for family, page in pages.items():
            _, found, rest = page.partition(f"\n## {category}\n")
            if found:
                tools = re.findall(r"^### `", rest.split("\n## ", 1)[0], re.M)
                assert tools, f"{family}: empty '{category}' section"
                in_pages.append((family, slug, str(len(tools))))
        assert linked == in_pages, category
    for family, page in pages.items():
        assert set(re.findall(r"^## (.+)$", page, re.M)) <= set(CATEGORIES), family


def test_the_index_keeps_an_anchor_for_every_tool_and_no_entry():
    text = INDEX.read_text()
    assert set(tool_reference.load(INDEX).families) <= check_markdown.anchors(text)
    assert not re.search(r"^### `", text, re.M)
    order = ["Tools by family", "Tool access index", "Filter expressions (`filter` parameter)"]
    positions = [text.index(f"\n## {heading}\n") for heading in order]
    assert positions == sorted(positions)


# -------------------------------------------------------------------------- the reader


def test_a_complete_reference_loads(index):
    reference = tool_reference.load(index)
    assert reference.families == {"delete_site": "network", "get_site": "network", "get_vpn": "vpn"}
    assert reference.access == {"delete_site": "write", "get_site": "read", "get_vpn": "read"}
    assert set(reference.pages) == {"network", "vpn"}
    assert re.findall(r"^### `(\w+)`", reference.text, re.M) == [
        "get_site",
        "delete_site",
        "get_vpn",
    ]
    assert tool_reference.tool_names(index) == set(reference.families)


def _drop_index(index: Path) -> None:
    index.unlink()


def _no_tools(index: Path) -> None:
    index.write_text(re.sub(r"^\| <a id=.*\n", "", index.read_text(), flags=re.M))


def _no_access_index(index: Path) -> None:
    _replace(index, "## Tool access index", "## Something else")


def _malformed_row(index: Path) -> None:
    _replace(index, "| `vpn` | read |", "| `vpn` | maybe |")


def _row_of_another_family(index: Path) -> None:
    _replace(index, "| `vpn` | read |", "| `network` | read |")


def _missing_page(index: Path) -> None:
    (index.parent / "tools" / "vpn.md").unlink()


def _no_pages(index: Path) -> None:
    shutil.rmtree(index.parent / "tools")


def _extra_page(index: Path) -> None:
    (index.parent / "tools" / "retired.md").write_text("# retired\n")


def _entry_without_a_row(index: Path) -> None:
    page = index.parent / "tools" / "vpn.md"
    page.write_text(page.read_text() + tool_entry("list_vpns", "vpn", "read"))


def _row_without_an_entry(index: Path) -> None:
    _replace(index.parent / "tools" / "network.md", "### `get_site`", "Removed:")


def _empty_page(index: Path) -> None:
    (index.parent / "tools" / "vpn.md").write_text("# vpn\n")


def _tool_on_two_pages(index: Path) -> None:
    page = index.parent / "tools" / "vpn.md"
    page.write_text(page.read_text() + tool_entry("get_site", "vpn", "read"))


def _tool_twice_on_a_page(index: Path) -> None:
    page = index.parent / "tools" / "vpn.md"
    page.write_text(page.read_text() + tool_entry("get_vpn", "vpn", "read"))


def _tool_indexed_twice(index: Path) -> None:
    text = index.read_text()
    index.write_text(text + text.splitlines(keepends=True)[-1])


def _another_heading(index: Path) -> None:
    page = index.parent / "tools" / "vpn.md"
    page.write_text(page.read_text() + "### Notes\n")


def _wrong_count(index: Path) -> None:
    _replace(index, "| [`vpn`](tools/vpn.md) | 1 |", "| [`vpn`](tools/vpn.md) | 2 |")


def _family_listed_twice(index: Path) -> None:
    """The later row is the right one, so a dict of the rows hides the first."""
    row = "| [`vpn`](tools/vpn.md) | 1 | 1 | 0 |\n"
    _replace(index, row, "| [`vpn`](tools/vpn.md) | 999 | 999 | 0 |\n" + row)


def _second_family_table(index: Path) -> None:
    table = index.read_text().split("## Tools by family\n", 1)[1].split("\n## ", 1)[0]
    index.write_text(index.read_text() + "\n## Tools by family\n" + table.replace("1", "9"))


def _second_access_index(index: Path) -> None:
    index.write_text(index.read_text() + "\n## Tool access index \n\nNo rows here.\n")


def _swapped_access(index: Path) -> None:
    """Every count stays right."""
    text = index.read_text()
    swapped = {"get_site": ("read", "write"), "delete_site": ("write", "read")}
    for tool, (old, new) in swapped.items():
        row = f"(tools/network.md#{tool}) | `network` | "
        assert text.count(f"{row}{old} |") == 1
        text = text.replace(f"{row}{old} |", f"{row}{new} |")
    index.write_text(text)


def _entry_of_another_family(index: Path) -> None:
    _replace(index.parent / "tools" / "vpn.md", "**Family:** `vpn`", "**Family:** `network`")


def _entry_without_a_source(index: Path) -> None:
    _replace(index.parent / "tools" / "vpn.md", "**API source:** `network/official/read`", "")


def _entry_with_two_sources(index: Path) -> None:
    page = index.parent / "tools" / "vpn.md"
    page.write_text(page.read_text() + "**API source:** `network/official/write`\n")


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        (_drop_index, "cannot read"),
        (_no_tools, "has no rows"),
        (_no_access_index, "no '## Tool access index' section"),
        (_malformed_row, "malformed 'Tool access index' row"),
        (_row_of_another_family, "malformed 'Tool access index' row"),
        (_missing_page, "tools/ has no vpn"),
        (_no_pages, "tools/ has no network, vpn"),
        (_extra_page, "tools/ has retired, which the family table lacks"),
        (_entry_without_a_row, "vpn.md and the access index differ on list_vpns"),
        (_row_without_an_entry, "network.md and the access index differ on get_site"),
        (_empty_page, "vpn.md has 0 tools"),
        (_tool_on_two_pages, "get_site has two entries"),
        (_tool_twice_on_a_page, "get_vpn has two entries"),
        (_tool_indexed_twice, "get_vpn is indexed twice"),
        (_another_heading, "'### Notes' is not a tool heading"),
        (_wrong_count, r"vpn.md has 1 tools, 1 read; index: \(2, 1, 0\)"),
        (_family_listed_twice, "family vpn is listed twice"),
        (_second_family_table, "more than one '## Tools by family' section"),
        (_second_access_index, "more than one '## Tool access index' section"),
        (_swapped_access, "get_site is network/write in the index, network/read in its entry"),
        (_entry_of_another_family, "get_vpn is vpn/read in the index, network/read in its entry"),
        (_entry_without_a_source, "get_vpn is vpn/read in the index, unstated in its entry"),
        (_entry_with_two_sources, "get_vpn is vpn/read in the index, unstated in its entry"),
    ],
    ids=lambda value: value.__name__.strip("_") if callable(value) else "",
)
def test_an_incomplete_or_inconsistent_reference_is_refused(index, damage, message):
    damage(index)
    with pytest.raises(tool_reference.ToolReferenceError, match=message):
        tool_reference.load(index)
    # No generator here declares docs/TOOLS.md alone, so the release tooling's single-file
    # fallback must not hide the damage either.
    with pytest.raises(ValueError, match=message):
        tool_reference.tool_names(index, allow_single_file=True)


def test_the_pages_must_be_those_the_trees_generator_declares(index, tmp_path):
    """An index and pages that agree with each other can still be an older build."""
    generator = tmp_path / tool_reference.GENERATOR
    generator.parent.mkdir()
    outputs = ["docs/TOOLS.md", "docs/tools/network.md", "docs/tools/vpn.md"]
    generator.write_text(f"GENERATED_OUTPUTS: tuple[str, ...] = {tuple(outputs)!r}\n")
    assert len(tool_reference.load(index).families) == 3
    generator.write_text(f"GENERATED_OUTPUTS = {(*outputs, 'docs/tools/protect.md')!r}\n")
    with pytest.raises(
        tool_reference.ToolReferenceError,
        match="gen_tools_doc.py has protect, which the family table lacks",
    ):
        tool_reference.load(index)


def test_the_real_index_refuses_a_count_preserving_access_swap(tmp_path):
    """The release evidence decides which tools need write evidence from these rows."""
    copy = tmp_path / "docs"
    copy.mkdir()
    shutil.copytree(ROOT / "docs" / "tools", copy / "tools")
    text = INDEX.read_text()
    for tool, old, new in (
        ("create_hotspot_operator", "write", "read"),
        ("list_hotspot_operators", "read", "write"),
    ):
        row = f"(tools/hotspot.md#{tool}) | `hotspot` | "
        assert text.count(f"{row}{old} |") == 1
        text = text.replace(f"{row}{old} |", f"{row}{new} |")
    (copy / "TOOLS.md").write_text(text)
    with pytest.raises(tool_reference.ToolReferenceError) as refused:
        tool_reference.load(copy / "TOOLS.md")
    for problem in ("create_hotspot_operator is hotspot/read", "list_hotspot_operators is"):
        assert problem in str(refused.value)


def _declare_outputs(root: Path, *outputs: str) -> None:
    generator = root / tool_reference.GENERATOR
    generator.parent.mkdir(exist_ok=True)
    generator.write_text(f"GENERATED_OUTPUTS = {outputs!r}\n")


def test_the_single_file_of_older_releases_is_read_only_on_request(tmp_path):
    index = tmp_path / "docs" / "TOOLS.md"
    index.parent.mkdir()
    index.write_text("# Tools\n\n### `get_site`\n\n### `get_vpn`\n")
    # Only a generator that declares docs/TOOLS.md alone makes it the whole reference.
    for outputs in ((), ("docs/TOOLS.md", "docs/tools/vpn.md")):
        if outputs:
            _declare_outputs(tmp_path, *outputs)
        with pytest.raises(tool_reference.ToolReferenceError):
            tool_reference.tool_names(index, allow_single_file=True)
    _declare_outputs(tmp_path, "docs/TOOLS.md")
    assert tool_reference.tool_names(index, allow_single_file=True) == {"get_site", "get_vpn"}
    with pytest.raises(tool_reference.ToolReferenceError):
        tool_reference.tool_names(index)
    index.write_text("### `get_site`\n### `get_site`\n")
    with pytest.raises(tool_reference.ToolReferenceError, match="get_site twice"):
        tool_reference.tool_names(index, allow_single_file=True)
    index.write_text("# Tools\n")
    with pytest.raises(tool_reference.ToolReferenceError):
        tool_reference.tool_names(index, allow_single_file=True)


def test_the_reader_runs_copied_out_with_no_package_beside_it(index, tmp_path):
    """The release jobs copy it out of the checkout and run it on the system Python."""
    copied = tmp_path / "copied" / "tool_reference.py"
    copied.parent.mkdir()
    shutil.copy(ROOT / "scripts" / "tool_reference.py", copied)
    program = (
        "import pathlib, sys, tool_reference; "
        "print(len(tool_reference.load(pathlib.Path(sys.argv[1])).access))"
    )
    result = subprocess.run(  # noqa: S603 - fixed program, this interpreter
        [sys.executable, "-S", "-c", program, str(index)],
        cwd=copied.parent,
        env={},
        capture_output=True,
        text=True,
        check=False,
    )
    assert (result.returncode, result.stdout) == (0, "3\n"), result.stderr
