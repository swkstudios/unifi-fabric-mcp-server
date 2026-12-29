#!/usr/bin/env python3
"""Read the generated tool reference: docs/TOOLS.md and its docs/tools/<family>.md pages.

``docs/TOOLS.md`` indexes every tool (family, access, link). A tool's entry is a
``### `name` `` heading on its family's page, and states its family and API source. Every
script that takes tool names, access, counts or entries from the reference reads them here, so
files that are missing, partly built or mixed from two builds raise
:class:`ToolReferenceError` instead of reading as a smaller or different catalog.

Standard library only: the release tooling copies this file out beside the scripts that load
it, and runs them on the transformed tree.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

INDEX = "docs/TOOLS.md"
#: The family pages' directory, beside the index.
PAGES_DIR = "tools"
GENERATOR = "scripts/gen_tools_doc.py"
_REBUILD = f"run python3 {GENERATOR}"

_HEADING_RE = re.compile(r"^### (.*)$", re.MULTILINE)
_TOOL_RE = re.compile(r"`([a-z][a-z0-9_]*)`\s*")
_FAMILY_ROW_RE = re.compile(r"\| \[`([a-z_]+)`\]\(tools/\1\.md\) \| (\d+) \| (\d+) \| (\d+) \|")
_ACCESS_ROW_RE = re.compile(
    r'\| <a id="([a-z][a-z0-9_]*)"></a>\[`\1`\]\(tools/([a-z_]+)\.md#\1\) '
    r"\| `\2` \| (read|write) \|"
)
#: The two lines of an entry the index repeats; an API source is ``<app>/<source>/<access>``.
_FIELD_RE = re.compile(r"^\*\*(API source|Family):\*\* `([^`]+)`$", re.MULTILINE)


class ToolReferenceError(ValueError):
    """The reference is missing, incomplete or inconsistent."""


class ToolReference(NamedTuple):
    """The checked reference; both tool maps are in index order."""

    families: dict[str, str]
    access: dict[str, str]
    #: Family -> the text of its page.
    pages: dict[str, str]

    @property
    def text(self) -> str:
        """Every tool entry: the family pages, one after the other."""
        return "\n".join(self.pages.values())


def declared_outputs(root: Path) -> tuple[str, ...]:
    """``GENERATED_OUTPUTS`` of the generator in ``root``; empty when it declares none."""
    path = root / GENERATOR
    if not path.is_file():
        return ()
    for node in ast.parse(path.read_text(encoding="utf-8"), filename=str(path)).body:
        targets = node.targets if isinstance(node, ast.Assign) else [getattr(node, "target", None)]
        if any(isinstance(t, ast.Name) and t.id == "GENERATED_OUTPUTS" for t in targets):
            return tuple(ast.literal_eval(node.value))
    return ()


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ToolReferenceError(f"cannot read {path}: {exc.strerror}; {_REBUILD}") from exc


def _rows(text: str, heading: str, pattern: re.Pattern[str]) -> list[tuple[str, ...]]:
    """The table rows of one index section; a row of any other shape is an error."""
    _, *found = re.split(rf"^## {re.escape(heading)}[ \t]*$", text, flags=re.MULTILINE)
    if len(found) != 1:
        number = "more than one" if found else "no"
        raise ToolReferenceError(f"{INDEX} has {number} '## {heading}' section; {_REBUILD}")
    table = [line for line in found[0].split("\n## ", 1)[0].splitlines() if line.startswith("|")]
    rows = []
    for line in table[2:]:  # after the header and delimiter rows
        match = pattern.fullmatch(line)
        if match is None:
            raise ToolReferenceError(f"{INDEX}: malformed '{heading}' row {line[:120]!r}")
        rows.append(match.groups())
    if not rows:
        raise ToolReferenceError(f"{INDEX}: '## {heading}' has no rows; {_REBUILD}")
    return rows


def _entries(text: str, where: str) -> list[tuple[str, str]]:
    """``(tool, the text under its heading)`` of every entry."""
    _, *parts = _HEADING_RE.split(text)
    entries = []
    for title, body in zip(parts[::2], parts[1::2], strict=True):
        match = _TOOL_RE.fullmatch(title)
        if match is None:
            raise ToolReferenceError(f"{where}: '### {title}' is not a tool heading")
        entries.append((match.group(1), body))
    return entries


def _stated(body: str) -> str:
    """``family/access`` as an entry itself states them; empty unless it states each once."""
    fields = sorted(_FIELD_RE.findall(body))
    if [label for label, _value in fields] != ["API source", "Family"]:
        return ""
    return f"{fields[1][1]}/{fields[0][1].rsplit('/', 1)[-1]}"


def _duplicates(names: Iterable[str]) -> list[str]:
    return sorted(name for name, count in Counter(names).items() if count > 1)


def load(index: Path) -> ToolReference:
    """The reference whose index is ``index``, or :class:`ToolReferenceError`.

    The index's family table and access rows, the page files on disk and the pages the tree's
    generator declares must name the same families, each once. Each page's headings must be
    exactly the tools the index lists for that family, each once, and every entry must state
    the family and the access its index row has.
    """
    text = _read(index)
    totals = _rows(text, "Tools by family", _FAMILY_ROW_RE)
    rows = _rows(text, "Tool access index", _ACCESS_ROW_RE)
    problems = [f"family {name} is listed twice" for name in _duplicates(row[0] for row in totals)]
    problems += [f"{name} is indexed twice" for name in _duplicates(row[0] for row in rows)]
    if problems:
        raise ToolReferenceError(f"{INDEX}: {'; '.join(problems)}; {_REBUILD}")
    counts = {row[0]: tuple(int(n) for n in row[1:]) for row in totals}
    families = {name: family for name, family, _access in rows}
    access = {name: kind for name, _family, kind in rows}

    directory = index.with_name(PAGES_DIR)
    declared = declared_outputs(index.parent.parent)
    for source, named in (
        ("the access index", set(families.values())),
        (f"{directory}/", {path.stem for path in directory.glob("*.md")}),
        (GENERATOR, {Path(p).stem for p in declared if Path(p).parent.name == PAGES_DIR}),
    ):
        if source == GENERATOR and not declared:
            continue  # a tree without the generator: the index alone names the pages
        if missing := sorted(set(counts) - named):
            problems.append(f"{source} has no {', '.join(missing)}")
        if extra := sorted(named - set(counts)):
            problems.append(f"{source} has {', '.join(extra)}, which the family table lacks")
    if problems:
        raise ToolReferenceError(f"{'; '.join(problems)}; {_REBUILD}")

    pages: dict[str, str] = {}
    headed: list[str] = []
    for family, stated in counts.items():
        page = directory / f"{family}.md"
        pages[family] = _read(page)
        entries = _entries(pages[family], page.name)
        names = [name for name, _body in entries]
        headed += names
        listed = {name for name, owner in families.items() if owner == family}
        if names and set(names) != listed:
            differing = ", ".join(sorted(set(names) ^ listed)[:5])
            problems.append(f"{page.name} and the access index differ on {differing}")
        problems += [
            f"{name} is {row} in the index, {_stated(body) or 'unstated'} in its entry"
            for name, body in entries
            if name in listed and _stated(body) != (row := f"{family}/{access[name]}")
        ]
        reads = sum(1 for name in listed if access[name] == "read")
        if not names or stated != (len(names), reads, len(names) - reads):
            problems.append(f"{page.name} has {len(names)} tools, {reads} read; index: {stated}")
    problems += [f"{name} has two entries" for name in _duplicates(headed)]
    if problems:
        raise ToolReferenceError(f"{'; '.join(problems)}; {_REBUILD}")
    return ToolReference(families, access, pages)


def tool_names(index: Path, *, allow_single_file: bool = False) -> set[str]:
    """Every documented tool name.

    ``allow_single_file`` also reads a release commit that predates the family pages, where
    ``docs/TOOLS.md`` held every entry: one whose generator declares that file alone. Only the
    release tooling, which inspects such commits, sets it.
    """
    if allow_single_file and declared_outputs(index.parent.parent) == (INDEX,):
        names = [name for name, _body in _entries(_read(index), index.name)]
        if repeated := _duplicates(names):
            raise ToolReferenceError(f"{index.name} documents {', '.join(repeated)} twice")
        if not names:
            raise ToolReferenceError(f"{index.name} documents no tool; {_REBUILD}")
        return set(names)
    return set(load(index).families)
