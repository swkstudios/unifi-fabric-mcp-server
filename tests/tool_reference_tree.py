"""A small generated tool reference on disk, for tests of the scripts that read one."""

from __future__ import annotations

from pathlib import Path


def tool_entry(tool: str, family: str, access: str) -> str:
    """One entry of a family page."""
    return (
        f"### `{tool}`\n\nText.\n\n**API source:** `network/official/{access}`\n\n"
        f"**Family:** `{family}`\n\n"
    )


def write_tool_reference(docs: Path, families: dict[str, dict[str, str]]) -> Path:
    """Write ``docs``/TOOLS.md and ``docs``/tools/<family>.md for ``{family: {tool: access}}``.

    Returns the index. The layout is the generator's, cut to what readers use.
    """
    (docs / "tools").mkdir(parents=True, exist_ok=True)
    index = ["# Tools", "", "## Tools by family", "", "| Family | Tools | Read | Write |"]
    index.append("|---|---|---|---|")
    for family, tools in families.items():
        access = list(tools.values())
        index.append(
            f"| [`{family}`](tools/{family}.md) | {len(access)} | {access.count('read')} | "
            f"{access.count('write')} |"
        )
        page = "".join(tool_entry(tool, family, access) for tool, access in tools.items())
        (docs / "tools" / f"{family}.md").write_text(f"# {family}\n\n## Other\n\n{page}")
    index += ["", "## Tool access index", "", "| Tool | Family | Access |", "|---|---|---|"]
    index += [
        f'| <a id="{tool}"></a>[`{tool}`](tools/{family}.md#{tool}) | `{family}` | {access} |'
        for tool, family, access in sorted(
            (tool, family, access)
            for family, tools in families.items()
            for tool, access in tools.items()
        )
    ]
    path = docs / "TOOLS.md"
    path.write_text("\n".join(index) + "\n")
    return path
