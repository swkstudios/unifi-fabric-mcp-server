"""Inline Markdown code samples must survive PyPI link rewriting."""

from __future__ import annotations

from scripts import pypi_readme


def test_inline_code_link_targets_are_ignored_by_rewrite_and_check():
    repo = "https://github.com/example/project"
    text = "Example `[sample](docs/sample.md)` and [guide](docs/guide.md).\n"
    rewritten = pypi_readme.absolutize(text, repo)

    assert "`[sample](docs/sample.md)`" in rewritten
    assert f"[guide]({repo}/blob/main/docs/guide.md)" in rewritten
    assert pypi_readme.relative_targets(text) == ["docs/guide.md"]
    assert pypi_readme.relative_targets(rewritten) == []


def test_inline_code_image_inside_a_link_label_is_also_ignored():
    repo = "https://github.com/example/project"
    text = "[demo `![image](docs/a.png)`](docs/page.md)"
    rewritten = pypi_readme.absolutize(text, repo)

    assert "`![image](docs/a.png)`" in rewritten
    assert f"]({repo}/blob/main/docs/page.md)" in rewritten
    assert pypi_readme.relative_targets(rewritten) == []
