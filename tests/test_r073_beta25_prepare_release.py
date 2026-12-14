"""The release pin corpus cannot hide current pins behind incidental sweep prose."""

from scripts import prepare_release
from tests._tracked_tree import copy_tracked_tree


def test_incidental_sweep_is_not_historical():
    assert prepare_release.HISTORICAL.search("routine sweep: 0.7.0") is None
    assert prepare_release.HISTORICAL.search("recorded live sweep: 0.7.0")
    assert prepare_release.HISTORICAL.search("- historical sweep: 0.7.0")


def test_incidental_sweep_pin_is_updated():
    assert (
        prepare_release.render_doc_pins("routine sweep: unifi-fabric-mcp-server==0.7.0\n", "0.7.3")
        == "routine sweep: unifi-fabric-mcp-server==0.7.3\n"
    )


def test_undated_record_does_not_claim_unpublished_version(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/published-version.txt").write_text("0.7.3\n")
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.7.3"\n')
    (tmp_path / "CHANGELOG.md").write_text("## [0.7.3]\n\n## [0.7.2] - 2026-11-01\n")
    assert prepare_release.published_version(tmp_path) == "0.7.2"
    assert (tmp_path / "scripts/published-version.txt").read_text() == "0.7.3\n"


def test_pin_files_no_longer_enumerates_prose(tmp_path):
    (tmp_path / "README.md").write_text("unifi-fabric-mcp-server==0.7.2\n")
    assert "README.md" not in prepare_release.pin_files(tmp_path)
    assert "README.md" in prepare_release.pin_documents(tmp_path)


def test_unmarked_prose_pin_refuses_and_marked_pin_renders():
    import pytest

    text = "unifi-fabric-mcp-server==0.7.2\n"
    with pytest.raises(prepare_release.PrepareError, match="outside a generated marker"):
        prepare_release.render_marked_doc_pins(text, "0.7.3", "README.md")
    marked = "<!-- BEGIN GENERATED: install-pins-1 -->\n" + text + "<!-- END GENERATED -->\n"
    assert "==0.7.3" in prepare_release.render_marked_doc_pins(marked, "0.7.3", "README.md")


def test_pin_marker_wraps_code_fence_and_is_idempotent():
    generator = prepare_release._pin_renderer()
    original = "Before\n\n```sh\nuvx unifi-fabric-mcp-server==0.7.2\n```\n\nAfter\n"
    marked = generator.mark_install_pin_regions(original)
    assert marked.index("<!-- BEGIN GENERATED:") < marked.index("```sh")
    assert marked.index("<!-- END GENERATED -->") > marked.index("\n```\n")
    assert generator.mark_install_pin_regions(marked) == marked
    assert "Before\n" in marked and "\nAfter\n" in marked


def test_planted_stray_literal_still_fails_scan(tmp_path):
    path = tmp_path / "stray.py"
    path.write_text('VERSION = "0.7.3"\n')
    assert any(
        "stray.py:1" in finding
        for finding in prepare_release.unrendered_holders(tmp_path, {"0.7.3"})
    )


def test_probe_version_pin_is_still_marked():
    generator = prepare_release._pin_renderer()
    for version in ("0.0.0", "9.9.9"):
        text = f"unifi-fabric-mcp-server=={version}\n"
        assert prepare_release.has_install_pin(text)
        assert "<!-- BEGIN GENERATED:" in generator.mark_install_pin_regions(text)


def test_fixture_bump_and_check_preserve_unpublished_record(tmp_path):
    tree = tmp_path / "fixture"
    copy_tracked_tree(prepare_release.ROOT, tree)
    generator = prepare_release._pin_renderer()
    for rel in prepare_release.pin_documents(tree):
        path = tree / rel
        path.write_text(generator.mark_install_pin_regions(path.read_text()))
    original_record = (tree / prepare_release.PUBLISHED_FILE).read_bytes()
    current = prepare_release.current_version(tree)
    prepare_release.apply(tree, prepare_release.plan(tree, current))
    assert prepare_release.main([current, "--root", str(tree), "--check"]) == 0
    major, minor, patch = prepare_release.parse_version(current)
    bumped = f"{major}.{minor}.{patch + 1}"
    prepare_release.apply(tree, prepare_release.plan(tree, bumped))
    assert prepare_release.main([bumped, "--root", str(tree), "--check"]) == 0
    assert (tree / prepare_release.PUBLISHED_FILE).read_bytes() == original_record
    for rel in prepare_release.pin_documents(tree):
        text = (tree / rel).read_text()
        prepare_release.render_marked_doc_pins(text, "9.9.9", rel)
    (tree / "planted.py").write_text(f'VERSION = "{bumped}"\n')
    assert prepare_release.main([bumped, "--root", str(tree), "--check"]) == 2


def test_pin_marker_wraps_contiguous_markdown_list_as_one_region():
    generator = prepare_release._pin_renderer()
    text = (
        "Intro\n\n"
        "- Install unifi-fabric-mcp-server==0.7.2.\n"
        "- Keep the command pinned.\n"
        "  This line continues the same list.\n"
        "- Verify the installation.\n\n"
        "Outro\n"
    )
    marked = generator.mark_install_pin_regions(text)
    begin = "<!-- BEGIN GENERATED: install-pins-1 -->\n"
    end = "<!-- END GENERATED -->\n"
    assert marked.count(begin) == marked.count(end) == 1
    assert marked.index(begin) < marked.index("- Install")
    assert marked.index(end) > marked.index("- Verify")
    assert "- Keep the command pinned.\n  This line continues the same list.\n" in marked
    assert generator.mark_install_pin_regions(marked) == marked


def test_existing_indented_pin_region_inside_list_keeps_its_marker_indent():
    generator = prepare_release._pin_renderer()
    text = (
        "- Configure the client.\n"
        "   <!-- BEGIN GENERATED: install-pins-1 -->\n"
        "   ```sh\n"
        "   uvx --from unifi-fabric-mcp-server==0.7.2 unifi-fabric-mcp\n"
        "   ```\n"
        "   <!-- END GENERATED -->\n"
        "   Keep this explanation in the list.\n"
        "- Verify the installation.\n"
    )
    assert generator.mark_install_pin_regions(text) == text


def test_pin_marker_keeps_blank_line_and_indented_list_continuation_together():
    generator = prepare_release._pin_renderer()
    text = (
        "- Install unifi-fabric-mcp-server==0.7.2.\n"
        "\n"
        "  Continuation belonging to that list item.\n"
        "- Verify the installation.\n"
    )
    marked = generator.mark_install_pin_regions(text)
    begin = "<!-- BEGIN GENERATED: install-pins-1 -->\n"
    end = "<!-- END GENERATED -->\n"
    assert marked.count(begin) == marked.count(end) == 1
    assert marked.index(begin) < marked.index("- Install")
    assert marked.index(end) > marked.index("- Verify")
    assert "\n\n  Continuation belonging to that list item.\n- Verify" in marked
    assert generator.mark_install_pin_regions(marked) == marked


def test_renderer_cache_isolated_by_source_path(tmp_path, monkeypatch):
    import sys

    prefix = "gen_catalog_figures_pins"
    saved = {k: v for k, v in sys.modules.items() if k.startswith(prefix)}
    for key in saved:
        sys.modules.pop(key)
    try:
        for number in (1, 2):
            scripts = tmp_path / str(number)
            scripts.mkdir()
            (scripts / "gen_catalog_figures.py").write_text(f"MARKER = {number}\n")
            monkeypatch.setattr(prepare_release, "__file__", str(scripts / "prepare_release.py"))
            assert prepare_release._pin_renderer().MARKER == number
    finally:
        for key in list(sys.modules):
            if key.startswith(prefix):
                sys.modules.pop(key)
        sys.modules.update(saved)


def test_failed_renderer_load_is_not_cached(tmp_path, monkeypatch):
    import sys

    import pytest

    prefix = "gen_catalog_figures_pins"
    saved = {k: v for k, v in sys.modules.items() if k.startswith(prefix)}
    for key in saved:
        sys.modules.pop(key)
    try:
        renderer = tmp_path / "gen_catalog_figures.py"
        renderer.write_text('raise RuntimeError("fixture import failure")\n')
        monkeypatch.setattr(prepare_release, "__file__", str(tmp_path / "prepare_release.py"))
        with pytest.raises(RuntimeError, match="fixture import failure"):
            prepare_release._pin_renderer()
        renderer.write_text('MARKER = "recovered"\n')
        assert prepare_release._pin_renderer().MARKER == "recovered"
    finally:
        for key in list(sys.modules):
            if key.startswith(prefix):
                sys.modules.pop(key)
        sys.modules.update(saved)
