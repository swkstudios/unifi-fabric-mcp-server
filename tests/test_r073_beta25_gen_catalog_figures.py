"""Generated installation text cannot mistake an undated record for a release."""

import importlib.util
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_generator_uses_dated_baseline_for_unpublished_record(tmp_path):
    shutil.copytree(
        ROOT / "scripts", tmp_path / "scripts", ignore=shutil.ignore_patterns("__pycache__")
    )
    (tmp_path / "CHANGELOG.md").write_text("## [0.7.3]\n\n## [0.7.2] - 2026-11-01\n")
    (tmp_path / "scripts/published-version.txt").write_text("0.7.3\n")
    spec = importlib.util.spec_from_file_location(
        "p25_generator_fixture", tmp_path / "scripts/gen_catalog_figures.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        assert module.PUBLISHED_VERSION == "0.7.2"
        assert (
            module.render_install_versions(
                "published 0.7.3 release; unifi-fabric-mcp-server==0.7.3", module.PUBLISHED_VERSION
            )
            == "published 0.7.2 release; unifi-fabric-mcp-server==0.7.2"
        )
        assert (tmp_path / "scripts/published-version.txt").read_text() == "0.7.3\n"
    finally:
        sys.modules.pop(spec.name, None)


def test_pin_regions_have_renderer_callbacks():
    from scripts import gen_catalog_figures as generator

    text = (
        "<!-- BEGIN GENERATED: install-pins-1 -->\n"
        "unifi-fabric-mcp-server==0.7.3\n"
        "<!-- END GENERATED -->\n"
    )
    callbacks = generator.install_pin_blocks(text, "0.7.2")
    assert set(callbacks) == {"install-pins-1"}
    assert callbacks["install-pins-1"]() == "unifi-fabric-mcp-server==0.7.2"


def test_pure_figure_helper_imports_without_release_helper(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy2(ROOT / "scripts/gen_catalog_figures.py", scripts)
    spec = importlib.util.spec_from_file_location(
        "p25_generator_without_release_helper", scripts / "gen_catalog_figures.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        assert (
            module.mask_changelog_figures("## [0.7.3]\nHighlights: 7 tools\n")
            == "## [0.7.3]\nHighlights: # tools\n"
        )
    finally:
        sys.modules.pop(spec.name, None)


def test_published_version_override_reaches_readme_pin_renderer(monkeypatch):
    from scripts import gen_catalog_figures as generator

    text = (
        "<!-- BEGIN GENERATED: install-pins-1 -->\n"
        "unifi-fabric-mcp-server==0.7.2\n"
        "<!-- END GENERATED -->\n"
    )
    monkeypatch.setattr(generator, "PUBLISHED_VERSION", "9.9.9")
    monkeypatch.setattr(generator, "require_install_badges", lambda *_args: None)
    monkeypatch.setattr(generator, "readme_blocks", lambda _fig: {})
    monkeypatch.setattr(
        generator,
        "fill_blocks",
        lambda _path, _text, renderers: renderers["install-pins-1"](),
    )
    assert generator.render_readme(text, None) == "unifi-fabric-mcp-server==9.9.9"


def test_release_helper_cache_isolated_by_generator_location(tmp_path):
    prefix = "prepare_release_corpus"
    saved = {k: v for k, v in sys.modules.items() if k.startswith(prefix)}
    for key in saved:
        sys.modules.pop(key)
    loaded = []
    try:
        for number in (1, 2):
            scripts = tmp_path / str(number) / "scripts"
            scripts.mkdir(parents=True)
            shutil.copy2(ROOT / "scripts/gen_catalog_figures.py", scripts)
            (scripts / "prepare_release.py").write_text(
                f'def published_version(root):\n    return "0.7.{number}"\n'
            )
            name = f"p25_location_generator_{number}"
            spec = importlib.util.spec_from_file_location(name, scripts / "gen_catalog_figures.py")
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            loaded.append(name)
            spec.loader.exec_module(module)
            assert module.PUBLISHED_VERSION == f"0.7.{number}"
    finally:
        for key in list(sys.modules):
            if key.startswith(prefix) or key in loaded:
                sys.modules.pop(key)
        sys.modules.update(saved)


def test_release_helper_code_location_is_independent_of_data_root(tmp_path, monkeypatch):
    name = "p25_generator_separate_data_root"
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts/gen_catalog_figures.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
        (tmp_path / "scripts").mkdir()
        (tmp_path / "scripts/published-version.txt").write_text("0.6.4\n")
        (tmp_path / "CHANGELOG.md").write_text("## [0.6.4] - 2026-01-01\n")
        monkeypatch.setattr(module, "ROOT", tmp_path)
        assert module.PUBLISHED_VERSION == "0.6.4"
    finally:
        sys.modules.pop(name, None)


def test_pin_callbacks_use_fill_delimiter_without_accumulating_blank_lines(monkeypatch):
    from scripts import gen_catalog_figures as generator

    registry = generator._doc_blocks()
    monkeypatch.setattr(
        registry,
        "BLOCKS",
        (registry.Block("install-pins-1", "README.md", registry.CATALOG, "fixture"),),
    )
    monkeypatch.setattr(generator, "require_install_badges", lambda *_: None)
    monkeypatch.setattr(generator, "readme_blocks", lambda _: {})
    monkeypatch.setattr(generator, "PUBLISHED_VERSION", "0.7.2")
    for blank in ("", "\n"):
        text = (
            "<!-- BEGIN GENERATED: install-pins-1 -->\n"
            "unifi-fabric-mcp-server==0.7.3\n" + blank + "<!-- END GENERATED -->\n"
        )
        rendered = generator.render_readme(text, None)
        assert rendered == text.replace("==0.7.3", "==0.7.2")
        assert generator.render_readme(rendered, None) == rendered
