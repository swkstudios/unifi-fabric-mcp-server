"""The build hook: no wheel or sdist is packaged without the runtime generated files."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["hatch"][
    "build"
]["artifacts"]


def _build(cwd: Path, target: str, out: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed command args
        [sys.executable, "-m", "hatchling", "build", "-t", target, "-d", str(out)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def _ungenerated_tree(tree: Path) -> Path:
    tree.mkdir()
    for rel in ("pyproject.toml", "README.md", "LICENSE", "NOTICE", "hatch_build.py"):
        if (ROOT / rel).is_file():
            shutil.copy2(ROOT / rel, tree / rel)
    shutil.copytree(ROOT / "src", tree / "src", ignore=shutil.ignore_patterns("__pycache__"))
    for pattern in ARTIFACTS:
        for path in tree.glob(pattern):
            path.unlink()
    return tree


def test_ungenerated_wheel_and_sdist_fail_but_editable_builds(tmp_path):
    tree = _ungenerated_tree(tmp_path / "tree")

    for target in ("wheel", "sdist"):
        proc = _build(tree, target, tmp_path / target)
        output = proc.stdout + proc.stderr
        assert proc.returncode != 0, f"{target} build succeeded without generated files"
        assert "RuntimeError" in output
        assert "python3 scripts/regen_docs.py --build --runtime-only" in output
        for pattern in ARTIFACTS:
            assert pattern in output

    editable = _build(tree, "wheel:editable", tmp_path / "editable")
    assert editable.returncode == 0, editable.stderr


def test_non_files_do_not_count_as_generated(tmp_path):
    tree = _ungenerated_tree(tmp_path / "tree")
    directory, link, *_ = [pattern for pattern in ARTIFACTS if "*" not in pattern]
    (tree / directory).mkdir()
    (tree / link).symlink_to(tmp_path / "absent")

    proc = _build(tree, "wheel", tmp_path / "wheel")
    output = proc.stdout + proc.stderr
    assert proc.returncode != 0, "wheel build accepted a directory and a broken symlink"
    assert directory in output
    assert link in output


def test_generated_sdist_builds_a_wheel(tmp_path):
    sdist = _build(ROOT, "sdist", tmp_path / "sdist")
    assert sdist.returncode == 0, sdist.stderr
    (archive,) = (tmp_path / "sdist").glob("*.tar.gz")
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(tmp_path / "unpacked", filter="data")
    (project,) = (tmp_path / "unpacked").iterdir()
    assert (project / "hatch_build.py").is_file()

    wheel = _build(project, "wheel", tmp_path / "wheel")
    assert wheel.returncode == 0, wheel.stderr
    assert list((tmp_path / "wheel").glob("*.whl"))


def test_hook_covers_every_runtime_generated_output():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import generated_manifest
    finally:
        sys.path.remove(str(ROOT / "scripts"))

    # catalog.json is a build-time input, excluded from both distributions.
    runtime = set(generated_manifest.runtime_outputs(ROOT))
    assert set(ARTIFACTS) == runtime - {"src/unifi_fabric/_generated/catalog.json"}
