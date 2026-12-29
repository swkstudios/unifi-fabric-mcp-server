"""Test sdist and wheel contents and file list assertions."""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tarfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_GENERATED_BLOCK_RE = re.compile(
    r"# BEGIN GENERATED MANIFEST \(scripts/generated_manifest\.py\).*?# END GENERATED MANIFEST\n?",
    re.DOTALL,
)


def _sdist_rel_names(archive: Path) -> set[str]:
    with tarfile.open(archive, "r:gz") as tar:
        names = tar.getnames()
    # Strip top-level directory (e.g. unifi_fabric_mcp_server-0.7.8/)
    return {name.split("/", 1)[1] for name in names if "/" in name}


def _wheel_names(archive: Path) -> set[str]:
    with zipfile.ZipFile(archive, "r") as zf:
        return set(zf.namelist())


def test_sdist_file_list(tmp_path, monkeypatch):
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()

    cmd = [sys.executable, "-m", "hatchling", "build", "-d", str(dist_dir)]
    proc = subprocess.run(  # noqa: S603 - fixed command args
        cmd, cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, f"hatch build failed: {proc.stderr}"

    sdists = list(dist_dir.glob("*.tar.gz"))
    assert len(sdists) == 1, f"Expected 1 sdist archive, found: {sdists}"
    wheels = list(dist_dir.glob("*.whl"))
    assert len(wheels) == 1, f"Expected 1 wheel archive, found: {wheels}"

    rel_names = _sdist_rel_names(sdists[0])
    wheel_names = _wheel_names(wheels[0])

    assert "pyproject.toml" in rel_names
    assert "hatch_build.py" in rel_names
    assert "README.md" in rel_names
    assert "LICENSE" in rel_names
    assert "PKG-INFO" in rel_names
    assert any(name.startswith("src/unifi_fabric/") for name in rel_names)

    # Build-time catalog.json must be excluded while runtime deferred.json stays bundled.
    assert "src/unifi_fabric/_generated/catalog.json" not in rel_names
    assert "src/unifi_fabric/catalog/deferred.json" in rel_names
    assert "unifi_fabric/_generated/catalog.json" not in wheel_names
    assert "unifi_fabric/catalog/deferred.json" in wheel_names

    # Assert excluded files are NOT in the sdist
    assert not any(name.startswith("tests/") for name in rel_names)
    assert not any(name.startswith("docs/") for name in rel_names)
    assert not any(name.startswith(".github/") for name in rel_names)
    assert not any(name.startswith("scripts/") for name in rel_names)
    assert ".gitleaksignore" not in rel_names
    assert "Dockerfile" not in rel_names
    # Hatchling automatically includes license/notice and VCS exclusion metadata.
    assert all(
        name
        in {
            "pyproject.toml",
            "README.md",
            "LICENSE",
            "NOTICE",
            ".gitignore",
            "PKG-INFO",
            "hatch_build.py",
        }
        or name.startswith("src/unifi_fabric/")
        for name in rel_names
    )
    # uv-created development environments need not contain pip. Bootstrap an
    # isolated installer using the interpreter's bundled pip, with the locked
    # build backend available through the parent import path; no network is used.
    installer_dir = tmp_path / "installer"
    venv.EnvBuilder(with_pip=True).create(installer_dir)
    installer_python = installer_dir / (
        "Scripts/python.exe" if sys.platform == "win32" else "bin/python"
    )
    install_dir = tmp_path / "installed"
    # The full suite can leave a huge sys.path. Pass only locked build-backend
    # directories, and exercise the actual install with an oversized unrelated entry.
    monkeypatch.setattr(sys, "path", [*sys.path, "x" * 140_000])
    backend_dirs = set()
    for module in ("hatchling", "packaging", "pathspec", "pluggy", "tomlkit", "trove_classifiers"):
        spec = importlib.util.find_spec(module)
        assert spec is not None and spec.origin is not None, module
        origin = Path(spec.origin).resolve()
        backend_dirs.add(
            str(origin.parent.parent if origin.name == "__init__.py" else origin.parent)
        )
    installed = subprocess.run(  # noqa: S603
        [
            str(installer_python),
            "-m",
            "pip",
            "install",
            "--no-deps",
            "--no-index",
            "--no-build-isolation",
            "--target",
            str(install_dir),
            str(sdists[0]),
        ],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sorted(backend_dirs))},
    )
    assert installed.returncode == 0, installed.stderr
    assert (install_dir / "unifi_fabric" / "entrypoint.py").is_file()
    assert (install_dir / "unifi_fabric" / "catalog" / "deferred.json").is_file()
    assert not (install_dir / "unifi_fabric" / "_generated" / "catalog.json").exists()


def test_public_tree_excludes_catalog_json_from_sdist_and_wheel(tmp_path):
    """On the public tree catalog.json is materialized and un-gitignored; Hatchling must still
    exclude it from both sdist and wheel while keeping catalog/deferred.json."""
    public_tree = tmp_path / "public-tree"
    public_tree.mkdir()
    for rel in ("pyproject.toml", "README.md", "LICENSE", "NOTICE", "hatch_build.py"):
        src_file = ROOT / rel
        if src_file.is_file():
            shutil.copy2(src_file, public_tree / rel)
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    stripped_gitignore = _GENERATED_BLOCK_RE.sub("", gitignore)
    assert "catalog.json" not in stripped_gitignore
    (public_tree / ".gitignore").write_text(stripped_gitignore, encoding="utf-8")

    ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
    shutil.copytree(ROOT / "src", public_tree / "src", ignore=ignore)

    catalog_json = public_tree / "src" / "unifi_fabric" / "_generated" / "catalog.json"
    if not catalog_json.is_file():
        catalog_json.write_text('{"tools": []}\n', encoding="utf-8")
    deferred_json = public_tree / "src" / "unifi_fabric" / "catalog" / "deferred.json"
    assert deferred_json.is_file(), "deferred.json must be built before packaging tests run"

    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    proc = subprocess.run(  # noqa: S603 - fixed command args
        [sys.executable, "-m", "hatchling", "build", "-d", str(dist_dir)],
        cwd=public_tree,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"hatch build failed: {proc.stderr}"

    sdists = list(dist_dir.glob("*.tar.gz"))
    wheels = list(dist_dir.glob("*.whl"))
    assert len(sdists) == 1, sdists
    assert len(wheels) == 1, wheels

    sdist_names = _sdist_rel_names(sdists[0])
    wheel_names = _wheel_names(wheels[0])

    assert "src/unifi_fabric/_generated/catalog.json" not in sdist_names
    assert "src/unifi_fabric/catalog/deferred.json" in sdist_names
    assert "unifi_fabric/_generated/catalog.json" not in wheel_names
    assert "unifi_fabric/catalog/deferred.json" in wheel_names
