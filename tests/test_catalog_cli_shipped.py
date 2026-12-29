"""Shipped repository CLIs must work using only the published Python tree (src, scripts, tools)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest


def _copy_shipped_tree(tmp_path: Path) -> Path:
    root = Path(__file__).resolve().parents[1]
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "node_modules")
    for rel in ("src", "scripts", "tools"):
        shutil.copytree(root / rel, tmp_path / rel, ignore=ignore)
    return tmp_path


def test_catalog_cli_from_shipped_tree(tmp_path):
    tree = _copy_shipped_tree(tmp_path)
    cli = tree / "scripts" / "check_catalog_regression.py"
    result = subprocess.run(  # noqa: S603 - fixed repo-local CLI and Python executable
        [sys.executable, str(cli)],
        cwd=tree,
        env={"UNIFI_TOOL_MODE": "discovery"},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    names = {line.strip().split("  ->  ")[0] for line in result.stdout.splitlines()[1:]}
    assert "list_hosts" in names
    assert "search_tools" not in names


@pytest.mark.parametrize(
    "script_name",
    [
        "check_catalog_regression.py",
        "check_spec_drift.py",
        "gen_loaders.py",
        "gen_tool_catalog.py",
        "gen_tool_index.py",
        "vendor_openapi_specs.py",
    ],
)
def test_tools_backed_scripts_run_from_shipped_tree(tmp_path, script_name):
    """Every published script importing from ``tools/`` resolves it from the shipped tree."""
    tree = _copy_shipped_tree(tmp_path)
    cli = tree / "scripts" / script_name
    result = subprocess.run(  # noqa: S603 - fixed repo-local CLI and Python executable
        [sys.executable, str(cli), "--help"],
        cwd=tree,
        env={},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
