"""Every ``UNIFI_*`` name the server reads must pass the startup settings check.

The startup gate refuses any ``UNIFI_*`` variable that is not a known setting, so a name
read in ``src/`` but never registered makes a server started with it exit at once.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from unifi_fabric.config import known_setting_names

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
_NAME = re.compile(r"UNIFI_[A-Z0-9]+(?:_[A-Z0-9]+)*")

#: ``UNIFI_*``-shaped string literals in src/ that are not environment variables.
NOT_SETTINGS = {
    "UNIFI_LTE": "families/statistics/schemas.py",  # an API device-type enum value
}

ACCEPTANCE = ("UNIFI_STAGEL_KNOWN_UPSTREAM", "UNIFI_STAGEL_SEND_STATE")
_ENTRYPOINT = [sys.executable, "-c", "from unifi_fabric.entrypoint import main; main()"]


def _docstrings(tree: ast.AST) -> set[int]:
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                found.add(id(body[0].value))
    return found


def _src_names() -> dict[str, list[str]]:
    """Every non-docstring string literal in src/ that is exactly a ``UNIFI_*`` name."""
    names: dict[str, list[str]] = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        skip = _docstrings(tree)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in skip
                and _NAME.fullmatch(node.value)
            ):
                where = f"{path.relative_to(ROOT).as_posix()}:{node.lineno}"
                names.setdefault(node.value, []).append(where)
    return names


def test_every_unifi_name_in_src_is_a_known_setting() -> None:
    names = _src_names()
    for name in ACCEPTANCE:
        assert name in names, f"{name} is no longer read in src/; update this test"
    for name, rel in NOT_SETTINGS.items():
        assert any(rel in where for where in names.get(name, [])), f"stale entry {name}"
    unknown = {
        name: where
        for name, where in names.items()
        if name not in known_setting_names() and name not in NOT_SETTINGS
    }
    assert not unknown, f"UNIFI_* names read in src/ but not registered: {unknown}"


def _clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("UNIFI_", "MCP_", "FASTMCP_"))}
    # A malformed tool mode makes the server exit just after the startup gate, with exit 1
    # and a message naming UNIFI_TOOL_MODE; a gate refusal exits 2 before it.
    env.update(UNIFI_API_KEY="stagel-settings-test-key", UNIFI_TOOL_MODE="discovery,full")
    env.update(extra)
    return env


def test_real_entrypoint_with_acceptance_variables_passes_the_startup_gate(tmp_path) -> None:
    env = _clean_env(
        UNIFI_STAGEL_SEND_STATE=str(tmp_path / "send-state.json"),
        UNIFI_STAGEL_KNOWN_UPSTREAM=str(tmp_path / "known-upstream.json"),
    )
    proc = subprocess.run(  # noqa: S603 - this interpreter running the package entry point
        _ENTRYPOINT,
        env=env,
        capture_output=True,
        check=False,
    )
    stderr = proc.stderr.decode()
    assert "startup:" not in stderr, stderr[-800:]
    assert proc.returncode == 1, stderr[-800:]
    assert "UNIFI_TOOL_MODE must be one of discovery, full" in stderr, stderr[-800:]


def test_real_entrypoint_still_refuses_an_unknown_setting() -> None:
    """Control: the same launch with an unregistered name stops at the gate."""
    proc = subprocess.run(  # noqa: S603 - this interpreter running the package entry point
        _ENTRYPOINT,
        env=_clean_env(UNIFI_STAGEL_NOT_A_SETTING="1"),
        capture_output=True,
        check=False,
    )
    stderr = proc.stderr.decode()
    assert proc.returncode == 2, stderr[-800:]
    assert stderr.rstrip().endswith("startup:retired:UNIFI_STAGEL_NOT_A_SETTING"), stderr[-800:]


@pytest.mark.asyncio
async def test_lifespan_startup_policy_accepts_acceptance_variables(monkeypatch, tmp_path):
    import unifi_fabric.server as server_module

    for name in ACCEPTANCE:
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    await server_module.startup_policy(server_module.mcp)
