"""P15 regression checks."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import subprocess


@pytest.mark.parametrize("args,code", [(["--check"], 0), ([], 2)])
def test_retired_codemod(args, code):
    script = Path(__file__).resolve().parents[1] / "scripts/codemod_move_wrappers.py"
    r = subprocess.run(  # noqa: S603 - fixed script and local inputs
        [sys.executable, str(script), *args], capture_output=True, text=True, check=False
    )
    assert r.returncode == code, r.stderr
    if code == 2:
        assert "move_family.py" in r.stderr


def test_check_reports_remaining_inline_wrappers(tmp_path, monkeypatch, capsys):
    import codemod_move_wrappers as check

    server = tmp_path / "server.py"
    server.write_text("@mcp.tool()\nasync def remaining(): pass\n")
    monkeypatch.setattr(check, "SERVER", server)
    assert check.main(["--check"]) == 1
    assert "move_family.py" in capsys.readouterr().out
