"""P15 regression checks."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import os
import subprocess


def test_src_grounded_before_first_package_import(tmp_path):
    root = Path(__file__).resolve().parents[1]
    (tmp_path / "httpx.py").write_text("")
    (tmp_path / "fastmcp.py").write_text("class FastMCP: pass\n")
    hook = (
        "import sys, importlib.abc, runpy\n"
        "class Gate(importlib.abc.MetaPathFinder):\n"
        " def find_spec(self, fullname, path=None, target=None):\n"
        "  if fullname.startswith('unifi_fabric'):\n"
        f"   assert {str(root / 'src')!r} in sys.path, 'src not grounded'\n"
        "   raise SystemExit(0)\n"
        "sys.meta_path.insert(0,Gate())\n"
        f"sys.path.insert(0,{str(tmp_path)!r})\n"
        f"runpy.run_path({str(root / 'scripts/route_audit.py')!r})"
    )
    r = subprocess.run(  # noqa: S603 - fixed script and local inputs
        [sys.executable, "-S", "-c", hook],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": ""},
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0, r.stderr
