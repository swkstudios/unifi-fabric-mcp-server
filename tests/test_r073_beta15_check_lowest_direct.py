"""P15 regression checks."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_lowest_direct as check


def test_bindir_after_creation(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(check, "wheel_requirements", lambda _: ["demo>=1"])

    def run(argv):
        calls.append(argv)
        if argv[1] == "venv":
            (Path(argv[-1]) / "Scripts").mkdir(parents=True)
        return 0

    monkeypatch.setattr(check, "run", run)
    assert check.main(["--wheel", str(tmp_path / "x.whl")]) == 0
    assert Path(calls[-1][0]).parent.name == "Scripts"
    assert Path(calls[-1][0]).name == "unifi-fabric-mcp.exe"
    assert Path(calls[1][4]).name == "python.exe"
