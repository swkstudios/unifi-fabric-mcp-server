"""P15 regression checks."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_spec_drift as check


def test_update_requires_source(monkeypatch):
    monkeypatch.setattr(check, "load_snapshot_file", lambda _: object())
    monkeypatch.setattr(check, "_emit", lambda _: 0)
    assert check.main(["--update-baseline"]) == 2
