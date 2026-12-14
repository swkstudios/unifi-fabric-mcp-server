"""The scrub aggregate must prove passed slow cases, and diagnostics hide env digests."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("outcome,expected", [("passed", 0), ("skipped", 1), ("xfailed", 1)])
def test_split_floor_counts_passed(tmp_path, outcome, expected):
    text = (ROOT / "scripts/shard_ci.sh").read_text()
    assert "# BEGIN split passed proof" in text
    code = text.split("# BEGIN split passed proof\n", 1)[1].split("# END split passed proof", 1)[0]
    folder = tmp_path / "1"
    folder.mkdir()
    outcomes = {
        f"tests/test_secret_scrub_child_breaks_split.py::test_case[{i}]": outcome for i in range(24)
    }
    (folder / "report.json").write_text(json.dumps({"outcomes": outcomes}))
    run = subprocess.run(  # noqa: S603 - fixed repository test command
        [sys.executable, "-c", code, str(tmp_path), "24"], capture_output=True, text=True
    )
    assert run.returncode == expected, run.stderr


def test_no_env_value_digest_diagnostic():
    text = (ROOT / "scripts/shard_ci.sh").read_text()
    assert "digest(v)" not in text
