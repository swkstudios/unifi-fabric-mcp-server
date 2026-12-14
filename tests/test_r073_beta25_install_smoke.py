"""Install smoke accepts the dated baseline but rejects an undated future pin."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import install_smoke as smoke  # noqa: E402


def test_future_record_is_not_an_accepted_published_launcher_pin(tmp_path, monkeypatch):
    (tmp_path / "scripts").mkdir()
    pin = tmp_path / "scripts/published-version.txt"
    pin.write_text("0.7.3\n")
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.7.4"\n')
    (tmp_path / "CHANGELOG.md").write_text("## [0.7.3]\n\n## [0.7.2] - 2026-10-01\n")
    monkeypatch.setattr(smoke, "ROOT", tmp_path)
    published = smoke.published_version()
    assert published == "0.7.2"
    wheel = tmp_path / "unifi-fabric-mcp-server.whl"
    baseline = smoke.repin(
        ["uvx", "--from", "unifi-fabric-mcp-server==0.7.2", smoke.ENTRY],
        wheel,
        "0.7.4",
        published=published,
    )
    assert str(wheel) in baseline
    with pytest.raises(ValueError, match="outdated or invalid package pin"):
        smoke.repin(
            ["uvx", "--from", "unifi-fabric-mcp-server==0.7.3", smoke.ENTRY],
            wheel,
            "0.7.4",
            published=published,
        )
