"""Release-body link discovery uses the last dated release as fallback."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_doc_links as links  # noqa: E402


def test_future_record_does_not_select_undated_release_links(tmp_path, monkeypatch):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/published-version.txt").write_text("0.7.3\n")
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.7.4"\n')
    (tmp_path / "CHANGELOG.md").write_text(
        "## [0.7.3]\n[future](https://example.invalid/future)\n\n"
        "## [0.7.2] - 2026-10-01\n"
        "[baseline](https://example.invalid/baseline)\n"
    )
    readme = tmp_path / "README.md"
    readme.write_text("# Project\n")
    monkeypatch.setattr(links, "public_reference_docs", lambda root: [readme])
    assert links.urls(tmp_path) == ["https://example.invalid/baseline"]
