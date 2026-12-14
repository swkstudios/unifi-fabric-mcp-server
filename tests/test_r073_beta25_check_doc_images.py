"""Image tag currency uses the last dated release when the record is ahead."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_doc_images as images  # noqa: E402


def test_future_record_does_not_make_unpublished_image_tag_current(tmp_path, monkeypatch):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/published-version.txt").write_text("0.7.3\n")
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.7.4"\n')
    (tmp_path / "CHANGELOG.md").write_text("## [0.7.3]\n\n## [0.7.2] - 2026-10-01\n")
    readme = tmp_path / "README.md"
    readme.write_text(
        "ghcr.io/swkstudios/unifi-fabric-mcp-server:0.7.2\n"
        "ghcr.io/swkstudios/unifi-fabric-mcp-server:0.7.3\n"
    )
    monkeypatch.setattr(images, "public_reference_docs", lambda root: [readme])
    assert images.check(tmp_path) == [
        "README.md:2: stale image tag 0.7.3; expected 0.7.2 or latest"
    ]
