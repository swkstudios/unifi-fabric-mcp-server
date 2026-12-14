"""Version claims use the dated published baseline, not a future record."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import docs_claim_ledger as claims  # noqa: E402


def test_future_record_does_not_verify_unpublished_install_claim(tmp_path, monkeypatch):
    (tmp_path / "src").mkdir()
    (tmp_path / "scripts").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/TOOLS.md").write_text("# Tools\n")
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.7.4"\n')
    (tmp_path / "scripts/published-version.txt").write_text("0.7.3\n")
    (tmp_path / "CHANGELOG.md").write_text("## [0.7.3]\n\n## [0.7.2] - 2026-10-01\n")
    empty_model = SimpleNamespace(model_fields={})
    config = SimpleNamespace(Settings=empty_model, MCPTransportSettings=empty_model)

    async def list_tools():
        return []

    server = SimpleNamespace(mcp=SimpleNamespace(list_tools=list_tools))
    monkeypatch.setattr(
        claims.importlib,
        "import_module",
        lambda name: config if name == "unifi_fabric.config" else server,
    )
    monkeypatch.setattr(claims.Source, "_run", lambda self, args, key: (0, ""))
    ledger = claims.Ledger(tmp_path)
    readme = tmp_path / "README.md"
    ledger._line(
        readme,
        "README.md",
        1,
        "pip install unifi-fabric-mcp-server==0.7.2",
        "install current version",
    )
    ledger._line(
        readme,
        "README.md",
        2,
        "pip install unifi-fabric-mcp-server==0.7.3",
        "install current version",
    )
    assert any(
        row["kind"] == "version"
        and row["claim"] == "0.7.2"
        and row["source"] == "scripts/published-version.txt"
        for row in ledger.records
    )
    assert any(
        finding["kind"] == "version" and finding["claim"] == "0.7.3" for finding in ledger.findings
    )
