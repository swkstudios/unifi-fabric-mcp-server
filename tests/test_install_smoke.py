"""scripts/install_smoke.py: launcher export guard and published launcher pins."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import install_smoke as smoke  # noqa: E402

COMMAND = (
    "claude mcp add unifi-fabric -e 'UNIFI_API_KEY=${UNIFI_API_KEY}'"
    " -- uvx --from unifi-fabric-mcp-server==0.7.3 unifi-fabric-mcp"
)
PROMPT = "printf 'Key: '; read -rs UNIFI_API_KEY; echo"


@pytest.mark.parametrize("setup", [PROMPT, PROMPT + "; export UNIFI_API_KEY"])
def test_claude_requires_export_and_guard(setup, tmp_path):
    with pytest.raises(ValueError, match="export|non.empty"):
        smoke.cli_launcher(setup + "\n" + COMMAND, tmp_path / "x.whl", "0.7.3")


@pytest.mark.parametrize(
    "export",
    [
        "export UNIFI_API_KEY",
        'export UNIFI_API_KEY="$UNIFI_API_KEY"',
    ],
)
@pytest.mark.parametrize("diagnostic", ["API key required", ""])
def test_guarded_export_is_accepted(tmp_path, export, diagnostic):
    setup = PROMPT + f'; {export}\n: "${{UNIFI_API_KEY:?{diagnostic}}}"'
    assert smoke.cli_launcher(setup + "\n" + COMMAND, tmp_path / "x.whl", "0.7.3")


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
