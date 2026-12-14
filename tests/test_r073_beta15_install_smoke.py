"""P15 regression checks."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import install_smoke as check

COMMAND = (
    "claude mcp add unifi-fabric -e 'UNIFI_API_KEY=${UNIFI_API_KEY}'"
    " -- uvx --from unifi-fabric-mcp-server==0.7.3 unifi-fabric-mcp"
)
PROMPT = "printf 'Key: '; read -rs UNIFI_API_KEY; echo"


@pytest.mark.parametrize("setup", [PROMPT, PROMPT + "; export UNIFI_API_KEY"])
def test_claude_requires_export_and_guard(setup, tmp_path):
    with pytest.raises(ValueError, match="export|non.empty"):
        check.cli_launcher(setup + "\n" + COMMAND, tmp_path / "x.whl", "0.7.3")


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
    assert check.cli_launcher(setup + "\n" + COMMAND, tmp_path / "x.whl", "0.7.3")
