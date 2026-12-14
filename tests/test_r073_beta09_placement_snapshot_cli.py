"""The capability preflight never prints a configured API key on its success path.

``placement-snapshot-preflight`` prints its report to stdout when the probe completes,
including each failed capability's complete error text. A non-client exception (one the
UniFi client did not build, so nothing scrubbed it) can echo the configured key; the
report is run through the central scrubber before it is printed, as the failure line is.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from unifi_fabric import placement_snapshot_cli as cli
from unifi_fabric.families.innerspace import placement_snapshot as ps

_KEY_CANARY = "sk-preflight-canary-0123456789"


@pytest.fixture
def _canary_key(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("UNIFI_API_KEYS", "UNIFI_MAX_CONCURRENCY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("UNIFI_API_KEY", _KEY_CANARY)


async def _ok(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
    return {"data": []}


async def _echoes_the_key(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
    # Not a UniFi client error: no client scrubbing ran on this text.
    raise RuntimeError(f"project decoder rejected a header carrying {_KEY_CANARY}")


@pytest.mark.usefixtures("_canary_key")
def test_preflight_report_scrubs_a_key_echoed_by_a_non_client_exception(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(ps, "_innerspace_project", _echoes_the_key)
    monkeypatch.setattr(ps.protect, "list_cameras", _ok)
    monkeypatch.setattr(ps.protect, "list_sensors", _ok)
    monkeypatch.setattr(ps.site_manager, "list_devices", _ok)

    assert cli.preflight_main(["--host", "HQ-Unifi"]) == 3
    captured = capsys.readouterr()
    assert _KEY_CANARY not in captured.out and _KEY_CANARY not in captured.err
    report = json.loads(captured.out)
    failed = next(c for c in report["capabilities"] if c["name"] == "innerspace.project.3d")
    assert failed == {
        "name": "innerspace.project.3d",
        "outcome": "error",
        "error": "RuntimeError: project decoder rejected a header carrying ***",
    }
    # The other capabilities and the report shape are unchanged.
    assert [c["outcome"] for c in report["capabilities"] if c is not failed] == ["ok"] * 3
    assert report["read_only"] is True


@pytest.mark.usefixtures("_canary_key")
def test_preflight_report_without_a_secret_is_printed_unchanged(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report = {
        "schema_version": "unifi.placement-snapshot-preflight/v1",
        "read_only": True,
        "required_capabilities": ["protect.cameras"],
        "capabilities": [
            {"name": "protect.cameras", "outcome": "error", "error": "RuntimeError: boom"}
        ],
    }

    async def preflight(host: str) -> dict[str, Any]:
        return report

    monkeypatch.setattr(cli, "preflight_snapshot_capabilities", preflight)
    assert cli.preflight_main(["--host", "HQ-Unifi"]) == 3
    captured = capsys.readouterr()
    assert captured.out == json.dumps(report, separators=(",", ":")) + "\n"
    assert captured.err == ""
