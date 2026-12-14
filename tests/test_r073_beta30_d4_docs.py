"""Regression proofs for P30 D4 (COVERAGE, MIGRATING, AI-CHANGES, LAST_AUDITED) and
known-limits doc contracts.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from unifi_fabric.read_only import is_write_request

ROOT = Path(__file__).resolve().parents[1]
COVERAGE = ROOT / "docs" / "COVERAGE.md"
MIGRATING_07 = ROOT / "docs" / "MIGRATING-0.7.md"
MIGRATING_072 = ROOT / "docs" / "MIGRATING-0.7.2.md"
AI_CHANGES = ROOT / "docs" / "AI-CHANGES.md"
LAST_AUDITED = ROOT / "LAST_AUDITED.md"


def test_df_g4_05_coverage_has_no_nonexistent_readme_innerspace_section_ref() -> None:
    """DF-G4.05: COVERAGE does not point to a nonexistent README InnerSpace section."""
    cov = COVERAGE.read_text(encoding="utf-8")
    assert "InnerSpace section of the [README]" not in cov
    assert "[TOOLS.md](TOOLS.md)" in cov


def test_df_l18_migrating_072_reboot_nvr_notes_console_reboot_unsupported() -> None:
    """DF-L18: MIGRATING-0.7.2 reboot_nvr row does not recommend reboot_unifi_os_console as
    working.
    """
    text = MIGRATING_072.read_text(encoding="utf-8")
    line = next(ln for ln in text.splitlines() if "`reboot_nvr`" in ln)
    assert line.strip() != "| `reboot_nvr` | `reboot_unifi_os_console` |"
    assert "Network 11.0.99" in line
    assert "could reboot" in line.lower()


def test_df_l5_last_audited_protect_version_matches_pinned_spec() -> None:
    """DF-L5: LAST_AUDITED.md records the Protect version the vendored spec is pinned to."""
    manifest = json.loads((ROOT / "tests" / "fixtures" / "openapi" / "manifest.json").read_text())
    pinned = manifest["protect"]["version"]
    snap = json.loads(
        (ROOT / "tests" / "fixtures" / "spec_drift" / "baseline_snapshot.json").read_text()
    )
    assert f"/protect/v{pinned}/openapi.json" in json.dumps(snap)
    text = LAST_AUDITED.read_text(encoding="utf-8")
    protect_line = next(ln for ln in text.splitlines() if ln.startswith("| Protect |"))
    assert f"| {pinned} |" in protect_line
    assert "7.3.74" not in protect_line


def test_df_l7_ai_changes_compare_base_is_origin_main() -> None:
    """DF-L7: AI-CHANGES uses origin/main (public repo default branch), not origin/dev."""
    text = AI_CHANGES.read_text(encoding="utf-8")
    assert "origin/dev" not in text
    assert "--base-ref origin/main" in text


def test_df_l8_ai_changes_states_six_public_pin_files() -> None:
    """DF-L8: AI-CHANGES names six public pin files in dependencies/manifest.toml."""
    manifest = tomllib.loads((ROOT / "dependencies" / "manifest.toml").read_text(encoding="utf-8"))
    assert len(manifest["output"]) == 6
    text = AI_CHANGES.read_text(encoding="utf-8")
    assert "seven managed pin files" not in text
    assert "six" in text.lower()


def test_df_m12_coverage_reconciles_simulated_list_with_442_pass_record() -> None:
    """DF-M12: COVERAGE does not mark 2026-11-14 442-pass tools as simulated-only."""
    text = COVERAGE.read_text(encoding="utf-8")
    line69 = next(
        ln
        for ln in text.splitlines()
        if ln.startswith("**Added tools: live and simulated evidence:**")
    )
    # These 9 tools passed in the 2026-11-14 442-pass record (coverage-counts.json).
    for tool in (
        "get_hotspot_guest_webhook_delivery",
        "get_site_dpi_usage",
        "get_client_dpi_usage",
        "get_client_wifi_experience",
        "get_switch_port_overrides",
        "update_switch_port_overrides",
        "collect_network_incident_evidence",
        "collect_protect_incident_evidence",
        "get_server_diagnostic_bundle",
    ):
        assert tool in line69 and "passed live" in line69.lower()
    assert (
        "ship with hermetic coverage only (simulated-only)" not in line69
        or "get_hotspot_guest_webhook_delivery" not in line69
    )


def test_df_m13_migrating_07_system_log_tools_are_reads_now() -> None:
    """DF-M13: MIGRATING-0.7 reflects that the 3 system-log tools are reads now, not 15 writes."""
    for route in ("/v1/connector/consoles/c1/proxy/network/v2/api/site/default/system-log/all",):
        assert is_write_request("POST", route) is False
    text = MIGRATING_07.read_text(encoding="utf-8")
    idx = text.index("### change-073")
    sec = text[idx : text.index("### change-074")]
    assert "Fifteen tools with read-style names are still annotated as writes" not in sec
    assert "twelve" in sec.lower()


def test_df_m14_migrating_07_list_clients_has_no_source_param() -> None:
    """DF-M14: MIGRATING-0.7 change-088 notes source was removed from list_clients in 0.7.1."""
    text = MIGRATING_07.read_text(encoding="utf-8")
    idx = text.index("### change-088")
    sec = text[idx : text.index("### change-089")]
    assert (
        "`list_guests`, `list_clients` and `list_known_clients` accept an optional `source`"
        not in sec
    )
    assert "removed" in sec.lower()


def test_dw_g3_10_coverage_tool_coverage_reconciles_442_and_402() -> None:
    """DW-G3.10: COVERAGE **Tool coverage:** leads with the 442-pass record, not 402."""
    text = COVERAGE.read_text(encoding="utf-8")
    cov_line = next(ln for ln in text.splitlines() if ln.startswith("**Tool coverage:**"))
    assert "442" in cov_line


def test_dw_g3_11_coverage_drops_private_tf_alarm_gateway_command() -> None:
    """DW-G3.11: public COVERAGE does not name private-only command tf alarm-gateway."""
    text = COVERAGE.read_text(encoding="utf-8")
    assert "tf alarm-gateway" not in text


def test_dw_g3_13_migrating_07_links_072_and_marks_removed_traffic_rules() -> None:
    """DW-G3.13: MIGRATING-0.7 links 0.7.2 and marks traffic-rule write tools removed."""
    text = MIGRATING_07.read_text(encoding="utf-8")
    assert "MIGRATING-0.7.2.md" in text
    for line_marker in (
        "`create_port_forward`, `create_traffic_rule` and `create_traffic_route`",
        "`delete_port_forward`, `delete_traffic_rule`, `delete_traffic_route`",
    ):
        for ln in text.splitlines():
            if line_marker in ln:
                # Must note removed in 0.7.2 near these references
                assert (
                    "removed in 0.7.2" in text[text.index(ln) : text.index(ln) + 400].lower()
                    or "0.7.2" in ln
                )


def test_dw_g3_14_migrating_07_labels_070_era_figures() -> None:
    """DW-G3.14: MIGRATING-0.7 labels 0.7.0-era figures (786, 2,022, FastMCP 4.1.4, 64) as at
    0.7.0.
    """
    text = MIGRATING_07.read_text(encoding="utf-8")
    lines = text.splitlines()
    for needle in (
        "283 to 786 tools",
        "2,022 characters",
        "FastMCP 4.1.4",
        "64 hash-locked packages",
    ):
        ln = next(line for line in lines if needle in line)
        idx = lines.index(ln)
        window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 3)])
        assert "at 0.7.0" in window.lower(), f"{needle!r} not labelled as at 0.7.0"


def test_dw_g6_08_coverage_narrows_get_multicast_insights_404() -> None:
    """DW-G6.08: COVERAGE scopes Network 11.1.47 404 to get_multicast_insights clients view."""
    text = COVERAGE.read_text(encoding="utf-8")
    assert "**`get_multicast_insights` is unsupported on Network 11.1.47.**" not in text
    assert "clients view" in text


def test_dw_g6_09_coverage_mobility_multi_key_and_no_duplicates_or_self_links() -> None:
    """DW-G6.09: COVERAGE documents Mobility key routing, has no self-link, orphan anchor, or
    duplicate sentence.
    """
    text = COVERAGE.read_text(encoding="utf-8")
    multi_line = next(ln for ln in text.splitlines() if ln.startswith("**Multi-key MSP:**"))
    for tool in ("list_mobility_admins", "list_mobility_devices", "list_mobility_clients"):
        assert tool in multi_line
    assert "](COVERAGE.md" not in text
    sents = [
        " ".join(s.split())
        for s in re.split(r"(?<=[.!?])\s+", text)
        if len(" ".join(s.split())) > 30
    ]
    assert len(sents) == len(set(sents)), "Duplicate sentence remains in COVERAGE.md"


def test_dw_g6_10_migrating_07_uses_http_status_token() -> None:
    """DW-G6.10: MIGRATING-0.7 says http_<status> (such as http_302), not http_3xx."""
    text = MIGRATING_07.read_text(encoding="utf-8")
    assert "`http_3xx`" not in text
    assert "http_<status>" in text
    assert "http_302" in text


def test_uv_24_coverage_distinguishes_2026_11_10_6_0_17_from_6_0_130() -> None:
    """UV-24: COVERAGE preserves UniFi OS 6.0.17 for 2026-11-10 and clarifies 6.0.130 dates."""
    text = COVERAGE.read_text(encoding="utf-8")
    line40 = next(ln for ln in text.splitlines() if "The 2026-11-10 live run used" in ln)
    assert "UniFi OS 6.0.17" in line40
    assert "6.0.130" in line40


def test_k11_i930_1_coverage_states_unifi_os_backup_limit() -> None:
    """I930.1: COVERAGE states no UniFi OS backup schedule/destination tool because console-root
    /api is unreachable.
    """
    text = COVERAGE.read_text(encoding="utf-8")
    idx = text.index("### UniFi OS backups (not reachable)")
    sec = text[idx : text.index("\n### ", idx + 1)]
    assert "no unifi os backup schedule or destination read tool" in sec.lower()
    assert "console-root" in sec.lower()


def test_k11_i930_2_coverage_states_hotspot_guest_csv_406_and_email_limit() -> None:
    """I930.2: COVERAGE states hotspot guest CSV export 406 limit and unverified email-collection
    field.
    """
    text = COVERAGE.read_text(encoding="utf-8")
    assert "406" in text
    assert "csv" in text.lower()
    assert "email" in text.lower()
    assert "hotspot" in text.lower()
