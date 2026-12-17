"""Regression proofs for P30 package D2 (TOOL-USAGE, PAGINATION, RETRY)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from unifi_fabric import pacing
from unifi_fabric._paging_identity import record_identity
from unifi_fabric.client import UNKNOWN_OUTCOME_STATUSES
from unifi_fabric.read_only import is_write_request

ROOT = Path(__file__).resolve().parents[1]
TOOL_USAGE = ROOT / "docs" / "TOOL-USAGE.md"
PAGINATION = ROOT / "docs" / "PAGINATION.md"
RETRY = ROOT / "docs" / "RETRY.md"


def _section(text: str, heading: str) -> str:
    start = text.index(heading)
    rest = text[start + len(heading) :]
    nxt = rest.find("\n## ")
    return text[start : start + len(heading) + nxt] if nxt != -1 else text[start:]


def test_df_l19_protect_request_body_sections_label_pinned_7_4_96() -> None:
    """DF-L19: Protect body sections in TOOL-USAGE label the pinned Protect spec.

    The name keeps the DF-L19 finding's version; the label follows the manifest pin
    (7.4.96 when the finding was fixed, 7.4.114 since).
    """
    manifest = Path(__file__).parent / "fixtures" / "openapi" / "manifest.json"
    pinned = json.loads(manifest.read_text())["protect"]["version"]
    text = TOOL_USAGE.read_text(encoding="utf-8")
    assert "Protect 7.3.74" not in text
    assert f"Request body (Protect {pinned}, PATCH /v1/cameras/{{id}}" in text
    assert f"spec Protect {pinned} PATCH" in text
    assert "Request body (Protect 7.4.96," not in text


def test_df_l20_relay_audit_documents_stderr_and_remote_sinks() -> None:
    """DF-L20: TOOL-USAGE states UNIFI_AUDIT_SINK=stderr and remote also record relayed writes."""
    text = TOOL_USAGE.read_text(encoding="utf-8")
    sec = _section(text, "## Generic Fabric Connector Relay (guarded)")
    assert "UNIFI_AUDIT_LOG" in sec
    assert "UNIFI_AUDIT_SINK" in sec
    assert "stderr" in sec
    assert "remote" in sec
    assert "UNIFI_AUDIT_LEVEL=off" in sec
    assert (
        "with [`UNIFI_AUDIT_LOG`](CONFIGURATION.md#audit-log) unset (the default) "
        "a relayed mutation writes no audit record" not in sec
    )


def test_df_l21_connector_unknown_outcome_includes_408() -> None:
    """DF-L21: TOOL-USAGE lists every status in UNKNOWN_OUTCOME_STATUSES (408, 502, 503, 504)."""
    assert UNKNOWN_OUTCOME_STATUSES == frozenset({408, 502, 503, 504})
    text = TOOL_USAGE.read_text(encoding="utf-8")
    sec = _section(text, "## Fabric connector limits")
    for status in sorted(UNKNOWN_OUTCOME_STATUSES):
        assert str(status) in sec
    assert "HTTP 502, 503 and 504 on a write" not in sec


def test_df_l22_create_liveview_documents_name_as_separate_required_argument() -> None:
    """DF-L22: create_liveview takes name as a separate required argument merged with settings."""
    text = TOOL_USAGE.read_text(encoding="utf-8")
    sec = " ".join(_section(text, "## create_liveview").split())
    assert "is passed in `settings`." not in sec
    assert "is passed in `name` + `settings`" in sec
    assert "separate required" in sec.lower() or "Args:" in sec


def test_df_m15_pagination_distinguishes_write_classified_paged_tools() -> None:
    """DF-M15: PAGINATION notes write-classified paged tools use call_write_tool."""
    text = PAGINATION.read_text(encoding="utf-8")
    cat = json.loads((ROOT / "src" / "unifi_fabric" / "_generated" / "catalog.json").read_text())
    tmap = {t["name"]: t for t in cat["tools"]}
    assert tmap["get_sites_overview"]["annotations"]["readOnlyHint"] is False
    assert tmap["query_teleport_invitations"]["annotations"]["readOnlyHint"] is False
    assert tmap["export_traffic_flows"]["annotations"]["readOnlyHint"] is False
    assert "call_write_tool" in text
    assert "call them through `call_read_tool` with the same arguments" not in text


def test_df_m16_pagination_record_identity_excludes_mac() -> None:
    """DF-M16: PAGINATION record identities match record_identity (id, _id, uuid)."""
    assert record_identity({"mac": "aa:bb:cc:dd:ee:ff"}) is None
    assert record_identity({"id": "1"}) == ("id", "1")
    assert record_identity({"_id": "2"}) == ("_id", "2")
    assert record_identity({"uuid": "3"}) == ("uuid", "3")
    text = PAGINATION.read_text(encoding="utf-8")
    assert "`id`, `_id`, `uuid` or `mac`" not in text
    assert text.count("`id`, `_id` or `uuid`") >= 2 or "`id`, `_id`, `uuid`" in text


def test_df_m17_classic_firewall_rules_note_create_firewall_rule_write_tool() -> None:
    """DF-M17: TOOL-USAGE does not call Classic Firewall Rules read-only (create_firewall_rule
    writes).
    """
    assert is_write_request("POST", "/ea/sites/default/rest/firewallrule") is True
    text = TOOL_USAGE.read_text(encoding="utf-8")
    sec = _section(text, "## Firewall Rule Hierarchy")
    assert "Read-only in this server" not in sec
    assert "`create_firewall_rule`" in sec


def test_df_m18_set_client_name_extra_lookup_only_for_non_mac_id() -> None:
    """DF-M18: set_client_name doc says extra rest/user/{id} lookup applies only to non-MAC _id."""
    text = TOOL_USAGE.read_text(encoding="utf-8")
    sec = _section(text, "## set_client_name")
    assert (
        "A MAC or `_id` that the site\x27s client list does not hold is looked up once more"
        not in sec
    )
    assert "non-MAC" in sec


def test_df_m19_connector_429_read_matches_pacing_and_retry_md() -> None:
    """DF-M19: TOOL-USAGE connector read 429 matches ConsoleLimiter (Retry-After or 60 s window)."""
    assert pacing.NO_RETRY_AFTER_WAIT_SECONDS == 60.0
    assert pacing.MAX_WAIT_TOTAL_SECONDS == 120.0
    text = TOOL_USAGE.read_text(encoding="utf-8")
    sec = _section(text, "## Fabric connector limits")
    assert "5 retries, 6 attempts in all, with a base wait of 1, 2, 4, 8 and 16 seconds" not in sec
    assert "Retry-After" in sec
    assert "60" in sec


def test_df_m20_system_log_post_reads_are_not_hidden_under_deny() -> None:
    """DF-M20: TOOL-USAGE Reads-that-send-POST excludes allowlisted system-log tools from write
    list.
    """
    text = TOOL_USAGE.read_text(encoding="utf-8")
    sec = _section(text, "## Reads that send a POST")
    write_part = sec.split("By contrast", 1)[0]
    for tool_name in ("get_system_log", "list_ips_events", "list_network_events"):
        assert f"`{tool_name}`" not in write_part
    assert "allowlisted" in sec.lower()


def test_dw_g3_15_write_sections_intro_names_all_covering_families() -> None:
    """DW-G3.15: TOOL-USAGE intro before write sections names Network, Protect, Mobility (and
    Connector).
    """
    text = TOOL_USAGE.read_text(encoding="utf-8")
    start = text.index("The tool sections that follow are mostly write tools")
    preamble = text[start : text.index("\n## ", start)]
    assert "`family:network=deny`" in preamble
    assert "or the `UNIFI_WRITE_EXCEPTIONS` entry `family:network=deny` (" not in preamble
    assert "family:protect=deny" in preamble
    assert "family:mobility=deny" in preamble


def test_dw_g3_16_firewall_policy_body_lists_include_report_flow_enabled() -> None:
    """DW-G3.16: create/update_firewall_policy body lists include reportFlowEnabled."""
    text = TOOL_USAGE.read_text(encoding="utf-8")
    for heading in ("## create_firewall_policy", "## update_firewall_policy"):
        sec = _section(text, heading)
        assert "reportFlowEnabled" in sec


def test_dw_g3_17_carrier_subscriber_lists_include_nullability_limits_and_clear_fields() -> None:
    """DW-G3.17: create/update_carrier_subscriber lists give nullability, byte limits, and
    clear_fields.
    """
    text = TOOL_USAGE.read_text(encoding="utf-8")
    create_sec = _section(text, "## create_carrier_subscriber")
    update_sec = _section(text, "## update_carrier_subscriber")
    for sec in (create_sec, update_sec):
        assert "1-32" in sec
        assert "128" in sec
        assert "255" in sec
        assert "4096" in sec
        assert "1024" in sec
        assert "8192" in sec
        assert "null" in sec
    assert "clear_fields" in update_sec


def test_dw_g3_18_update_network_body_list_covers_full_replace_fields() -> None:
    """DW-G3.18: update_network documents the rest of the full-replace PUT body like
    create_network.
    """
    text = TOOL_USAGE.read_text(encoding="utf-8")
    sec = _section(text, "## update_network")
    for field in (
        "ipv4Configuration",
        "ipv6Configuration",
        "mdnsForwardingEnabled",
        "zoneId",
        "cellularBackupEnabled",
        "deviceId",
        "internetAccessEnabled",
        "isolationEnabled",
    ):
        assert field in sec


def test_dw_g6_11_retry_md_has_single_top_level_heading() -> None:
    """DW-G6.11: RETRY.md has exactly one top-level H1 heading."""
    lines = RETRY.read_text(encoding="utf-8").splitlines()
    h1s = [line for line in lines if re.match(r"^# [^#]", line)]
    assert len(h1s) == 1, f"Expected 1 H1 heading in RETRY.md, found {h1s}"


def test_dw_g6_12_tool_usage_lists_missing_tools_and_drops_internal_test_filename() -> None:
    """DW-G6.12: TOOL-USAGE includes get_event_stream_status, list_network_events,
    query_teleport_invitations and drops test filename.
    """
    text = TOOL_USAGE.read_text(encoding="utf-8")
    ann_sec = _section(text, "## Tool annotations")
    assert "`get_event_stream_status`" in ann_sec
    workflows_sec = _section(text, "## Important Notes")
    assert "`list_network_events`" in workflows_sec
    assert "`query_teleport_invitations`" in workflows_sec
    assert "tests/test_l3_930_follow_ups.py" not in text
