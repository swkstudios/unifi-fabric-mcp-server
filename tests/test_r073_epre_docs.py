"""v0.7.3 release notes and docs say only what changed against the last public release.

Each test reads the in-flight section as it will be published (every pending changelog.d
fragment folded in, :func:`tests.changelog_section.folded_changelog`), so a stale fact fails
here whether it sits in CHANGELOG.md or in a fragment still waiting to be folded.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.changelog_section import folded_changelog, section

ROOT = Path(__file__).resolve().parents[1]
_CATEGORY = re.compile(r"^### (?P<name>\w+)\s*$", re.M)

#: Tools added in 0.7.3 (catalog diff against v0.7.2). A Fixed, Changed or Security entry
#: about one of them fixes code the last public release did not have.
NEW_IN_073 = frozenset(
    {
        "arm_external_arm_profile",
        "create_external_arm_profile",
        "delete_external_arm_profile",
        "disarm_external_arm_profile",
        "get_external_arm_profile",
        "list_external_arm_profiles",
        "update_external_arm_profile",
        "create_port_automation",
        "delete_port_automation",
        "get_port_automation",
        "list_port_automations",
        "update_port_automation",
        "create_stored_backup",
        "diagnose_wifi",
        "get_hotspot_guest_webhook_delivery",
        "stop_speaker_siren",
        "wake_client",
    }
)


def _section() -> str:
    # By name, so the checks keep reading 0.7.3 once a later release section opens.
    return section("0.7.3", folded_changelog())


def _bullets(category: str) -> list[str]:
    body = _section()
    found = list(_CATEGORY.finditer(body))
    for i, match in enumerate(found):
        if match["name"] == category:
            end = found[i + 1].start() if i + 1 < len(found) else len(body)
            text = body[match.end() : end]
            return [b.strip() for b in re.split(r"^- ", text, flags=re.M)[1:]]
    return []


def _entry(needle: str) -> str:
    hits = [
        b for cat in ("Added", "Changed", "Fixed", "Security") for b in _bullets(cat) if needle in b
    ]
    assert len(hits) == 1, (needle, hits)
    return hits[0]


@pytest.mark.parametrize(
    "stale",
    [
        # Not a change against 0.7.2: relay writes already refused under an area opt-out.
        "keep honoring the area's write switches",
        # The undercount needed deferred loading, which is new in 0.7.3.
        "full tool count immediately after startup",
        "lock-matching dependencies",
        "still loads tool families on first call",
        # Fixes to diagnose_wifi, the generator handler index, discovery pacing and audit
        # user-field walking: all new in 0.7.3.
        "Wi-Fi assessments with no wireless clients",
        "handler indexes now name",
        "Pace host discovery separately",
        "MAC fields in user objects",
        "Pseudonymize user object keys",
        "catalog registration validation for installed distributions",
        "spaces after its commas",
        "nine system-log classes they accept",
        # set_client_name already behaved this way in 0.7.2.
        "reports an unknown client id as not found",
        # Misleading figures and wording.
        "catalog write tools +2",
        "add `confirm`",
        "Classify collector upper-bound and ringtone multipart header refusals",
        "examples moved to the usage reference",
        # 80 of the 276 tools with an example call in 0.7.2 lost it; most kept it.
        "most example calls were dropped",
        "Tighten descriptions in the",
    ],
)
def test_stale_claim_is_gone(stale: str) -> None:
    assert stale not in _section()


def test_no_hand_written_description_count() -> None:
    assert not re.search(r"\d+ long tool descriptions", _section())


def test_description_entry_wording() -> None:
    entry = _entry("long tool descriptions are shorter")
    assert (
        "long tool descriptions are shorter: some example calls were dropped, and some request "
        "bodies moved to the usage reference."
    ) in entry


def test_no_fixed_entry_is_about_a_tool_new_in_this_release() -> None:
    for category in ("Changed", "Fixed", "Security"):
        for bullet in _bullets(category):
            first = re.search(r"`([a-z][a-z0-9_]+)`", bullet.split("[Details]")[0])
            assert first is None or first.group(1) not in NEW_IN_073, (category, bullet)
            assert "#diagnose_wifi" not in bullet, (category, bullet)


def test_no_contributor_only_entries() -> None:
    body = _section()
    for area in ("Testing", "Publication"):
        assert f"#### {area}\n" not in body
    for name in ("public_tree_proof", "pypi_readme", "readme_contracts", "runner"):
        assert name not in body


def test_no_source_paths() -> None:
    assert "families/" not in _section()
    assert ".py`" not in _section()


def test_http_207_entry_names_both_lists() -> None:
    entry = _entry("a Network v2 HTTP 207 reply")
    assert "`success` and `errors` are lists" in entry


def test_list_ips_events_reads_threat_alerts_only() -> None:
    entry = _entry("nine system-log classes")
    assert "`list_ips_events` for threat alerts" in entry
    usage = (ROOT / "docs" / "TOOL-USAGE.md").read_text()
    assert "`list_ips_events` always reads `threat-alert`." in usage
    assert "`list_ips_events` and `list_network_events` use the nine" not in usage


def test_oauth_entry_says_non_default() -> None:
    assert "non-default value" in _entry("`MCP_OAUTH_*`")


def test_ringtone_entry_names_the_new_refusal() -> None:
    assert "CR or LF" in _entry("`upload_ringtone`")


def test_backup_masking_names_the_relay() -> None:
    assert "controller backups fetched via `fabric_connector_get`" in _entry("device support files")


def test_retry_doc_says_host_discovery_is_paced() -> None:
    retry = (ROOT / "docs" / "RETRY.md").read_text()
    for sentence in re.split(r"(?<=\.)\s", retry):
        if "not paced" in sentence:
            assert (
                "/v1/hosts`, " not in sentence
                and "(`/v1/hosts`" not in sentence.split("not paced")[0]
            ), sentence
