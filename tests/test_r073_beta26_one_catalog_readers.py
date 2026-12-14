"""The audit vocabulary and the site figures read the one explicit inventory.

The family-modules specification says one metadata source per tool drives registration,
selection, the site statistics, the discovery meta-tools and the audit vocabulary, with "no
second inventory anywhere". ``tests/test_audit_vocabulary.py`` proves every inventory tool
has a route template and ``tests/test_site_stats.py`` proves the committed figure equals the
registered catalog; neither proves that the reader follows the inventory rather than a copy
of it. These tests drop a member from the inventory and require both readers to follow, and
require the committed figure to equal the inventory itself.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from unifi_fabric import audit_vocabulary as av
from unifi_fabric.catalog import membership

ROOT = Path(__file__).resolve().parents[1]

_spec = importlib.util.spec_from_file_location("site_stats", ROOT / "scripts" / "site_stats.py")
assert _spec and _spec.loader
site_stats = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = site_stats
_spec.loader.exec_module(site_stats)

#: A tool that has both a route template and a deny token in the audit vocabulary.
TOOL = "create_firewall_policy"


def _without(name: str) -> tuple[membership.Member, ...]:
    return tuple(member for member in membership.MEMBERS if member.name != name)


def test_the_committed_site_figure_is_the_size_of_the_inventory() -> None:
    stats = json.loads((ROOT / "docs" / "site-stats.json").read_text())
    tools_doc = (ROOT / "docs" / "TOOLS.md").read_text()
    assert stats["tools"] == len(membership.MEMBERS) == site_stats.tools_doc_count(tools_doc)


def test_the_route_template_follows_the_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    assert av.route_template(TOOL) == "firewall.policies.create"
    monkeypatch.setattr(membership, "MEMBERS", _without(TOOL))
    assert av.route_template(TOOL) is None


def test_the_deny_token_follows_the_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    token = f"tool:{TOOL}=deny"
    assert av.reason_code(token) == (token, None)
    monkeypatch.setattr(membership, "MEMBERS", _without(TOOL))
    assert av.reason_code(token) == (av.OTHER_REASON, token)


def test_the_route_words_come_from_the_generated_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    from unifi_fabric.generated_api_facts import route_manifest

    seeded = {"version": 1, "baseline": {}, "tools": {"x": [{"method": "GET", "path": "/v1/zzz"}]}}
    assert "zzz" not in av._route_words()
    monkeypatch.setattr(route_manifest, "MANIFEST", seeded)
    av._route_words.cache_clear()
    try:
        assert "zzz" in av._route_words()
    finally:
        monkeypatch.undo()
        av._route_words.cache_clear()
