"""A description's dry-run sentence states the nesting the dry-run result really has.

The client's dry-run preview is ``{status, dryRun, sent, message, preview: {method, path,
params, body}}``, and several tools wrap it under ``response`` (the carrier writes beside
``subscriber``, update_mobility_device_wireless beside ``device``, the deletes beside
``deleted``). A sentence that lists dryRun and the request keys at one level ("a preview
reports status, dryRun, sent, message, method, path, params and body") tells an agent to
read ``result.method`` or ``result.dryRun`` where neither exists.

* No description lists dryRun and method side by side outside braces or parentheses.
* Each tool below states its dry-run result as a brace claim, and that claim holds level
  by level against the result the tool returns under ``UNIFI_WRITE_POLICY=dry-run``.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import pytest

from tests import test_cross_tool_invariants as cti
from tests import upstream_harness as uh
from tests._tool_catalog import lazy_parametrize, tools_by_name
from tests.test_result_shape_claims import _closing, parse_shape

LEAD = "Under dry-run policy nothing is sent; "
#: Tool -> the key that wraps the client preview (``None``: the preview is the result).
WRAPPED: dict[str, str | None] = {
    **dict.fromkeys(
        (
            "create_carrier_subscriber",
            "update_carrier_subscriber",
            "attach_carrier_subscriber_host",
            "detach_carrier_subscriber_host",
            "assign_carrier_subscriber_plan",
            "suspend_carrier_subscriber",
            "resume_carrier_subscriber",
            "update_mobility_device_wireless",
            "remove_client_fixed_ip",
            "delete_wireguard_users",
        ),
        "response",
    ),
    **dict.fromkeys(
        (
            "wake_client",
            "forget_client",
            "extend_guest",
            "set_client_fixed_ip",
            "execute_port_action",
            "upgrade_device",
            "update_device_tag",
            "forget_device",
            "update_device_radio",
            "update_switch_port_overrides",
            "create_firewall_policy",
            "set_firewall_policy_ordering",
            "create_acl_rule",
            "update_acl_rule",
            "set_acl_rule_ordering",
            "update_innerspace_plan",
            "create_site_to_site_tunnel",
            "update_static_dns_record",
            "query_teleport_invitations",
            "create_vpn_client",
        ),
        None,
    ),
}
PREVIEW_KEYS = {"status", "dryRun", "sent", "message", "preview"}
REQUEST_KEYS = {"method", "path", "params", "body"}


@pytest.fixture(autouse=True)
def _quiet_logs():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


def _flat(text: str | None) -> str:
    return " ".join((text or "").split())


def _top_level(text: str) -> str:
    """``text`` with everything inside braces and parentheses blanked out."""
    out, depth = [], 0
    for ch in text:
        if ch in "{(":
            depth += 1
            out.append(" ")
        elif ch in "})":
            depth = max(depth - 1, 0)
            out.append(" ")
        else:
            out.append(ch if depth == 0 else " ")
    return "".join(out)


def flat_preview_lists(description: str) -> list[str]:
    """Clauses naming dryRun and a request key (method) at the same, unnested level."""
    clauses = re.split(r"[.;:](?:\s|$)", _top_level(_flat(description)))
    return [c.strip() for c in clauses if re.search(r"\bdryRun\b", c) and "method" in c]


def dry_run_claim(description: str) -> dict[str, Any] | None:
    """The brace claim of the ``LEAD`` sentence, parsed into nested keys."""
    text = _flat(description)
    start = text.find(LEAD)
    if start < 0:
        return None
    # The claim's brace must open inside the lead's own sentence.
    brace = text.find("{", start)
    stop = text.find(". ", start)
    if brace < 0 or (0 <= stop < brace):
        return None
    end = _closing(text, brace)
    return parse_shape(text[brace : end + 1]) if end > brace else None


def test_no_description_lists_preview_keys_flat():
    flat = {
        name: hits
        for name, tool in tools_by_name().items()
        if (hits := flat_preview_lists(tool.description or ""))
    }
    assert not flat, flat


def test_flat_list_detector():
    old = (
        'Under dry-run policy nothing is sent: a preview reports status:"dry_run", dryRun, '
        "sent, message, method, path, params and body."
    )
    nested = (
        'the dry-run preview carries status:"dry_run", dryRun, sent, message and preview '
        '(method, path, params, body). Returns {status: "dry_run", dryRun: true, sent: '
        "false, message, preview: {method, path, params, body}}."
    )
    assert flat_preview_lists(old)
    assert not flat_preview_lists(nested)


def _assert_level(claim: dict[str, Any], node: Any, where: str) -> None:
    assert isinstance(node, dict), f"{where}: expected an object, got {node!r}"
    missing = set(claim) - set(node)
    assert not missing, f"{where}: claimed {sorted(missing)} absent; has {sorted(node)}"
    for key, sub in claim.items():
        if sub is not None:
            _assert_level(sub, node[key], f"{where}.{key}")


@pytest.mark.parametrize("name", sorted(WRAPPED))
async def test_dry_run_sentence_matches_result(monkeypatch, name):
    description = tools_by_name()[name].description or ""
    claim = dry_run_claim(description)
    assert claim is not None, f"{name}: no {LEAD!r} brace claim in {description!r}"
    wrapper = WRAPPED[name]
    preview_claim = claim.get(wrapper) if wrapper else claim
    assert preview_claim is not None and set(preview_claim) == PREVIEW_KEYS, claim
    assert set(preview_claim["preview"] or {}) == REQUEST_KEYS, claim

    dry = {"UNIFI_WRITE_POLICY": "dry-run"}
    result = uh.result_payload(await cti._call(monkeypatch, name, uh.FakeUpstream(), env=dry))
    _assert_level(claim, result, name)
    assert result["status"] == "dry_run", result
    preview = result[wrapper] if wrapper else result
    assert preview["dryRun"] is True and preview["sent"] is False, preview
    assert REQUEST_KEYS <= set(preview["preview"]), preview
    # The request keys sit under preview: never beside dryRun, never at the top.
    assert not REQUEST_KEYS & set(preview), preview
    assert not REQUEST_KEYS & set(result), result
    if wrapper:
        assert "dryRun" not in result, result
    if "deleted" in claim:
        assert result["deleted"] is False, result


def _lead_tools() -> list[str]:
    return sorted(
        name
        for name, tool in tools_by_name().items()
        if dry_run_claim(tool.description or "") and name in cti._lz_WRITE_TOOLS()
    )


@lazy_parametrize("name", _lead_tools)
async def test_every_lead_sentence_claim_holds_level_by_level(monkeypatch, name):
    """Any tool using this lead: its brace claim holds at each level, not just somewhere."""
    claim = dry_run_claim(tools_by_name()[name].description or "")
    assert claim is not None, name
    dry = {"UNIFI_WRITE_POLICY": "dry-run"}
    result = uh.result_payload(await cti._call(monkeypatch, name, uh.FakeUpstream(), env=dry))
    _assert_level(claim, result, name)
