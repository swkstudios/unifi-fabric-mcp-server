"""Regression tests for network_digest and request-disposition documentation."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from unifi_fabric.client import UNSENT_META_KEY, WriteNotSentError
from unifi_fabric.server import SecretScrubMiddleware
from unifi_fabric.shared_shapes._fixed_ip_precondition import fixed_ip_network_digest
from unifi_fabric.shared_shapes._switch_port_precondition import ordered_digest

ROOT = Path(__file__).resolve().parents[1]
TOOL_USAGE = ROOT / "docs" / "TOOL-USAGE.md"
RETRY = ROOT / "docs" / "RETRY.md"


def _section(text: str, heading: str) -> str:
    marker = f"\n{heading}\n"
    assert marker in text, f"missing heading {heading!r}"
    after = text.split(marker, 1)[1]
    level = len(heading) - len(heading.lstrip("#"))
    match = re.search(rf"\n#{{1,{level}}} ", after)
    return after[: match.start()] if match else after


def test_tool_usage_documents_network_digest_recipe_matching_code() -> None:
    """docs/TOOL-USAGE.md documents fixed_ip_network_digest with default JSON separators."""
    text = TOOL_USAGE.read_text(encoding="utf-8")
    section = _section(text, "## set_client_fixed_ip")

    for field in ("purpose", "ip_subnet", "dhcpd_enabled", "dhcpd_start", "dhcpd_stop"):
        assert f"`{field}`" in section, f"missing field {field!r} in set_client_fixed_ip section"

    assert "network_digest" in section
    assert 'separators=(", ", ": ")' in section or '", "' in section
    assert "ensure_ascii=True" in section

    # Extract the worked JSON array and its documented SHA-256 hex digest and verify
    # against fixed_ip_network_digest().
    array_match = re.search(r'`(\["corporate".*?\])`', section)
    assert array_match, "missing worked serialized JSON array example for network_digest"
    digest_match = re.search(r"`([0-9a-f]{64})`", section)
    assert digest_match, "missing worked 64-hex SHA-256 example for network_digest"

    serialized = array_match.group(1)
    documented_digest = digest_match.group(1)
    values = json.loads(serialized)
    fields = ("purpose", "ip_subnet", "dhcpd_enabled", "dhcpd_start", "dhcpd_stop")
    network = dict(zip(fields, values, strict=True))

    actual_digest = fixed_ip_network_digest(network)
    assert documented_digest == actual_digest
    assert hashlib.sha256(serialized.encode("utf-8")).hexdigest() == actual_digest

    # Confirm compact JSON produces a different digest (the mismatch callers hit).
    compact_digest = hashlib.sha256(
        json.dumps([network.get(f) for f in fields], separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )
    ).hexdigest()
    assert compact_digest != actual_digest


def test_before_digest_section_cross_references_network_digest_format() -> None:
    """before_digest uses compact JSON; its section warns that network_digest differs."""
    text = TOOL_USAGE.read_text(encoding="utf-8")
    section = _section(text, "### Guarding a switch-port write against newer state")

    assert "`before_digest`" in section
    assert "#set_client_fixed_ip" in section
    assert "network_digest" in section

    # Verify ordered_digest still matches the documented compact UTF-8 JSON recipe.
    sample = [{"port_idx": 2, "name": "café"}]
    expected = hashlib.sha256(
        json.dumps(sample, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )
    ).hexdigest()
    assert ordered_digest(sample) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("reason", "message"),
    [
        ("evidence-superseded", "Guarded validation exhausted after 3 attempts: changed"),
        ("capacity-deadline", "Console capacity deadline expired; no request sent"),
        (
            "mutation-unreconciled",
            "Earlier console mutation requires reconciliation; no request sent",
        ),
        ("authority", "Precondition failed before send"),
    ],
)
async def test_retry_doc_matches_request_disposition_meta(reason: str, message: str) -> None:
    """docs/RETRY.md documents the exact MCP meta key/value and does not claim reason in meta."""
    retry_text = RETRY.read_text(encoding="utf-8")
    assert f"`{UNSENT_META_KEY}`" in retry_text
    assert '"unsent"' in retry_text or "`unsent`" in retry_text
    assert "WriteNotSentError.reason" in retry_text
    assert f"`{reason}`" in retry_text

    # Execute the actual SecretScrubMiddleware boundary with WriteNotSentError and verify
    # meta carries ONLY {UNSENT_META_KEY: "unsent"} and no refusal reason key.
    middleware = SecretScrubMiddleware()
    ctx = SimpleNamespace(message=SimpleNamespace(name="set_client_fixed_ip", arguments={}))

    async def fail(_context: object) -> object:
        raise WriteNotSentError(message, reason=reason)

    result = await middleware._call_scrubbed(ctx, fail)
    assert result.is_error is True
    assert result.meta == {UNSENT_META_KEY: "unsent"}
    assert reason not in result.meta
    assert reason not in result.meta.values()


@pytest.mark.asyncio
async def test_uncertain_disposition_omits_unsent_meta() -> None:
    """Non-WriteNotSentError failures propagate without request-disposition meta."""
    middleware = SecretScrubMiddleware()
    ctx = SimpleNamespace(message=SimpleNamespace(name="set_client_fixed_ip", arguments={}))

    async def fail(_context: object) -> object:
        raise RuntimeError("Console header handoff expired")

    with pytest.raises(RuntimeError, match="Console header handoff expired"):
        await middleware._call_scrubbed(ctx, fail)
