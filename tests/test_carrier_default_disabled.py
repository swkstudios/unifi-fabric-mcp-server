"""Carrier Fabric (``carrier``) is disabled by default with explicit opt-in.

Covers every acceptance criterion:
- Default settings exclude all 11 Carrier Fabric tools (4 reads, 7 writes) from discovery,
  full-mode listings, Code Mode, and direct/dispatcher execution (``tool_not_exposed``).
- Explicit opt-in (``UNIFI_FAMILY_ALLOW=default,carrier``, ``UNIFI_FAMILY_ALLOW=all``, or an
  explicit allowlist naming ``carrier``) restores all 11 Carrier tools.
- Existing exclusions (``UNIFI_EXCLUDE``) and write policies (``UNIFI_WRITE_POLICY``,
  ``UNIFI_WRITE_EXCEPTIONS``) remain effective when ``carrier`` is enabled.
- Per-request ``X-UniFi-Family-Allow`` headers never enable ``carrier`` when disabled by the
  operator, and can narrow it away when enabled.
- Mobility and all other 11 default families remain unchanged.
- All 11 Carrier tools remain in the full catalog for users who opt in.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp.exceptions import ToolError

from tests import upstream_harness as uh
from unifi_fabric import policy, server
from unifi_fabric.catalog import META_FAMILY, load_catalog
from unifi_fabric.catalog.membership import MEMBERS, family_index
from unifi_fabric.families import ALL_FAMILIES
from unifi_fabric.policy import StartupRefusal

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import dump_tool_baseline as baseline  # noqa: E402

CARRIER_READS: frozenset[str] = frozenset(
    {
        "list_carrier_subscribers",
        "get_carrier_subscriber",
        "list_carrier_service_plans",
        "get_carrier_service_plan",
    }
)
CARRIER_WRITES: frozenset[str] = frozenset(
    {
        "create_carrier_subscriber",
        "update_carrier_subscriber",
        "attach_carrier_subscriber_host",
        "detach_carrier_subscriber_host",
        "assign_carrier_subscriber_plan",
        "suspend_carrier_subscriber",
        "resume_carrier_subscriber",
    }
)
CARRIER_TOOLS: frozenset[str] = CARRIER_READS | CARRIER_WRITES


def _refusal_code(exc: BaseException) -> str:
    return str(json.loads(str(exc))["error"]["code"])


# --------------------------------------------------------------------------- catalog & grammar


def test_full_catalog_retains_all_eleven_carrier_tools() -> None:
    assert "carrier" in ALL_FAMILIES
    assert "carrier" in policy.FAMILIES
    assert policy.OPT_IN_FAMILIES == frozenset({"carrier"})
    assert policy.DEFAULT_FAMILIES == policy.FAMILIES - {"carrier"}
    assert "mobility" in policy.DEFAULT_FAMILIES

    members = {m.name for m in MEMBERS if m.family == "carrier"}
    assert members == CARRIER_TOOLS
    assert len(CARRIER_READS) == 4
    assert len(CARRIER_WRITES) == 7

    catalog = load_catalog().by_name()
    for name in CARRIER_TOOLS:
        assert name in catalog
        assert catalog[name].family == "carrier"
        assert catalog[name].read_only is (name in CARRIER_READS)


def test_family_allow_grammar_for_default_and_all() -> None:
    assert policy.parse_family_allow("default") == tuple(sorted(policy.DEFAULT_FAMILIES))
    assert set(policy.parse_family_allow("default,carrier")) == set(policy.FAMILIES)
    assert policy.parse_family_allow("all") == tuple(sorted(policy.FAMILIES))
    assert policy.parse_family_allow("carrier") == ("carrier",)
    # Idempotent union when a default member is also named alongside default
    assert policy.parse_family_allow("default,network") == tuple(sorted(policy.DEFAULT_FAMILIES))

    for bad in ("all,carrier", "default,all", "carrier,all", "default,default", "ALL", "Default"):
        with pytest.raises(StartupRefusal) as info:
            policy.operator_policy({"UNIFI_FAMILY_ALLOW": bad}, None)
        assert info.value.token == "startup:UNIFI_FAMILY_ALLOW"

    # Shorthands belong only to UNIFI_FAMILY_ALLOW, never UNIFI_EXCLUDE or UNIFI_WRITE_EXCEPTIONS.
    for setting, value in (
        ("UNIFI_EXCLUDE", "family:all"),
        ("UNIFI_EXCLUDE", "family:default"),
        ("UNIFI_WRITE_EXCEPTIONS", "family:all=deny"),
        ("UNIFI_WRITE_EXCEPTIONS", "family:default=deny"),
    ):
        with pytest.raises(StartupRefusal) as info:
            policy.operator_policy({setting: value}, None)
        assert info.value.token == f"startup:{setting}"


# --------------------------------------------------------------------------- default excluded


async def test_default_excludes_carrier_from_full_discovery_codemode_and_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Full mode: all 11 carrier tools absent, Mobility and all 11 other default families present.
    async with baseline._session("full", {}) as client:  # noqa: SLF001
        listed = {t.name for t in await client.list_tools()}
        assert not (listed & CARRIER_TOOLS)
        assert len(listed) == len(MEMBERS) - len(CARRIER_TOOLS)
        fams = {family_index().get(name, META_FAMILY) for name in listed}
        assert fams == set(policy.DEFAULT_FAMILIES)
        assert "mobility" in fams

        # Direct tools/call refuses carrier read & write with tool_not_exposed and accurate
        # default-disabled opt-in guidance (not blaming unset UNIFI_FAMILY_ALLOW/UNIFI_EXCLUDE).
        with pytest.raises(ToolError) as read_err:
            await client.call_tool("list_carrier_subscribers", {})
        assert _refusal_code(read_err.value) == "tool_not_exposed"
        assert "disabled by default" in str(read_err.value)
        assert "UNIFI_FAMILY_ALLOW=default,carrier" in str(read_err.value)

        with pytest.raises(ToolError) as write_err:
            await client.call_tool("create_carrier_subscriber", {"subscriber_number": "sub-1"})
        assert _refusal_code(write_err.value) == "tool_not_exposed"

        # Mobility read still executes cleanly under default settings.
        mob = await client.call_tool("list_mobility_workspaces", {})
        assert mob is not None

    # Discovery mode: carrier absent from list_tool_families, search_tools, describe_tool, dispatch.
    async with baseline._session("discovery", {}) as client:  # noqa: SLF001
        fam_res = await client.call_tool("list_tool_families", {})
        families = {row["family"]: row["tools"] for row in fam_res.structured_content["result"]}
        assert "carrier" not in families
        assert set(families) == set(policy.DEFAULT_FAMILIES)
        assert families["mobility"] == 8

        search_all = await client.call_tool("search_tools", {"query": "", "limit": None})
        names_all = {row["name"] for row in search_all.structured_content["result"]}
        assert not (names_all & CARRIER_TOOLS)

        search_carrier = await client.call_tool("search_tools", {"query": "carrier subscriber"})
        found_carrier = {row["name"] for row in search_carrier.structured_content["result"]}
        assert not (found_carrier & CARRIER_TOOLS)

        for target in ("list_carrier_subscribers", "create_carrier_subscriber"):
            with pytest.raises(ToolError) as desc_err:
                await client.call_tool("describe_tool", {"name": target})
            assert _refusal_code(desc_err.value) == "tool_not_exposed"

        with pytest.raises(ToolError) as disp_read_err:
            await client.call_tool(
                "call_read_tool", {"name": "list_carrier_subscribers", "arguments": {}}
            )
        assert _refusal_code(disp_read_err.value) == "tool_not_exposed"

        with pytest.raises(ToolError) as disp_write_err:
            await client.call_tool(
                "call_write_tool",
                {"name": "create_carrier_subscriber", "arguments": {"subscriber_number": "sub-1"}},
            )
        assert _refusal_code(disp_write_err.value) == "tool_not_exposed"

    # Code Mode: carrier absent from search_tools and describe_tool.
    hmac_key = base64.urlsafe_b64encode(b"a" * 32).rstrip(b"=").decode("ascii")
    monkeypatch.setenv("UNIFI_AUDIT_HMAC_KEY", hmac_key)
    async with baseline._session(  # noqa: SLF001
        "codemode", {"UNIFI_AUDIT_HMAC_KEY": hmac_key}
    ) as client:
        with pytest.raises(ToolError, match="No enabled tools match"):
            await client.call_tool("search_tools", {"query": "carrier", "limit": None})
        cm_all = await client.call_tool("search_tools", {"query": "", "limit": None})
        cm_names = {row["name"] for row in cm_all.structured_content["result"]}
        assert not (cm_names & CARRIER_TOOLS)

        with pytest.raises(ToolError) as cm_desc_err:
            await client.call_tool("describe_tool", {"name": "list_carrier_subscribers"})
        assert _refusal_code(cm_desc_err.value) == "tool_not_exposed"


# --------------------------------------------------------------------------- explicit opt-in


@pytest.mark.parametrize("allow_value", ["default,carrier", "all", "carrier"])
async def test_opt_in_restores_all_eleven_carrier_tools(allow_value: str) -> None:
    env = {"UNIFI_FAMILY_ALLOW": allow_value}

    async with baseline._session("full", env) as client:  # noqa: SLF001
        listed = {t.name for t in await client.list_tools()}
        assert CARRIER_TOOLS <= listed
        if allow_value == "carrier":
            assert listed == CARRIER_TOOLS | {"list_configured_api_keys"}
        else:
            assert len(listed) == len(MEMBERS)

        # Execution works for both a read and a write when opted in.
        read_res = await client.call_tool("list_carrier_subscribers", {})
        assert read_res is not None
        write_res = await client.call_tool(
            "create_carrier_subscriber", {"subscriber_number": "sub-opt-in-1"}
        )
        assert write_res is not None

    async with baseline._session("discovery", env) as client:  # noqa: SLF001
        fam_res = await client.call_tool("list_tool_families", {})
        families = {row["family"]: row["tools"] for row in fam_res.structured_content["result"]}
        assert families["carrier"] == 11

        search = await client.call_tool(
            "search_tools", {"query": "", "family": "carrier", "limit": None}
        )
        assert {row["name"] for row in search.structured_content["result"]} == CARRIER_TOOLS

        desc = await client.call_tool("describe_tool", {"name": "list_carrier_subscribers"})
        assert desc is not None


# --------------------------------------------------------------------------- exclusions & writes


async def test_exclusions_and_write_policies_stay_effective_when_carrier_enabled() -> None:
    # UNIFI_EXCLUDE=family:carrier removes carrier even when opted in.
    async with baseline._session(  # noqa: SLF001
        "full", {"UNIFI_FAMILY_ALLOW": "default,carrier", "UNIFI_EXCLUDE": "family:carrier"}
    ) as client:
        listed = {t.name for t in await client.list_tools()}
        assert not (listed & CARRIER_TOOLS)

    # UNIFI_EXCLUDE=tool:get_carrier_subscriber removes only that tool.
    async with baseline._session(  # noqa: SLF001
        "full",
        {
            "UNIFI_FAMILY_ALLOW": "default,carrier",
            "UNIFI_EXCLUDE": "tool:get_carrier_subscriber",
        },
    ) as client:
        listed = {t.name for t in await client.list_tools()}
        assert "get_carrier_subscriber" not in listed
        assert (CARRIER_TOOLS - {"get_carrier_subscriber"}) <= listed

    # UNIFI_EXCLUDE=module:carrier_fabric removes all 11 carrier tools.
    async with baseline._session(  # noqa: SLF001
        "full",
        {"UNIFI_FAMILY_ALLOW": "default,carrier", "UNIFI_EXCLUDE": "module:carrier_fabric"},
    ) as client:
        listed = {t.name for t in await client.list_tools()}
        assert not (listed & CARRIER_TOOLS)

    # UNIFI_WRITE_POLICY=deny keeps 4 carrier reads and hides/refuses all 7 carrier writes.
    async with baseline._session(  # noqa: SLF001
        "full",
        {"UNIFI_FAMILY_ALLOW": "default,carrier", "UNIFI_WRITE_POLICY": "deny"},
    ) as client:
        listed = {t.name for t in await client.list_tools()}
        assert CARRIER_READS <= listed
        assert not (listed & CARRIER_WRITES)
        with pytest.raises(ToolError) as err:
            await client.call_tool("create_carrier_subscriber", {"subscriber_number": "sub-1"})
        assert _refusal_code(err.value) == "write_denied"

    # UNIFI_WRITE_EXCEPTIONS=family:carrier=deny refuses carrier writes, keeps carrier reads.
    async with baseline._session(  # noqa: SLF001
        "full",
        {
            "UNIFI_FAMILY_ALLOW": "default,carrier",
            "UNIFI_WRITE_EXCEPTIONS": "family:carrier=deny",
        },
    ) as client:
        listed = {t.name for t in await client.list_tools()}
        assert CARRIER_READS <= listed
        assert not (listed & CARRIER_WRITES)
        assert await client.call_tool("list_carrier_subscribers", {}) is not None
        with pytest.raises(ToolError) as err:
            await client.call_tool("create_carrier_subscriber", {"subscriber_number": "sub-1"})
        assert _refusal_code(err.value) == "write_denied"

    # UNIFI_WRITE_EXCEPTIONS=family:carrier=dry-run previews without sending upstream mutation.
    async with baseline._session(  # noqa: SLF001
        "full",
        {
            "UNIFI_FAMILY_ALLOW": "default,carrier",
            "UNIFI_WRITE_EXCEPTIONS": "family:carrier=dry-run",
        },
    ) as client:
        res = await client.call_tool(
            "create_carrier_subscriber", {"subscriber_number": "sub-dry-run"}
        )
        payload: Any = uh.result_payload(res)
        assert payload.get("dryRun") is True or payload.get("status") == "dry_run"


# --------------------------------------------------------------------------- request headers


@pytest.mark.parametrize("header_value", ["carrier", "default,carrier", "all"])
def test_request_header_cannot_opt_in_to_carrier_when_operator_disabled_it(
    header_value: str,
) -> None:
    operator = policy.operator_policy({}, None)
    effective, ignored = policy.request_policy(operator, None, family_allow=header_value)
    assert "carrier" not in effective.exposed_families
    assert "x-unifi-family-allow=carrier" in ignored


def test_request_header_can_narrow_out_carrier_when_operator_enabled_it() -> None:
    operator = policy.operator_policy({"UNIFI_FAMILY_ALLOW": "default,carrier"}, None)
    assert "carrier" in operator.exposed_families

    narrowed, ignored = policy.request_policy(operator, None, family_allow="default")
    assert narrowed.exposed_families == policy.DEFAULT_FAMILIES
    assert ignored == ()

    excluded, ignored2 = policy.request_policy(operator, None, exclude="family:carrier")
    assert excluded.exposed_families == policy.DEFAULT_FAMILIES
    assert ignored2 == ()


# ------------------------------------------------------------------ catalog warm regression


async def test_request_policy_catalog_keeps_all_families_after_narrow_lifespan() -> None:
    """Starting lifespan with default (carrier off) must not cache an incomplete catalog."""
    async with baseline._session("full", {}) as _client:  # noqa: SLF001
        cached = server._request_policy.catalog()  # noqa: SLF001
        assert CARRIER_TOOLS <= set(cached.tools)
        assert "list_cameras" in cached.tools


async def test_explicit_exclude_and_narrow_policy_do_not_misclassify_default_disabled(
    monkeypatch,
):
    """Explicit UNIFI_EXCLUDE=family:carrier or a programmatically narrowed exposed_families
    with UNIFI_FAMILY_ALLOW unset must keep the generic operator-policy refusal message."""
    monkeypatch.delenv("UNIFI_FAMILY_ALLOW", raising=False)
    monkeypatch.delenv("UNIFI_EXCLUDE", raising=False)

    # 1) UNIFI_FAMILY_ALLOW unset + UNIFI_EXCLUDE=family:carrier
    async with baseline._session("full", {"UNIFI_EXCLUDE": "family:carrier"}) as client:  # noqa: SLF001
        assert policy.default_disabled_family("list_carrier_subscribers") is None
        with pytest.raises(ToolError) as err:
            await client.call_tool("list_carrier_subscribers", {})
        assert _refusal_code(err.value) == "tool_not_exposed"
        msg = str(err.value)
        assert "UNIFI_FAMILY_ALLOW or UNIFI_EXCLUDE removes it" in msg
        assert "UNIFI_FAMILY_ALLOW=default,carrier" not in msg

    # 2) Programmatic narrower exposed_families with UNIFI_FAMILY_ALLOW unset
    from unifi_fabric import families as families_mod

    monkeypatch.setattr(families_mod, "_remove_tool", lambda _mcp, _name: None)
    narrow = policy.EffectivePolicy(
        write_policy="allow",
        write_exceptions=(),
        exposed_families=frozenset({"network"}),
        exclusions=frozenset(),
    )
    try:
        await policy.apply_exposure(server.mcp, narrow)
        assert "list_carrier_subscribers" in policy.excluded_names()
        assert policy.default_disabled_family("list_carrier_subscribers") is None
    finally:
        policy.clear_exposure()
