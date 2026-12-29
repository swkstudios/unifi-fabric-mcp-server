"""``confirm`` and ``UNIFI_WRITE_POLICY=confirm``: one gate for every write tool.

No tool declares ``confirm``. Under ``allow`` a true one is dropped and a false one is
refused; under ``confirm`` a write is previewed until the same call says ``confirm=true``;
``dry-run`` and ``deny`` ignore it. The rules hold in full mode and through discovery.
"""

from __future__ import annotations

import contextlib
import json
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import MiddlewareContext
from mcp.types import CallToolRequestParams

from tests import test_cross_tool_invariants as cti
from tests import tool_args
from tests import upstream_harness as uh
from tests._tool_classes import tool_batches
from tests.test_discovery import clone_app
from tests.test_tightening_contract import _HEADERS, wired  # noqa: F401 - fixture
from unifi_fabric import server

NOTICE = "_confirmation"
CONFIRM = {"UNIFI_WRITE_POLICY": "confirm"}
SITE = {"host": uh.HOST_ID, "site": uh.SITE_ID}
#: One write per dispatch path: a typed tool and the generic relay.
RESTART = ("restart_device", {**SITE, "device_id": uh.ARG_ID})
#: A typed tool ``family:connector`` governs as well; it does not govern RESTART.
SCAN = ("start_spectrum_scan", {**SITE, "access_point": uh.ARG_MAC})
UNCLASSIFIED = ("fabric_connector_post", {"host": uh.HOST_ID, "path": "talk/api/x", "body": {}})


def _arguments(name: str) -> dict[str, Any]:
    arguments = tool_args.generated_args(cti._lz_TOOLS()[name])
    if name == "fabric_connector_get":
        # The write sweep must reach the mixed relay's mutating route.
        arguments["path"] = f"protect/api/cameras/{uh.ARG_ID}/enable-control"
    return arguments


async def _call(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    arguments: dict[str, Any],
    env: dict[str, str] | None = None,
) -> tuple[Any, uh.FakeUpstream]:
    upstream = uh.FakeUpstream()
    with monkeypatch.context() as scoped:
        return await cti._call(scoped, name, upstream, args=arguments, env=env), upstream


def _notice(result: Any) -> Any:
    return (result.structured_content or {}).get(NOTICE)


def _is_preview(result: Any) -> bool:
    return '"dry_run"' in json.dumps(uh.result_payload(result))


# --------------------------------------------------------------------------- every write tool


@tool_batches("name", lambda: cti._lz_WRITE_TOOLS())
async def test_allow_refuses_a_false_confirm(monkeypatch, name):
    arguments = _arguments(name)
    upstream = uh.FakeUpstream()
    with monkeypatch.context() as scoped, pytest.raises(ToolError) as refused:
        await cti._call(scoped, name, upstream, args={**arguments, "confirm": False})
    assert "UNIFI_WRITE_POLICY=confirm" in str(refused.value), name
    assert "UNIFI_WRITE_POLICY=dry-run" in str(refused.value), name
    assert upstream.served == [], name


@tool_batches("name", lambda: cti._lz_WRITE_TOOLS())
async def test_confirm_policy_previews_first_and_runs_once_confirmed(monkeypatch, name):
    arguments = _arguments(name)
    plain, sent = await _call(monkeypatch, name, arguments)
    assert sent.writes(), f"{name}: no mocked write reached upstream"
    preview, unsent = await _call(monkeypatch, name, arguments, CONFIRM)
    assert unsent.writes() == [], f"{name}: a preview wrote upstream"
    assert _is_preview(preview), f"{name}: {str(preview)[:300]}"
    assert "confirm=true" in preview.content[-1].text, name
    if preview.structured_content is not None:
        assert _notice(preview)["status"] == "confirmation_required", name
    confirmed, sent_confirmed = await _call(
        monkeypatch, name, {**arguments, "confirm": True}, CONFIRM
    )
    assert uh.result_payload(confirmed) == uh.result_payload(plain), name
    assert sent_confirmed.served == sent.served, name


@pytest.mark.parametrize("call", [RESTART, SCAN, UNCLASSIFIED], ids=lambda call: call[0])
async def test_allow_drops_a_true_confirm(monkeypatch, call):
    """One gate drops it for every tool, so one call per dispatch path stands for all."""
    name, arguments = call
    plain, sent = await _call(monkeypatch, name, arguments)
    confirmed, sent_confirmed = await _call(monkeypatch, name, {**arguments, "confirm": True})
    assert sent.writes()
    assert uh.result_payload(confirmed) == uh.result_payload(plain)
    assert sent_confirmed.served == sent.served


async def test_no_tool_schema_declares_confirm():
    declared = [
        name
        for name, tool in cti._lz_TOOLS().items()
        if "confirm" in (tool.parameters.get("properties") or {})
    ]
    assert declared == []


# --------------------------------------------------------------------------- policy modes


@pytest.mark.parametrize("extra", [{}, {"confirm": True}, {"confirm": False}])
async def test_dry_run_and_deny_ignore_confirm(monkeypatch, extra):
    name, arguments = RESTART
    env = {"UNIFI_WRITE_POLICY": "dry-run"}
    result, upstream = await _call(monkeypatch, name, {**arguments, **extra}, env)
    assert _is_preview(result) and _notice(result) is None
    assert upstream.writes() == []
    with pytest.raises(ToolError, match="denies"):
        await _call(monkeypatch, name, {**arguments, **extra}, {"UNIFI_WRITE_POLICY": "deny"})


@pytest.mark.parametrize("env", [{}, CONFIRM])
@pytest.mark.parametrize("extra", [{}, {"confirm": True}, {"confirm": False}])
async def test_reads_are_unaffected(monkeypatch, env, extra):
    result, upstream = await _call(monkeypatch, "list_hosts", dict(extra), env)
    assert upstream.served
    assert not _is_preview(result) and _notice(result) is None


@pytest.mark.parametrize("value", [False, "false", "yes", 1, None])
async def test_only_a_true_confirm_confirms(monkeypatch, value):
    name, arguments = RESTART
    result, upstream = await _call(monkeypatch, name, {**arguments, "confirm": value}, CONFIRM)
    assert _notice(result) and upstream.writes() == []


@pytest.mark.parametrize(
    ("value", "read"),
    [(True, True), ("true", True), ("TRUE", True), (None, None)]
    + [(v, False) for v in (False, "false", "False", "y", "on", "yes", "1", "", 1, 0, 1.0, [True])],
)
def test_confirm_is_read_as_a_boolean_and_nothing_looser(value, read):
    from unifi_fabric.confirm_compat import _parse

    assert _parse({"confirm": value}) is read
    assert _parse({}) is None


@pytest.mark.parametrize(
    ("exceptions", "call", "previewed"),
    [
        ("tool:restart_device=confirm", RESTART, True),
        ("family:devices=confirm", RESTART, True),
        ("family:network=confirm", RESTART, True),
        ("family:protect=confirm", RESTART, False),
        ("family:network=confirm", UNCLASSIFIED, True),
        ("family:connector=confirm", UNCLASSIFIED, True),
    ],
)
async def test_a_confirm_exception_reaches_what_its_deny_reaches(
    monkeypatch, exceptions, call, previewed
):
    name, arguments = call
    env = {"UNIFI_WRITE_EXCEPTIONS": exceptions}
    result, upstream = await _call(monkeypatch, name, arguments, env)
    assert bool(_notice(result)) is previewed
    assert bool(upstream.writes()) is not previewed
    result, upstream = await _call(monkeypatch, name, {**arguments, "confirm": True}, env)
    assert _notice(result) is None and upstream.writes()


def _post(path: str) -> tuple[str, dict[str, Any]]:
    return "fabric_connector_post", {"host": uh.HOST_ID, "path": path, "body": {}}


CAMERA = f"protect/api/cameras/{uh.ARG_ID}"


@pytest.mark.parametrize("policy", ["allow", "confirm", "dry-run"])
@pytest.mark.parametrize(
    ("entry", "call"),
    [
        ("family:network=deny", RESTART),
        ("tool:restart_device=deny", RESTART),
        ("family:connector=deny", SCAN),
        ("family:protect=deny", _post(CAMERA)),
        ("family:network=deny", UNCLASSIFIED),
        ("family:connector=deny", UNCLASSIFIED),
    ],
)
async def test_a_deny_exception_keeps_its_own_refusal_whatever_confirm_says(
    monkeypatch, capsys, policy, entry, call
):
    name, arguments = call
    env = {"UNIFI_WRITE_POLICY": policy, "UNIFI_WRITE_EXCEPTIONS": entry}
    upstream = uh.FakeUpstream()
    with monkeypatch.context() as scoped, pytest.raises(ToolError) as refused:
        args = {**arguments, "confirm": False}
        await cti._call(scoped, name, upstream, args=args, env=env)
    assert "write_denied" in str(refused.value) and entry in str(refused.value)
    assert upstream.writes() == []
    assert '"code":"write_denied","event":"policy.refusal"' in capsys.readouterr().err


@pytest.mark.parametrize(
    ("entry", "path", "awaits"),
    [
        ("family:network=confirm", "talk/api/x", True),
        ("family:network=dry-run", "talk/api/x", False),
        ("family:protect=confirm", CAMERA, True),
        ("family:protect=confirm", f"proxy/{CAMERA}", True),
    ],
)
async def test_an_area_preview_answers_a_false_confirm_on_the_relay(
    monkeypatch, entry, path, awaits
):
    name, arguments = _post(path)
    env = {"UNIFI_WRITE_EXCEPTIONS": entry}
    result, upstream = await _call(monkeypatch, name, {**arguments, "confirm": False}, env)
    assert _is_preview(result) and bool(_notice(result)) is awaits
    assert upstream.writes() == []


@pytest.mark.parametrize("value", ["deny", "dry-run", "confirm"])
@pytest.mark.parametrize(
    ("family", "call"), [("network", _post("access/api/v2/x")), ("connector", RESTART)]
)
async def test_an_exception_that_misses_the_write_leaves_a_false_confirm_refused(
    monkeypatch, value, family, call
):
    """``access`` routes are mapped but in no area, and ``connector`` does not govern
    ``restart_device``: nothing else would stop the write, so the gate must."""
    name, arguments = call
    env = {"UNIFI_WRITE_EXCEPTIONS": f"family:{family}={value}"}
    upstream = uh.FakeUpstream()
    with monkeypatch.context() as scoped, pytest.raises(ToolError, match="confirm=false refused"):
        args = {**arguments, "confirm": False}
        await cti._call(scoped, name, upstream, args=args, env=env)
    assert upstream.served == []


@pytest.mark.parametrize(
    ("entry", "path", "mode"),
    [
        ("family:protect=confirm", "%70rotect/api/cameras/x", "confirm"),
        ("family:protect=confirm", "%2570rotect/api/cameras/x", "confirm"),
        ("family:protect=deny", "%70rotect/api/cameras/x", "deny"),
        ("family:network=confirm", "%70rotect/api/cameras/x", "allow"),
    ],
)
async def test_the_gate_reads_the_decoded_relay_route(monkeypatch, entry, path, mode):
    from unifi_fabric import confirm_compat

    seen: list[str] = []
    gate = confirm_compat.gate
    monkeypatch.setattr(confirm_compat, "gate", lambda m: seen.append(m) or gate(m))
    name, arguments = _post(path)
    upstream = uh.FakeUpstream()
    env = {"UNIFI_WRITE_EXCEPTIONS": entry}
    with monkeypatch.context() as scoped, pytest.raises(ToolError) as refused:
        args = {**arguments, "confirm": False}
        await cti._call(scoped, name, upstream, args=args, env=env)
    assert seen == [mode] and upstream.served == []
    # The relay itself takes no percent-encoded path, whatever the policy.
    assert ("confirm=false refused" in str(refused.value)) is (mode == "allow")


async def test_confirm_does_not_lift_a_stricter_exception(monkeypatch):
    name, arguments = RESTART
    env = {**CONFIRM, "UNIFI_WRITE_EXCEPTIONS": "family:network=dry-run"}
    result, upstream = await _call(monkeypatch, name, {**arguments, "confirm": True}, env)
    assert _is_preview(result) and _notice(result) is None
    assert upstream.writes() == []


@pytest.mark.parametrize(
    ("operator", "header", "extra", "previewed", "awaits"),
    [
        ("allow", "confirm", {}, True, True),
        ("allow", "confirm", {"confirm": True}, False, False),
        ("confirm", "dry-run", {"confirm": True}, True, False),
        ("confirm", "allow", {}, True, True),
    ],
)
async def test_a_request_header_can_only_tighten(
    wired,  # noqa: F811
    monkeypatch,
    operator,
    header,
    extra,
    previewed,
    awaits,
):
    name, arguments = RESTART
    token = _HEADERS.set([("X-UniFi-Write-Policy", header)])
    try:
        result, upstream = await _call(
            monkeypatch, name, {**arguments, **extra}, {"UNIFI_WRITE_POLICY": operator}
        )
    finally:
        _HEADERS.reset(token)
    assert _is_preview(result) is previewed
    assert bool(_notice(result)) is awaits
    assert bool(upstream.writes()) is not previewed


# --------------------------------------------------------------------------- discovery mode


@pytest.fixture
async def discovery():
    from unifi_fabric.discovery import apply_tool_mode

    app = await clone_app()
    cleanup = await apply_tool_mode(app, "discovery")
    try:
        async with Client(app) as client:
            yield client
    finally:
        cleanup()


async def _dispatch(monkeypatch, client, outer, inner):
    name, arguments = RESTART
    upstream = uh.FakeUpstream()
    with monkeypatch.context() as scoped:
        uh.install(scoped, upstream)
        tool_args.prepare_upstream(name, upstream)
        result = await client.call_tool(
            "call_write_tool",
            {"name": name, "arguments": {**arguments, **inner}, **outer},
            raise_on_error=False,
        )
    return result, upstream


TRUE, FALSE = {"confirm": True}, {"confirm": False}


@pytest.mark.parametrize("policy", ["allow", "confirm"])
@pytest.mark.parametrize("outer", [{}, TRUE, FALSE])
@pytest.mark.parametrize("inner", [{}, TRUE, FALSE])
async def test_discovery_reads_confirm_on_either_level(
    monkeypatch, discovery, policy, outer, inner
):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    result, upstream = await _dispatch(monkeypatch, discovery, outer, inner)
    refused = policy == "allow" and FALSE in (outer, inner)
    runs = FALSE not in (outer, inner) and (policy == "allow" or TRUE in (outer, inner))
    assert result.is_error is refused
    assert bool(upstream.writes()) is runs
    if refused:
        assert "confirm=false refused" in result.content[0].text
    else:
        texts = [block.text for block in result.content]
        assert sum("confirm=true" in text for text in texts) == (0 if runs else 1), texts


# --------------------------------------------------------------------------- what clients see


RELAYS = {f"fabric_connector_{verb}" for verb in ("get", "post", "put", "patch", "delete")}


def _offered(tools: Any) -> set[str]:
    listed = {tool.name: tool.parameters for tool in tools}
    assert not any("confirm" in schema.get("required", []) for schema in listed.values())
    return {name for name, schema in listed.items() if "confirm" in schema.get("properties", {})}


@pytest.mark.parametrize(
    ("policy", "exceptions", "offered", "withheld"),
    [
        ("allow", "", set(), {"restart_device"}),
        ("dry-run", "", set(), {"restart_device"}),
        ("confirm", "", {"restart_device", "delete_firewall_policy", *RELAYS}, {"list_hosts"}),
        ("allow", "family:protect=confirm", RELAYS, {"restart_device", "delete_firewall_policy"}),
        ("allow", "family:network=confirm", {"restart_device", *RELAYS}, {"update_camera"}),
        ("allow", "tool:restart_device=confirm", {"restart_device"}, RELAYS),
        ("allow", "family:connector=confirm", RELAYS, set()),
        ("allow", "tool:list_hosts=confirm", set(), {"list_hosts"}),
        ("dry-run", "family:protect=confirm", set(), RELAYS),
        ("deny", "family:protect=confirm", set(), RELAYS),
        ("confirm", "family:network=dry-run", RELAYS, {"restart_device"}),
        ("confirm", "family:network=deny", RELAYS, {"restart_device"}),
        (
            "allow",
            "family:protect=confirm;family:connector=dry-run",
            {"update_camera"},
            RELAYS,
        ),
        (
            "allow",
            "family:protect=confirm;tool:fabric_connector_post=deny",
            RELAYS - {"fabric_connector_post"},
            {"fabric_connector_post"},
        ),
    ],
)
async def test_the_listing_offers_confirm_only_where_a_call_can_await_it(
    monkeypatch, policy, exceptions, offered, withheld
):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    if exceptions:
        monkeypatch.setenv("UNIFI_WRITE_EXCEPTIONS", exceptions)
    listed = _offered(await server.mcp.list_tools())
    assert offered <= listed and not withheld & listed
    if not offered:
        assert listed == set()


@pytest.mark.parametrize("policy", ["allow", "confirm"])
async def test_the_listing_offers_confirm_exactly_where_the_gate_previews(monkeypatch, policy):
    """Every typed write tool: offered when, and only when, an unconfirmed call awaits it."""
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    monkeypatch.setenv("UNIFI_WRITE_EXCEPTIONS", "family:network=confirm;family:vpn=dry-run")
    listed = _offered(await server.mcp.list_tools())
    from unifi_fabric import switches

    typed = {t.name for t in await server.mcp.list_tools()} & set(cti._lz_WRITE_TOOLS()) - RELAYS
    assert typed & listed == {n for n in typed if switches.preview_mode(tool=n) == "confirm"}
    assert typed & listed and typed - listed


@pytest.mark.parametrize("header", ["dry-run", "deny"])
async def test_a_stricter_header_withdraws_the_offer(wired, monkeypatch, header):  # noqa: F811
    monkeypatch.setenv("UNIFI_WRITE_EXCEPTIONS", "family:protect=confirm")
    assert _offered(await server.mcp.list_tools())
    token = _HEADERS.set([("X-UniFi-Write-Policy", header)])
    try:
        assert _offered(await server.mcp.list_tools()) == set()
    finally:
        _HEADERS.reset(token)


@pytest.mark.parametrize(
    ("policy", "exceptions", "listed"),
    [
        ("allow", "", False),
        ("confirm", "", True),
        ("allow", "tool:restart_device=confirm", True),
        ("allow", "tool:list_hosts=confirm", False),
        ("dry-run", "family:protect=confirm", False),
    ],
)
async def test_the_dispatcher_offers_confirm_when_a_tool_behind_it_does(
    monkeypatch, discovery, policy, exceptions, listed
):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    if exceptions:
        monkeypatch.setenv("UNIFI_WRITE_EXCEPTIONS", exceptions)
    tools = await discovery.list_tools()
    offered = {
        t.name
        for t in tools
        if "confirm" in t.model_dump(by_alias=True)["inputSchema"]["properties"]
    }
    assert offered == ({"call_write_tool"} if listed else set())


@pytest.mark.parametrize("policy", ["allow", "confirm"])
async def test_describe_tool_shows_the_listed_schema(monkeypatch, discovery, policy):
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    described = await discovery.call_tool("describe_tool", {"name": "restart_device"})
    entry = described.structured_content
    text = json.dumps(entry)
    assert ("Omit first" in text) is (policy == "confirm")


# --------------------------------------------------------------------------- secrets and audit


async def test_a_preview_masks_credentials_when_redaction_is_on(monkeypatch):
    secret = "synthetic-passphrase-value"  # noqa: S105 - synthetic
    name, arguments = (
        "fabric_connector_post",
        {
            "host": uh.HOST_ID,
            "path": "network/api/s/default/rest/wlanconf",
            "body": {"name": "guest", "x_passphrase": secret},
        },
    )
    upstream = uh.FakeUpstream()
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "confirm")
    uh.install(monkeypatch, upstream, redact_secrets=True)
    result = await server.mcp.call_tool(name, arguments)
    assert _notice(result) and upstream.writes() == []
    assert secret not in result.model_dump_json()


@pytest.mark.parametrize(
    ("policy", "extra", "outcome", "reason"),
    [
        ("confirm", {}, "dry_run", "confirm_preview"),
        ("confirm", TRUE, "success", None),
        ("allow", FALSE, "refused", "other"),
        ("dry-run", {}, "dry_run", None),
    ],
)
async def test_the_audit_record_says_why_nothing_was_sent(
    monkeypatch, tmp_path, policy, extra, outcome, reason
):
    log = tmp_path / "audit.jsonl"
    name, arguments = RESTART
    upstream = uh.FakeUpstream()
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    uh.install(monkeypatch, upstream, audit_log=str(log), audit_log_format="json")
    tool_args.prepare_upstream(name, upstream)
    with contextlib.suppress(ToolError):
        await server.mcp.call_tool(name, {**arguments, **extra})
    records = [json.loads(line) for line in log.read_text().splitlines()]
    (write,) = [r for r in records if r.get("tool") == name and r.get("outcome")]
    assert write["outcome"] == outcome
    assert write.get("reason") == reason


def _own_dry_run() -> list[str]:
    tools = cti._lz_TOOLS()
    return [n for n in cti._lz_WRITE_TOOLS() if "dry_run" in tools[n].parameters["properties"]]


@pytest.mark.parametrize(
    ("policy", "extra", "reason"),
    [
        ("confirm", {}, "confirm_preview"),
        ("confirm", {"dry_run": True}, None),
        ("allow", {"dry_run": True}, None),
        ("allow", {"dry_run": True, "confirm": False}, None),
        ("dry-run", {}, None),
    ],
)
async def test_a_tool_with_its_own_dry_run_records_why_nothing_was_sent(
    monkeypatch, tmp_path, policy, extra, reason
):
    """An explicit ``dry_run=true`` awaits no confirmation; an unconfirmed call does."""
    names = _own_dry_run()
    assert {"start_spectrum_scan", "configure_wifi_wan", "update_device_radio"} <= set(names)
    monkeypatch.setenv("UNIFI_WRITE_POLICY", policy)
    for name in names:
        log = tmp_path / f"{name}.jsonl"
        upstream = uh.FakeUpstream()
        with monkeypatch.context() as scoped:
            uh.install(scoped, upstream, audit_log=str(log), audit_log_format="json")
            tool_args.prepare_upstream(name, upstream)
            result = await server.mcp.call_tool(name, {**_arguments(name), **extra})
        assert bool(_notice(result)) is bool(reason), name
        records = [json.loads(line) for line in log.read_text().splitlines()]
        writes = [r for r in records if r.get("tool") == name and r.get("outcome")]
        assert {(r["outcome"], r.get("reason")) for r in writes} == {("dry_run", reason)}, name
        assert upstream.writes() == [], name


# --------------------------------------------------------------------------- the middleware


@pytest.mark.parametrize("env", [{}, CONFIRM])
async def test_the_relay_audit_line_says_whether_the_call_was_confirmed(monkeypatch, caplog, env):
    name, arguments = UNCLASSIFIED
    with caplog.at_level("INFO", logger="unifi_fabric.families.connector.connector"):
        _, upstream = await _call(monkeypatch, name, {**arguments, "confirm": True}, env)
    assert upstream.writes()
    lines = [r.getMessage() for r in caplog.records if "connector-relay-audit" in r.getMessage()]
    assert len(lines) == 1 and "confirm=True outcome=" in lines[0]


async def test_only_the_top_level_confirm_is_read():
    from unittest.mock import AsyncMock

    from unifi_fabric.confirm_compat import ConfirmIgnoredMiddleware

    arguments = {"confirm": True, "body": {"confirm": False}, "other": 7}
    message = CallToolRequestParams(name="write_example", arguments=arguments)
    call_next = AsyncMock(return_value={"upstream": "verbatim"})
    result = await ConfirmIgnoredMiddleware().on_call_tool(
        MiddlewareContext(message=message), call_next
    )
    assert result == {"upstream": "verbatim"}
    forwarded = call_next.call_args.args[0].message
    assert forwarded.arguments == {"body": {"confirm": False}, "other": 7}
    assert message.arguments == {"confirm": True, "body": {"confirm": False}, "other": 7}
