"""dry_run is honoured by the server, and "" clears a switch port's networkconf id.

1. Catalog-wide: a top-level ``dry_run`` argument is never forwarded upstream. A tool that
   declares ``dry_run`` honours it (no upstream write, and no request carries ``dry_run``);
   every other tool refuses the argument before any request.
2. query_switch_mac_tables: ``dry_run=true`` returns the dry-run preview of the POST and
   sends nothing; a ``dry_run`` key inside ``query`` or a ``queries`` item is refused before
   any request (it would reach the controller, which runs the query anyway).
3. Every scalar networkconf id field the server checks accepts ``""``, the controller's own
   "no network" value, and sends it verbatim (update_switch_port_overrides, and the port
   profile tools for parity); an unknown non-empty id and list fields are unchanged.
"""

from __future__ import annotations

import copy
import json
import logging
import re
from typing import Any

import pytest
from fastmcp.exceptions import ToolError

from tests import tool_args
from tests import upstream_harness as uh
from tests._tool_catalog import LazyCatalog, lazy_parametrize
from tools import refusals
from unifi_fabric import server
from unifi_fabric.client import is_dry_run_preview
from unifi_fabric.families.devices.schemas import _NETWORK_LISTS, _NETWORK_SCALARS
from unifi_fabric.families.network.schemas import _NETWORKCONF_SINGLE_ID_FIELDS
from unifi_fabric.read_only import is_write_request

TOOLS = LazyCatalog()
MAC = "02:00:5e:00:53:01"
MAC_TABLES = "/ports/mac-tables"


@pytest.fixture(autouse=True)
def _quiet_logs():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


def _carries_dry_run(served: uh.Served) -> bool:
    """Whether a served request names dry_run in its query string or anywhere in its body."""
    if "dry_run" in uh.parse_query(served.query):
        return True
    return '"dry_run"' in json.dumps(served.sent_json)


def _writes(up: uh.FakeUpstream) -> list[uh.Served]:
    return [s for s in up.served if is_write_request(s.method, s.raw_path or s.path, s.sent_json)]


def _declares_dry_run(name: str) -> bool:
    return "dry_run" in (TOOLS[name].parameters or {}).get("properties", {})


async def _call(monkeypatch, up: uh.FakeUpstream, name: str, args: dict[str, Any]) -> Any:
    uh.install(monkeypatch, up)
    call_args = tool_args.generated_args(TOOLS[name])
    call_args.update(args)
    return uh.result_payload(await server.mcp.call_tool(name, call_args))


# --------------------------------------------------------------------------- (1)
async def test_a_tool_without_a_dry_run_argument_refuses_it_before_any_request(monkeypatch):
    monkeypatch.setenv("UNIFI_FAMILY_ALLOW", "all")
    up = uh.FakeUpstream(replay_recordings=False)
    uh.install(monkeypatch, up)
    names = [name for name in TOOLS if not _declares_dry_run(name)]
    assert len(names) > 100
    forwarded = []
    for name in names:
        before = len(up.served)
        call_args = {**tool_args.generated_args(TOOLS[name]), "dry_run": True}
        with pytest.raises(ToolError, match=r"dry_run: not a parameter of this tool"):
            await server.mcp.call_tool(name, call_args)
        if len(up.served) != before:
            forwarded.append(name)
    assert forwarded == []


def _dry_run_tools() -> list[str]:
    return sorted(name for name in TOOLS if _declares_dry_run(name))


def test_the_dry_run_tool_set_includes_the_mac_table_query():
    assert "query_switch_mac_tables" in _dry_run_tools()
    assert "update_switch_port_overrides" in _dry_run_tools()


@lazy_parametrize("name", _dry_run_tools)
async def test_a_declared_dry_run_argument_is_honoured_and_never_sent(monkeypatch, name):
    up = uh.FakeUpstream(replay_recordings=False)
    result = await _call(monkeypatch, up, name, {"dry_run": True})
    assert _writes(up) == []
    assert [s for s in up.served if _carries_dry_run(s)] == []
    assert '"dryRun": true' in json.dumps(result), result
    await server._client.close()


# --------------------------------------------------------------------------- (2)
def _mac_posts(up: uh.FakeUpstream) -> list[uh.Served]:
    return [s for s in up.served if s.method == "POST" and s.path.endswith(MAC_TABLES)]


@pytest.mark.parametrize(
    ("args", "body"),
    [
        ({"queries": [{"mac": MAC, "ports": [1]}]}, [{"mac": MAC, "ports": [1]}]),
        ({"query": {"mac": MAC, "ports": [1, 2]}}, [{"mac": MAC, "ports": [1, 2]}]),
        ({"query": {"future": {"nested": [7]}}}, {"future": {"nested": [7]}}),
    ],
)
async def test_mac_table_dry_run_previews_the_post_and_sends_nothing(monkeypatch, args, body):
    up = uh.FakeUpstream(replay_recordings=False)
    uh.install(monkeypatch, up)
    call = {"host": uh.HOST, "site": uh.SITE, **args, "dry_run": True}
    result = uh.result_payload(await server.mcp.call_tool("query_switch_mac_tables", call))
    assert is_dry_run_preview(result), result
    assert result["preview"]["method"] == "POST"
    assert result["preview"]["path"].endswith(MAC_TABLES)
    assert result["preview"]["body"] == body
    assert _mac_posts(up) == []
    assert _writes(up) == []
    await server._client.close()


async def test_mac_table_query_without_dry_run_is_sent_unchanged(monkeypatch):
    up = uh.FakeUpstream(replay_recordings=False)
    uh.install(monkeypatch, up)
    call = {"host": uh.HOST, "site": uh.SITE, "queries": [{"mac": MAC, "ports": [1]}]}
    await server.mcp.call_tool("query_switch_mac_tables", call)
    [post] = _mac_posts(up)
    assert post.sent_json == [{"mac": MAC, "ports": [1]}]
    await server._client.close()


@pytest.mark.parametrize("value", [True, False])
@pytest.mark.parametrize(
    ("args", "where"),
    [
        (
            {"queries": [{"mac": MAC, "ports": [1]}, {"mac": MAC, "ports": [2], "dry_run": "V"}]},
            "query[1]",
        ),
        ({"query": {"mac": MAC, "ports": [1], "dry_run": "V"}}, "query[0]"),
        ({"query": {"future": 1, "dry_run": "V"}}, "query"),
    ],
)
async def test_a_dry_run_key_inside_the_mac_table_body_is_refused_before_any_request(
    monkeypatch, args, where, value
):
    args = json.loads(json.dumps(args).replace('"V"', json.dumps(value)))
    up = uh.FakeUpstream(replay_recordings=False)
    uh.install(monkeypatch, up)
    call = {"host": uh.HOST, "site": uh.SITE, **args}
    with pytest.raises(ToolError) as info:
        await server.mcp.call_tool("query_switch_mac_tables", call)
    message = str(info.value)
    assert f"'{where}' carries dry_run" in message
    assert "pass dry_run=true beside host and site" in message
    assert up.served == []
    start = re.search(r"'query(\[\d+\])?' carries dry_run", message)
    assert start is not None, message
    entry = refusals.classify(message[start.start() :])
    assert entry is not None and entry.id == "mac-table-query-dry-run"
    await server._client.close()


# --------------------------------------------------------------------------- (3)
PORT_TABLE = [{"port_idx": n, "op_mode": "switch"} for n in range(1, 9)]
NET = "000000000000000000000077"


def _switch(voice: str = NET, native: str = NET) -> uh.FakeUpstream:
    up = uh.FakeUpstream(replay_recordings=False)
    up.overlay.update(
        {
            "port_table": copy.deepcopy(PORT_TABLE),
            "port_overrides": [
                {
                    "port_idx": 2,
                    "name": "phone",
                    "voice_networkconf_id": voice,
                    "native_networkconf_id": native,
                },
            ],
        }
    )
    return up


def _puts(up: uh.FakeUpstream) -> list[uh.Served]:
    return [s for s in up.served if s.method == "PUT"]


@pytest.mark.parametrize("field", _NETWORK_SCALARS)
@pytest.mark.parametrize("dry_run", [False, True])
async def test_an_empty_networkconf_id_clears_the_switch_port_network(monkeypatch, field, dry_run):
    up = _switch()
    uh.install(monkeypatch, up)
    call = {
        "host": uh.HOST,
        "site": uh.SITE,
        "device": uh.ARG_MAC,
        "ports": [{"port_idx": 2, field: ""}],
        "dry_run": dry_run,
    }
    result = uh.result_payload(await server.mcp.call_tool("update_switch_port_overrides", call))
    if dry_run:
        assert _puts(up) == []
        body = result["preview"]["body"]
    else:
        [put] = _puts(up)
        body = put.sent_json
    [port] = [row for row in body["port_overrides"] if row["port_idx"] == 2]
    assert port[field] == ""
    await server._client.close()


async def test_an_unknown_networkconf_id_is_still_refused_listing_the_networks(monkeypatch):
    up = _switch()
    uh.install(monkeypatch, up)
    call = {
        "host": uh.HOST,
        "site": uh.SITE,
        "device": uh.ARG_MAC,
        "ports": [{"port_idx": 2, "voice_networkconf_id": "not-a-network"}],
    }
    with pytest.raises(ToolError, match=r"Unknown voice_networkconf_id 'not-a-network'"):
        await server.mcp.call_tool("update_switch_port_overrides", call)
    assert _puts(up) == []
    await server._client.close()


@pytest.mark.parametrize("field", _NETWORK_LISTS)
async def test_an_empty_string_inside_a_network_list_is_not_widened(monkeypatch, field):
    up = _switch()
    uh.install(monkeypatch, up)
    call = {
        "host": uh.HOST,
        "site": uh.SITE,
        "device": uh.ARG_MAC,
        "ports": [{"port_idx": 2, field: [""]}],
    }
    with pytest.raises(ToolError, match=rf"Unknown {field} ''"):
        await server.mcp.call_tool("update_switch_port_overrides", call)
    assert _puts(up) == []
    await server._client.close()


@pytest.mark.parametrize("field", _NETWORK_SCALARS)
async def test_a_null_networkconf_id_says_how_to_clear_it(monkeypatch, field):
    up = _switch()
    uh.install(monkeypatch, up)
    call = {
        "host": uh.HOST,
        "site": uh.SITE,
        "device": uh.ARG_MAC,
        "ports": [{"port_idx": 2, field: None}],
    }
    with pytest.raises(ToolError, match=r'or send "" to clear it'):
        await server.mcp.call_tool("update_switch_port_overrides", call)
    assert up.served == []
    await server._client.close()


@pytest.mark.parametrize("field", _NETWORKCONF_SINGLE_ID_FIELDS)
async def test_port_profile_tools_send_an_empty_networkconf_id_verbatim(monkeypatch, field):
    """Parity: the port profile tools already pass "" through; keep that pinned."""
    up = uh.FakeUpstream(replay_recordings=False)
    await _call(monkeypatch, up, "update_port_profile", {"payload": {field: ""}})
    [put] = _puts(up)
    assert put.sent_json[field] == ""
    await server._client.close()
