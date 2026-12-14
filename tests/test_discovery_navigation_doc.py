"""Run the fenced dual-mode navigation helper of docs/TOOL-USAGE.md against hermetic adapters.

The helper is documentation a client copies, so the test runs the block as written: both tool
modes, direct and gateway-prefixed names, structured and text results, and every way a catalog,
an inventory, a schema or a result can be wrong. A read helper must never dispatch a write.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOC = "docs/TOOL-USAGE.md"
META = ("search_tools", "describe_tool", "call_read_tool", "call_write_tool", "list_tool_families")
PREFIX = "unifi-fabric-"
CUSTOM_PREFIX = "gateway-a-"
FOREIGN_PREFIX = "other-fabric-"
SCHEMA = {
    "name": "list_hosts",
    "description": "Hosts",
    "inputSchema": {"type": "object", "properties": {}},
    "annotations": {"readOnlyHint": True},
}


def helper_source() -> str:
    text = (ROOT / DOC).read_text()
    fence = chr(96) * 3
    match = re.search(
        fence + r"python\n(# executable dual-mode navigation.*?\n)" + fence, text, re.S
    )
    assert match, "executable helper missing"
    return match.group(1)


@pytest.fixture
def navigation():
    """The documented helper, called with the server's prefix when it is not the default."""
    namespace = {}
    exec(compile(helper_source(), DOC, "exec"), namespace)  # noqa: S102 -- the documented block
    helper = namespace["navigate_read"]
    assert namespace["GATEWAY_PREFIX"] == PREFIX

    def run(server, target, arguments=None):
        if server.prefix in ("", PREFIX):
            return helper(server, target, arguments)
        return helper(server, target, arguments, prefix=server.prefix)

    run.helper = helper
    return run


class FakeServer:
    def __init__(self, mode="discovery", prefix="", wire="structured"):
        self.mode, self.prefix, self.wire = mode, prefix, wire
        self.calls = []
        self.names = list(META) if mode == "discovery" else ["list_hosts"]
        self.matches = [{"name": "list_hosts", "description": "Hosts"}]
        self.schema = dict(SCHEMA)
        self.result = {
            "content": [{"type": "text", "text": "hosts"}],
            "structuredContent": {"hosts": []},
            "isError": False,
        }
        self.failure = None
        self.list_failure = None

    def exposed(self, name):
        return self.prefix + name.replace("_", "-") if self.prefix else name

    def list_tools(self):
        if self.list_failure:
            raise self.list_failure
        return [dict(SCHEMA, name=self.exposed(n)) for n in self.names]

    def envelope(self, value, search=False):
        if self.wire == "text":
            return {"content": [{"type": "text", "text": json.dumps(value)}], "isError": False}
        return {"structuredContent": {"result": value} if search else value, "isError": False}

    def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        if self.failure and name == self.exposed(self.failure[0]):
            value = self.failure[1]
            if isinstance(value, Exception):
                raise value
            return value
        if self.mode == "full":
            assert name == self.exposed("list_hosts")
            return self.result
        if name == self.exposed("search_tools"):
            assert arguments == {"query": "", "limit": None}
            return self.envelope(self.matches, search=True)
        if name == self.exposed("describe_tool"):
            assert arguments == {"name": "list_hosts"}
            return self.envelope(self.schema)
        if name == self.exposed("call_read_tool"):
            assert arguments == {"name": "list_hosts", "arguments": {"offset": 0}}
            return self.result
        raise AssertionError("Unexpected tool call: " + name)


@pytest.mark.parametrize("mode", ["full", "discovery"])
@pytest.mark.parametrize("prefix", ["", PREFIX, CUSTOM_PREFIX])
@pytest.mark.parametrize("wire", ["structured", "text"])
def test_dual_mode_original_result(navigation, mode, prefix, wire):
    server = FakeServer(mode, prefix, wire)
    assert navigation(server, "list_hosts", {"offset": 0}) is server.result
    expected = (
        ["list_hosts"] if mode == "full" else ["search_tools", "describe_tool", "call_read_tool"]
    )
    assert [n for n, _ in server.calls] == [server.exposed(n) for n in expected]
    assert server.calls[-1][1] == (
        {"offset": 0} if mode == "full" else {"name": "list_hosts", "arguments": {"offset": 0}}
    )
    assert not any("write" in n for n, _ in server.calls)


@pytest.mark.parametrize(
    "names",
    [META[:-1], META + ("list_hosts",), META + (META[0],), ("search_tools", "list_hosts")],
)
@pytest.mark.parametrize("prefix", ["", PREFIX, CUSTOM_PREFIX])
def test_malformed_meta_catalog_rejected(navigation, names, prefix):
    server = FakeServer(prefix=prefix)
    server.names = names
    with pytest.raises(RuntimeError, match="five"):
        navigation(server, "list_hosts")
    assert server.calls == []


@pytest.mark.parametrize("mode", ["full", "discovery"])
def test_foreign_prefix_never_selected(navigation, mode):
    server = FakeServer(mode, FOREIGN_PREFIX)
    with pytest.raises(RuntimeError, match="absent"):
        navigation.helper(server, "list_hosts")
    assert server.calls == []


@pytest.mark.parametrize("mode", ["full", "discovery"])
def test_custom_prefix_is_not_selected_by_the_default(navigation, mode):
    server = FakeServer(mode, CUSTOM_PREFIX)
    with pytest.raises(RuntimeError, match="absent"):
        navigation.helper(server, "list_hosts")
    assert server.calls == []


def test_empty_prefix_is_refused_before_any_call(navigation):
    server = FakeServer("full", PREFIX)
    with pytest.raises(RuntimeError, match="prefix"):
        navigation.helper(server, "list_hosts", None, prefix="")
    assert server.calls == []


@pytest.mark.parametrize(
    "matches",
    [
        [],
        [{"name": "other"}],
        {"matches": [{"name": "list_hosts"}]},
        ["list_hosts"],
        [{"name": 42}],
    ],
)
def test_inventory_must_contain_native_target(navigation, matches):
    server = FakeServer()
    server.matches = matches
    with pytest.raises(RuntimeError):
        navigation(server, "list_hosts")
    assert len(server.calls) == 1


@pytest.mark.parametrize(
    "schema",
    [
        {"tool": SCHEMA},
        dict(SCHEMA, name="other"),
        dict(SCHEMA, inputSchema=None),
        dict(SCHEMA, annotations=None),
        dict(SCHEMA, annotations={"readOnlyHint": False}),
    ],
)
def test_full_describe_schema_required(navigation, schema):
    server = FakeServer()
    server.schema = schema
    with pytest.raises(RuntimeError, match="schema"):
        navigation(server, "list_hosts")
    assert len(server.calls) == 2


ERRORS = [
    {"isError": True, "content": []},
    {"jsonrpc": "2.0", "error": {"code": -32000, "message": "failed"}},
    {"structuredContent": {"success": False}},
    {"structuredContent": {"result": {"error": "failed"}}},
    {"content": [{"type": "text", "text": '{"success": false}'}]},
    {
        "structuredContent": {"hosts": []},
        "content": [{"type": "text", "text": '{"error": "failed"}'}],
    },
    RuntimeError("HTTP adapter raised"),
]
STAGES = ["search_tools", "describe_tool", "call_read_tool"]


@pytest.mark.parametrize("stage", STAGES)
@pytest.mark.parametrize("failure", ERRORS)
def test_failure_at_every_discovery_stage(navigation, stage, failure):
    server = FakeServer()
    server.failure = (stage, failure)
    with pytest.raises(RuntimeError):
        navigation(server, "list_hosts", {"offset": 0})
    assert len(server.calls) == STAGES.index(stage) + 1


@pytest.mark.parametrize("failure", ERRORS)
def test_full_read_errors(navigation, failure):
    server = FakeServer("full", PREFIX)
    server.failure = ("list_hosts", failure)
    with pytest.raises(RuntimeError):
        navigation(server, "list_hosts")


@pytest.mark.parametrize(
    "failure",
    [RuntimeError("tools/list HTTP failure"), RuntimeError("tools/list JSONRPC failure")],
)
def test_list_transport_failure(navigation, failure):
    server = FakeServer()
    server.list_failure = failure
    with pytest.raises(RuntimeError):
        navigation(server, "list_hosts")
    assert server.calls == []


@pytest.mark.parametrize("mode", ["full", "discovery"])
def test_read_only_guard(navigation, mode):
    server = FakeServer(mode)
    server.schema["annotations"] = {"readOnlyHint": False}
    if mode == "full":
        server.list_tools = lambda: [server.schema]
    with pytest.raises(RuntimeError, match="read-only"):
        navigation(server, "list_hosts")
    assert not any("write" in n for n, _ in server.calls)


@pytest.mark.parametrize("target", ["unifi-fabric-list-hosts", "list-hosts", "../list_hosts"])
def test_target_must_be_native(navigation, target):
    server = FakeServer()
    with pytest.raises(RuntimeError, match="native"):
        navigation(server, target)
    assert server.calls == []


@pytest.mark.parametrize("mode", ["full", "discovery"])
def test_gateway_names_must_use_exact_hyphen_slugs(navigation, mode):
    server = FakeServer(mode, PREFIX)
    server.exposed = lambda name: PREFIX + name
    with pytest.raises(RuntimeError, match="absent"):
        navigation(server, "list_hosts")
    assert server.calls == []


@pytest.mark.parametrize("mode", ["full", "discovery"])
@pytest.mark.parametrize("prefix", ["", PREFIX, CUSTOM_PREFIX])
def test_mixed_federated_catalog_ignores_unrelated_tools(navigation, mode, prefix):
    server = FakeServer(mode, prefix)
    fabric_list = server.list_tools
    unrelated = [
        dict(SCHEMA, name="memory-search-tools", annotations={"readOnlyHint": False}),
        dict(SCHEMA, name=FOREIGN_PREFIX + "search-tools"),
        dict(SCHEMA, name="memory-recall"),
        dict(SCHEMA, name="memory-describe-tool"),
        dict(SCHEMA, name="get_memory"),
        dict(SCHEMA, name="memory_recall"),
        dict(SCHEMA, name="foreign"),
    ]
    server.list_tools = lambda: fabric_list() + unrelated
    assert navigation(server, "list_hosts", {"offset": 0}) is server.result
    expected = (
        ["list_hosts"] if mode == "full" else ["search_tools", "describe_tool", "call_read_tool"]
    )
    assert [name for name, _ in server.calls] == [server.exposed(name) for name in expected]


@pytest.mark.parametrize("mode", ["full", "discovery"])
@pytest.mark.parametrize("prefix", ["", PREFIX, CUSTOM_PREFIX])
def test_delete_network_rejected_before_read_dispatch(navigation, mode, prefix):
    server = FakeServer(mode, prefix)
    schema = dict(SCHEMA, name="delete_network", annotations={"readOnlyHint": False})
    if mode == "full":
        server.list_tools = lambda: [dict(schema, name=server.exposed("delete_network"))]
    else:
        server.matches = [{"name": "delete_network", "description": "Delete network"}]

        def metadata(name, arguments):
            server.calls.append((name, arguments))
            if name == server.exposed("search_tools"):
                return server.envelope(server.matches, search=True)
            if name == server.exposed("describe_tool"):
                assert arguments == {"name": "delete_network"}
                return server.envelope(schema)
            raise AssertionError("read helper dispatched a write")

        server.call_tool = metadata
    with pytest.raises(RuntimeError, match=r"read-only.*(write|call_write_tool)|write.*read"):
        navigation(server, "delete_network", {"network_id": "test"})
    dispatched = [
        name
        for name, _ in server.calls
        if name not in {server.exposed("search_tools"), server.exposed("describe_tool")}
    ]
    assert dispatched == [], "metadata lookup is allowed; target dispatch must be zero"
