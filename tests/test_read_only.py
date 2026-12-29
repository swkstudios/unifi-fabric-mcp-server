"""Tests for the global opt-in read-only switch (``UNIFI_WRITE_POLICY``).

Covers three properties:

1. **Default OFF is byte-identical.** With the switch unset (or falsey) the write
   dispatch path reaches the HTTP transport exactly as before — the guard is a
   no-op, so existing behaviour is unchanged.
2. **ON refuses every write, before any upstream write, with an actionable message.**
   The guard lives at the single client chokepoint, so POST/PUT/PATCH/DELETE are
   refused and nothing is sent; reads (GET and the read-POST ``/stat`` / ISP-metrics
   query endpoints) still work. The generic connector relay refuses up-front.
3. **Coverage is systematic, not hand-picked.** The write/action tool set is derived
   from source (:mod:`unifi_fabric._read_only_audit`); this suite asserts the central
   guard refuses every verb every derived write tool can issue. A new write tool that
   routed its mutation outside the guard would make the coverage assertion fail.
"""

from __future__ import annotations

import ast
import asyncio
import importlib
import inspect
import linecache
import pathlib
import sys
import textwrap
from collections.abc import Iterator
from pathlib import Path
from types import FunctionType, ModuleType, SimpleNamespace

import httpx
import pytest
import respx
from httpx import Response

from unifi_fabric import _read_only_audit as audit
from unifi_fabric import read_only, server
from unifi_fabric import read_post_routes as rp
from unifi_fabric._read_only_audit import (
    derive_write_tools,
    is_destructive,
    reaches_upstream,
    write_verbs_for,
)
from unifi_fabric.client import UniFiClient
from unifi_fabric.client import is_write_request as client_is_write_request
from unifi_fabric.config import Settings
from unifi_fabric.families.connector import connector
from unifi_fabric.read_only import AreaOptOutError, ReadOnlyModeError, is_write_request

BASE = "https://api.ui.com"


@pytest.fixture
def client() -> UniFiClient:
    return UniFiClient(Settings(api_key="sk-test"))


def _registered_tools() -> list:
    res = server.mcp.list_tools()
    if inspect.isawaitable(res):
        res = asyncio.run(res)
    return list(res)


# ---------------------------------------------------------------------------
# is_read_only() parsing — opt-in, default OFF
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "allow", "confirm", "dry-run"])
def test_default_off(monkeypatch, value):
    # Only ``deny`` is read-only: unset (the default ``allow``), ``allow``, ``confirm`` and
    # ``dry-run`` (a preview, not a refusal) are not.
    if value is None:
        monkeypatch.delenv(read_only.ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(read_only.ENV_VAR, value)
    assert read_only.is_read_only() is False


def test_deny_is_on(monkeypatch):
    monkeypatch.setenv(read_only.ENV_VAR, "deny")
    assert read_only.is_read_only() is True


def test_blank_value_fails_closed(monkeypatch):
    # Settings drops a blank environment value; the call-time reader does not: a blank
    # UNIFI_WRITE_POLICY is not a policy, so every write is denied.
    monkeypatch.setenv(read_only.ENV_VAR, "")
    assert read_only.is_read_only() is True


@pytest.mark.parametrize(
    "value", ["1", "true", "TRUE", "yes", "on", "f", "N", " n ", "0", "Deny", "enabled"]
)
def test_malformed_value_fails_closed_and_names_the_variable(monkeypatch, value, capsys):
    # The retired boolean spellings and any other malformed value are not a policy:
    # Settings refuses them at startup naming the variable, and the call-time reader fails
    # closed (every write denied) instead of guessing that the switch is off.
    monkeypatch.setenv(read_only.ENV_VAR, value)
    with pytest.raises(ValueError, match=read_only.ENV_VAR):
        Settings(api_key="sk-test")
    assert read_only.is_read_only() is True


@pytest.mark.parametrize(
    "method,path,is_write",
    [
        ("GET", "/v1/hosts", False),
        ("POST", "/v1/connector/consoles/h/proxy/network/integration/v1/sites/s/networks", True),
        ("PUT", "/anything", True),
        ("PATCH", "/anything", True),
        ("DELETE", "/anything", True),
        # read-POST families stay reads
        ("POST", "/v1/connector/consoles/h/proxy/network/api/s/default/stat/report/5m.site", False),
        ("POST", "/v1/isp-metrics/5m/query", False),
        ("POST", "/v1/connector/consoles/h/proxy/network/api/s/default/stat/session", False),
        # route-exact: a bare /stat, an unlisted stat route or a trailing slash is a write
        ("POST", "/v1/connector/consoles/h/proxy/network/api/s/default/stat", True),
        ("POST", "/v1/connector/consoles/h/proxy/network/api/s/default/stat/", True),
        ("POST", "/v1/connector/consoles/h/proxy/network/api/s/default/stat/sta", True),
        ("POST", "/v1/isp-metrics/1h/query/", True),
        ("POST", "/v1/isp-metrics/5m/query?x=1", False),
        # only the isp-metrics query is a read: any other /isp-metrics/ POST is a write
        ("POST", "/v1/isp-metrics/5m", True),
        ("POST", "/v1/isp-metrics/5m/query/extra", True),
        ("POST", "/v1/isp-metrics/export", True),
        # "/stat" must be a whole segment
        ("POST", "/v1/connector/consoles/h/proxy/network/api/s/default/status", True),
        # ... and the site's own stat namespace: the Classic command cmd/stat
        # ({"cmd": "reset-dpi"}) resets counters and is a write
        ("POST", "/v1/connector/consoles/h/proxy/network/api/s/default/cmd/stat", True),
        ("POST", "/v1/connector/consoles/h/proxy/network/api/s/default/cmd/stat/", True),
        ("POST", "/v1/connector/consoles/h/proxy/network/v2/api/site/default/stat", True),
        ("POST", "/v1/connector/consoles/h/proxy/network/api/s/default/rest/stat", True),
        ("PUT", "/v1/connector/consoles/h/proxy/network/api/s/default/stat", True),
    ],
)
def test_is_write_request(method, path, is_write):
    assert read_only.is_write_request(method, path) is is_write
    # one classifier: the client's dry-run/audit decision is the same function
    assert client_is_write_request(method, path) is is_write


def test_client_uses_the_read_only_classifier():
    assert client_is_write_request is read_only.is_write_request


@pytest.mark.parametrize(
    "path",
    [
        "/v1/connector/consoles/h/proxy/network/api/s/default/stat/session",
        "/v1/connector/consoles/h/proxy/network/api/s/default/stat/report/hourly.site",
        "/v1/isp-metrics/5m/query",
    ],
)
def test_guard_allows_read_posts_under_read_only(monkeypatch, path):
    monkeypatch.setenv(read_only.ENV_VAR, "deny")
    read_only.guard_request("POST", path)  # no raise


@pytest.mark.parametrize("path", ["/v1/isp-metrics/5m", "/v1/isp-metrics/export"])
def test_guard_refuses_non_query_isp_metrics_posts_under_read_only(monkeypatch, path):
    monkeypatch.setenv(read_only.ENV_VAR, "deny")
    with pytest.raises(read_only.ReadOnlyModeError):
        read_only.guard_request("POST", path)


# ---------------------------------------------------------------------------
# Default OFF: write dispatch byte-identical (transport is reached)
# ---------------------------------------------------------------------------


@respx.mock
@pytest.mark.asyncio
async def test_write_proceeds_when_off(client, monkeypatch):
    monkeypatch.delenv(read_only.ENV_VAR, raising=False)
    route = respx.post(f"{BASE}/v1/sites/s/networks").mock(
        return_value=Response(200, json={"ok": 1})
    )
    resp = await client.request("POST", "/v1/sites/s/networks", json={"name": "vlan"})
    assert route.called
    sent = route.calls[0].request
    # Byte-identical dispatch: method, url and body are untouched by the (off) guard.
    assert sent.method == "POST"
    assert str(sent.url) == f"{BASE}/v1/sites/s/networks"
    assert sent.content == httpx.Request("POST", "x", json={"name": "vlan"}).content
    assert resp.status_code == 200


@respx.mock
@pytest.mark.asyncio
async def test_read_proceeds_when_on(client, monkeypatch):
    monkeypatch.setenv(read_only.ENV_VAR, "deny")
    route = respx.get(f"{BASE}/v1/hosts").mock(return_value=Response(200, json={"data": []}))
    await client.request("GET", "/v1/hosts")
    assert route.called


@respx.mock
@pytest.mark.asyncio
async def test_read_post_proceeds_when_on(client, monkeypatch):
    monkeypatch.setenv(read_only.ENV_VAR, "deny")
    stat = respx.post(
        f"{BASE}/v1/connector/consoles/h/proxy/network/api/s/default/stat/report/5m.site"
    ).mock(return_value=Response(200, json={"data": []}))
    isp = respx.post(f"{BASE}/v1/isp-metrics/5m/query").mock(
        return_value=Response(200, json={"data": []})
    )
    await client.request(
        "POST",
        "/v1/connector/consoles/h/proxy/network/api/s/default/stat/report/5m.site",
        json={"attrs": []},
    )
    await client.request("POST", "/v1/isp-metrics/5m/query", json={})
    assert stat.called and isp.called


# ---------------------------------------------------------------------------
# ON: every write verb refused before any upstream call
# ---------------------------------------------------------------------------


@respx.mock
@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_write_verb_refused_when_on(client, monkeypatch, method):
    monkeypatch.setenv(read_only.ENV_VAR, "deny")
    route = respx.route(method=method).mock(return_value=Response(200, json={}))
    with pytest.raises(ReadOnlyModeError) as exc:
        await client.request(method, "/v1/sites/s/networks", json={"x": 1})
    msg = str(exc.value)
    assert read_only.ENV_VAR in msg
    assert "environment:" in msg  # names where the switch lives (compose)
    assert "unset" in msg  # how to disable
    assert not route.called  # zero upstream writes


@pytest.mark.asyncio
async def test_connector_relay_refuses_before_network(monkeypatch):
    """The generic write relay refuses up-front, before resolving or reading anything."""
    monkeypatch.setenv(read_only.ENV_VAR, "deny")

    class _BoomClient:
        async def request(self, *a, **k):  # pragma: no cover - must never run
            raise AssertionError("upstream call made under read-only")

    class _BoomRegistry:
        async def resolve_key_for_host(self, *a, **k):  # pragma: no cover
            raise AssertionError("registry resolution under read-only")

    with pytest.raises(ReadOnlyModeError) as exc:
        await connector.connector_write(
            _BoomClient(),
            _BoomRegistry(),
            "host",
            "POST",
            "network/integration/v1/sites/s/networks",
            body={"n": 1},
        )
    assert read_only.ENV_VAR in str(exc.value)


# ---------------------------------------------------------------------------
# Precedence: read-only WINS over dry-run (no upstream call either way)
# ---------------------------------------------------------------------------


@respx.mock
@pytest.mark.asyncio
async def test_read_only_precedence_over_dry_run(monkeypatch):
    """With a dry-run global policy AND a deny exception, deny wins: refuse, no preview, no call.

    The global ``UNIFI_WRITE_POLICY=dry-run`` and the ``family:network=deny`` exception of
    ``UNIFI_WRITE_EXCEPTIONS`` both intercept writes at the single ``UniFiClient.request``
    chokepoint. The strictest wins (allow < dry-run < deny): the guard runs first, so a write
    raises the actionable refusal rather than returning a dry-run preview, and no upstream
    request is made under either setting. This pins that precedence so a future reorder of
    the chokepoint cannot silently turn a refusal into a dry-run "success".
    """
    monkeypatch.setenv("UNIFI_WRITE_POLICY", "dry-run")
    monkeypatch.setenv("UNIFI_WRITE_EXCEPTIONS", "family:network=deny")
    dry_run_client = UniFiClient(Settings(api_key="sk-test"))
    assert dry_run_client.dry_run is True  # the dry-run policy is genuinely active
    path = "/v1/connector/consoles/h/proxy/network/integration/v1/sites/s/networks"
    route = respx.post(f"{BASE}{path}").mock(return_value=Response(200, json={}))
    with pytest.raises(AreaOptOutError) as exc:
        await dry_run_client.request("POST", path, json={"x": 1})
    # The refusal is the area's denial, not a preview.
    assert "family:network=deny" in exc.value.env
    assert not route.called  # zero upstream traffic from either setting


# ---------------------------------------------------------------------------
# Systematic enumeration: the guard covers the FULL derived write-tool set
# ---------------------------------------------------------------------------

# Floor: the 0.7.0 catalog derives well over 100 write/action tools. A regression
# that silently drops the whole set (e.g. classifier returns empty) fails here.
_WRITE_TOOL_FLOOR = 100

#: Read-named tools whose only upstream route is a POST that is not on the read-POST
#: allowlist, so they are writes by rule (the controller issues something on each call).
READ_NAMED_POST_WRITES = frozenset(
    {
        "get_remote_access_turn_credentials",
        # NET-B read-named query POSTs (not on the read-POST allowlist, so writes).
        "get_system_log",
        "list_network_events",
        "list_ips_events",
        "list_guests",
        # Classic query commands (cmd/lte check-subscription, cmd/mbb
        # read-inactive-slot-sim-card) and v2 query POSTs (sites/overview, the multicast
        # clients/history queries, the rolling-upgrade time estimate) not on the read-POST
        # allowlist; their descriptions say UNIFI_WRITE_POLICY refuses them.
        "get_lte_subscription_status",
        "get_inactive_sim_slot",
        "get_sites_overview",
        "get_multicast_insights",
        "get_rolling_upgrade_plan",
    }
)


def test_write_tool_set_is_nonempty_and_systematic():
    tools = _registered_tools()
    writes = audit.derive_write_tools(tools)
    assert len(writes) >= _WRITE_TOOL_FLOOR
    # Names do not override the route classifier: these query POSTs are unallowlisted.
    read_named = {
        w for w in writes if w.startswith(("list_", "get_", "search_", "collect_", "compare_"))
    }
    assert read_named - READ_NAMED_POST_WRITES == set()
    # The Classic read commands (read_post_routes.READ_COMMANDS) are reads, not writes.
    read_commands = {name for command in rp.READ_COMMANDS for name in command.tools}
    assert read_commands == {"list_backups", "list_device_firmware", "get_speedtest_status"}
    assert read_commands.isdisjoint(writes)


def test_source_analysis_reuses_syntax_across_fresh_registered_callables(monkeypatch):
    def register():
        async def write(client):
            return await client.post("/synthetic")

        return write

    first, second = register(), register()
    assert first is not second
    original = audit.ast.parse
    parses = 0

    def counted(source):
        nonlocal parses
        if "/synthetic" in source:
            parses += 1
        return original(source)

    monkeypatch.setattr(audit.ast, "parse", counted)
    for fn in (first, second):
        assert audit.derive_write_tools([SimpleNamespace(name="write", fn=fn)]) == {"write"}
    # A different callable/catalog recomputes classification, but reuses syntax.
    assert parses == 1


def test_source_cache_separates_equal_code_from_different_sources(monkeypatch):
    sources = {
        "first_synthetic.py": "def call(client):\n    return client.get()  # client.post()\n",
        "second_synthetic.py": "def call(client):\n    return client.get()  # client.read()\n",
    }
    functions = []
    for filename, source in sources.items():
        code = compile(source, filename, "exec").co_consts[0]
        functions.append(FunctionType(code, {}))
    assert functions[0].__code__ == functions[1].__code__
    original = inspect.getsource

    def getsource(source):
        return sources.get(getattr(source, "co_filename", None)) or original(source)

    monkeypatch.setattr(inspect, "getsource", getsource)
    assert audit.derive_write_tools([SimpleNamespace(name="call", fn=functions[0])]) == {"call"}
    assert audit.derive_write_tools([SimpleNamespace(name="call", fn=functions[1])]) == set()
    # Virtual sources can change without stat metadata or even a new code object.
    sources["first_synthetic.py"] = sources["second_synthetic.py"]
    fresh = FunctionType(functions[0].__code__, {})
    assert audit.derive_write_tools([SimpleNamespace(name="call", fn=fresh)]) == set()


def test_source_cache_recomputes_when_source_file_changes(tmp_path):
    path = tmp_path / "reloaded.py"

    def load(comment):
        source = f"def call(client):\n    return client.get()  # {comment}\n"
        path.write_text(source)
        # Equal-length rapid writes can keep the line cache's mtime/size key.
        # Ensure inspect supplies the changed text this regression intends to test.
        linecache.cache.pop(str(path), None)
        code = compile(source, str(path), "exec").co_consts[0]
        return FunctionType(code, {})

    first = load("client.post()")
    assert audit.derive_write_tools([SimpleNamespace(name="call", fn=first)]) == {"call"}
    second = load("client.read()")
    assert first.__code__ == second.__code__
    assert audit.derive_write_tools([SimpleNamespace(name="call", fn=second)]) == set()


def test_source_cache_resolves_current_helpers_and_function_markers(monkeypatch):
    async def read(client):
        return await client.get("/synthetic")

    async def write(client):
        return await client.post("/synthetic")

    read.__module__ = write.__module__ = "unifi_fabric.synthetic"

    def register():
        async def call(client):
            return await connector._source_cache_delegate(client)

        return call

    monkeypatch.setattr(connector, "_source_cache_delegate", read, raising=False)
    first = register()
    assert audit.derive_write_tools([SimpleNamespace(name="call", fn=first)]) == set()
    monkeypatch.setattr(connector, "_source_cache_delegate", write)
    second = register()
    assert first.__code__ == second.__code__
    assert audit.derive_write_tools([SimpleNamespace(name="call", fn=second)]) == {"call"}

    assert audit.write_verbs_for(read) == set()
    audit.state_changing_get(read)
    assert audit.write_verbs_for(read) == {"POST"}
    assert audit.write_verbs_for(write) == {"POST"}
    write.__unifi_read_post__ = True
    assert audit.write_verbs_for(write) == set()


def test_source_cache_preserves_unavailable_source_fallback(monkeypatch):
    async def write(client):
        return await client.post("/synthetic")

    write.__name__ = "connector_write"
    original = inspect.getsource

    def unavailable(source):
        if source == write.__code__:
            raise OSError("source temporarily unavailable")
        return original(source)

    monkeypatch.setattr(inspect, "getsource", unavailable)
    assert audit.write_verbs_for(write) == set()
    audit.state_changing_get(write)
    assert audit.write_verbs_for(write) == {"POST"}
    monkeypatch.setattr(inspect, "getsource", original)
    # Failed source lookups are not cached; the existing relay rule now applies.
    assert audit.write_verbs_for(write) == {"POST", "PUT", "PATCH", "DELETE"}


def test_derived_write_cache_reuses_catalog_without_sharing_mutable_results(monkeypatch):
    def read(client):
        return client.get("/read")

    def write(client):
        return client.post("/write")

    tools = [SimpleNamespace(name="read", fn=read), SimpleNamespace(name="write", fn=write)]
    expected = {name for name, verbs in audit.classify_tool_verbs(tools).items() if verbs}
    calls = []
    original = audit.write_verbs_for

    def counted(fn):
        calls.append(fn)
        return original(fn)

    monkeypatch.setattr(audit, "write_verbs_for", counted)
    assert audit.derive_write_tools(tools) == expected == {"write"}
    assert len(calls) == 2
    # Reordered/copied tool containers are the same catalog. Callers cannot poison it.
    result = audit.derive_write_tools(list(reversed(tools)))
    assert result == expected
    result.clear()
    assert audit.derive_write_tools(tools) == expected
    assert len(calls) == 2
    assert audit.derive_write_tools([tools[0]]) == set()
    assert len(calls) == 3
    assert audit.derive_write_tools(tools) == expected
    assert len(calls) == 3


def test_derived_write_cache_recomputes_changed_catalog(monkeypatch):
    def read(client):
        return client.get("/read")

    def write(client):
        return client.post("/write")

    calls = []
    original = audit.write_verbs_for

    def counted(fn):
        calls.append(fn)
        return original(fn)

    monkeypatch.setattr(audit, "write_verbs_for", counted)
    tool = SimpleNamespace(name="same_name", fn=read)
    assert audit.derive_write_tools([tool]) == set()
    assert len(calls) == 1
    tool.fn = write
    assert audit.derive_write_tools([tool]) == {"same_name"}
    assert len(calls) == 2
    tool.name = "renamed"
    assert audit.derive_write_tools([tool]) == {"renamed"}
    assert len(calls) == 3
    assert audit.derive_write_tools([]) == set()
    assert audit.derive_write_tools([SimpleNamespace(name="same_name", fn=read)]) == set()
    assert len(calls) == 3


async def _synthetic_post(client):
    return await client.post("/synthetic")


async def _synthetic_put(client):
    return await client.put("/synthetic")


async def _synthetic_patch(client):
    return await client.patch("/synthetic")


async def _synthetic_delete(client):
    return await client.delete("/synthetic")


async def _synthetic_post_multipart(client):
    return await client.post_multipart("/synthetic")


async def _synthetic_request_patch(client):
    return await client.request("PATCH", "/synthetic")


async def _synthetic_get(client):
    return await client.get("/synthetic")


@pytest.mark.parametrize(
    ("fn", "verbs"),
    [
        (_synthetic_post, {"POST"}),
        (_synthetic_put, {"PUT"}),
        (_synthetic_patch, {"PATCH"}),
        (_synthetic_delete, {"DELETE"}),
        (_synthetic_post_multipart, {"POST"}),
        (_synthetic_request_patch, {"PATCH"}),
        (_synthetic_get, set()),
    ],
)
def test_audit_classifies_each_write_call_form(fn, verbs):
    """The source audit finds every write call form, and a read stays a read: a verb the audit
    missed would drop its tools from the derived write set, and every check built on that set
    (annotations, the coverage test below) would agree with the omission."""
    assert audit.write_verbs_for(fn) == verbs


@pytest.fixture
def catalog_write_verbs() -> tuple[dict[str, set[str]], set[str]]:
    """The audit's verb map of the registered catalog and the write tools derived from it."""
    tools = _registered_tools()
    return audit.classify_tool_verbs(tools), audit.derive_write_tools(tools)


@respx.mock
@pytest.mark.asyncio
async def test_every_derived_write_verb_is_refused_by_the_guard(
    client, monkeypatch, catalog_write_verbs
):
    """The central guard refuses every verb that any derived write tool can issue.

    The verbs come from the audit's classification of the registered catalog (not a fixed
    list); each one is sent through the real client under ``UNIFI_WRITE_POLICY=deny`` on a
    non-read path and must be refused before any upstream call.
    """
    monkeypatch.setenv(read_only.ENV_VAR, "deny")
    verbmap, writes = catalog_write_verbs
    assert writes == {name for name, verbs in verbmap.items() if verbs}
    assert len(writes) >= _WRITE_TOOL_FLOOR
    issued = set().union(*(verbmap[name] for name in writes))
    assert issued and issued <= read_only.WRITE_METHODS, sorted(issued)
    refused: set[str] = set()
    for verb in sorted(issued):
        route = respx.route(method=verb).mock(return_value=Response(200, json={}))
        with pytest.raises(ReadOnlyModeError):
            await client.request(verb, "/v1/sites/s/networks", json={"x": 1})
        assert not route.called, f"{verb} reached the upstream under deny"
        refused.add(verb)
    unguarded = {
        name: sorted(verbmap[name] - refused) for name in writes if verbmap[name] - refused
    }
    assert unguarded == {}


# Outbound egress = building an httpx client or calling an httpx verb. References to httpx
# *exception types* (httpx.HTTPError) or response types are not egress.
_HTTPX_EGRESS = frozenset(
    {"AsyncClient", "Client", "stream", "request", "get", "post", "put", "patch", "delete"}
)

# Family modules allowed to build an httpx client or call an httpx verb, with the reason.
# None today: every family reaches the upstream through UniFiClient.
_HTTPX_EGRESS_EXCEPTIONS: dict[str, str] = {}


def _httpx_egress(source: str) -> list[str]:
    """The direct httpx egress in ``source``: ``httpx.<verb or client>`` through any import
    alias of the module, and ``from httpx import <verb or client>``."""
    tree = ast.parse(source)
    aliases: set[str] = set()
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases.update(
                a.asname or "httpx"
                for a in node.names
                if a.name == "httpx" or a.name.startswith("httpx.")
            )
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
            and (node.module == "httpx" or node.module.startswith("httpx."))
        ):
            if node.module == "httpx":
                aliases.update(a.asname or a.name for a in node.names if a.name.startswith("_"))
            found += [
                f"from {node.module} import {a.name}"
                for a in node.names
                if a.name in _HTTPX_EGRESS or a.name == "*"
            ]
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in _HTTPX_EGRESS:
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in aliases:
                found.append(ast.unparse(node))
    return found


def _families_with_httpx_egress(root: pathlib.Path) -> list[str]:
    """Every module under ``root`` (all families, subpackages included) with direct egress."""
    return [
        str(py.relative_to(root))
        for py in sorted(root.rglob("*.py"))
        if str(py.relative_to(root)) not in _HTTPX_EGRESS_EXCEPTIONS
        and _httpx_egress(py.read_text())
    ]


_FAMILIES_DIR = pathlib.Path(connector.__file__).parents[1]


def test_no_tool_issues_outbound_http_outside_client():
    """Anti-bypass: a new write must route through UniFiClient (where the guard lives).

    Any direct ``httpx`` egress in a tool module would sidestep the chokepoint, so a
    write added that way would escape read-only coverage. Forbid it in every family.
    """
    scanned = {py.relative_to(_FAMILIES_DIR).parts[0] for py in _FAMILIES_DIR.rglob("*.py")}
    families = {p.name for p in _FAMILIES_DIR.iterdir() if p.is_dir() and p.name != "__pycache__"}
    assert families and families <= scanned, f"families not scanned: {sorted(families - scanned)}"
    offenders = _families_with_httpx_egress(_FAMILIES_DIR)
    assert offenders == [], f"tool modules must not make outbound httpx calls directly: {offenders}"


@pytest.mark.parametrize(
    "source",
    [
        "import httpx\nhttpx.AsyncClient(timeout=5)\n",
        "import httpx\nasync def f():\n    return await httpx.post('https://x', json={})\n",
        "import httpx as h\nh.Client()\n",
        "from httpx import *\npost('https://x')\n",
        "import httpx._client as h\nh.Client()\n",
        "from httpx import _client as h\nh.Client()\n",
        "from httpx._client import Client\n",
        "import httpx._client\nhttpx._client.Client()\n",
        "from httpx import AsyncClient\n",
        "def f():\n    import httpx\n    return httpx.stream('GET', 'https://x')\n",
    ],
)
def test_httpx_egress_scanner_flags_direct_egress(source):
    assert _httpx_egress(source)


@pytest.mark.parametrize(
    "source",
    [
        "import httpx\ntry:\n    pass\nexcept httpx.HTTPError:\n    pass\n",
        "from httpx import HTTPError, Response\n",
        "# httpx.AsyncClient( in a comment\nx = 'httpx.post('\n",
        "import other\nother.get('x')\n",
    ],
)
def test_httpx_egress_scanner_passes_exception_types_and_text(source):
    assert _httpx_egress(source) == []


def test_httpx_egress_scan_flags_a_module_in_any_family(tmp_path):
    """Negative control for the directory scan: egress in a non-connector family is reported."""
    for family, body in {
        "connector": "import httpx\n",
        "vpn": "import httpx\nhttpx.AsyncClient()\n",
        "protect": "from httpx import AsyncClient\n",
        "network": "import httpx\nhttpx.get('https://x')\n",
    }.items():
        (tmp_path / family / "sub").mkdir(parents=True)
        (tmp_path / family / "sub" / "mod.py").write_text(body)
    assert _families_with_httpx_egress(tmp_path) == [
        "network/sub/mod.py",
        "protect/sub/mod.py",
        "vpn/sub/mod.py",
    ]


def test_classic_firewall_rule_post_is_a_write() -> None:
    assert is_write_request("POST", "/ea/sites/default/rest/firewallrule") is True


# ---- Folded from tests/test_r073_beta10_read_only_audit.py: The derived write-tool audit follows
#   deeper attribute chains and local imports.
#
# ``_read_only_audit.write_verbs_for`` walks the call graph from a tool's implementation.
# A write reached through ``package.module.function(...)`` (more than one attribute), or
# through a name the function imports in its own body, must be found: a tool whose write
# the walk misses is annotated read-only and offered where only reads are allowed.
PACKAGE = "unifi_fabric_p10probe"

_FILES = {
    "__init__.py": "",
    "deep/__init__.py": "",
    "deep/writer.py": """
        def send(client):
            return client.post("/probe")

        def remove(client):
            return client.delete("/probe")

        def read(client):
            return client.get("/probe")
        """,
    "tools.py": f"""
        import {PACKAGE}.deep.writer
        from {PACKAGE} import deep
        from . import deep as nested


        def chain_tool(client):
            return deep.writer.send(client)


        def aliased_chain_tool(client):
            return nested.writer.remove(client)


        def dotted_chain_tool(client):
            return {PACKAGE}.deep.writer.send(client)


        def local_from_import_tool(client):
            from .deep.writer import send

            return send(client)


        def local_aliased_import_tool(client):
            from .deep.writer import remove as drop

            return drop(client)


        def local_module_import_tool(client):
            from .deep import writer

            return writer.send(client)


        def local_absolute_import_tool(client):
            from {PACKAGE}.deep.writer import send

            return send(client)


        def local_plain_import_tool(client):
            import {PACKAGE}.deep.writer as target

            return target.send(client)


        def local_dotted_import_tool(client):
            import {PACKAGE}.deep.writer

            return {PACKAGE}.deep.writer.remove(client)


        def nested_function_import_tool(client):
            def inner():
                from .deep.writer import send

                return send(client)

            return inner()


        def chain_read_tool(client):
            return deep.writer.read(client)


        def local_import_read_tool(client):
            from .deep.writer import read

            return read(client)


        class ImportedReader:
            def read(client):
                from .deep.writer import read
                return read(client)


        def unresolvable_tool(client):
            from .deep import missing_name

            return missing_name.anything(client).deeper.call()
        """,
}

#: tool -> the write verbs the walk must find.
WRITES = {
    "chain_tool": {"POST"},
    "aliased_chain_tool": {"DELETE"},
    "dotted_chain_tool": {"POST"},
    "local_from_import_tool": {"POST"},
    "local_aliased_import_tool": {"DELETE"},
    "local_module_import_tool": {"POST"},
    "local_absolute_import_tool": {"POST"},
    "local_plain_import_tool": {"POST"},
    "local_dotted_import_tool": {"DELETE"},
    "nested_function_import_tool": {"POST"},
}
READS = ("chain_read_tool", "local_import_read_tool")


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> Iterator[ModuleType]:
    root = tmp_path_factory.mktemp("audit_probe")
    for name, source in _FILES.items():
        path = Path(root, PACKAGE, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(source), encoding="utf-8")
    sys.path.insert(0, str(root))
    try:
        yield importlib.import_module(f"{PACKAGE}.tools")
    finally:
        sys.path.remove(str(root))
        for name in [m for m in sys.modules if m == PACKAGE or m.startswith(PACKAGE + ".")]:
            sys.modules.pop(name, None)


@pytest.mark.parametrize("tool", sorted(WRITES))
def test_a_write_behind_a_chain_or_a_local_import_is_found(probe: ModuleType, tool: str) -> None:
    assert write_verbs_for(getattr(probe, tool)) == WRITES[tool]


@pytest.mark.parametrize("tool", sorted(WRITES))
def test_such_a_tool_is_never_derived_read_only(probe: ModuleType, tool: str) -> None:
    class Tool:
        def __init__(self, name: str) -> None:
            self.name = name
            self.fn = getattr(probe, name)

    assert derive_write_tools([Tool(tool), Tool("chain_read_tool")]) == {tool}
    assert reaches_upstream(getattr(probe, tool))
    assert is_destructive(getattr(probe, tool)) == ("DELETE" in WRITES[tool])


@pytest.mark.parametrize("tool", READS)
def test_a_read_behind_a_chain_or_a_local_import_stays_a_read(probe: ModuleType, tool: str) -> None:
    assert write_verbs_for(getattr(probe, tool)) == set()
    assert reaches_upstream(getattr(probe, tool))
    assert not is_destructive(getattr(probe, tool))


def test_an_unresolved_imported_name_fails_closed(
    probe: ModuleType, caplog: pytest.LogCaptureFixture
) -> None:
    assert write_verbs_for(probe.unresolvable_tool)
    assert reaches_upstream(probe.unresolvable_tool)
    assert f"{PACKAGE}.deep.missing_name" in caplog.text


def test_a_local_import_is_followed_beside_a_module_global_of_the_same_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The local binding is the one that runs; the global is followed too, because an
    # import in a nested function shadows it only there. Either way no write is hidden.
    name = "unifi_fabric_p10shadow"
    Path(tmp_path, f"{name}.py").write_text(
        textwrap.dedent(
            f"""
            def send(client):
                return client.get("/probe")

            def writer(client):
                return client.put("/probe")

            def tool(client):
                from {name} import writer as send

                return send(client)

            def reader(client):
                return send(client)

            def outer(client):
                def inner():
                    from {name} import send as writer

                    return writer(client)

                inner()
                return writer(client)
            """
        ),
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    module = importlib.import_module(name)
    try:
        assert write_verbs_for(module.tool) == {"PUT"}
        assert write_verbs_for(module.reader) == set()
        # ``writer`` is the global (a PUT) in ``outer`` and a read only inside ``inner``.
        assert write_verbs_for(module.outer) == {"PUT"}
    finally:
        sys.modules.pop(name, None)


def test_loaded_local_writer_is_a_write_without_importing(
    probe: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempted = []
    monkeypatch.setattr(importlib, "import_module", lambda name: attempted.append(name))
    assert write_verbs_for(probe.local_from_import_tool) == {"POST"}
    assert reaches_upstream(probe.local_from_import_tool)
    assert attempted == []


@pytest.mark.parametrize("exists", [False, True], ids=["missing", "unloaded"])
def test_local_import_uses_source_or_fails_closed_without_importing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    exists: bool,
) -> None:
    name = "unifi_fabric_p10cold"
    tool_name = "unifi_fabric_p10coldtool"
    if exists:
        Path(tmp_path, f"{name}.py").write_text(
            "def send(client):\n    return writer(client)\n"
            'def writer(client):\n    return client.post("/probe")\n',
            encoding="utf-8",
        )
    Path(tmp_path, f"{tool_name}.py").write_text(
        f"def tool(client):\n    from {name} import send\n    return send(client)\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    module = importlib.import_module(tool_name)
    attempted = []
    original_import = importlib.import_module

    def record_import(target: str) -> ModuleType:
        attempted.append(target)
        return original_import(target)

    monkeypatch.setattr(importlib, "import_module", record_import)
    try:
        assert name not in sys.modules
        verbs = write_verbs_for(module.tool)
        assert attempted == [], "the audit must not load even an importable helper"
        assert name not in sys.modules
        assert verbs, "unresolved imports must never derive read-only"
        assert reaches_upstream(module.tool)
        assert (f"{name}.send" in caplog.text) is (not exists)
        assert attempted == []
        assert name not in sys.modules
    finally:
        sys.modules.pop(tool_name, None)
        sys.modules.pop(name, None)


def test_unloaded_read_helper_is_analysed_without_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    name = "unifi_fabric_p10source"
    tool_name = name + "_tool"
    Path(tmp_path, f"{name}.py").write_text(
        'raise AssertionError("source must not execute")\n'
        'def send(client):\n    return client.get("/probe")\n',
        encoding="utf-8",
    )
    Path(tmp_path, f"{tool_name}.py").write_text(
        f"def tool(client):\n    from {name} import send\n    return send(client)\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    module = importlib.import_module(tool_name)
    try:
        assert write_verbs_for(module.tool) == set()
        assert reaches_upstream(module.tool)
        assert name not in sys.modules
        assert "could not resolve" not in caplog.text
    finally:
        sys.modules.pop(tool_name, None)


def test_unloaded_parent_package_is_not_executed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = "unifi_fabric_p10staticparent"
    folder = tmp_path / package
    folder.mkdir()
    (folder / "__init__.py").write_text('raise AssertionError("no package execution")\n')
    (folder / "helper.py").write_text('def send(client):\n    return client.put("/probe")\n')
    tool_name = package + "_tool"
    (tmp_path / f"{tool_name}.py").write_text(
        f"def tool(client):\n    from {package}.helper import send\n    return send(client)\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    module = importlib.import_module(tool_name)
    try:
        assert write_verbs_for(module.tool) == {"PUT"}
        assert reaches_upstream(module.tool)
        assert package not in sys.modules
        assert package + ".helper" not in sys.modules
    finally:
        sys.modules.pop(tool_name, None)


def test_loaded_class_resolves_relative_import_in_its_defining_package(probe: ModuleType) -> None:
    assert write_verbs_for(probe.ImportedReader) == set()
    assert reaches_upstream(probe.ImportedReader)


@pytest.mark.parametrize("kind", ["alias", "class"])
@pytest.mark.parametrize("verb", ["get", "put"])
def test_source_callable_bindings_keep_their_read_write_classification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, verb: str
) -> None:
    name = f"unifi_fabric_p10bind_{kind}_{verb}"
    target = name + "_tool"
    source = (
        f'def send(client):\n    return client.{verb}("/probe")\nrun = send\n'
        if kind == "alias"
        else f'class Runner:\n    def run(client):\n        return client.{verb}("/probe")\n'
    )
    (tmp_path / f"{name}.py").write_text(source)
    binding = "run" if kind == "alias" else "Runner"
    call = "run" if kind == "alias" else "Runner.run"
    (tmp_path / f"{target}.py").write_text(
        f"def tool(client):\n    from {name} import {binding}\n    return {call}(client)\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    tool = importlib.import_module(target)
    try:
        assert write_verbs_for(tool.tool) == (set() if verb == "get" else {"PUT"})
        assert reaches_upstream(tool.tool)
        assert name not in sys.modules
    finally:
        sys.modules.pop(target, None)


@pytest.mark.parametrize("entry", ["tool", "plain_read"])
def test_unknown_source_value_fails_closed_without_tainting_a_plain_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    entry: str,
) -> None:
    name = "unifi_fabric_p10unknown"
    target = name + "_tool"
    backend = name + "_backend"
    (tmp_path / f"{backend}.py").write_text(
        'class Store:\n    def save(self):\n        return self.client.post("/probe")\n'
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    store_module = importlib.import_module(backend)
    calls = []
    factory_module = ModuleType("p10_factory_lib")

    def factory():
        calls.append("executed")
        return store_module.Store()

    factory_module.factory = factory
    monkeypatch.setitem(sys.modules, factory_module.__name__, factory_module)
    (tmp_path / f"{name}.py").write_text(
        "from p10_factory_lib import factory\nX = factory()\n"
        "def tool():\n    return X.save()\n"
        'def plain_read():\n    return {"local": True}\n'
    )
    (tmp_path / f"{target}.py").write_text(
        f"def tool():\n    from {name} import {entry}\n    return {entry}()\n"
    )
    importlib.invalidate_caches()
    wrapper = importlib.import_module(target)
    try:
        expected = {"POST"} if entry == "tool" else set()
        assert write_verbs_for(wrapper.tool) == expected
        assert reaches_upstream(wrapper.tool) is (entry == "tool")
        assert (f"{name}.X.save" in caplog.text) is (entry == "tool")
        assert name not in sys.modules
        assert calls == [], "source analysis must never execute the factory"
        assert write_verbs_for(store_module.Store.save) == {"POST"}
    finally:
        sys.modules.pop(target, None)
        sys.modules.pop(backend, None)


@pytest.mark.parametrize("style", ["dotted", "aliased"])
@pytest.mark.parametrize("verb", ["get", "put"])
def test_unloaded_real_package_dotted_import_keeps_its_source_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, style: str, verb: str
) -> None:
    import unifi_fabric

    child = f"_p10cold_{style}_{verb}"
    package = f"unifi_fabric.{child}"
    writer = package + ".writer"
    folder = tmp_path / child
    folder.mkdir()
    (folder / "__init__.py").write_text('raise AssertionError("no package execution")\n')
    (folder / "writer.py").write_text(
        'raise AssertionError("no writer execution")\n'
        f'def send(client):\n    return client.{verb}("/probe")\n'
    )
    target = f"unifi_fabric_p10dotted_{style}_{verb}"
    binding = writer if style == "dotted" else "writer"
    statement = f"import {writer}" + (" as writer" if style == "aliased" else "")
    (tmp_path / f"{target}.py").write_text(
        f"def tool(client):\n    {statement}\n    return {binding}.send(client)\n"
    )
    monkeypatch.setattr(unifi_fabric, "__path__", [str(tmp_path), *unifi_fabric.__path__])
    monkeypatch.syspath_prepend(str(tmp_path))
    wrapper = importlib.import_module(target)
    try:
        assert package not in sys.modules and writer not in sys.modules
        assert write_verbs_for(wrapper.tool) == (set() if verb == "get" else {"PUT"})
        assert reaches_upstream(wrapper.tool)
        assert package not in sys.modules and writer not in sys.modules
        assert child not in vars(unifi_fabric), "audit must not attach source-only children"
    finally:
        sys.modules.pop(target, None)


@pytest.mark.parametrize("missing", ["child", "function"])
def test_unresolved_segment_of_a_plain_dotted_import_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    missing: str,
) -> None:
    import unifi_fabric

    child = f"_p10missing_{missing}"
    package = f"unifi_fabric.{child}"
    folder = tmp_path / child
    folder.mkdir()
    (folder / "__init__.py").write_text("")
    (folder / "reader.py").write_text('def read():\n    return "local"\n')
    path = package + (".absent.read" if missing == "child" else ".reader.absent")
    target = "unifi_fabric_p10missing_" + missing
    (tmp_path / f"{target}.py").write_text(
        f"def tool():\n    import {package}.reader\n    return {path}()\n"
    )
    monkeypatch.setattr(unifi_fabric, "__path__", [str(tmp_path), *unifi_fabric.__path__])
    monkeypatch.syspath_prepend(str(tmp_path))
    wrapper = importlib.import_module(target)
    try:
        assert write_verbs_for(wrapper.tool) == {"POST"}
        assert reaches_upstream(wrapper.tool)
        assert path.rsplit(".", 1)[0] in caplog.text
        assert package not in sys.modules and package + ".reader" not in sys.modules
    finally:
        sys.modules.pop(target, None)


@pytest.mark.parametrize("loaded", [False, True], ids=["unloaded", "loaded"])
@pytest.mark.parametrize("external", ["colorsys", "httpx"])
def test_external_local_import_classification_is_independent_of_import_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    loaded: bool,
    external: str,
) -> None:
    target = f"unifi_fabric_p10external_{external}_{loaded}"
    call = "colorsys.rgb_to_hsv(0, 0, 0)" if external == "colorsys" else 'httpx.post("/probe")'
    (tmp_path / f"{target}.py").write_text(
        f"def tool():\n    import {external}\n    return {call}\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    wrapper = importlib.import_module(target)
    external_module = importlib.import_module(external)
    if loaded:
        monkeypatch.setitem(sys.modules, external, external_module)
    else:
        monkeypatch.delitem(sys.modules, external)
    try:
        assert write_verbs_for(wrapper.tool) == (set() if external == "colorsys" else {"POST"})
        if external == "colorsys":
            assert not reaches_upstream(wrapper.tool)
        assert "could not resolve" not in caplog.text
        assert (external in sys.modules) is loaded
    finally:
        sys.modules.pop(target, None)


@pytest.mark.parametrize("where", ["local", "source"])
@pytest.mark.parametrize("style", ["from", "module", "alias", "dotted"])
def test_loaded_external_reexport_of_a_package_writer_is_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, style: str
) -> None:
    name = f"unifi_fabric_p10reexport_{where}_{style}"
    (tmp_path / f"{name}.py").write_text('def send(client):\n    return client.post("/probe")\n')
    statement, call = {
        "from": ("from p10_extshim import helper", "helper"),
        "module": ("import p10_extshim", "p10_extshim.helper"),
        "alias": ("import p10_extshim as shim", "shim.helper"),
        "dotted": ("import p10_extpkg.sub", "p10_extpkg.sub.helper"),
    }[style]
    source = (
        f"def tool(client):\n    {statement}\n    return {call}(client)\n"
        if where == "local"
        else f"{statement}\ndef tool(client):\n    return {call}(client)\n"
    )
    target = name + "_tool"
    cold = name + "_cold"
    (tmp_path / f"{cold}.py").write_text(source)
    (tmp_path / f"{target}.py").write_text(
        source
        if where == "local"
        else f"def tool(client):\n    from {cold} import tool\n    return tool(client)\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    writer = importlib.import_module(name)
    shim = ModuleType("p10_extpkg.sub" if style == "dotted" else "p10_extshim")
    shim.helper = writer.send
    shim.__file__ = str(tmp_path / "p10_extshim.py")
    attempted = []
    shim.__getattr__ = lambda attr: attempted.append(attr)
    monkeypatch.setitem(sys.modules, shim.__name__, shim)
    if style == "dotted":
        root = ModuleType("p10_extpkg")
        root.__path__ = []
        root.__file__ = str(tmp_path / "p10_extpkg" / "__init__.py")
        root.sub = shim
        monkeypatch.setitem(sys.modules, root.__name__, root)
    wrapper = importlib.import_module(target)
    try:
        assert write_verbs_for(wrapper.tool) == {"POST"}
        assert reaches_upstream(wrapper.tool)
        assert cold not in sys.modules
        assert attempted == [], "module __getattr__ must never run"
    finally:
        sys.modules.pop(target, None)
        sys.modules.pop(name, None)


@pytest.mark.parametrize("entry", ["run", "plain_read"])
def test_unknown_callable_source_value_fails_closed_without_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    entry: str,
) -> None:
    import unifi_fabric

    name = "unifi_fabric._p10opaque_callable"
    (tmp_path / "_p10opaque_callable.py").write_text(
        "from p10_review_factory import factory\nX = factory()\n"
        "def run(client):\n    return X(client)\n"
        'def plain_read(client):\n    return {"local": True}\n'
    )
    target = "unifi_fabric_p10opaque_callable_tool"
    (tmp_path / f"{target}.py").write_text(
        f"def tool(client):\n    from {name} import {entry}\n    return {entry}(client)\n"
    )
    calls = []
    factory_module = ModuleType("p10_review_factory")

    def factory():
        calls.append("executed")
        return lambda client: client.put("/probe")

    factory_module.factory = factory
    monkeypatch.setitem(sys.modules, factory_module.__name__, factory_module)
    monkeypatch.setattr(unifi_fabric, "__path__", [str(tmp_path), *unifi_fabric.__path__])
    monkeypatch.syspath_prepend(str(tmp_path))
    wrapper = importlib.import_module(target)
    try:
        assert write_verbs_for(wrapper.tool) == ({"POST"} if entry == "run" else set())
        assert reaches_upstream(wrapper.tool) is (entry == "run")
        assert (f"{name}.X" in caplog.text) is (entry == "run")
        assert name not in sys.modules
        assert calls == [], "opaque callable factory must never execute"
    finally:
        sys.modules.pop(target, None)
