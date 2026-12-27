"""Shared loader, dispatcher and fixtures for the split discovery-mode property suites.

Each original full-mode suite is loaded in an isolated namespace with its registry-derived
parametrization intact. Only the transport changes (routing through ``call_read_tool`` /
``call_write_tool``), so new tools and properties automatically gain discovery coverage.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path

import pytest
from fastmcp import Client, FastMCP

import tests as _tests_package
from tests import tool_args
from tests import upstream_harness as uh
from unifi_fabric import server
from unifi_fabric.discovery import apply_tool_mode

# Subprocess, HTTP startup, raw client and scrubber-complexity secret tests do not
# dispatch registered tools. Repeat the four registered-tool secret properties.
SECRET_DISPATCH_TESTS = {
    "test_no_secret_in_any_tool_error",
    "test_no_secret_in_argument_errors",
    "test_2xx_body_with_a_secret_is_returned_byte_identical",
    "test_2xx_secret_echo_is_actually_returned",
}
WIRE_TESTS = {
    "test_s_list_valued_write_response_through_a_real_fastmcp_client",
    "test_bp_empty_body_write_through_a_real_fastmcp_client",
}


def load_suite(filename: str):
    """Load ``tests/<filename>`` into an isolated ``tests._discovery_<stem>`` module."""
    module_name = f"tests._discovery_{Path(filename).stem}"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, Path(__file__).with_name(filename))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    # Importlib's normal package import binds the child module on its parent;
    # executing a spec directly does not. Some originating tests use pytest's
    # dotted monkeypatch target form (``__name__ + "._call"``), which resolves
    # through that package attribute.
    setattr(_tests_package, module_name.rpartition(".")[2], module)
    spec.loader.exec_module(module)
    return module


def load_isolated_group(filenames: tuple[str, ...]):
    """Load the isolated shared support + ``test_cross_tool_invariants`` + requested suites."""
    missing = object()
    orig_support = sys.modules.get("tests._cross_tool_invariants_support", missing)
    orig_support_attr = getattr(_tests_package, "_cross_tool_invariants_support", missing)
    orig_cti = sys.modules.get("tests.test_cross_tool_invariants", missing)
    orig_cti_attr = getattr(_tests_package, "test_cross_tool_invariants", missing)
    try:
        iso_support = load_suite("_cross_tool_invariants_support.py")
        sys.modules["tests._cross_tool_invariants_support"] = iso_support
        _tests_package._cross_tool_invariants_support = iso_support
        iso_cti = load_suite("test_cross_tool_invariants.py")
        sys.modules["tests.test_cross_tool_invariants"] = iso_cti
        _tests_package.test_cross_tool_invariants = iso_cti
        loaded = [load_suite(name) for name in filenames]
    finally:
        if orig_support is missing:
            sys.modules.pop("tests._cross_tool_invariants_support", None)
        else:
            sys.modules["tests._cross_tool_invariants_support"] = orig_support
        if orig_support_attr is missing:
            if hasattr(_tests_package, "_cross_tool_invariants_support"):
                delattr(_tests_package, "_cross_tool_invariants_support")
        else:
            _tests_package._cross_tool_invariants_support = orig_support_attr
        if orig_cti is missing:
            sys.modules.pop("tests.test_cross_tool_invariants", None)
        else:
            sys.modules["tests.test_cross_tool_invariants"] = orig_cti
        if orig_cti_attr is missing:
            if hasattr(_tests_package, "test_cross_tool_invariants"):
                delattr(_tests_package, "test_cross_tool_invariants")
        else:
            _tests_package.test_cross_tool_invariants = orig_cti_attr
    return iso_support, iso_cti, loaded


def _scope_xdist_group_marks(test: object, module_name: str) -> None:
    """Namespace any ``xdist_group`` mark on an isolated exported test so a re-exported
    suite never shares a group name with its source module across file-level shards."""
    marks = getattr(test, "pytestmark", None)
    if not marks:
        return
    scope = module_name.rsplit(".", 1)[-1]
    updated = []
    changed = False
    for mark in marks if isinstance(marks, list) else [marks]:
        if getattr(mark, "name", None) == "xdist_group":
            group = str(mark.args[0] if mark.args else mark.kwargs.get("name", "default"))
            if not group.startswith(f"{scope}:"):
                updated.append(pytest.mark.xdist_group(name=f"{scope}:{group}").mark)
                changed = True
                continue
        updated.append(mark)
    if changed:
        test.pytestmark = updated  # type: ignore[attr-defined]


def export_suite(
    target_globals: dict,
    exported_map: dict[str, set[str]],
    module,
    prefix: str = "",
    selected: set[str] | None = None,
    skip_wire: bool = False,
) -> None:
    exported: set[str] = set()
    scope_name = str(target_globals.get("__name__", "discovery"))
    for name, test in vars(module).items():
        if not name.startswith("test_") or not callable(test):
            continue
        if selected is not None and name not in selected:
            continue
        if skip_wire and name in WIRE_TESTS:
            continue
        target = f"test_{prefix}__{name[5:]}" if prefix else name
        assert target not in target_globals, f"Discovery test name collision: {target}"
        _scope_xdist_group_marks(test, scope_name)
        target_globals[target] = test
        exported.add(name)
    exported_map[module.__name__] = exported


class DiscoveryDispatcher:
    """Dispatch through the registered meta-tool and the production middleware."""

    def __init__(self, app: FastMCP, iso_cti):
        self.app = app
        self._iso_cti = iso_cti

    async def call_tool(self, name: str, arguments: dict):
        # This app dispatch bypasses the full-mode call_tool wrapper installed by
        # uh.install. Prepare the same fixture and resolve only probe placeholders
        # before crossing the discovery meta-tool boundary.
        tool_args.prepare_upstream(name, getattr(server, "_harness_upstream", None))
        arguments = tool_args.resolve_placeholders(name, arguments)
        dispatcher = "call_write_tool" if name in self._iso_cti.WRITE_TOOLS else "call_read_tool"
        return await self.app.call_tool(dispatcher, {"name": name, "arguments": arguments})


class DiscoveryServer:
    """Route both original call forms through the registered discovery meta-tool."""

    def __init__(self, app: FastMCP, iso_cti):
        self.mcp = DiscoveryDispatcher(app, iso_cti)
        self._iso_cti = iso_cti

    def __getattr__(self, name):
        if name in self._iso_cti.TOOLS:

            async def invoke(**arguments):
                return await self.mcp.call_tool(name, arguments)

            return invoke
        return getattr(server, name)


async def build_discovery_app(iso_cti):
    app = FastMCP("discovery-cross-tool-properties")
    for tool in iso_cti.TOOLS.values():
        app.add_tool(tool)
    app.middleware = list(server.mcp.middleware)
    cleanup = await apply_tool_mode(app, "discovery")
    return app, cleanup


async def wire_call(monkeypatch, app: FastMCP, iso_cti, name: str, up):
    for key, value in tool_args.TOOL_ENV.get(name, {}).items():
        monkeypatch.setenv(key, value)
    uh.install(monkeypatch, up)
    async with Client(app) as client:
        return await client.call_tool(
            "call_write_tool" if name in iso_cti.WRITE_TOOLS else "call_read_tool",
            {"name": name, "arguments": tool_args.generated_args(iso_cti.TOOLS[name])},
        )


def quiet_logs_context(request):
    origin = sys.modules.get(request.node.obj.__module__)
    native_quiet = origin is not None and hasattr(origin, "_quiet_logs")
    capture_fixtures = {"captured_logs", "caplog", "capsys", "capfd", "capsysbinary", "capfdbinary"}
    captures = bool(capture_fixtures.intersection(request.fixturenames))
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL if native_quiet and not captures else logging.NOTSET)
    return previous


def patch_discovery_modules(monkeypatch, app: FastMCP, iso_cti, modules) -> None:
    proxy = DiscoveryServer(app, iso_cti)
    for module in modules:
        if hasattr(module, "server"):
            monkeypatch.setattr(module, "server", proxy)
