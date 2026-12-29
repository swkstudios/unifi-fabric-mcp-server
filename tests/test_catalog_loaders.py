"""The explicit family loader map (catalog/loaders.py) and its --check (public #42 step 4)."""

from __future__ import annotations

import ast
import asyncio
import copy
import gc
import importlib.util
import inspect
import json
import os
import shutil
import subprocess
import sys
import threading
import weakref
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from fastmcp import FastMCP

from tests._family_scan import handler_index
from tools._spec_drift import strip_example_annotations
from unifi_fabric import families, server, spec_limits
from unifi_fabric.catalog import deferred, loaders
from unifi_fabric.catalog.loaders import FAMILY_DEPENDENCIES, LOADERS, Loader, module_key
from unifi_fabric.discovery import apply_tool_mode, listed_entry
from unifi_fabric.generated_api_facts._tool_shapes_table import TOOL_SHAPES
from unifi_fabric.list_results import install_structured_list_results

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "src" / "unifi_fabric"


def _gen():
    spec = importlib.util.spec_from_file_location(
        "gen_loaders", ROOT / "scripts" / "gen_loaders.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("gen_loaders", module)
    spec.loader.exec_module(module)
    return module


GEN = _gen()
KNOWN = [*families.ALL_FAMILIES, "meta"]
TEXT = (PKG / "catalog" / "loaders.py").read_text()


def _problems(entries=LOADERS, deps=FAMILY_DEPENDENCIES, text=None, root=None):
    text = GEN.render(entries, deps) if text is None else text
    kwargs = {"families": root} if root is not None else {}
    return GEN.check(entries, deps, text, known_families=KNOWN, **kwargs)


def test_committed_map_matches_the_family_directories():
    assert GEN.check(LOADERS, FAMILY_DEPENDENCIES, TEXT, known_families=KNOWN) == []


def test_seeded_stale_entry_fails():
    n = len(LOADERS)
    ghost = Loader(family="vpn", module="vpn", function="register_9", deps="bound", origin="vpn")
    problems = _problems(entries=(*LOADERS, ghost))
    assert problems == [
        f"stale entry: entry {n} (vpn/vpn:register_9): the module has no top-level register_9"
    ]
    gone = Loader(family="vpn", module="gone", function="register", deps="bound", origin="gone")
    assert _problems(entries=(*LOADERS, gone)) == [
        f"stale entry: entry {n} (vpn/gone:register): no module file vpn/gone.py"
    ]


def test_missing_duplicate_and_hand_edited_entries_fail():
    n = len(LOADERS)
    first = LOADERS[0]  # whichever step comes first, wherever a family move put it
    assert _problems(entries=LOADERS[1:]) == [
        f"missing entry: families/{first.family}/{first.module}.py:{first.function} registers "
        "tools but is not in the loader map"
    ]
    assert _problems(entries=(*LOADERS, LOADERS[0]))[0].startswith(f"duplicate entry: entry {n}")
    bad = LOADERS[0]._replace(deps="eager")
    assert any("deps 'eager'" in p for p in _problems(entries=(bad, *LOADERS[1:])))
    edited = TEXT.replace('    "carrier": (),', '    "carrier": ( ),')
    assert _problems(text=edited) == [
        "catalog/loaders.py is not what scripts/gen_loaders.py renders"
    ]


def test_unregistered_register_function_in_a_family_directory_fails(tmp_path):
    root = tmp_path / "families"
    shutil.copytree(PKG / "families", root)
    # Scratch directories, not real families: a real family gains a committed registrar
    # when it moves, which would make this test depend on move order.
    for scratch in ("scratch_one", "scratch_two"):
        (root / scratch).mkdir()
        (root / scratch / "__init__.py").write_text("")
    (root / "scratch_one" / "registrar.py").write_text(
        "def register(mcp, deps_fn):\n    return {}\n"
    )
    assert _problems(root=root) == [
        "missing entry: families/scratch_one/registrar.py:register registers tools but is not "
        "in the loader map"
    ]
    (root / "scratch_two" / "registrar.py").write_text(
        "def register(mcp, deps_fn):\n    return {}\n"
    )
    entries = (
        *LOADERS,
        Loader(
            family="scratch_one", module="registrar", function="register", deps="bound", origin="x"
        ),
        Loader(
            family="scratch_two", module="registrar", function="register", deps="late", origin="y"
        ),
    )
    # The layout stem is family-qualified, so two registrars are two module keys.
    assert _problems(entries=entries, root=root) == []


def test_layout_modules_are_keyed_by_family():
    assert module_key("vpn", "registrar") == "vpn/registrar"
    assert module_key("protect", "registrar") == "protect/registrar"
    assert module_key("vpn", "network_vpn_dns") == "network_vpn_dns"
    assert families.module_key_of("unifi_fabric.families.vpn.registrar") == "vpn/registrar"
    assert families.module_key_of("unifi_fabric.families.vpn.vpn") == "vpn"
    assert families.module_key_of("unifi_fabric.discovery") == "discovery"


def test_an_origin_is_an_index_key_that_may_span_directories():
    # The firewall steps split out of the network modules keep those modules' origins: an
    # origin is an index key only, so each is a network module indexed from families/firewall.
    split = [e for e in LOADERS if e.family == "firewall"]
    assert [e.origin for e in split] == [
        "firewall_proxy",
        "network_dpi_policy",
        "network_services_proxy",
    ]
    for entry in split:
        assert (PKG / "families" / "network" / f"{entry.origin}.py").is_file(), entry.origin
        assert not (PKG / "families" / "firewall" / f"{entry.origin}.py").exists(), entry.origin
    assert _problems() == []
    i = LOADERS.index(split[-1])
    bad = (*LOADERS[:i], split[-1]._replace(origin="Not A Stem"), *LOADERS[i + 1 :])
    assert _problems(entries=bad) == [
        f"invalid entry: entry {i} (firewall/registrar:register_3): origin "
        "'Not A Stem' is not a stem"
    ]


def test_declared_dependencies_are_known_sorted_and_keep_connector_for_protect():
    assert list(FAMILY_DEPENDENCIES) == KNOWN
    assert "connector" in FAMILY_DEPENDENCIES["protect"]
    wrong = {**FAMILY_DEPENDENCIES, "vpn": ("vpn",)}
    assert any("FAMILY_DEPENDENCIES['vpn']" in p for p in _problems(deps=wrong))


def test_module_family_is_derived_from_the_map():
    # Module keys only: an origin is an index key and never decides a family.
    assert families.MODULE_FAMILY == {e.key: e.family for e in LOADERS}
    assert families._REGISTER_MODULES == tuple(dict.fromkeys(e.key for e in LOADERS))
    for key in families._REGISTER_MODULES:
        assert (PKG / families._module_rel(key)).is_file(), key
    private = {p.stem for p in (PKG / "families").glob("*/_*.py")} - {"__init__"}
    assert private == {"_device_config", "_protect_device_types", "_v2_records"}
    assert not private & set(families.MODULE_FAMILY)


def test_server_has_no_family_register_lines():
    tree = ast.parse((PKG / "server.py").read_text())
    family_imports = [
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("families")
    ]
    # No family module is imported by the server (public #41, D1): the relay body middleware
    # it installs lives in unifi_fabric.relay_policy.
    assert family_imports == []
    registers = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and GEN._REGISTER_RE.fullmatch(node.func.attr)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id != "protect_resources"
    ]
    assert registers == []


def test_registration_follows_the_map_order_and_deps_forms():
    # A fresh process: an exposure session earlier in this one re-adds tools at the end.
    probe = (
        "import asyncio\n"
        "from unifi_fabric import server\n"
        "from unifi_fabric.catalog import deferred\n"
        "from tools.catalog.inventory import loader_ref\n"
        "deferred.load_all(server.mcp)\n"
        "tools = asyncio.run(server.mcp.list_tools(run_middleware=False))\n"
        "print('\\n'.join(loader_ref(tool.fn) for tool in tools))\n"
    )
    out = subprocess.run(  # noqa: S603 - this interpreter, a fixed import probe
        [sys.executable, "-c", probe], capture_output=True, text=True, check=True
    )
    steps = out.stdout.split()
    position = {entry.ref: index for index, entry in enumerate(LOADERS)}
    indexed = [position[step] for step in steps if step in position]
    assert indexed == sorted(indexed)
    assert set(indexed) == set(range(len(LOADERS)))
    # 15 before the firewall split; it adds firewall register_2/_3 and network register_21.
    assert sum(entry.deps == "late" for entry in LOADERS) == 18
    # 40 bound steps from server.py (after removing the event_streams step), plus the
    # vpn registrar (DNS pilot).
    assert sum(entry.deps == "bound" for entry in LOADERS) == 41


def test_load_passes_each_step_its_deps_form_and_rejects_a_name_twice(monkeypatch):
    calls: list[tuple[str, object]] = []

    class FakeModule:
        def __init__(self, name):
            self.name = name

        def register(self, mcp, deps_fn):
            calls.append((self.name, deps_fn))
            return {f"tool_{self.name}": object()}

    late, bound = object(), object()
    modules = {f"{loaders.FAMILIES_PACKAGE}.f.{m}": FakeModule(m) for m in ("a", "registrar")}
    monkeypatch.setattr(loaders.importlib, "import_module", modules.__getitem__)
    monkeypatch.setattr(loaders, "origin_module", lambda entry: None)
    monkeypatch.setattr(
        loaders,
        "LOADERS",
        (
            Loader(family="f", module="a", function="register", deps="late", origin="a"),
            Loader(family="f", module="registrar", function="register", deps="bound", origin="b"),
        ),
    )
    names = loaders.load(None, late=late, bound=bound)  # type: ignore[arg-type]
    assert calls == [("a", late), ("registrar", bound)]
    # A layout module is not re-exported by stem (two families may both have one).
    assert set(names) == {"a", "tool_a", "tool_registrar"}
    monkeypatch.setattr(loaders, "LOADERS", (*loaders.LOADERS, loaders.LOADERS[0]))
    with pytest.raises(RuntimeError, match="given twice"):
        loaders.load(None, late=object(), bound=bound)  # type: ignore[arg-type]


def test_server_re_exports_every_returned_wrapper():
    from unifi_fabric import server

    for name in ("list_hosts", "list_dns_policies", "list_cameras", "list_mobility_admins"):
        assert inspect.iscoroutinefunction(getattr(server, name)), name
    assert server.network_vpn_dns.__name__ == "unifi_fabric.families.vpn.network_vpn_dns"


def test_load_keeps_server_origin_bound_while_the_origin_module_exists(monkeypatch):
    """A step moved to a layout module keeps ``server.<origin>`` while the origin module exists."""

    class FakeModule:
        def register(self, mcp, deps_fn):
            return None

    origin, registrar = FakeModule(), FakeModule()
    modules = {f"{loaders.FAMILIES_PACKAGE}.f.registrar": registrar}
    monkeypatch.setattr(loaders.importlib, "import_module", modules.__getitem__)
    monkeypatch.setattr(
        loaders,
        "LOADERS",
        (Loader(family="f", module="registrar", function="register", deps="late", origin="old"),),
    )
    monkeypatch.setattr(loaders, "origin_module", lambda entry: origin)
    assert loaders.load(None, late=object(), bound=object()) == {"old": origin}  # type: ignore[arg-type]
    # Once the origin module is gone, nothing is bound under its name.
    monkeypatch.setattr(loaders, "origin_module", lambda entry: None)
    assert loaders.load(None, late=object(), bound=object()) == {}  # type: ignore[arg-type]


def test_origin_module_finds_the_origin_in_any_family_directory():
    from unifi_fabric.families.network import network_services_proxy
    from unifi_fabric.families.vpn import network_vpn_dns

    vpn = next(e for e in LOADERS if e.family == "vpn" and e.origin == "network_vpn_dns")
    assert loaders.origin_module(vpn) is network_vpn_dns
    split = vpn._replace(family="vpn", origin="network_services_proxy")
    assert loaders.origin_module(split) is network_services_proxy
    assert loaders.origin_module(vpn._replace(origin="no_such_module")) is None


def test_the_common_package_is_named_and_outside_the_families():
    assert loaders.COMMON_PACKAGE == "unifi_fabric.shared_shapes"
    assert not loaders.COMMON_PACKAGE.startswith(loaders.FAMILIES_PACKAGE)
    assert not hasattr(GEN, "cross_family_imports")  # the family-import gate is not here


@pytest.mark.parametrize(
    "origin", ["firewall_proxy", "network_dpi_policy", "network_services_proxy", "network_vpn_dns"]
)
def test_deferred_origin_resolves_after_steps_leave_directory(origin):
    from unifi_fabric import server
    from unifi_fabric.catalog import deferred

    entry = next(e for e in LOADERS if e.origin == origin)
    expected = loaders.origin_module(entry)
    assert expected is not None
    controller = deferred.controller_for(server.mcp)
    assert controller is not None
    assert controller.attribute(origin) is expected


# ---- Folded from tests/test_r073_beta08_handler_index.py: The family handler index names the
#   handler a registrar wrapper calls, not a helper.
#
# Each family's ``handlers.HANDLERS`` indexes each tool's handler: the family function named like
# the
# tool, else the first family function the wrapper itself calls (not one a function it
# defines calls), else the wrapper. Every family's committed index must equal the one
# ``tests/_family_scan.handler_index`` recomputes from its registrar.
_INDEX_REGISTRAR = """from __future__ import annotations

from typing import Any

from ... import diagnostic_bundle
from . import aggregation, site_manager


def register(mcp: Any, deps_fn: Any) -> None:
    @mcp.tool()
    async def query_isp_metrics(interval: str) -> Any:
        site_manager.validate_isp_query(interval, None, None)
        entries = site_manager.validate_isp_sites(None, None, None)

        async def _query(owner: Any) -> Any:
            return await site_manager.query_isp_metrics(deps_fn(), interval, sites=entries)

        return await _query(None)

    @mcp.tool()
    async def get_server_diagnostic_bundle() -> Any:
        async def hosts(label: str) -> Any:
            return await site_manager.list_hosts(deps_fn(), None, key_label=label)

        return await diagnostic_bundle.build_bundle(deps_fn(), fetchers={"hosts": hosts})

    @mcp.tool()
    async def list_sites() -> Any:
        return await site_manager.list_sites(deps_fn(), None)

    @mcp.tool(name="get_fleet_summary")
    async def _summary() -> Any:
        return await aggregation._fleet_summary(deps_fn(), None)
"""


def test_the_handler_index_names_the_tool_handler_not_a_helper_call():
    index = handler_index("site_manager", _INDEX_REGISTRAR)
    assert index == {
        # The family function named like the tool, even when a validator is called first
        # and the call sits in a nested closure.
        "query_isp_metrics": "site_manager:query_isp_metrics",
        # A fetcher defined inside the wrapper is not the wrapper's handler; the handler is
        # outside the family, so the wrapper is indexed as the handler itself.
        "get_server_diagnostic_bundle": "registrar:register.get_server_diagnostic_bundle",
        "list_sites": "site_manager:list_sites",
        "get_fleet_summary": "aggregation:_fleet_summary",
    }


FAMILY_INDEXES = (
    "carrier", "clients", "connector", "devices", "firewall", "hotspot", "innerspace",
    "mobility", "network", "protect", "site_manager", "statistics", "vpn",
)  # fmt: skip


@pytest.mark.parametrize("family", FAMILY_INDEXES)
def test_every_committed_handler_index_is_what_the_registrar_calls(family):
    handlers = importlib.import_module(f"unifi_fabric.families.{family}.handlers")
    assert handler_index(family) == handlers.HANDLERS


def test_the_misindexed_tools_name_their_real_handlers():
    from unifi_fabric.families.network import handlers as network
    from unifi_fabric.families.site_manager import handlers as site_manager

    assert site_manager.HANDLERS["query_isp_metrics"] == "site_manager:query_isp_metrics"
    assert site_manager.HANDLERS["get_server_diagnostic_bundle"] == (
        "registrar:register_2.get_server_diagnostic_bundle"
    )
    assert network.HANDLERS["query_switch_mac_tables"] == (
        "network_switching_power:query_switch_mac_tables"
    )


# ---- Folded from tests/test_r073_beta09_catalog.py: Regressions for the catalog core: deferred
#   loading, the loader map, spec projection.
#
# * Deferred loading under dependency versions other than the snapshot's: the server still
#   loads families on first use, each step is still checked when it loads, and a difference
#   is named on stderr with the package and both versions.
# * An interrupt during a family load is not recorded as a permanent failure.
# * The declared family dependencies are the ones the loader steps really have.
# * Example annotations are removed by position, whatever a schema property is called.
# * The advisory body shape of ``update_speaker`` states the range the spec and the
#   argument check accept.
HOTSPOT = "unifi_fabric.families.hotspot.registrar:register"


def _script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"p09_{name}", ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------- one real step


def _hotspot_snapshot() -> tuple[dict[str, Any], loaders.Loader]:
    """The committed snapshot cut down to the hotspot step (four tools, one write family)."""
    snapshot = deferred.read_snapshot()
    index = next(i for i, entry in enumerate(loaders.LOADERS) if entry.ref == HOTSPOT)
    tools = [{**tool, "step": 0} for tool in snapshot["tools"] if tool["step"] == index]
    assert len(tools) == 4
    cut = {
        "schema": snapshot["schema"],
        "environment": dict(snapshot["environment"]),
        "steps": [snapshot["steps"][index]],
        "tools": copy.deepcopy(tools),
    }
    return cut, loaders.LOADERS[index]


def _controller(
    snapshot: dict[str, Any], entry: loaders.Loader, emitted: list[str]
) -> tuple[FastMCP, deferred.Controller]:
    app = FastMCP("p09-catalog")
    controller = deferred.Controller(
        app,
        snapshot,
        late=lambda: server._require(),  # noqa: SLF001 - the server's own dependencies
        bound=server._require,  # noqa: SLF001
        should_redact=lambda: False,
        prepare=server._prepare_tool_fn,  # noqa: SLF001
        loader_map=[entry],
        emit=emitted.append,
    )
    controller.register_stubs()
    return app, controller


def _drifted(monkeypatch: pytest.MonkeyPatch, **versions: Any) -> dict[str, Any]:
    """Make the running environment the snapshot's, except for ``versions``.

    Based on the recorded environment, never on the interpreter and packages the test
    happens to run with, so the tests hold under any installed dependency versions."""
    running = {**deferred.read_snapshot()["environment"], **versions}
    monkeypatch.setattr(deferred, "environment", lambda: dict(running))
    return running


# --------------------------------------------------------------------------- CD-H1


def test_other_dependency_versions_still_defer_without_a_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An install that resolves another fastmcp, pydantic or Python minor than the lock
    (uvx, pip, pipx) keeps loading families on first use and prints nothing at startup."""
    snapshot = deferred.read_snapshot()
    _drifted(monkeypatch)
    snapshot["environment"] = {
        **snapshot["environment"],
        "python": "3.11",
        "fastmcp": "4.1.1",
        "pydantic": "2.0.0",
    }
    path = tmp_path / "deferred.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    calls: list[str] = []
    monkeypatch.setattr(deferred.loaders, "load", lambda app, **kw: calls.append("load") or {})
    monkeypatch.setattr(deferred, "run_passes", lambda app, redact: calls.append("passes"))
    app = FastMCP("p09-drift")
    try:
        names = deferred.install(
            app,
            late=lambda: None,
            bound=lambda: None,
            should_redact=lambda: False,
            prepare=None,
            snapshot_path=path,
        )
        controller = deferred.controller_for(app)
        assert names == {}
        assert calls == []
        assert controller is not None
        assert len(controller.order) == len(snapshot["tools"])
        assert capsys.readouterr().err == ""
    finally:
        deferred._CONTROLLERS.pop(id(app), None)  # noqa: SLF001 - test-owned controller


def test_optimize_mismatch_loads_eagerly_and_names_what_differs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``python -O`` changes what a tool registers (docstrings, asserts), so the snapshot
    is not used; the one stderr line says exactly that, with both values."""
    snapshot = deferred.read_snapshot()
    _drifted(monkeypatch, optimize=0)
    snapshot["environment"] = {**snapshot["environment"], "optimize": 2}
    path = tmp_path / "deferred.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    calls: list[str] = []
    monkeypatch.setattr(deferred.loaders, "load", lambda app, **kw: calls.append("load") or {})
    monkeypatch.setattr(deferred, "run_passes", lambda app, redact: calls.append("passes"))
    app = FastMCP("p09-optimize")
    deferred.install(
        app,
        late=lambda: None,
        bound=lambda: None,
        should_redact=lambda: False,
        prepare=None,
        snapshot_path=path,
    )
    err = capsys.readouterr().err
    assert calls == ["load", "passes"]
    assert deferred.controller_for(app) is None
    assert err.count("\n") == 1
    assert "python optimize level 0 (catalog/deferred.json: 2)" in err
    assert "every tool family loads at startup" in err
    assert "fastmcp" not in err and "pydantic" not in err


def test_environment_drift_names_each_differing_package_with_both_versions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded = dict(deferred.read_snapshot()["environment"])
    _drifted(monkeypatch)
    assert deferred.environment_drift(recorded) == ()
    _drifted(monkeypatch, fastmcp="9.9.9", pydantic="8.8.8", python="3.99")
    assert deferred.environment_drift(recorded) == (
        f"python 3.99 (catalog/deferred.json: {recorded['python']})",
        f"fastmcp 9.9.9 (catalog/deferred.json: {recorded['fastmcp']})",
        f"pydantic 8.8.8 (catalog/deferred.json: {recorded['pydantic']})",
    )


def test_step_identical_under_other_versions_loads_silently(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot, entry = _hotspot_snapshot()
    _drifted(monkeypatch, fastmcp="9.9.9")
    emitted: list[str] = []
    _, controller = _controller(snapshot, entry, emitted)
    controller.ensure(0, "call")
    assert controller.swap(0) == 4
    assert controller.state() == {HOTSPOT: "loaded"}
    assert [json.loads(line)["outcome"] for line in emitted] == ["loaded"]
    assert capsys.readouterr().err == ""


def test_listing_difference_under_other_versions_loads_and_names_package_and_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Another fastmcp or pydantic may render a schema or a description differently. That
    costs nothing but a notice: the family loads, its real definitions are served, and
    stderr names the package and both versions once."""
    snapshot, entry = _hotspot_snapshot()
    recorded = snapshot["environment"]["fastmcp"]
    snapshot["tools"][0]["description"] = "A description another fastmcp rendered."
    snapshot["tools"][1]["parameters"] = {**snapshot["tools"][1]["parameters"], "title": "X"}
    _drifted(monkeypatch, fastmcp="9.9.9")
    emitted: list[str] = []
    app, controller = _controller(snapshot, entry, emitted)
    controller.ensure(0, "call")
    assert controller.swap(0) == 4
    assert controller.state() == {HOTSPOT: "loaded"}
    assert [json.loads(line)["outcome"] for line in emitted] == ["loaded"]
    served = app._local_provider._components  # noqa: SLF001 - the live catalog
    first = snapshot["tools"][0]["name"]
    real = served[f"tool:{first}@"]
    assert not isinstance(real, deferred.DeferredTool)
    assert real.description != "A description another fastmcp rendered."
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert f"fastmcp 9.9.9 (catalog/deferred.json: {recorded})" in err
    assert "hotspot" in err
    assert "pydantic" not in err
    # Once per process: a second look at the same step prints nothing more.
    controller.ensure(0, "call")
    assert capsys.readouterr().err == ""


def test_listing_difference_under_the_snapshot_versions_still_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot, entry = _hotspot_snapshot()
    snapshot["tools"][0]["description"] = "A stale description."
    _drifted(monkeypatch)  # exactly the snapshot's environment
    emitted: list[str] = []
    _, controller = _controller(snapshot, entry, emitted)
    with pytest.raises(deferred.DeferredLoadError):
        controller.ensure(0, "call")
    assert controller.state() == {HOTSPOT: "failed"}
    assert [json.loads(line)["outcome"] for line in emitted] == ["inventory_mismatch"]


class _BrokenStderr:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def write(self, _text: str) -> int:
        raise self.error

    def flush(self) -> None:
        raise self.error


@pytest.mark.parametrize("error", [BrokenPipeError(), ValueError("closed file")], ids=repr)
async def test_a_broken_stderr_never_strands_a_drifted_load(
    error: Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The drift notice is lost with stderr; the family loads and every waiter returns."""
    snapshot, entry = _hotspot_snapshot()
    snapshot["tools"][0]["description"] = "A description another fastmcp rendered."
    _drifted(monkeypatch, fastmcp="9.9.9")
    _, controller = _controller(snapshot, entry, [])
    monkeypatch.setattr(sys, "stderr", _BrokenStderr(error))
    waiters = [asyncio.create_task(controller.ensure_async(0)) for _ in range(3)]
    await asyncio.sleep(0)
    await asyncio.to_thread(controller._pool().shutdown)  # returns when the build has ended
    future = controller.steps[0].future
    assert future is not None and future.done()
    await asyncio.gather(*waiters)
    assert controller.state() == {HOTSPOT: "loaded"}


async def test_a_failure_after_the_load_still_settles_every_waiter() -> None:
    snapshot, entry = _hotspot_snapshot()
    _, controller = _controller(snapshot, entry, [])

    def broken(_line: str) -> None:
        raise RuntimeError("synthetic record failure")

    controller._emit = broken
    waiter = asyncio.create_task(controller.ensure_async(0))
    await asyncio.sleep(0)
    await asyncio.to_thread(controller._pool().shutdown)
    future = controller.steps[0].future
    assert future is not None and future.done()
    await waiter


async def test_a_build_that_cannot_start_releases_its_claim() -> None:
    """No worker thread: the callers are refused, none waits, and a later call loads."""
    snapshot, entry = _hotspot_snapshot()
    _, controller = _controller(snapshot, entry, [])
    controller._pool().shutdown()
    with pytest.raises(deferred.DeferredLoadError):
        await controller.ensure_async(0)
    assert controller.steps[0].future is None
    controller.ensure(0)
    assert controller.state() == {HOTSPOT: "loaded"}


def test_a_broken_stderr_does_not_stop_an_eager_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(deferred.loaders, "load", lambda app, **kw: calls.append("load") or {})
    monkeypatch.setattr(deferred, "run_passes", lambda app, redact: calls.append("passes"))
    monkeypatch.setattr(sys, "stderr", _BrokenStderr(BrokenPipeError()))
    deferred.install(
        FastMCP("p09-eager"),
        late=lambda: None,
        bound=lambda: None,
        should_redact=lambda: False,
        prepare=None,
        snapshot_path=tmp_path / "missing.json",
    )
    assert calls == ["load", "passes"]


async def test_describe_tool_serves_the_loaded_definition_after_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """describe_tool never loads a family, and once one has loaded it returns the real
    tool's entry, not the snapshot's."""
    snapshot, entry = _hotspot_snapshot()
    stale = "A description another fastmcp rendered."
    snapshot["tools"][0]["description"] = stale
    first, second = (tool["name"] for tool in snapshot["tools"][:2])
    _drifted(monkeypatch, fastmcp="9.9.9")
    app, controller = _controller(snapshot, entry, [])
    install_structured_list_results(app)

    async def loading_get_tool(name: str, version: Any = None) -> Any:  # as FabricMCP's
        await controller.resolve(name)
        return await FastMCP.get_tool(app, name, version)

    monkeypatch.setattr(app, "get_tool", loading_get_tool)
    restore = await apply_tool_mode(app, "discovery")

    async def describe(name: str) -> Any:
        return (await app.call_tool("describe_tool", {"name": name})).structured_content

    other = await describe(second)
    assert (await describe(first))["description"] == stale
    assert controller.state() == {HOTSPOT: "unloaded"}
    await controller.resolve(first)
    listed = {tool.name: tool for tool in await app.list_tools(run_middleware=False)}
    described = await describe(first)
    assert described["description"] != stale
    assert described == await listed_entry(app, listed[first])
    assert await describe(second) == other
    restore()


# --------------------------------------------------------------------------- superseded apps


def _installed_app() -> FastMCP:
    app = FastMCP("p09-superseded")
    deferred.install(
        app,
        late=lambda: server._require(),  # noqa: SLF001
        bound=server._require,  # noqa: SLF001
        should_redact=lambda: False,
        prepare=server._prepare_tool_fn,  # noqa: SLF001
    )
    return app


async def test_a_superseded_app_and_its_worker_threads_are_released() -> None:
    app = _installed_app()
    released = weakref.ref(app)
    gc.collect()
    controller = deferred.controller_for(app)  # the app keeps its controller
    assert controller is not None and controller.app is app
    index = next(step.index for step in controller.steps if step.entry.ref == HOTSPOT)
    before = set(threading.enumerate())
    await controller.ensure_async(index)
    assert controller.swap(index) == 4
    workers = set(threading.enumerate()) - before
    assert workers
    del app, controller
    for _ in range(100):
        # A worker sets the build's result before it drops the build, which holds the app.
        gc.collect()
        if released() is None:
            break
        await asyncio.sleep(0)
    assert released() is None
    for worker in workers:
        await asyncio.to_thread(worker.join)


_RELOAD = """
import gc, importlib, weakref
from unifi_fabric import server
from unifi_fabric.catalog import deferred

superseded = weakref.ref(server.mcp)
deferred.load_all(server.mcp)
server.get_account  # a re-export the module caches
importlib.reload(server)
gc.collect()
print(superseded() is None)
"""


def test_a_server_reload_releases_the_superseded_server() -> None:
    """In a fresh interpreter: this process's warm-catalog fixture holds the tools."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("UNIFI_", "MCP_"))}
    done = subprocess.run(  # noqa: S603 - fixed interpreter and script
        [sys.executable, "-c", _RELOAD],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip() == "True"


@pytest.mark.parametrize("change", ["write_verbs", "names"])
def test_write_classification_and_names_fail_closed_under_other_versions(
    change: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Names and write verbs come from this package's own source, never from a dependency:
    a difference there is a broken snapshot in every environment."""
    snapshot, entry = _hotspot_snapshot()
    if change == "write_verbs":
        write = next(tool for tool in snapshot["tools"] if tool["write_verbs"])
        write["write_verbs"] = []
    else:
        snapshot["steps"][0] = {
            **snapshot["steps"][0],
            "tools": list(reversed(snapshot["steps"][0]["tools"])),
        }
    _drifted(monkeypatch, fastmcp="9.9.9", pydantic="8.8.8")
    emitted: list[str] = []
    _, controller = _controller(snapshot, entry, emitted)
    with pytest.raises(deferred.DeferredLoadError):
        controller.ensure(0, "call")
    assert controller.state() == {HOTSPOT: "failed"}
    assert [json.loads(line)["outcome"] for line in emitted] == ["inventory_mismatch"]


def test_snapshot_content_is_what_the_running_dependencies_generate() -> None:
    """The per-environment proof: under the interpreter and the fastmcp and pydantic this
    test runs with, every step and every tool record equals the committed snapshot. Only
    the recorded environment may differ."""
    built = json.loads(_script("gen_deferred_catalog").build())
    committed = deferred.read_snapshot()
    assert built["steps"] == committed["steps"]
    assert [tool["name"] for tool in built["tools"]] == [t["name"] for t in committed["tools"]]
    differing = [
        tool["name"]
        for tool, recorded in zip(built["tools"], committed["tools"], strict=True)
        if tool != recorded
    ]
    assert differing == [], (deferred.environment(), differing[:10])


# --------------------------------------------------------------------------- CD-G1.02


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_interrupt_during_a_load_is_not_a_permanent_failure(
    interrupt: type[BaseException], monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot, entry = _hotspot_snapshot()
    emitted: list[str] = []
    _, controller = _controller(snapshot, entry, emitted)
    stage = deferred.stage_step
    attempts: list[str] = []

    def interrupted_once(*args: Any, **kwargs: Any) -> Any:
        attempts.append("stage")
        if len(attempts) == 1:
            raise interrupt()
        return stage(*args, **kwargs)

    monkeypatch.setattr(deferred, "stage_step", interrupted_once)
    with pytest.raises(interrupt):
        controller.ensure(0, "attribute")
    assert controller.state() == {HOTSPOT: "unloaded"}
    assert emitted == []
    controller.ensure(0, "attribute")
    assert controller.state() == {HOTSPOT: "loaded"}
    assert attempts == ["stage", "stage"]
    assert [json.loads(line)["outcome"] for line in emitted] == ["loaded"]


def test_ordinary_load_failure_is_still_permanent(monkeypatch: pytest.MonkeyPatch) -> None:
    snapshot, entry = _hotspot_snapshot()
    emitted: list[str] = []
    _, controller = _controller(snapshot, entry, emitted)

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("synthetic import failure")

    monkeypatch.setattr(deferred, "stage_step", broken)
    for _ in range(2):
        with pytest.raises(deferred.DeferredLoadError):
            controller.ensure(0, "attribute")
    assert controller.state() == {HOTSPOT: "failed"}
    assert [json.loads(line)["outcome"] for line in emitted] == ["failed"]


# --------------------------------------------------------------------------- CD-G1.03


_IMPORT_CLOSURE = """
import importlib, json, sys

for module in json.loads(sys.argv[1]):
    importlib.import_module(module)
prefix = "unifi_fabric.families."
names = [name[len(prefix) :] for name in sys.modules if name.startswith(prefix)]
print(json.dumps(sorted({name.split(".")[0] for name in names})))
"""


def _imported_families(modules: list[str]) -> set[str]:
    """The family packages a fresh interpreter holds after importing ``modules``."""
    if not modules:
        return set()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("UNIFI_", "MCP_"))}
    done = subprocess.run(  # noqa: S603 - fixed interpreter, test-controlled script
        [sys.executable, "-c", _IMPORT_CLOSURE, json.dumps(modules)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return set(json.loads(done.stdout.strip().splitlines()[-1]))


def test_declared_family_dependencies_are_the_real_ones() -> None:
    """A family depends on the family directories its tools are registered from and on
    the family packages that importing its own steps really imports: nothing stale,
    nothing missing."""
    from unifi_fabric.catalog import load_catalog

    families = list(loaders.FAMILY_DEPENDENCIES)
    catalog = load_catalog().by_name()
    registered_from: dict[str, set[str]] = {family: set() for family in families}
    for record in deferred.read_snapshot()["tools"]:
        family = catalog[record["name"]].family
        registered_from[family].add(loaders.LOADERS[record["step"]].family)
    own_steps = {
        family: sorted({entry.module_path for entry in loaders.LOADERS if entry.family == family})
        for family in families
    }
    with ThreadPoolExecutor(max_workers=4) as pool:
        imported = dict(
            zip(families, pool.map(_imported_families, own_steps.values()), strict=True)
        )
    real = {
        family: tuple(sorted((registered_from[family] | imported[family]) - {family}))
        for family in families
    }
    assert dict(loaders.FAMILY_DEPENDENCIES) == real


# --------------------------------------------------------------------------- CD-L2


def test_example_annotations_are_removed_whatever_the_property_is_called() -> None:
    """A schema property may be called ``content``, ``headers``, ``parameters`` or
    ``properties``. Its name is data; an ``example`` inside its schema is an annotation."""
    document = {
        "components": {
            "schemas": {
                "Message": {
                    "type": "object",
                    "example": {"content": "sample"},
                    "properties": {
                        "content": {"type": "string", "example": "sample text"},
                        "headers": {
                            "type": "object",
                            "examples": [{"x-sample": "1"}],
                            "properties": {
                                "example": {"type": "string", "example": "nested sample"},
                            },
                        },
                        "parameters": {"type": "array", "example": ["a"]},
                        "properties": {
                            "type": "object",
                            "example": {"k": "v"},
                            "properties": {"mapping": {"type": "string", "example": "m"}},
                        },
                        "example": {"type": "string", "default": {"example": 1}},
                        "examples": {"type": "array", "enum": [{"examples": [1]}]},
                    },
                }
            },
            "headers": {"example": {"schema": {"type": "string"}, "example": "header sample"}},
        },
        "paths": {
            "/v1/things": {
                "get": {
                    "responses": {
                        "200": {
                            "headers": {"content": {"schema": {"type": "string"}, "example": "h"}},
                            "content": {
                                "application/json": {
                                    "example": {"content": "payload sample"},
                                    "examples": {"one": {"value": 1}},
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "content": {"type": "string", "example": "c"}
                                        },
                                    },
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    assert strip_example_annotations(document) == {
        "components": {
            "schemas": {
                "Message": {
                    "type": "object",
                    "properties": {
                        "content": {"type": "string"},
                        "headers": {
                            "type": "object",
                            "properties": {"example": {"type": "string"}},
                        },
                        "parameters": {"type": "array"},
                        "properties": {
                            "type": "object",
                            "properties": {"mapping": {"type": "string"}},
                        },
                        "example": {"type": "string", "default": {"example": 1}},
                        "examples": {"type": "array", "enum": [{"examples": [1]}]},
                    },
                }
            },
            "headers": {"example": {"schema": {"type": "string"}}},
        },
        "paths": {
            "/v1/things": {
                "get": {
                    "responses": {
                        "200": {
                            "headers": {"content": {"schema": {"type": "string"}}},
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"content": {"type": "string"}},
                                    },
                                }
                            },
                        }
                    }
                }
            }
        },
    }


def test_committed_spec_fixtures_hold_no_example_annotation() -> None:
    """The vendored specs and the drift baseline are already what the projection writes."""
    vendor = _script("vendor_openapi_specs")
    fixtures = sorted((ROOT / "tests/fixtures/openapi").glob("*.json"))
    assert len(fixtures) >= 6
    for path in fixtures:
        if path.name == "manifest.json":
            continue
        text = path.read_text(encoding="utf-8")
        assert vendor.render(json.loads(text)) == text, path.name
    baseline = json.loads(
        (ROOT / "tests/fixtures/spec_drift/baseline_snapshot.json").read_text(encoding="utf-8")
    )
    assert strip_example_annotations(baseline) == baseline


# --------------------------------------------------------------------------- CD-L34


def test_update_speaker_shape_states_the_accepted_mic_volume_range() -> None:
    spec = json.loads(
        (ROOT / "tests/fixtures/openapi/protect-7.4.119.json").read_text(encoding="utf-8")
    )
    mic = spec["components"]["schemas"]["speakerMicVolume"]
    assert (mic["minimum"], mic["maximum"]) == (0, 100)
    assert spec_limits.argument_problems("update_speaker", {"settings": {"micVolume": 0}}) == []
    assert spec_limits.argument_problems("update_speaker", {"settings": {"micVolume": 101}})
    shape = TOOL_SHAPES["update_speaker"]["settings"]["properties"]["micVolume"]
    assert "0-100" in shape["description"]
    assert "1-100" not in shape["description"]
    record = next(
        tool for tool in deferred.read_snapshot()["tools"] if tool["name"] == "update_speaker"
    )
    served = record["parameters"]["properties"]["settings"]["properties"]["micVolume"]
    assert "0-100" in served["description"]
    assert "1-100" not in served["description"]


# ---- Folded from tests/test_catalog_load_timing.py: Cold catalog startup is functional; elapsed
#   measurements are diagnostics only.
def test_cold_catalog_load_timing(record_property):
    code = """
import asyncio, json, time
start = time.monotonic()
from unifi_fabric import server
server._settings = server.Settings(api_key="catalog-load-test-key")
tools = asyncio.run(server.mcp.list_tools())
print(json.dumps({"seconds": time.monotonic() - start, "names": [t.name for t in tools]}))
"""
    result = subprocess.run(  # noqa: S603 - fixed interpreter and inline test code
        [sys.executable, "-c", code],
        cwd=ROOT,
        env={"PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=True,
    )
    measurement = json.loads(result.stdout.splitlines()[-1])
    names = measurement["names"]
    assert names
    assert len(names) == len(set(names))
    record_property("catalog_load_seconds", measurement["seconds"])
    record_property("catalog_tool_count", len(names))
