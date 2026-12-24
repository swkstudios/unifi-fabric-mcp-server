"""Run core cross-tool properties and real-MCP wire gates through discovery dispatch.

Split across four sibling modules (``test_discovery_properties.py``,
``test_discovery_properties_writes.py``, ``test_discovery_properties_contracts.py``,
``test_discovery_properties_resolution.py``) so discovery-mode runs balance cleanly across
xdist workers and CI shards.
"""

from __future__ import annotations

import logging
import sys

import pytest

import tests as _tests_package
from tests import _discovery_properties_support as dps
from tests import upstream_harness as uh
from tests._tool_classes import tool_batches

_support, _suite, _loaded = dps.load_isolated_group(("test_secret_leak_invariant.py",))
_secret_module = _loaded[0]
_EXPORTED_TESTS: dict[str, set[str]] = {}

dps.export_suite(globals(), _EXPORTED_TESTS, _suite, skip_wire=True)
dps.export_suite(
    globals(),
    _EXPORTED_TESTS,
    _secret_module,
    prefix="secret_leak_invariant",
    selected=dps.SECRET_DISPATCH_TESTS,
)

# Preserve the non-autouse fixtures needed by the selected secret-leak tests.
captured_logs = _secret_module.captured_logs
secret_env = _secret_module.secret_env


@pytest.fixture(autouse=True)
def _quiet_logs(request):
    previous = dps.quiet_logs_context(request)
    try:
        yield
    finally:
        logging.disable(previous)


@pytest.fixture(scope="module")
async def _discovery_app():
    app, cleanup = await dps.build_discovery_app(_suite)
    try:
        yield app
    finally:
        cleanup()


@pytest.fixture(autouse=True)
def _use_discovery_dispatch(monkeypatch, _discovery_app):
    dps.patch_discovery_modules(
        monkeypatch, _discovery_app, _suite, [_support, _suite, _secret_module]
    )


def test_discovery_suite_export_is_complete(request):
    """Missing exports or collected tests fail rather than silently lose coverage."""
    from tests import test_discovery_properties_contracts as dp_contracts
    from tests import test_discovery_properties_resolution as dp_resolution
    from tests import test_discovery_properties_writes as dp_writes

    all_modules = [
        (_suite, _EXPORTED_TESTS, dps.WIRE_TESTS, None),
        (_secret_module, _EXPORTED_TESTS, set(), dps.SECRET_DISPATCH_TESTS),
        (dp_writes._writes_suite, dp_writes._EXPORTED_TESTS, dps.WIRE_TESTS, None),
        *[(m, dp_writes._EXPORTED_TESTS, set(), None) for m in dp_writes._extension_suites],
        (dp_contracts._contracts_suite, dp_contracts._EXPORTED_TESTS, dps.WIRE_TESTS, None),
        *[(m, dp_contracts._EXPORTED_TESTS, set(), None) for m in dp_contracts._extension_suites],
        (dp_resolution._resolution_suite, dp_resolution._EXPORTED_TESTS, dps.WIRE_TESTS, None),
    ]
    for module, exported_map, excluded, selected in all_modules:
        expected = {
            name
            for name, test in vars(module).items()
            if name.startswith("test_") and callable(test)
        }
        if selected is not None:
            expected &= selected
        expected -= excluded
        assert exported_map[module.__name__] == expected, module.__name__
    for module in [*dp_writes._extension_suites, *dp_contracts._extension_suites]:
        if hasattr(module, "cti"):
            assert module.cti is _suite
    collected = {
        item.originalname for item in request.session.items if item.path == request.node.path
    }
    exported = {
        name for name, test in globals().items() if name.startswith("test_") and callable(test)
    }
    # A full, unfiltered invocation must collect every exported property.
    if not request.config.option.keyword and not request.config.option.markexpr:
        assert collected == exported, (collected - exported, exported - collected)


def test_isolated_suite_import_paths_resolve_to_the_loaded_modules():
    from tests import test_discovery_properties_contracts as dp_contracts
    from tests import test_discovery_properties_resolution as dp_resolution
    from tests import test_discovery_properties_writes as dp_writes

    for module in [
        _support,
        _suite,
        _secret_module,
        dp_writes._writes_suite,
        *dp_writes._extension_suites,
        dp_contracts._contracts_suite,
        *dp_contracts._extension_suites,
        dp_resolution._resolution_suite,
    ]:
        child_name = module.__name__.rpartition(".")[2]
        assert sys.modules[module.__name__] is module
        assert getattr(_tests_package, child_name) is module


@tool_batches("name", lambda: sorted(_suite.TOOLS))
async def test_discovery_every_tool_dispatches_over_real_mcp(monkeypatch, _discovery_app, name):
    """All underlying tools also cross an actual MCP protocol connection."""
    up = uh.FakeUpstream()
    res = await dps.wire_call(monkeypatch, _discovery_app, _suite, name, up)
    assert not res.is_error
    assert res.content
    if name not in _suite.NO_UPSTREAM and name not in _suite.DERIVED:
        payload = uh.result_payload(res)
        problems = _suite._fidelity_violations(name, payload, up) + _suite._binary_problems(
            name, payload, up
        )
        assert problems == [], f"{name}: " + "; ".join(problems[:5])


@pytest.mark.parametrize(
    "name",
    [
        "get_innerspace_project",
        "get_innerspace_summary",
        "get_unifi_placement_snapshot",
        "list_innerspace_devices",
    ],
)
async def test_large_innerspace_bodies_complete_through_discovery(
    monkeypatch, _discovery_app, name
):
    """The distinct large InnerSpace project shape survives real MCP dispatch."""
    up = uh.FakeUpstream(mode="big", big_items=_suite.LARGE_LIST_ITEMS)
    up.project_body = _suite._large_innerspace_project()
    res = await dps.wire_call(monkeypatch, _discovery_app, _suite, name, up)
    assert not res.is_error
    problems = _suite._innerspace_large_body_problems(name, uh.result_payload(res), up)
    assert problems == [], f"{name}: " + "; ".join(problems)


@pytest.mark.parametrize("name", _suite._LIST_DATA_WRITES)
async def test_s_list_valued_write_response_through_a_real_fastmcp_client(
    monkeypatch, _discovery_app, name
):
    up = uh.FakeUpstream()
    res = await dps.wire_call(monkeypatch, _discovery_app, _suite, name, up)
    assert not res.is_error
    write = [s for s in up.served if s.method in ("POST", "PUT")]
    assert len(write) == 1 and isinstance(write[0].body["data"], list)
    assert res.structured_content == write[0].body


@pytest.mark.parametrize("name", _suite._BP_WIRE_TOOLS)
async def test_bp_empty_body_write_through_a_real_fastmcp_client(monkeypatch, _discovery_app, name):
    up = uh.FakeUpstream(write_body="empty")
    res = await dps.wire_call(monkeypatch, _discovery_app, _suite, name, up)
    assert not res.is_error and up.writes()
    assert [getattr(b, "text", None) for b in res.content] == ["null"]
    assert res.structured_content == {"result": None}
    assert res.data is None
