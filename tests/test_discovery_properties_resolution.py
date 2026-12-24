"""Discovery-mode dispatch properties for ``test_cross_tool_invariants_resolution.py``."""

from __future__ import annotations

import logging

import pytest

from tests import _discovery_properties_support as dps

_support, _suite, _loaded = dps.load_isolated_group(("test_cross_tool_invariants_resolution.py",))
_resolution_suite = _loaded[0]
_EXPORTED_TESTS: dict[str, set[str]] = {}

dps.export_suite(globals(), _EXPORTED_TESTS, _resolution_suite, skip_wire=True)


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
        monkeypatch, _discovery_app, _suite, [_support, _suite, _resolution_suite]
    )
