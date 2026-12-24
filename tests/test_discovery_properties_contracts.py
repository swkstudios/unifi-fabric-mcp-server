"""Discovery-mode dispatch properties for contracts invariants and envelope/paging extensions."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from tests import _discovery_properties_support as dps

_EXTENSION_FILES = (
    "test_invariants_envelopes_and_previews.py",
    "test_invariants_paging_ids_and_relays.py",
    "test_cross_tool_chokepoints.py",
    "test_apps_nullable_properties.py",
)

_support, _suite, _loaded = dps.load_isolated_group(
    ("test_cross_tool_invariants_contracts.py", *_EXTENSION_FILES)
)
_contracts_suite = _loaded[0]
_extension_suites = _loaded[1:]
_EXPORTED_TESTS: dict[str, set[str]] = {}

dps.export_suite(globals(), _EXPORTED_TESTS, _contracts_suite, skip_wire=True)
for _module in _extension_suites:
    _prefix = Path(_module.__file__).stem.removeprefix("test_")
    dps.export_suite(globals(), _EXPORTED_TESTS, _module, prefix=_prefix)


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
        monkeypatch,
        _discovery_app,
        _suite,
        [_support, _suite, _contracts_suite, *_extension_suites],
    )
