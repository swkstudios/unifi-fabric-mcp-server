"""Discovery-mode dispatch properties for writes invariants and carrier/array extensions."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from tests import _discovery_properties_support as dps

_EXTENSION_FILES = (
    "test_invariants_arrays_numbers_and_path_ids.py",
    "test_invariants_carrier_devices_and_relay_writes.py",
)

_support, _suite, _loaded = dps.load_isolated_group(
    ("test_cross_tool_invariants_writes.py", *_EXTENSION_FILES)
)
_writes_suite = _loaded[0]
_extension_suites = _loaded[1:]
_EXPORTED_TESTS: dict[str, set[str]] = {}

dps.export_suite(globals(), _EXPORTED_TESTS, _writes_suite, skip_wire=True)
for _module in _extension_suites:
    _prefix = Path(_module.__file__).stem.removeprefix("test_")
    dps.export_suite(globals(), _EXPORTED_TESTS, _module, prefix=_prefix)

# Preserve the non-autouse fixture needed by carrier/relay extension tests.
carrier = _extension_suites[1].carrier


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
        monkeypatch, _discovery_app, _suite, [_support, _suite, _writes_suite, *_extension_suites]
    )
