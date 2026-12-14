"""Regressions for fixture fidelity and test-support isolation."""

from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(relative):
    spec = importlib.util.spec_from_file_location("p11_" + Path(relative).stem, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("key", ["unifi_api_key", "mCp_bearer_token", "fastmcp_test"])
def test_hermetic_env_case_insensitive(monkeypatch, key):
    from tests import conftest

    monkeypatch.setenv(key, "synthetic")
    conftest._hermetic_credentials_env.__wrapped__(
        SimpleNamespace(node=SimpleNamespace(get_closest_marker=lambda _: None)), monkeypatch
    )
    import os

    remaining = key in os.environ
    assert not remaining


@pytest.mark.parametrize(
    "url",
    [
        "https://example.invalid",
        "http://127.0.0.1.example.invalid",
        "http://0.0.0.0",
        "file:///etc/hosts",
        "http://user@127.0.0.1",
    ],
)
def test_standalone_refuses_external_url(monkeypatch, url):
    monkeypatch.setenv("UNIFI_API_BASE_URL", url)
    with pytest.raises(ValueError, match="loopback"):
        load("tests/support/tool_usage_mock/standalone_exercise.py")


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1:8765", "http://[::1]:8765", "http://localhost:8765"]
)
def test_standalone_accepts_loopback_url(monkeypatch, url):
    monkeypatch.setenv("UNIFI_API_BASE_URL", url)
    assert load("tests/support/tool_usage_mock/standalone_exercise.py").BASE == url


def test_untraced_documentation_matches_coverage():
    from tests import _untraced

    assert "repository does\nnot set" not in _untraced.__doc__


def test_schema_header_matches_entries():
    data = json.loads((ROOT / "tests/fixtures/tool_input_schemas_pre_shapes.json").read_text())
    assert "tool_count" not in data or data["tool_count"] == len(data["schemas"])


def test_runtime_catalog_documents_lazy_use():
    from tests import runtime_catalog

    assert "at module import time" not in runtime_catalog.__doc__


def test_mock_request_log_is_bounded():
    mock = load("tests/support/tool_usage_mock/mock_api.py")
    # The documentation runner resets this list and slices it between calls.
    # Exercise the handler to prove the bound still applies after that reset.
    mock.Handler.requests = []
    handler = object.__new__(mock.Handler)
    handler.path = "/v1/hosts"
    handler.command = "GET"
    handler.headers = {}
    handler._send = lambda *args: None
    for _ in range(10001):
        handler._handle()
    assert isinstance(mock.Handler.requests, list)
    assert len(mock.Handler.requests) == 10000
    assert mock.Handler.requests[:1] == [{"method": "GET", "path": "/v1/hosts"}]


def test_tool_args_has_no_removed_diagnostics_name():
    from tests import tool_args

    tree = ast.parse(Path(tool_args.__file__).read_text())
    assert "get_device_link_diagnostics" not in {
        n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
    }


def test_macos_runner_expression():
    from tests.workflow_runners import runner_fallback, runner_variable

    value = "${{ fromJSON(vars.MACOS_RUNNER || '\"macos-15\"') }}"
    assert runner_variable(value) == "MACOS_RUNNER"
    assert runner_fallback(value) == "macos-15"


@pytest.mark.asyncio
@pytest.mark.parametrize("broken_phase", [1, 2])
async def test_deferred_parity_counts_protocol_errors(monkeypatch, broken_phase):
    import importlib
    from contextlib import asynccontextmanager

    from tests import deferred_probe as probe
    from unifi_fabric.catalog import deferred

    dtb = importlib.import_module("dump_tool_baseline")

    async def capture(*args):
        return ([], {})

    async def describe(*args):
        return {}

    @asynccontextmanager
    async def session():
        yield object()

    calls = 0

    async def call(*args):
        nonlocal calls
        calls += 1
        return {"raised": "ProtocolError"} if calls == broken_phase else {}

    monkeypatch.setattr(dtb, "FAMILY_CALLS", {"sample": {"read": "sample"}})
    monkeypatch.setattr(dtb, "capture_tools", capture)
    monkeypatch.setattr(dtb, "capture_describe", describe)
    monkeypatch.setattr(probe, "session", session)
    monkeypatch.setattr(probe, "call", call)
    monkeypatch.setattr(probe, "read_args", lambda _: {})
    monkeypatch.setattr(probe, "controller", lambda: SimpleNamespace(state=lambda: {}))
    monkeypatch.setattr(deferred, "load_all", lambda _: None)
    assert (await probe.parity())["calls_errors"] == ["sample"]


def test_wifi_capture_names_are_placeholders():
    data = json.loads((ROOT / "tests/fixtures/wifi_diagnosis/wifi_connectivity.json").read_text())

    def names(value):
        if isinstance(value, dict):
            if "client" in value:
                yield value["client"]["name"]
            for v in value.values():
                yield from names(v)
        elif isinstance(value, list):
            for v in value:
                yield from names(v)

    import re

    assert all(re.fullmatch(r"name-\d+", n) for n in names(data))
