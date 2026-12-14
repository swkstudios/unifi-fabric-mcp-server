"""Regressions for the catalog core: deferred loading, the loader map, spec projection.

* Deferred loading under dependency versions other than the snapshot's: the server still
  loads families on first use, each step is still checked when it loads, and a difference
  is named on stderr with the package and both versions.
* An interrupt during a family load is not recorded as a permanent failure.
* The declared family dependencies are the ones the loader steps really have.
* Example annotations are removed by position, whatever a schema property is called.
* The advisory body shape of ``update_speaker`` states the range the spec and the
  argument check accept.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from fastmcp import FastMCP

from unifi_fabric import server, spec_limits
from unifi_fabric._spec_drift import strip_example_annotations
from unifi_fabric.catalog import deferred, loaders
from unifi_fabric.generated_api_facts._tool_shapes_table import TOOL_SHAPES

ROOT = Path(__file__).resolve().parents[1]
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
        (ROOT / "tests/fixtures/openapi/protect-7.4.114.json").read_text(encoding="utf-8")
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
