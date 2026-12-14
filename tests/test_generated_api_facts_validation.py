"""Structural and provenance validation for generated_api_facts and catalog/loaders.

Complements tests/test_r073_beta26_generated_api_facts_provenance.py and
tests/test_catalog_loaders.py with fast, hermetic checks (no server startup,
no generator runs) covering:

* route_manifest.json generator attribution and route-record schema;
* one-to-one correspondence between TOOL_SHAPES and shaped SHAPE_SOURCES;
* TOOL_API_SOURCES tag validity against api_sources.APP_SOURCES;
* SPEC_LIMITS parameter existence in the deferred catalog schemas;
* negative controls for missing generated files, generators, vendored specs, and
  unknown vendored services;
* static integrity of LOADERS and FAMILY_DEPENDENCIES.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tests import test_r073_beta26_generated_api_facts_provenance as facts_provenance
from unifi_fabric import api_sources, families
from unifi_fabric.catalog.loaders import FAMILY_DEPENDENCIES, LOADERS
from unifi_fabric.generated_api_facts._api_source_table import TOOL_API_SOURCES
from unifi_fabric.generated_api_facts._spec_limits_table import SPEC_LIMITS
from unifi_fabric.generated_api_facts._tool_shapes_table import SHAPE_SOURCES, TOOL_SHAPES
from unifi_fabric.generated_api_facts.route_manifest import MANIFEST

ROOT = Path(__file__).resolve().parents[1]
VALID_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
VALID_SHAPE_CLASSIFICATIONS = frozenset({"shaped", "free-form", "handler-typed", "recorded-typed"})
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def test_route_manifest_generator_names_its_output_file() -> None:
    generator = ROOT / facts_provenance.GENERATED["route_manifest.json"].generator
    assert "route_manifest.json" in generator.read_text()


def test_route_manifest_structure_and_route_records() -> None:
    assert MANIFEST["version"] == 1
    baseline = MANIFEST["baseline"]
    assert isinstance(baseline, dict) and baseline
    tools = MANIFEST["tools"]
    assert isinstance(tools, dict) and tools

    bad_records: list[tuple[str, object]] = []
    for tool_name, routes in sorted(tools.items()):
        if not isinstance(routes, list) or not routes:
            bad_records.append((tool_name, routes))
            continue
        for route in routes:
            if not isinstance(route, dict):
                bad_records.append((tool_name, route))
                continue
            route_class = route.get("route_class")
            method = route.get("method")
            path = route.get("path")
            if route_class not in baseline:
                bad_records.append((tool_name, route))
            elif route_class == "local-only":
                if method is not None or path is not None:
                    bad_records.append((tool_name, route))
            elif (
                method not in VALID_HTTP_METHODS
                or not isinstance(path, str)
                or not path.startswith("/")
            ):
                bad_records.append((tool_name, route))
    assert bad_records == []


def test_tool_shapes_and_shaped_sources_are_in_one_to_one_correspondence() -> None:
    tool_shape_keys = {
        f"{tool}.{param}" for tool, params in TOOL_SHAPES.items() for param in params
    }
    shaped_source_keys = {
        key for key, source in SHAPE_SOURCES.items() if source["classification"] == "shaped"
    }
    assert tool_shape_keys == shaped_source_keys


def test_shape_sources_classifications_and_required_provenance_fields() -> None:
    required_shaped_fields = {
        "classification",
        "file",
        "method",
        "path",
        "pointer",
        "schema",
        "service",
        "sha256",
        "source_url",
    }
    problems: list[str] = []
    for key, source in sorted(SHAPE_SOURCES.items()):
        classification = source.get("classification")
        if classification not in VALID_SHAPE_CLASSIFICATIONS:
            problems.append(f"{key}: unknown classification {classification!r}")
            continue
        if classification != "shaped":
            continue
        missing = sorted(required_shaped_fields - set(source))
        if missing:
            problems.append(f"{key}: missing fields {missing}")
            continue
        if not SHA256_RE.fullmatch(str(source["sha256"])):
            problems.append(f"{key}: sha256 is not 64 lowercase hex chars")
        if not str(source["source_url"]).startswith("https://"):
            problems.append(f"{key}: source_url does not start with https://")
        if not str(source["pointer"]).startswith("#/"):
            problems.append(f"{key}: pointer does not start with #/")
        if source["method"] not in VALID_HTTP_METHODS:
            problems.append(f"{key}: invalid HTTP method {source['method']!r}")
        if not str(source["path"]).startswith("/"):
            problems.append(f"{key}: path does not start with /")
        for non_empty in ("service", "file", "schema"):
            if not str(source[non_empty]).strip():
                problems.append(f"{key}: {non_empty} is empty")
    assert problems == []


def test_api_source_table_entries_are_non_empty_unique_known_tags() -> None:
    valid_tags = {
        f"{app}/{source}" for app, sources in api_sources.APP_SOURCES.items() for source in sources
    }
    problems: list[str] = []
    for tool_name, tags in sorted(TOOL_API_SOURCES.items()):
        if not tags:
            problems.append(f"{tool_name}: empty API source tuple")
            continue
        if len(tags) != len(set(tags)):
            problems.append(f"{tool_name}: duplicate API source tags {tags!r}")
        unknown = sorted(set(tags) - valid_tags)
        if unknown:
            problems.append(f"{tool_name}: unknown API source tags {unknown}")
    assert problems == []


def test_spec_limits_parameters_exist_in_deferred_catalog_schemas() -> None:
    deferred = json.loads((ROOT / "src/unifi_fabric/catalog/deferred.json").read_text())
    by_name = {tool["name"]: tool for tool in deferred["tools"]}
    problems: list[str] = []
    for tool_name, params in sorted(SPEC_LIMITS.items()):
        if not params:
            problems.append(f"{tool_name}: empty spec limits entry")
            continue
        schema_props = by_name.get(tool_name, {}).get("parameters", {}).get("properties", {})
        for param_name, constraints in sorted(params.items()):
            if not isinstance(constraints, dict) or not constraints:
                problems.append(f"{tool_name}.{param_name}: empty constraints")
            if param_name not in schema_props:
                problems.append(f"{tool_name}.{param_name}: parameter not in deferred schema")
    assert problems == []


def test_missing_declared_generated_file_is_a_problem(tmp_path: Path) -> None:
    copy = facts_provenance._copy(tmp_path)
    (copy / facts_provenance.PACKAGE / "_api_source_table.py").unlink()
    assert (
        "_api_source_table.py: a declared generated file is missing"
        in facts_provenance.problems(copy)
    )


def test_missing_generator_script_is_a_problem(tmp_path: Path) -> None:
    copy = facts_provenance._copy(tmp_path)
    (copy / "tests/api_sources_gen.py").unlink()
    assert (
        "_api_source_table.py: generator tests/api_sources_gen.py does not exist"
        in facts_provenance.problems(copy)
    )


def test_missing_vendored_openapi_spec_is_a_problem(tmp_path: Path) -> None:
    copy = facts_provenance._copy(tmp_path)
    manifest = json.loads((copy / facts_provenance.VENDORED / "manifest.json").read_text())
    service, entry = next(iter(sorted(manifest.items())))
    (copy / facts_provenance.VENDORED / entry["file"]).unlink()
    assert f"{service}: vendored file {entry['file']} is missing" in facts_provenance.problems(copy)


def test_unknown_service_in_shape_sources_is_a_problem(monkeypatch: pytest.MonkeyPatch) -> None:
    from unifi_fabric.generated_api_facts import _tool_shapes_table as table

    key, source = next(
        (k, v) for k, v in sorted(table.SHAPE_SOURCES.items()) if v["classification"] == "shaped"
    )
    seeded = {**table.SHAPE_SOURCES, key: {**source, "service": "unknown_service"}}
    monkeypatch.setattr(table, "SHAPE_SOURCES", seeded)
    assert f"{key}: service unknown_service is not in the vendored manifest" in (
        facts_provenance.problems(ROOT)
    )


def test_loader_map_entries_have_unique_refs_valid_families_and_deps() -> None:
    known_families = set(families.ALL_FAMILIES)
    refs = [entry.ref for entry in LOADERS]
    assert len(refs) == len(set(refs))
    assert all(entry.family in known_families for entry in LOADERS)
    assert all(entry.deps in {"late", "bound"} for entry in LOADERS)


def test_family_dependencies_cover_all_families_without_self_or_unknown_targets() -> None:
    known_families = set(families.ALL_FAMILIES)
    assert set(FAMILY_DEPENDENCIES) == known_families | {"meta"}
    for family, deps in sorted(FAMILY_DEPENDENCIES.items()):
        assert tuple(sorted(set(deps))) == tuple(deps)
        assert family not in deps
        assert set(deps) <= known_families
