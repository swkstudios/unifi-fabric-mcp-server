"""Structural and provenance validation for generated_api_facts and catalog/loaders.

Complements tests/test_generated_api_facts_validation.py and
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

import ast
import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import NamedTuple

import pytest

from tests import test_generated_api_facts_validation as facts_provenance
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


# ---- Folded from tests/test_r073_beta26_generated_api_facts_provenance.py: Provenance and
#   validation of ``src/unifi_fabric/generated_api_facts`` (public #42, item 6).
#
# The public acceptance checklist says: "generated upstream API facts and shared shapes have
# clear provenance and validation". ``tests/test_shared_shapes_family_helpers.py`` covers the
# shared shapes; this file covers the generated facts. Each regenerator has its own freshness
# test, and each of them runs a generator for minutes; none of them says which generator
# owns which file, so a new generated file, a header that names the wrong generator, a
# freshness test that was renamed away, or a vendored OpenAPI file that no longer matches
# its pinned digest passed every test. These checks read files and one import; they start
# no server and no generator.
#
# ``problems(root)`` returns every provenance problem under ``root``; the first test requires
# none for this checkout and the others seed one problem into a copy and require the
# message that names it.
PACKAGE = "src/unifi_fabric/generated_api_facts"
VENDORED = "tests/fixtures/openapi"


class Source(NamedTuple):
    """Where one generated file comes from and which test keeps it fresh."""

    generator: str  # repo path of the generator
    command: str  # the command its header names
    fresh_test: tuple[str, str]  # (test file, test function) that regenerates and compares


#: Every generated file of the package. A file in the package that is not listed here, or a
#: listed file that is missing, is a problem; so is a header or freshness test that drifts.
GENERATED: dict[str, Source] = {
    "_api_source_table.py": Source(
        "tests/api_sources_gen.py",
        "python -m tests.api_sources_gen --write",
        ("tests/test_api_sources.py", "test_table_matches_routes_each_tool_calls"),
    ),
    "_spec_limits_table.py": Source(
        "tests/spec_limits_gen.py",
        "python -m tests.spec_limits_gen --write",
        ("tests/test_spec_limits.py", "test_table_is_exactly_what_the_specs_derive"),
    ),
    "_tool_shapes_table.py": Source(
        "tests/tool_shapes_gen.py",
        "python -m tests.tool_shapes_gen --write",
        ("tests/test_tool_body_shapes.py", "test_generator_output_is_current"),
    ),
    "route_manifest.json": Source(
        "scripts/gen_route_manifest.py",
        "scripts/gen_route_manifest.py",
        ("tests/test_route_manifest.py", "test_route_manifest_reproduces_current_request_capture"),
    ),
}

#: Hand-written files of the package: the import marker and the loader of the manifest.
HAND_WRITTEN = frozenset({"__init__.py", "route_manifest.py"})


def _function_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    }


def problems(root: Path) -> list[str]:
    """Every provenance problem of the generated facts under ``root``."""
    found: list[str] = []
    package = root / PACKAGE
    on_disk = {p.name for p in package.iterdir() if p.is_file() and p.suffix in {".py", ".json"}}
    for name in sorted(on_disk - set(GENERATED) - HAND_WRITTEN):
        found.append(f"{name}: a file of the package with no declared generator")
    for name in sorted(set(GENERATED) - on_disk):
        found.append(f"{name}: a declared generated file is missing")
    for name, source in GENERATED.items():
        if name not in on_disk:
            continue
        generator = root / source.generator
        if not generator.is_file():
            found.append(f"{name}: generator {source.generator} does not exist")
        elif name.endswith(".py") and name not in generator.read_text():
            found.append(f"{name}: generator {source.generator} never names the file it writes")
        if name.endswith(".py"):
            header = ast.get_docstring(ast.parse((package / name).read_text())) or ""
            if "GENERATED" not in header or source.command not in " ".join(header.split()):
                found.append(f"{name}: the header does not say GENERATED by `{source.command}`")
        test_file, test_name = source.fresh_test
        test_path = root / test_file
        if not test_path.is_file() or test_name not in _function_names(test_path):
            found.append(f"{name}: freshness test {test_file}::{test_name} does not exist")
    found.extend(_vendored_spec_problems(root))
    return found


def _vendored_spec_problems(root: Path) -> list[str]:
    """Each shaped entry of ``SHAPE_SOURCES`` names a vendored spec whose bytes still match
    the digest and URL pinned in the vendored manifest."""
    manifest = json.loads((root / VENDORED / "manifest.json").read_text())
    found: list[str] = []
    for service, entry in sorted(manifest.items()):
        path = root / VENDORED / entry["file"]
        if not path.is_file():
            found.append(f"{service}: vendored file {entry['file']} is missing")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != entry["file_sha256"]:
            found.append(f"{service}: {entry['file']} differs from its pinned file_sha256")
    from unifi_fabric.generated_api_facts._tool_shapes_table import SHAPE_SOURCES

    by_service = {name: entry for name, entry in manifest.items()}
    for key, source in sorted(SHAPE_SOURCES.items()):
        if source["classification"] != "shaped":
            continue
        pinned = by_service.get(source["service"])
        if pinned is None:
            found.append(f"{key}: service {source['service']} is not in the vendored manifest")
        elif (source["file"], source["sha256"], source["source_url"]) != (
            pinned["file"],
            pinned["file_sha256"],
            pinned["source_url"],
        ):
            found.append(f"{key}: its provenance differs from the vendored manifest")
    return found


def _copy(tmp_path: Path) -> Path:
    """A copy of just the files ``problems`` reads."""
    skip = shutil.ignore_patterns("__pycache__", "*.pyc", "fixtures")
    for rel in (PACKAGE, "tests", "scripts"):
        shutil.copytree(ROOT / rel, tmp_path / rel, ignore=skip)
    shutil.copytree(ROOT / VENDORED, tmp_path / VENDORED, dirs_exist_ok=True)
    return tmp_path


def test_every_generated_file_has_one_declared_generator_and_freshness_test() -> None:
    assert problems(ROOT) == []


def test_the_declared_files_are_the_whole_package() -> None:
    names = {p.name for p in (ROOT / PACKAGE).iterdir() if p.suffix in {".py", ".json"}}
    assert names == set(GENERATED) | HAND_WRITTEN


def test_a_new_generated_file_without_a_generator_is_a_problem(tmp_path: Path) -> None:
    copy = _copy(tmp_path)
    (copy / PACKAGE / "_extra_table.py").write_text('"""GENERATED by nobody."""\n')
    assert "_extra_table.py: a file of the package with no declared generator" in problems(copy)


def test_a_header_naming_another_generator_is_a_problem(tmp_path: Path) -> None:
    copy = _copy(tmp_path)
    table = copy / PACKAGE / "_spec_limits_table.py"
    table.write_text(table.read_text().replace("tests.spec_limits_gen", "tests.other_gen", 1))
    assert any(
        p.startswith("_spec_limits_table.py: the header does not say GENERATED")
        for p in problems(copy)
    )


def test_a_freshness_test_that_is_gone_is_a_problem(tmp_path: Path) -> None:
    copy = _copy(tmp_path)
    test = copy / "tests/test_route_manifest.py"
    test.write_text(
        test.read_text().replace("test_route_manifest_reproduces_current_request_capture", "x_gone")
    )
    assert any(
        "test_route_manifest_reproduces_current_request_capture" in p for p in problems(copy)
    )


def test_a_vendored_spec_that_no_longer_matches_its_digest_is_a_problem(tmp_path: Path) -> None:
    copy = _copy(tmp_path)
    spec = copy / VENDORED / "protect-7.4.119.json"
    spec.write_bytes(spec.read_bytes() + b"\n")
    assert "protect: protect-7.4.119.json differs from its pinned file_sha256" in problems(copy)


@pytest.mark.parametrize("field", ["sha256", "source_url"])
def test_a_shape_source_that_drifts_from_the_vendored_manifest_is_a_problem(
    monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    from unifi_fabric.generated_api_facts import _tool_shapes_table as table

    key, source = next(
        (k, v) for k, v in sorted(table.SHAPE_SOURCES.items()) if v["classification"] == "shaped"
    )
    seeded = {**table.SHAPE_SOURCES, key: {**source, field: "seeded"}}
    monkeypatch.setattr(table, "SHAPE_SOURCES", seeded)
    assert f"{key}: its provenance differs from the vendored manifest" in problems(ROOT)


def _table_keys() -> dict[str, set[str]]:
    from unifi_fabric.generated_api_facts._api_source_table import TOOL_API_SOURCES
    from unifi_fabric.generated_api_facts._spec_limits_table import SPEC_LIMITS
    from unifi_fabric.generated_api_facts._tool_shapes_table import SHAPE_SOURCES, TOOL_SHAPES
    from unifi_fabric.generated_api_facts.route_manifest import MANIFEST

    return {
        "TOOL_API_SOURCES": set(TOOL_API_SOURCES),
        "SPEC_LIMITS": set(SPEC_LIMITS),
        "TOOL_SHAPES": set(TOOL_SHAPES),
        "SHAPE_SOURCES": {key.split(".", 1)[0] for key in SHAPE_SOURCES},
        "MANIFEST": set(MANIFEST["tools"]),
    }


def test_every_table_key_is_a_tool_of_the_explicit_inventory() -> None:
    from unifi_fabric.catalog.membership import family_index

    inventory = set(family_index())
    stale = {table: sorted(keys - inventory) for table, keys in _table_keys().items()}
    assert {table: names for table, names in stale.items() if names} == {}


def test_the_api_source_table_and_the_manifest_cover_the_whole_inventory() -> None:
    from unifi_fabric.catalog.membership import family_index

    inventory = set(family_index())
    keys = _table_keys()
    assert inventory - keys["TOOL_API_SOURCES"] == set()
    assert inventory - keys["MANIFEST"] == set()
