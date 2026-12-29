"""Packaging regression guards for the shipped unifi_fabric wheel and sdist.

Every file shipped inside src/unifi_fabric/ must belong to the running MCP server or its
documented CLI entry points. Standalone development, audit, spec-drift, refusal-registry, and
catalog-build tooling lives under tools/ and is excluded from the built wheel and sdist.
"""

from __future__ import annotations

import ast
from collections import defaultdict, deque
from pathlib import Path

from hatchling.builders.sdist import SdistBuilder
from hatchling.builders.wheel import WheelBuilder

from unifi_fabric.catalog import loaders

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src"
PKG_ROOT = SRC_ROOT / "unifi_fabric"

#: Runtime entry points and dynamically loaded package trees that define the shipped graph.
RUNTIME_ROOT_MODULES: tuple[str, ...] = (
    "unifi_fabric",
    "unifi_fabric.__main__",
    "unifi_fabric.entrypoint",
    "unifi_fabric.server",
    "unifi_fabric.client",
    "unifi_fabric.audit_verify",
)

#: Exact set of non-Python data files allowed to ship inside unifi_fabric/.
ALLOWED_PACKAGE_DATA: frozenset[str] = frozenset(
    {
        "catalog/deferred.json",
        "generated_api_facts/route_manifest.json",
    }
)

#: Top-level private _*.py modules that are imported at runtime.
ALLOWED_RUNTIME_PRIVATE_MODULES: frozenset[str] = frozenset(
    {
        "_adapter_runtime.py",
        "_harness_hook.py",
        "_mutation_guard.py",
        "_paging_identity.py",
        "_read_only_audit.py",
    }
)

#: Internal audit/dev files moved out of src/unifi_fabric/ into tools/ that must
#: never reappear inside the shipped package.
FORBIDDEN_SHIPPED_FILES: frozenset[str] = frozenset(
    {
        "_b15_handoff.py",
        "_call_graph.py",
        "_catalog_audit.py",
        "_instructions_audit.py",
        "_request_shape_audit.py",
        "_spec_drift.py",
        "_stagel.py",
        "catalog/inventory.py",
        "catalog/models.py",
        "catalog/versions.json",
        "catalog_build.py",
        "catalog_registration.py",
        "redaction_nonsecrets.py",
        "refusals.py",
        "registration.py",
    }
)


def _package_files() -> list[str]:
    """Return POSIX paths relative to src/unifi_fabric/ (excluding caches)."""
    return sorted(
        p.relative_to(PKG_ROOT).as_posix()
        for p in PKG_ROOT.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    )


def _module_imports(filepath: Path, cur_mod: str, is_pkg: bool) -> set[str]:
    tree = ast.parse(filepath.read_text(encoding="utf-8"), filename=str(filepath))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("unifi_fabric"):
                    imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                base_parts = cur_mod.split(".")
                if not is_pkg:
                    base_parts = base_parts[:-1]
                if node.level > 1:
                    base_parts = base_parts[: -(node.level - 1)]
                base = ".".join(base_parts)
                target = (
                    f"{base}.{node.module}" if (base and node.module) else (node.module or base)
                )
                if target.startswith("unifi_fabric"):
                    imports.add(target)
                    for alias in node.names:
                        if alias.name != "*":
                            imports.add(f"{target}.{alias.name}")
            elif node.module and node.module.startswith("unifi_fabric"):
                imports.add(node.module)
                for alias in node.names:
                    if alias.name != "*":
                        imports.add(f"{node.module}.{alias.name}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value.startswith("unifi_fabric."):
                imports.add(node.value.split(":", 1)[0])
    return imports


def _unreachable_runtime_modules() -> list[str]:
    """Return src/unifi_fabric/ Python modules unreachable from runtime roots."""
    mod_to_rel: dict[str, str] = {}
    rel_to_mod: dict[str, str] = {}
    for rel in _package_files():
        if not rel.endswith(".py"):
            continue
        parts = list(Path("unifi_fabric", rel).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        mod = ".".join(parts)
        mod_to_rel[mod] = rel
        rel_to_mod[rel] = mod

    graph: dict[str, set[str]] = defaultdict(set)
    for rel, mod in rel_to_mod.items():
        is_pkg = rel.endswith("__init__.py")
        for imp in _module_imports(PKG_ROOT / rel, mod, is_pkg):
            parts = imp.split(".")
            for idx in range(len(parts), 0, -1):
                cand = ".".join(parts[:idx])
                if cand in mod_to_rel:
                    graph[mod].add(cand)
                    for parent_idx in range(1, idx):
                        pkg = ".".join(parts[:parent_idx])
                        if pkg in mod_to_rel:
                            graph[mod].add(pkg)
                    break

    loader_mods = {f"unifi_fabric.families.{step.family}.{step.module}" for step in loaders.LOADERS}
    roots = [
        *RUNTIME_ROOT_MODULES,
        *loader_mods,
        *(
            mod
            for mod in mod_to_rel
            if mod.startswith(
                (
                    "unifi_fabric.families.",
                    "unifi_fabric._generated.",
                    "unifi_fabric.generated_api_facts.",
                )
            )
        ),
    ]
    visited: set[str] = set()
    queue: deque[str] = deque(root for root in roots if root in mod_to_rel)
    while queue:
        mod = queue.popleft()
        if mod in visited:
            continue
        visited.add(mod)
        for nxt in graph[mod]:
            if nxt not in visited:
                queue.append(nxt)

    return sorted(mod_to_rel[mod] for mod in mod_to_rel if mod not in visited)


def test_no_unreachable_internal_modules_in_src() -> None:
    """Every Python module in src/unifi_fabric/ is reachable from runtime roots."""
    unreachable = _unreachable_runtime_modules()
    assert unreachable == [], (
        "Non-runtime modules found in src/unifi_fabric/ (move dev/audit tooling to tools/): "
        f"{unreachable}"
    )


def test_only_approved_private_top_level_modules_in_src() -> None:
    """Top-level _*.py files in src/unifi_fabric/ stay on the explicit allowlist."""
    allowed = {"__init__.py", "__main__.py"} | ALLOWED_RUNTIME_PRIVATE_MODULES
    found = {p.name for p in PKG_ROOT.glob("_*.py") if p.is_file()}
    unexpected = sorted(found - allowed)
    assert unexpected == [], (
        f"Unexpected private top-level modules in src/unifi_fabric/: {unexpected}"
    )


def test_only_approved_package_data_in_src() -> None:
    """Only runtime package data files may ship inside src/unifi_fabric/."""
    non_py = {
        rel
        for rel in _package_files()
        if not rel.endswith(".py") and rel != "_generated/catalog.json"
    }
    unexpected = sorted(non_py - ALLOWED_PACKAGE_DATA)
    assert unexpected == [], f"Unexpected non-Python data files in src/unifi_fabric/: {unexpected}"


def test_moved_dev_files_absent_from_src() -> None:
    """Moved internal audit/dev files must not creep back into src/unifi_fabric/."""
    present = sorted(rel for rel in FORBIDDEN_SHIPPED_FILES if (PKG_ROOT / rel).exists())
    assert present == [], f"Moved dev/audit files reappeared in src/unifi_fabric/: {present}"


def test_hatchling_wheel_and_sdist_exclude_tools_and_dev_files() -> None:
    """Hatchling wheel and sdist target file lists ship zero tools/ or audit files."""
    wheel_files = sorted(
        f.distribution_path for f in WheelBuilder(str(ROOT)).recurse_included_files()
    )
    sdist_files = sorted(
        f.distribution_path for f in SdistBuilder(str(ROOT)).recurse_included_files()
    )

    assert not any(p.startswith("tools/") or "/tools/" in p for p in wheel_files)
    assert not any(p.startswith("tools/") or "/tools/" in p for p in sdist_files)
    assert "unifi_fabric/_generated/catalog.json" not in wheel_files
    assert "src/unifi_fabric/_generated/catalog.json" not in sdist_files

    wheel_pkg = {
        p.removeprefix("unifi_fabric/") for p in wheel_files if p.startswith("unifi_fabric/")
    }
    sdist_pkg = {
        p.removeprefix("src/unifi_fabric/")
        for p in sdist_files
        if p.startswith("src/unifi_fabric/")
    }
    assert wheel_pkg == sdist_pkg

    leaked_wheel = sorted(wheel_pkg & FORBIDDEN_SHIPPED_FILES)
    leaked_sdist = sorted(sdist_pkg & FORBIDDEN_SHIPPED_FILES)
    assert leaked_wheel == [], f"Dev/audit files leaked into wheel: {leaked_wheel}"
    assert leaked_sdist == [], f"Dev/audit files leaked into sdist: {leaked_sdist}"

    unexpected_data = sorted({p for p in wheel_pkg if not p.endswith(".py")} - ALLOWED_PACKAGE_DATA)
    assert unexpected_data == [], f"Unexpected non-Python files in wheel: {unexpected_data}"
