#!/usr/bin/env python3
"""Programmatic manifest of every generated file, collected from the generators themselves.

No hand-maintained file list: every generator declares its own ``GENERATED_OUTPUTS`` tuple
of repo-relative POSIX paths or globs, and mixed Markdown documents are collected from
``scripts/doc_blocks.py``.

Also provides :func:`ensure_bootstrap_stubs` so generators in the bootstrap chain tolerate
missing untracked outputs on a clean checkout, and renders the managed ``.gitignore`` block.

Usage:
    python3 scripts/generated_manifest.py --check
    python3 scripts/generated_manifest.py --list
    python3 scripts/generated_manifest.py --sync-gitignore
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#: Generators outside ``scripts/regen_docs.py`` GENERATORS that also produce standalone outputs.
EXTRA_GENERATORS: tuple[str, ...] = (
    "tests/api_sources_gen.py",
    "tests/spec_limits_gen.py",
    "tests/tool_shapes_gen.py",
)

#: Topological build order for a clean checkout with all generated files absent.
#: Each entry is ``(script_rel_path, args)``.
RUNTIME_BOOTSTRAP_STEPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("scripts/gen_tool_index.py", ("--write",)),
    ("tests/api_sources_gen.py", ("--write",)),
    ("tests/spec_limits_gen.py", ("--write",)),
    ("tests/tool_shapes_gen.py", ("--write",)),
    ("scripts/gen_route_manifest.py", ()),
    ("scripts/gen_deferred_catalog.py", ("--generate",)),
    ("scripts/gen_tool_catalog.py", ("--standalone",)),
    ("scripts/gen_handler_adapters.py", ("--write",)),
)

#: Every standalone output, in dependency order. ``--standalone`` writes only the untracked
#: file and leaves tracked prose, pins and baselines to the checks that own them.
BUILD_STEPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    *RUNTIME_BOOTSTRAP_STEPS,
    ("scripts/gen_tool_input_schemas.py", ("--write",)),
    ("scripts/gen_discovery_queries.py", ("--standalone",)),
    ("scripts/gen_tools_doc.py", ("--standalone",)),
    ("scripts/gen_catalog_figures.py", ("--standalone",)),
)

#: True only in a public export whose generated files are committed (the release transform
#: rewrites this line): there the ``.gitignore`` block and untracked-file checks do not apply.
PUBLIC_EXPORT_MATERIALIZED = True
GITIGNORE_BEGIN = "# BEGIN GENERATED MANIFEST (scripts/generated_manifest.py)"
GITIGNORE_END = "# END GENERATED MANIFEST"


def _ast_literal_assignment(path: Path, name: str) -> object | None:
    """Return the literal value assigned to ``name`` at module top level, or None."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    return ast.literal_eval(node.value)
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.target.id == name and node.value:
                return ast.literal_eval(node.value)
    return None


def _private_lists(root: Path) -> tuple[tuple[str, ...], frozenset[str], dict[str, str]]:
    """Generators, check-only scripts and write flags of the optional private list."""
    path = root / "scripts" / "regen_docs_private.toml"
    if not path.is_file():
        return (), frozenset(), {}
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return (
        tuple(data.get("generators", ())),
        frozenset(data.get("check_only", ())),
        dict(data.get("write_flags", {})),
    )


def _regen_docs_lists(root: Path = ROOT) -> tuple[tuple[str, ...], frozenset[str]]:
    path = root / "scripts" / "regen_docs.py"
    if not path.is_file():
        return (), frozenset()
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    generators: tuple[str, ...] = ()
    check_only: frozenset[str] = frozenset()
    for node in tree.body:
        target_name = None
        value = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value = node.value
        if target_name == "GENERATORS" and value is not None:
            raw = ast.literal_eval(value)
            generators = tuple(str(x) for x in raw)
        elif target_name == "CHECK_ONLY" and value is not None:
            if (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id == "frozenset"
                and len(value.args) == 1
            ):
                check_only = frozenset(str(x) for x in ast.literal_eval(value.args[0]))
            else:
                check_only = frozenset(str(x) for x in ast.literal_eval(value))
    private, private_check_only, _flags = _private_lists(root)
    return (*generators, *private), check_only | private_check_only


def build_steps(
    root: Path = ROOT, *, runtime_only: bool = False
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """The ordered ``(script, args)`` build steps present in ``root``."""
    if runtime_only:
        return RUNTIME_BOOTSTRAP_STEPS
    private, check_only, flags = _private_lists(root)
    extra = tuple(
        (script, (flags[script],) if script in flags else ())
        for script in private
        if script not in check_only and (root / script).is_file()
    )
    return (*BUILD_STEPS, *extra)


def discovered_generators(root: Path = ROOT) -> tuple[str, ...]:
    """Every generator script in ``root`` that owns ``GENERATED_OUTPUTS``."""
    regen_gens, check_only = _regen_docs_lists(root)
    private = set(_private_lists(root)[0])
    ordered: list[str] = []
    seen: set[str] = set()
    for script in (*regen_gens, *EXTRA_GENERATORS):
        if script in seen or script in check_only:
            continue
        if script in private and not (root / script).is_file():
            continue  # a private-tree generator the public tree does not carry
        seen.add(script)
        ordered.append(script)
    return tuple(ordered)


def generator_outputs(root: Path = ROOT) -> dict[str, tuple[str, ...]]:
    """``{generator_rel_path: GENERATED_OUTPUTS}`` collected from each generator."""
    mapping: dict[str, tuple[str, ...]] = {}
    for script in discovered_generators(root):
        path = root / script
        if not path.is_file():
            raise RuntimeError(f"generator missing: {script}")
        raw = _ast_literal_assignment(path, "GENERATED_OUTPUTS")
        if raw is None:
            raise RuntimeError(f"{script}: missing GENERATED_OUTPUTS declaration")
        if not isinstance(raw, (tuple, list)) or not all(isinstance(p, str) for p in raw):
            raise RuntimeError(f"{script}: GENERATED_OUTPUTS must be a tuple[str, ...]")
        outputs: list[str] = []
        for item in raw:
            if not item or item.startswith("/") or ".." in Path(item).parts:
                raise RuntimeError(f"{script}: invalid GENERATED_OUTPUTS path {item!r}")
            outputs.append(item)
        mapping[script] = tuple(outputs)
    return mapping


def standalone_outputs(root: Path = ROOT) -> tuple[str, ...]:
    """Every standalone generated path/glob declared by the generators, in deterministic order."""
    out: list[str] = []
    seen: set[str] = set()
    for outputs in generator_outputs(root).values():
        for item in outputs:
            if item not in seen:
                seen.add(item)
                out.append(item)
    return tuple(out)


def runtime_outputs(root: Path = ROOT) -> tuple[str, ...]:
    """Standalone generated outputs that ship inside ``src/unifi_fabric/``."""
    return tuple(p for p in standalone_outputs(root) if p.startswith("src/unifi_fabric/"))


def mixed_doc_files(root: Path = ROOT) -> tuple[str, ...]:
    """Mixed Markdown/text files with generated regions from ``scripts/doc_blocks.py``."""
    path = root / "scripts" / "doc_blocks.py"
    if not path.is_file():
        return ()
    spec = importlib.util.spec_from_file_location("_manifest_doc_blocks", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        return tuple(module.files())
    finally:
        sys.modules.pop(spec.name, None)


def gitignore_block(root: Path = ROOT) -> str:
    """Render the managed ``.gitignore`` section from the declared standalone outputs."""
    lines = [
        GITIGNORE_BEGIN,
        *(f"/{pattern}" for pattern in standalone_outputs(root)),
        GITIGNORE_END,
    ]
    return "\n".join(lines) + "\n"


def sync_gitignore(root: Path = ROOT) -> bool:
    """Update the managed generated-outputs block in ``.gitignore``. Return True if modified."""
    path = root / ".gitignore"
    current = path.read_text(encoding="utf-8") if path.is_file() else ""
    block = gitignore_block(root)
    if GITIGNORE_BEGIN in current and GITIGNORE_END in current:
        before, rest = current.split(GITIGNORE_BEGIN, 1)
        _, after = rest.split(GITIGNORE_END, 1)
        after = after.lstrip("\n")
        updated = before + block + ("\n" + after if after else "")
    else:
        sep = (
            ""
            if (not current or current.endswith("\n\n"))
            else ("\n" if current.endswith("\n") else "\n\n")
        )
        updated = current + sep + block
    if updated == current:
        return False
    path.write_text(updated, encoding="utf-8")
    return True


def _ensure_stub_module(name: str, attrs: dict[str, object]) -> None:
    if name in sys.modules:
        return
    mod = types.ModuleType(name)
    for k, v in attrs.items():
        setattr(mod, k, v)
    sys.modules[name] = mod


def atomic_write_text(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` via a sibling temp file and ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def ensure_bootstrap_stubs(root: Path = ROOT) -> None:
    """Install minimal in-memory stubs for runtime generated modules absent from disk.

    Allows every generator in the bootstrap chain to import ``unifi_fabric`` cleanly on a
    fresh checkout where untracked generated outputs have not been built yet. Never
    overrides a file that already exists on disk.
    """
    src = root / "src" / "unifi_fabric"
    if not (src / "generated_api_facts" / "_api_source_table.py").is_file():
        _ensure_stub_module(
            "unifi_fabric.generated_api_facts._api_source_table",
            {"TOOL_API_SOURCES": {}},
        )
    if not (src / "generated_api_facts" / "_spec_limits_table.py").is_file():
        _ensure_stub_module(
            "unifi_fabric.generated_api_facts._spec_limits_table",
            {"SPEC_LIMITS": {}},
        )
    if not (src / "generated_api_facts" / "_tool_shapes_table.py").is_file():
        _ensure_stub_module(
            "unifi_fabric.generated_api_facts._tool_shapes_table",
            {"TOOL_SHAPES": {}, "SHAPE_SOURCES": {}},
        )
    if not (src / "generated_api_facts" / "route_manifest.json").is_file():
        _ensure_stub_module(
            "unifi_fabric.generated_api_facts.route_manifest",
            {
                "MANIFEST": {
                    "version": 1,
                    "baseline": {
                        "integration": "AVAILABLE",
                        "internal": "AVAILABLE",
                        "site-manager": "AVAILABLE",
                        "local-only": "AVAILABLE",
                    },
                    "tools": {},
                }
            },
        )
    if not (src / "_generated" / "tool_index.py").is_file():
        _ensure_stub_module(
            "unifi_fabric._generated.tool_index",
            {"CONNECTOR_WRITE_TOOLS": frozenset()},
        )


def tracked_generated_files(root: Path = ROOT) -> list[str]:
    """Tracked git files matching any standalone generated output pattern."""
    if not (root / ".git").exists():
        return []
    patterns = standalone_outputs(root)
    if not patterns:
        return []
    result = subprocess.run(
        ["git", "ls-files", "--", *patterns],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return []
    return [line for line in result.stdout.splitlines() if line.strip()]


def check_manifest(root: Path = ROOT) -> list[str]:
    """Return every manifest, gitignore, or git-tracking violation in ``root``."""
    errors: list[str] = []
    try:
        mapping = generator_outputs(root)
    except RuntimeError as exc:
        return [str(exc)]
    standalone = standalone_outputs(root)
    mixed = set(mixed_doc_files(root))
    overlap = sorted(set(standalone) & mixed)
    if overlap:
        errors.append(f"paths declared as both standalone and mixed docs: {overlap}")
    if not mapping:
        errors.append("no generators discovered")

    if (root / ".git").exists() and not PUBLIC_EXPORT_MATERIALIZED:
        gitignore = root / ".gitignore"
        if not gitignore.is_file():
            errors.append(".gitignore is missing")
        else:
            expected_block = gitignore_block(root).strip()
            text = gitignore.read_text(encoding="utf-8")
            if expected_block not in text:
                errors.append(
                    ".gitignore generated manifest block is missing or stale; "
                    "run python3 scripts/generated_manifest.py --sync-gitignore"
                )
        tracked = tracked_generated_files(root)
        if tracked:
            errors.append(
                f"standalone generated files are still tracked in git ({len(tracked)}): "
                + ", ".join(tracked[:10])
                + (" ..." if len(tracked) > 10 else "")
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check", action="store_true", help="Verify manifest, .gitignore, and tracking."
    )
    mode.add_argument(
        "--list", action="store_true", help="Print all standalone generated patterns."
    )
    mode.add_argument("--json", action="store_true", help="Print the full manifest as JSON.")
    mode.add_argument(
        "--sync-gitignore",
        action="store_true",
        help="Update the managed generated-outputs block in .gitignore.",
    )
    args = parser.parse_args(argv)

    if args.list:
        for pattern in standalone_outputs():
            print(pattern)
        return 0
    if args.json:
        payload = {
            "generators": {k: list(v) for k, v in generator_outputs().items()},
            "standalone_outputs": list(standalone_outputs()),
            "runtime_outputs": list(runtime_outputs()),
            "mixed_doc_files": list(mixed_doc_files()),
        }
        print(json.dumps(payload, indent=2))
        return 0
    if args.sync_gitignore:
        changed = sync_gitignore()
        print("updated .gitignore" if changed else ".gitignore already current", file=sys.stderr)
        return 0
    errors = check_manifest()
    if errors:
        for err in errors:
            print(f"generated_manifest: {err}", file=sys.stderr)
        return 1
    print(
        f"generated_manifest: {len(standalone_outputs())} standalone pattern(s) across "
        f"{len(generator_outputs())} generator(s) ok",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
