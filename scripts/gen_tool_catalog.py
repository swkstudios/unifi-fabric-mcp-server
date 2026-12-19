#!/usr/bin/env python3
"""Generate the typed tool catalog (src/unifi_fabric/_generated/catalog.json, untracked).

``--write`` also records each tool's version in the tracked ledger
(src/unifi_fabric/catalog/versions.json); ``--standalone``, the clean build, only reads it.

Usage:
    python scripts/gen_tool_catalog.py --write
    python scripts/gen_tool_catalog.py --standalone
    python scripts/gen_tool_catalog.py --check
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATED_OUTPUTS: tuple[str, ...] = ("src/unifi_fabric/_generated/catalog.json",)
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from generated_manifest import ensure_bootstrap_stubs  # noqa: E402

ensure_bootstrap_stubs(ROOT)


def render() -> tuple[str, str]:
    """The catalog text and the version ledger text that records it."""
    from unifi_fabric.catalog import render_catalog
    from unifi_fabric.catalog_build import build_catalog, render_versions

    catalog = build_catalog()
    return render_catalog(catalog), render_versions(catalog)


def main(argv: list[str] | None = None) -> int:
    from unifi_fabric.catalog import CATALOG_PATH
    from unifi_fabric.catalog_build import VERSIONS_PATH

    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true", help="Build and record tool versions.")
    action.add_argument("--standalone", action="store_true", help="Build the catalog only.")
    action.add_argument("--check", action="store_true", help="Fail if either file is stale.")
    args = parser.parse_args(argv)
    outputs = dict(zip((CATALOG_PATH, VERSIONS_PATH), render(), strict=True))
    if args.standalone:
        del outputs[VERSIONS_PATH]
    stale = False
    for path, generated in outputs.items():
        if not args.check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(generated, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != generated:
            print(
                f"{path.name} is stale; run scripts/gen_tool_catalog.py --write",
                file=sys.stderr,
            )
            stale = True
    return 1 if stale else 0


if __name__ == "__main__":
    raise SystemExit(main())
