#!/usr/bin/env python3
"""Check that the historical inline-wrapper migration is complete.

The old one-shot codemod targeted the retired tools directory. Family layout changes
now use scripts/move_family.py. This guard retains --check for historical automation
without allowing the obsolete mutator to write into the current package.
"""

from __future__ import annotations

import argparse
import ast
from pathlib import Path

SERVER = Path(__file__).resolve().parents[1] / "src/unifi_fabric/server.py"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check for remaining inline wrappers.")
    args = parser.parse_args(argv)
    if not args.check:
        parser.error("retired codemod: use scripts/move_family.py for family layout changes")
    tree = ast.parse(SERVER.read_text(encoding="utf-8"))
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            func = decorator.func if isinstance(decorator, ast.Call) else decorator
            if isinstance(func, ast.Attribute) and func.attr == "tool":
                print(f"{SERVER}:{node.lineno}: inline wrapper remains; use scripts/move_family.py")
                return 1
    print("inline-wrapper migration complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
