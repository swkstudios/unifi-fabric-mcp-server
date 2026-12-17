"""Family-layout scans the family tests share (the family moves of public #42 are done).

:func:`family_imports` is the cross-family view of the one family-import scanner,
``scripts/check_family_imports.scan``. :func:`handler_index` recomputes a family's
tool -> ``module:function`` handler index from its ``registrar.py``, so each committed
``handlers.HANDLERS`` stays what the registrar actually calls.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from scripts import check_family_imports

ROOT = Path(__file__).resolve().parents[1]
FAMILIES = ROOT / "src" / "unifi_fabric" / "families"
_REGISTER_RE = re.compile(r"register(?:_[0-9]+)?")


def family_imports(family: str) -> list[tuple[str, int, str]]:
    """``(file, line, other family)`` of each module-level import of another family."""
    found = {
        (edge.file.removeprefix("src/unifi_fabric/"), edge.lineno, edge.imported_family)
        for edge in check_family_imports.scan(ROOT)
        if edge.kind == "family-to-family"
        and edge.level == check_family_imports.LEVEL_MODULE
        and edge.importer_family == family
    }
    return sorted(found)


def _imports(tree: ast.Module) -> dict[str, tuple[str, str, str]]:
    """Top-level import bindings: local name -> (kind, module, name)."""
    out: dict[str, tuple[str, str, str]] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                out[alias.asname or alias.name.split(".")[0]] = ("import", "", alias.name)
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            for alias in node.names:
                out[alias.asname or alias.name] = ("from", module, alias.name)
    return out


def _is_tool(node: ast.AST) -> bool:
    if not isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)):
        return False
    for dec in node.decorator_list:
        func = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(func, ast.Attribute) and func.attr == "tool":
            return True
        if isinstance(func, ast.Name) and func.id == "tool":
            return True
    return False


def _tool_name(node: ast.AsyncFunctionDef | ast.FunctionDef) -> str:
    for dec in node.decorator_list:
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                    return str(kw.value.value)
    return node.name


def _family_call(call: ast.Call, binds: dict, family_modules: set[str]) -> str | None:
    """``module:function`` when ``call`` calls a function of one of the family's modules."""
    func = call.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        kind, module, name = binds.get(func.value.id, ("", "", ""))
        if kind == "from" and module == "." and name in family_modules:
            return f"{name}:{func.attr}"
    if isinstance(func, ast.Name):
        kind, module, name = binds.get(func.id, ("", "", ""))
        if (
            kind == "from"
            and module.startswith(".")
            and not module.startswith("..")
            and module[1:] in family_modules
        ):
            return f"{module[1:]}:{name}"
    return None


def _nested_calls(tool: ast.AST) -> set[int]:
    """The ids of the calls made inside a function or lambda the wrapper defines."""
    nested: set[int] = set()
    for node in ast.walk(tool):
        if node is not tool and isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        ):
            nested.update(id(c) for c in ast.walk(node) if isinstance(c, ast.Call))
    return nested


def _defining(family: str, target: str) -> str:
    """``module:function`` of where a handler is defined, one re-export hop away."""
    module, _, name = target.partition(":")
    if module == "registrar" or "." in name:
        return target
    path = FAMILIES / family / f"{module}.py"
    if not path.exists():
        return target
    kind, source, imported = _imports(ast.parse(path.read_text("utf-8"))).get(name, ("", "", ""))
    if kind != "from":
        return target
    if source.startswith("...shared_shapes."):
        return f"shared_shapes.{source.removeprefix('...shared_shapes.')}:{imported}"
    if source.startswith("._") and source.endswith("_shared"):
        return f"{source[1:]}:{imported}"
    return target


def handler_index(family: str, registrar_text: str | None = None) -> dict[str, str]:
    """The tool -> ``module:function`` index of the family's registrar wrappers.

    A wrapper's handler is the family function named like the tool, wherever the wrapper
    calls it; else the first family function the wrapper calls itself (not one a function
    it defines calls, such as a fetcher it hands on); else the wrapper is the handler.
    """
    path = FAMILIES / family / "registrar.py"
    text = registrar_text if registrar_text is not None else path.read_text("utf-8")
    tree = ast.parse(text)
    binds = _imports(tree)
    family_modules = {p.stem for p in (FAMILIES / family).glob("*.py") if p.name != "__init__.py"}
    index: dict[str, str] = {}
    registers = (
        n for n in tree.body if isinstance(n, ast.FunctionDef) and _REGISTER_RE.fullmatch(n.name)
    )
    for reg in registers:
        for tool in (n for n in ast.walk(reg) if _is_tool(n)):
            name = _tool_name(tool)
            nested = _nested_calls(tool)
            calls = sorted(
                (c for c in ast.walk(tool) if isinstance(c, ast.Call)),
                key=lambda c: (c.lineno, c.col_offset),
            )
            found = [
                (call, target)
                for call in calls
                if (target := _family_call(call, binds, family_modules)) is not None
            ]
            named = [target for _call, target in found if target.partition(":")[2] == name]
            direct = [target for call, target in found if id(call) not in nested]
            target = (named or direct or [f"registrar:{reg.name}.{tool.name}"])[0]
            index[name] = _defining(family, target)
    return index
