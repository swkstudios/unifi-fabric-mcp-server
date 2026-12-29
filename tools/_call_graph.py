"""The call-graph audit of the registered tools: route literals and referenced symbols.

The policy derivations that read a tool's code, not its membership, walk the package call
graph from each registered tool's function, from source: the tools whose call graph checks
the connector write switch (``CONNECTOR_WRITE_TOOLS`` of the generated tool index, by
:func:`tools_referencing`), and the firewall routes a tool reaches
(:func:`route_literals_of`, which the test-suite compares with the family the explicit
inventory gives each tool). Generation and test time only; the runtime never imports it.

Which tools exist, and which family each belongs to, is not derived here: that is the
explicit inventory (:mod:`unifi_fabric.catalog.membership`, public #42 steps 6 and 7). Each
tool's function node is found from the registered function itself (its file and first
line), never by scanning modules for tool decorators.
"""

from __future__ import annotations

import ast
import functools
import inspect
import re
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: An upstream route of the firewall family, matched against each route literal (a string
#: constant with no whitespace, docstrings excluded) in a tool's call graph: a path segment
#: ``firewall...`` (Integration ``firewall/policies``, ``firewall/zones``; v2
#: ``firewall-policies``, ``firewall/zone``, ``firewall-groups``, ``firewall-app-blocks``),
#: ``acl-rules`` (Integration and v2 ACL rules) or the classic ``firewallrule`` /
#: ``firewallgroup`` collections (both start with ``firewall``).
FIREWALL_ROUTE_RE = re.compile(r"(?:^|/)(?:firewall|acl-rules?)[a-z/-]*(?:\Z|[/?])")

type _FunctionNode = ast.AsyncFunctionDef | ast.FunctionDef
type _Defs = dict[str, _FunctionNode]
type _Imports = dict[str, tuple[str, str | None]]

_PKG = Path(__file__).resolve().parents[1] / "src" / "unifi_fabric"


@dataclass(frozen=True, slots=True)
class _FnIndex:
    """Pre-indexed names, attribute references, symbols and route literals of one AST node."""

    load_names: tuple[str, ...]
    attr_refs: tuple[tuple[str, str], ...]
    symbols: frozenset[str]
    route_literals: frozenset[str]


@dataclass(slots=True)
class _Parsed:
    """One parsed package module and its derivation-scoped lookup indexes."""

    tree: ast.Module
    defs: _Defs
    imports: _Imports
    by_firstlineno: dict[int, tuple[_FunctionNode, _Defs]]
    fn_indexes: dict[int, _FnIndex] = field(default_factory=dict)


# The parsed package (about a hundred megabytes of syntax trees) and all derived indexes are
# shared within one source derivation, where the call-graph walk asks for the same modules
# and helpers tens of thousands of times, and released when the outermost derivation returns:
# a process that derived the index once (the generator, a test) must not keep every tree for
# its lifetime.
_parse_lock = threading.RLock()
_parsed: dict[str, _Parsed] | None = None
_defined_cache: dict[tuple[str, str], tuple[str, _FunctionNode] | None] | None = None
_ref_cache: dict[tuple[str, int, int], tuple[tuple[str, _FunctionNode], ...]] | None = None
_rel_cache: dict[str, str | None] | None = None
_pkg_resolved: Path | None = None


@contextmanager
def source_derivation() -> Iterator[None]:
    """Share parsed modules and derived indexes for the duration of the outermost derivation only.

    Each ``derive_*`` call opens one; a caller that runs several derivations in a row
    (the index generator) wraps them in one to parse the package once.
    """
    global _parsed, _defined_cache, _ref_cache, _rel_cache, _pkg_resolved
    with _parse_lock:
        if _parsed is not None:
            yield
            return
        _parsed = {}
        _defined_cache = {}
        _ref_cache = {}
        _rel_cache = {}
        _pkg_resolved = _PKG.resolve()
        try:
            yield
        finally:
            _parsed = None
            _defined_cache = None
            _ref_cache = None
            _rel_cache = None
            _pkg_resolved = None


def _derivation[**P, R](fn: Callable[P, R]) -> Callable[P, R]:
    """Run ``fn`` inside one :func:`source_derivation` (nested derivations share it)."""

    @functools.wraps(fn)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        with source_derivation():
            return fn(*args, **kwargs)

    return wrapper


def _module_source(rel: str) -> _Parsed:
    """One package module's parse, shared within the current source derivation."""
    if _parsed is None:
        return _parse_module(rel)
    found = _parsed.get(rel)
    if found is None:
        found = _parsed[rel] = _parse_module(rel)
    return found


def _parse_module(rel: str) -> _Parsed:
    """Parse one package module: its tree, top-level functions, imports, and firstlineno index.

    ``defs`` includes module-level aliases of a function (``_impl_x = x``). ``imports`` maps
    a local name to ``(module path, None)`` for an imported package module and to
    ``(module path, function name)`` for an imported package function. ``by_firstlineno`` maps
    a function's first line (its first decorator, else ``def``) to ``(node, enclosing scope)``.
    """
    tree = ast.parse((_PKG / rel).read_text())
    defs: _Defs = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef))
    }
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Name)
            and node.value.id in defs
        ):
            defs[node.targets[0].id] = defs[node.value.id]
    imports: _Imports = {}
    here = Path(rel).parent
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom) or not node.level:
            continue
        base = here
        for _ in range(node.level - 1):
            base = base.parent
        parts = node.module.split(".") if node.module else []
        for alias in node.names:
            module = base.joinpath(*parts, alias.name).with_suffix(".py")
            if (_PKG / module).exists():
                imports[alias.asname or alias.name] = (module.as_posix(), None)
                continue
            module = base.joinpath(*parts).with_suffix(".py")
            if parts and (_PKG / module).exists():
                imports[alias.asname or alias.name] = (module.as_posix(), alias.name)
    by_firstlineno: dict[int, tuple[_FunctionNode, _Defs]] = {}
    for top in tree.body:
        if not isinstance(top, (ast.AsyncFunctionDef, ast.FunctionDef)):
            continue
        nested: _Defs = {
            sub.name: sub
            for sub in ast.walk(top)
            if isinstance(sub, (ast.AsyncFunctionDef, ast.FunctionDef)) and sub is not top
        }
        for fn_node in (top, *nested.values()):
            first = min([fn_node.lineno, *(d.lineno for d in fn_node.decorator_list)])
            by_firstlineno.setdefault(first, (fn_node, nested if fn_node is not top else {}))
    return _Parsed(tree=tree, defs=defs, imports=imports, by_firstlineno=by_firstlineno)


def _index_node(node: ast.AST) -> _FnIndex:
    """Extract load names, attribute refs, symbols and route literals in one ``ast.walk``."""
    load_names: dict[str, None] = {}
    attr_refs: dict[tuple[str, str], None] = {}
    symbols: set[str] = set()
    docstrings: set[int] = set()
    str_constants: list[tuple[int, str]] = []
    for child in ast.walk(node):
        if isinstance(child, (ast.AsyncFunctionDef, ast.FunctionDef, ast.ClassDef)):
            first = child.body[0] if child.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docstrings.add(id(first.value))
        elif isinstance(child, ast.Name):
            symbols.add(child.id)
            if isinstance(child.ctx, ast.Load):
                load_names[child.id] = None
        elif isinstance(child, ast.Attribute):
            symbols.add(child.attr)
            if isinstance(child.value, ast.Name):
                attr_refs[(child.value.id, child.attr)] = None
        elif isinstance(child, ast.Constant) and isinstance(child.value, str):
            str_constants.append((id(child), child.value))
    route_literals = frozenset(
        value
        for node_id, value in str_constants
        if node_id not in docstrings and not any(ch.isspace() for ch in value)
    )
    return _FnIndex(
        load_names=tuple(load_names),
        attr_refs=tuple(attr_refs),
        symbols=frozenset(symbols),
        route_literals=route_literals,
    )


def _fn_index(rel: str, node: _FunctionNode) -> _FnIndex:
    """Cached per-function index within the active source derivation."""
    if _parsed is None:
        return _index_node(node)
    parsed = _module_source(rel)
    key = id(node)
    found = parsed.fn_indexes.get(key)
    if found is None:
        found = parsed.fn_indexes[key] = _index_node(node)
    return found


def _route_literals(node: ast.AST) -> set[str]:
    """String constants without whitespace in ``node``, docstrings excluded."""
    return set(_index_node(node).route_literals)


def _defined_in(module: str, name: str) -> tuple[str, _FunctionNode] | None:
    """The function ``module.name`` is, following re-exports to the defining module.

    A family module that imports a moved helper back (``from ...shared_shapes._x import
    _relay``) re-exports it: ``connector._relay`` is defined in the common module.
    """
    cache_key = (module, name)
    if _defined_cache is not None and cache_key in _defined_cache:
        return _defined_cache[cache_key]
    cur_mod, cur_name = module, name
    result: tuple[str, _FunctionNode] | None = None
    for _ in range(8):  # a re-export chain is short; a cycle must not hang the walk
        parsed = _module_source(cur_mod)
        if cur_name in parsed.defs:
            result = (cur_mod, parsed.defs[cur_name])
            break
        target = parsed.imports.get(cur_name)
        if target is None or target[1] is None:
            break
        cur_mod, cur_name = target[0], str(target[1])
    if _defined_cache is not None:
        _defined_cache[cache_key] = result
    return result


def _referenced(
    rel: str, node: _FunctionNode, scope: _Defs
) -> tuple[tuple[str, _FunctionNode], ...]:
    """Package functions ``node`` references: by name in its module or scope, or imported."""
    use_cache = _ref_cache is not None and not scope
    cache_key = (rel, node.lineno, node.col_offset)
    if use_cache and _ref_cache is not None and cache_key in _ref_cache:
        return _ref_cache[cache_key]
    parsed = _module_source(rel)
    defs, imports = parsed.defs, parsed.imports
    index = _fn_index(rel, node)
    out: list[tuple[str, _FunctionNode]] = []
    for name in index.load_names:
        target = scope.get(name) or defs.get(name)
        if target is not None and target is not node:
            out.append((rel, target))
        elif name in imports and imports[name][1] is not None:
            module, target_name = imports[name]
            found = _defined_in(module, str(target_name))
            if found is not None:
                out.append(found)
    for mod_name, attr_name in index.attr_refs:
        imp = imports.get(mod_name)
        if imp is not None and imp[1] is None:
            found = _defined_in(imp[0], attr_name)
            if found is not None:
                out.append(found)
    result = tuple(out)
    if use_cache and _ref_cache is not None:
        _ref_cache[cache_key] = result
    return result


def _call_graph_nodes(
    rel: str, node: _FunctionNode, scope: _Defs | None = None
) -> list[tuple[str, _FunctionNode]]:
    """Every ``(module, function node)`` reachable from a tool function, the tool itself first."""
    reached: list[tuple[str, _FunctionNode]] = []
    seen: set[tuple[str, int]] = set()
    stack: list[tuple[str, _FunctionNode, _Defs]] = [(rel, node, scope or {})]
    while stack:
        module, fn, names = stack.pop()
        key = (module, fn.lineno)
        if key in seen:
            continue
        seen.add(key)
        reached.append((module, fn))
        stack.extend(
            (m, f, names if m == module else {}) for m, f in _referenced(module, fn, names)
        )
    return reached


def _call_graph(rel: str, node: _FunctionNode, scope: _Defs | None = None) -> list[_FunctionNode]:
    """Every package function reachable from a tool function, the tool itself first."""
    return [fn for _, fn in _call_graph_nodes(rel, node, scope)]


@_derivation
def tool_route_literals(rel: str, node: _FunctionNode, scope: _Defs | None = None) -> set[str]:
    """Route literals reachable from a tool function through the package call graph."""
    return set().union(
        *(_fn_index(mod, fn).route_literals for mod, fn in _call_graph_nodes(rel, node, scope))
    )


def is_firewall_route(literal: str) -> bool:
    """Whether a route literal names a firewall-family route (:data:`FIREWALL_ROUTE_RE`)."""
    return FIREWALL_ROUTE_RE.search(literal) is not None


def _rel_path(co_filename: str) -> str | None:
    if _rel_cache is not None and co_filename in _rel_cache:
        return _rel_cache[co_filename]
    pkg_root = _pkg_resolved if _pkg_resolved is not None else _PKG.resolve()
    try:
        rel: str | None = Path(co_filename).resolve().relative_to(pkg_root).as_posix()
    except ValueError:
        rel = None
    if _rel_cache is not None:
        _rel_cache[co_filename] = rel
    return rel


def _tool_node(fn: Any) -> tuple[str, _FunctionNode, _Defs] | None:
    """``(source module, node, enclosing scope)`` of a registered tool function.

    Found from the function itself (its unwrapped code object's file and first line), in
    the module's parse: the node whose first line (its first decorator) is that line, and
    the functions nested in the same top-level function (a ``register`` step) as its scope.
    """
    code = getattr(inspect.unwrap(fn), "__code__", None)
    if code is None:
        return None
    rel = _rel_path(code.co_filename)
    if rel is None:
        return None
    hit = _module_source(rel).by_firstlineno.get(code.co_firstlineno)
    if hit is None:
        return None
    node, scope = hit
    return rel, node, scope


def registered_tool_functions() -> dict[str, Any]:
    """Every tool the loader map registers, by name: its function (generation time)."""
    from fastmcp import FastMCP

    from unifi_fabric.catalog import loaders

    app = FastMCP("call-graph-audit")
    loaders.load(app, late=lambda: None, bound=lambda: None)
    components = app.local_provider._components.values()  # noqa: SLF001
    found = {tool.name: getattr(tool, "fn", None) for tool in components}
    return {name: fn for name, fn in found.items() if fn is not None}


@_derivation
def tools_referencing(symbol: str, tools: Mapping[str, Any] | None = None) -> frozenset[str]:
    """Tools whose call graph names ``symbol`` (a variable or an attribute), from source.

    ``tools_referencing("CONNECTOR_WRITE_ENV")`` is every tool that checks the connector
    write switch: the relay tools and the typed tools that switch also governs. ``tools``
    maps tool names to their registered functions (default:
    :func:`registered_tool_functions`).
    """
    found: set[str] = set()
    for name, fn in (registered_tool_functions() if tools is None else tools).items():
        located = _tool_node(fn)
        if located is None:
            raise LookupError(
                f"call-graph audit: the function of tool {name!r} cannot be located in the "
                "package source (a wrapper without functools.wraps, or code outside the "
                "package); it would be left out of the derived set"
            )
        rel, node, scope = located
        for mod, graph_fn in _call_graph_nodes(rel, node, scope):
            if symbol in _fn_index(mod, graph_fn).symbols:
                found.add(name)
                break
    return frozenset(found)


@_derivation
def route_literals_of(fn: Any) -> set[str]:
    """Route literals reachable from a registered tool function through the call graph."""
    located = _tool_node(fn)
    if located is None:
        raise LookupError(
            f"call-graph audit: the function {getattr(fn, '__qualname__', fn)!r} cannot be "
            "located in the package source"
        )
    return tool_route_literals(*located)
