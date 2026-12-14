"""Systematic derivation of the write/action tool set for read-only coverage.

Rather than hand-maintaining a list of write tools — which rots the moment a new
mutating tool is added — this module *derives* the set from source. Starting at
each registered tool's implementation function, it follows the call graph (within
the ``unifi_fabric`` package, via each function's own ``__globals__``) and marks a
tool as a write/action tool when any reachable function issues a mutating upstream
call. A call is followed when its target is a name, or an attribute chain of any length
rooted at a name (``helper()``, ``module.helper()``, ``package.module.helper()``), and the
name is bound in the function's globals or by an import in the function's own body
(``from .module import helper`` inside the function). A mutating upstream call is: a
``client.post/put/patch/delete`` (read-POSTs go through
``read_post_routes.post_read`` instead and are reads), a
``client.request("POST"/"PUT"/"PATCH"/"DELETE")``, the generic connector write
relay (``connector_write``), or a GET the upstream acts on (a function registered with
:func:`state_changing_get`).

The companion test (:mod:`tests.test_read_only`) asserts that every derived write
tool is covered by the central read-only guard, so a *new* write tool that routes
its mutation outside the guard fails CI — the whole point of deriving the set
instead of listing it.
"""

from __future__ import annotations

import ast
import functools
import importlib.machinery
import importlib.util
import inspect
import logging
import re
import sys
import textwrap
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from types import ModuleType
from typing import Any

# A ``client.<verb>(`` call. ``post_multipart`` is a POST upload.
_WRITE_CALL_RE = re.compile(r"\.(post_multipart|post|put|patch|delete)\s*\(")
# A ``...request("VERB"`` / ``...request('VERB'`` call with a literal write verb.
_REQUEST_WRITE_RE = re.compile(r"""\.request\(\s*["'](POST|PUT|PATCH|DELETE)["']""")

# The generic connector relay issues a mutating ``client.request(method_u, ...)``
# with a *dynamic* method, so it is recognised by name rather than by a verb literal.
_RELAY_FUNC_NAMES = frozenset({"connector_write"})

# A Classic command POST that deletes controller state, e.g. the site manager's
# ``{"cmd": "delete-device", ...}`` (the UI's "Forget device"). It removes a record just as
# an HTTP DELETE does. Every write tool advertises ``destructiveHint=true``
# (tool_annotations.for_tool); this marks the subset that removes state, whose
# descriptions must state the consequence (tests/test_surface_guidance.py).
_DELETE_CMD_RE = re.compile(r"""["']cmd["']\s*:\s*["']delete-""")

#: Marker of a function that issues a state-changing GET: the upstream changes state on
#: a GET (a route on ``read_only.STATE_CHANGING_GET_ROUTES``, which the client chokepoint
#: already treats as a write). The source scan cannot see a route, so the function is
#: marked: the tool that reaches it is classified as a write action (verb ``POST``, the
#: action class every guard and annotation treats as a write) instead of a read. Set it
#: with :func:`state_changing_get`.
STATE_CHANGING_GET_ATTR = "__unifi_state_changing_get__"


def state_changing_get[F: Callable[..., Any]](fn: F) -> F:
    """Register ``fn`` as issuing a state-changing GET (see :data:`STATE_CHANGING_GET_ATTR`)."""
    setattr(fn, STATE_CHANGING_GET_ATTR, True)
    return fn


def _verb_of(match_text: str) -> str:
    v = match_text.upper()
    return "POST" if v.startswith("POST") else v


#: The package whose functions the call graph follows.
_PACKAGE = "unifi_fabric"
_LOG = logging.getLogger(__name__)

#: One call: the root name and the attribute chain after it (``a.b.c()`` is
#: ``("a", ("b", "c"))``; ``a()`` is ``("a", ())``).
type _Call = tuple[str, tuple[str, ...]]
#: One import in a function's own body: the local name it binds, the module as written,
#: the imported attribute (None for ``import module``), and the relative level. Level -1
#: marks a plain ``import a.b.c``: it loads ``a.b.c`` and binds the top-level ``a``.
type _LocalImport = tuple[str, str, str | None, int]
type _SourceFacts = tuple[frozenset[str], tuple[_Call, ...], bool, tuple[_LocalImport, ...]]
_NO_FACTS: tuple[tuple[_Call, ...], tuple[_LocalImport, ...]] = ((), ())


def _call_chain(func: ast.expr) -> _Call | None:
    """``(root name, attributes)`` of a call target that is a name or an attribute chain
    rooted at a name; None for any other target (a call result, a subscript)."""
    attributes: list[str] = []
    while isinstance(func, ast.Attribute):
        attributes.append(func.attr)
        func = func.value
    if not isinstance(func, ast.Name):
        return None
    return func.id, tuple(reversed(attributes))


def _local_imports(tree: ast.AST) -> tuple[_LocalImport, ...]:
    """Every name an ``import`` statement in a function's source binds."""
    found: list[_LocalImport] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            found.extend(
                (alias.asname or alias.name, node.module or "", alias.name, node.level)
                for alias in node.names
                if alias.name != "*"
            )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    found.append((alias.asname, alias.name, None, 0))
                else:
                    found.append((alias.name.split(".", 1)[0], alias.name, None, -1))
    return tuple(found)


@lru_cache(maxsize=8192)
def _source_facts(fn: Callable[..., Any]) -> _SourceFacts:
    # Registered callable identities keep shared helpers read-once without conflating
    # equal code objects. Fresh registrations re-read source, whose exact text keys
    # the syntax cache below. Leave unavailable-source exceptions uncached.
    return _cached_source_facts(_function_source(fn))


@lru_cache(maxsize=8192)
def _cached_source_facts(src: str) -> _SourceFacts:
    """Cache immutable syntax across reloads; resolve globals and markers fresh."""
    verbs = {_verb_of(match.group(1)) for match in _WRITE_CALL_RE.finditer(src)}
    verbs.update(match.group(1) for match in _REQUEST_WRITE_RE.finditer(src))
    try:
        tree = ast.parse(textwrap.dedent(src))
    except SyntaxError:
        return frozenset(verbs), (), bool(_DELETE_CMD_RE.search(src)), ()
    calls = [
        chain
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and (chain := _call_chain(node.func)) is not None
    ]
    return (
        frozenset(verbs),
        tuple(dict.fromkeys(calls)),
        bool(_DELETE_CMD_RE.search(src)),
        _local_imports(tree),
    )


def _function_source(fn: Callable[..., Any]) -> str:
    if isinstance(fn, _SourceFunction):
        return fn.source
    return inspect.getsource(getattr(fn, "__code__", fn))


class _SourceFunction:
    """A source-only call-graph node. It is never executed."""

    def __init__(self, module: _SourceModule, name: str, source: str) -> None:
        self.module = module
        self.source = source
        self.__module__ = module.name
        self.__name__ = name
        self.__qualname__ = name
        self.__globals__ = {"__package__": module.package, "__name__": module.name}

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Source-only audit nodes must never execute")


class _ImportedModule:
    """A plain dotted import namespace, retaining its resolved static module."""

    def __init__(self, name: str, value: Any) -> None:
        self.name = name
        self.value = value


class _UnknownValue:
    """A named source assignment whose runtime value must not be evaluated."""

    def __init__(self, module: str, name: str) -> None:
        self.name = f"{module}.{name}"


class _SourceModule:
    """Static definitions, imports and initialisation code from a readable module."""

    def __init__(self, name: str, origin: str, source: str) -> None:
        self.name = name
        self.package = name if Path(origin).name == "__init__.py" else name.rpartition(".")[0]
        tree = ast.parse(source)
        self.values: dict[str, Any] = {}
        self.aliases: dict[str, ast.expr] = {}
        self.resolving: set[str] = set()
        self.parent: _SourceModule | None = None
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = _SourceFunction(self, node.name, ast.unparse(node))
                if any(
                    ast.unparse(decorator).rsplit(".", 1)[-1] == "state_changing_get"
                    for decorator in node.decorator_list
                ):
                    setattr(fn, STATE_CHANGING_GET_ATTR, True)
                self.values[node.name] = fn
            elif isinstance(node, ast.ClassDef):
                self.values[node.name] = _SourceClass(self, node, origin)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, (ast.Name, ast.Tuple, ast.List)):
                        for part in ast.walk(target):
                            if isinstance(part, ast.Name):
                                if isinstance(target, ast.Name) and isinstance(
                                    node.value, (ast.Name, ast.Attribute, ast.Lambda)
                                ):
                                    self.aliases[part.id] = node.value
                                else:
                                    self.values[part.id] = _UnknownValue(self.name, part.id)
        initial = ast.Module(
            body=[
                n
                for n in tree.body
                if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            ],
            type_ignores=[],
        )
        self.bindings = {b[0]: b for b in _local_imports(initial)}
        self.initial = _SourceFunction(self, "<module>", ast.unparse(initial))

    def lookup(self, name: str, unresolved: set[str], pending: list[Callable[..., Any]]) -> Any:
        if name in self.values:
            return self.values[name]
        if name in self.bindings:
            return _imported_object(self.bindings[name], self.package, unresolved, pending)
        if name in self.aliases:
            if name in self.resolving:
                unresolved.add(f"{self.name}.{name}")
                return None
            self.resolving.add(name)
            try:
                expression = self.aliases[name]
                if isinstance(expression, ast.Lambda):
                    value = _SourceFunction(self, name, ast.unparse(expression))
                    self.values[name] = value
                    return value
                return self.expression(expression, unresolved, pending)
            finally:
                self.resolving.remove(name)
        if self.parent is not None:
            return self.parent.lookup(name, unresolved, pending)
        return None

    def expression(
        self, expression: ast.expr, unresolved: set[str], pending: list[Callable[..., Any]]
    ) -> Any:
        if isinstance(expression, ast.Name):
            return self.lookup(expression.id, unresolved, pending)
        if isinstance(expression, ast.Attribute):
            return _attribute(
                self.expression(expression.value, unresolved, pending),
                expression.attr,
                unresolved,
                pending,
            )
        return None


class _SourceClass(_SourceFunction, _SourceModule):
    """A callable class and its method namespace, without constructing it."""

    def __init__(self, owner: _SourceModule, node: ast.ClassDef, origin: str) -> None:
        body = ast.unparse(ast.Module(body=node.body, type_ignores=[]))
        _SourceModule.__init__(self, owner.name, origin, body)
        self.parent = owner
        _SourceFunction.__init__(self, self, node.name, ast.unparse(node))


def _source_spec(name: str) -> Any:
    # util.find_spec imports an unloaded parent. Resolve that parent's search path
    # with PathFinder instead, so package __init__ code is never executed either.
    parent = name.rpartition(".")[0]
    if not parent or parent in sys.modules:
        return importlib.util.find_spec(name)
    parent_spec = _source_spec(parent)
    if parent_spec is None or parent_spec.submodule_search_locations is None:
        return None
    return importlib.machinery.PathFinder.find_spec(name, parent_spec.submodule_search_locations)


@lru_cache(maxsize=256)
def _source_module(name: str, origin: str, source: str) -> _SourceModule:
    return _SourceModule(name, origin, source)


def _unloaded_source(name: str) -> _SourceModule | None:
    if not name.startswith(_PACKAGE):
        return None
    try:
        spec = _source_spec(name)
        if spec is None or not spec.origin or not spec.origin.endswith(".py"):
            return None
        return _source_module(name, spec.origin, Path(spec.origin).read_text(encoding="utf-8"))
    except (ImportError, AttributeError, ValueError, OSError, SyntaxError, UnicodeError):
        return None


def _imported_object(
    binding: _LocalImport,
    package: str,
    unresolved: set[str],
    pending: list[Callable[..., Any]],
    *,
    resolved_module: Any = None,
) -> Any:
    """Resolve an in-function import without executing it.

    Unloaded in-package modules are inspected from readable source, never executed.
    Missing source or imported names leave an unknown graph and fail closed.
    External modules are never loaded here: only already-loaded re-exports of
    package callables can be followed; unloaded external re-exports are invisible.
    """
    _, module, attribute, level = binding
    if level > 0:
        try:
            module = importlib.util.resolve_name("." * level + module, package)
        except (ImportError, ValueError):
            unresolved.add("." * level + module + (f".{attribute}" if attribute else ""))
            return None
    if not module.startswith(_PACKAGE):
        # Inspect loaded namespaces only; never import or mark external names unresolved.
        external = sys.modules.get(module)
        if external is None:
            return None
        if level == -1:  # ``import a.b`` binds the loaded root ``a``.
            return sys.modules.get(module.split(".", 1)[0])
        if attribute is None:
            return external
        candidate = vars(external).get(attribute)
        if callable(candidate) and (getattr(candidate, "__module__", "") or "").startswith(
            _PACKAGE
        ):
            return candidate
        return None
    imported_name = module + (f".{attribute}" if attribute else "")
    loaded: Any = resolved_module if resolved_module is not None else sys.modules.get(module)
    if loaded is None:
        loaded = _unloaded_source(module)
    if loaded is None:
        unresolved.add(imported_name)
        return None
    if isinstance(loaded, _SourceModule):
        parts = module.split(".")
        for index in range(1, len(parts)):
            parent = ".".join(parts[:index])
            if parent not in sys.modules:
                parent_source = _unloaded_source(parent)
                if parent_source is None:
                    unresolved.add(parent)
                else:
                    pending.append(parent_source.initial)
        pending.append(loaded.initial)
    if level == -1:  # ``import a.b.c`` binds ``a``
        root = module.split(".", 1)[0]
        found: Any = sys.modules.get(root) or _unloaded_source(root)
        if found is not None:
            found = _ImportedModule(root, found)
    elif attribute is None:  # ``import a.b.c as name``
        found = loaded
    else:
        # Module __getattr__ may itself import; inspecting the namespace cannot.
        found = (
            loaded.lookup(attribute, unresolved, pending)
            if isinstance(loaded, _SourceModule)
            else vars(loaded).get(attribute)
        )
        if found is None:
            child = f"{module}.{attribute}"
            found = sys.modules.get(child) or _unloaded_source(child)
            if isinstance(found, _SourceModule):
                pending.append(found.initial)
    if found is None:
        unresolved.add(imported_name)
    return found


def _attribute(obj: Any, name: str, unresolved: set[str], pending: list[Callable[..., Any]]) -> Any:
    if isinstance(obj, _ImportedModule):
        found = _imported_object(
            (name, obj.name, name, 0),
            obj.name.rpartition(".")[0],
            unresolved,
            pending,
            resolved_module=obj.value,
        )
        if isinstance(found, (ModuleType, _SourceModule)) and not callable(found):
            module_name = found.name if isinstance(found, _SourceModule) else found.__name__
            return _ImportedModule(module_name, found)
        return found
    if isinstance(obj, _UnknownValue):
        unresolved.add(f"{obj.name}.{name}")
        return None
    if isinstance(obj, _SourceModule):
        return obj.lookup(name, unresolved, pending)
    if isinstance(obj, ModuleType):
        return vars(obj).get(name)
    try:
        return getattr(obj, name, None)
    except Exception:  # noqa: BLE001 - a property that raises resolves to nothing
        return None


def _direct_write_verbs(fn: Callable[..., Any]) -> set[str]:
    """Write verbs issued directly in ``fn``'s own body (read-POSTs excluded)."""
    if getattr(fn, "__unifi_read_post__", False):
        # This helper permits only allowlisted read-POSTs; other POSTs are writes.
        return set()
    # FastMCP wrappers have restricted globals: analyse the implementation.
    fn = inspect.unwrap(fn)
    verbs: set[str] = set()
    if getattr(fn, STATE_CHANGING_GET_ATTR, False):
        verbs.add("POST")
    try:
        source_verbs = _source_facts(getattr(fn, "__func__", fn))[0]
    except (OSError, TypeError):
        return verbs
    verbs.update(source_verbs)
    if fn.__name__ in _RELAY_FUNC_NAMES:
        verbs.update({"POST", "PUT", "PATCH", "DELETE"})
    return verbs


def _called_package_functions(
    fn: Callable[..., Any], *, unresolved: set[str] | None = None
) -> list[Callable[..., Any]]:
    """Resolve cached call syntax against this implementation's current globals.

    A call's root name is looked up among the imports of the function's own body and in
    its globals, and each attribute of the chain is then read in turn. When both bind the
    name, both are followed: an import in a nested function shadows the global only
    there, and following one target too many can only add a write, never hide one. A
    name or attribute that does not resolve ends that call. An unresolved import is
    reported by name and collected for conservative write/upstream classification.
    """
    fn = inspect.unwrap(fn)
    try:
        facts = _source_facts(getattr(fn, "__func__", fn))
    except (OSError, TypeError):
        return []
    calls, imports = facts[1], facts[3]
    g = getattr(fn, "__globals__", None)
    if g is None:
        owner = sys.modules.get(getattr(fn, "__module__", ""))
        g = vars(owner) if owner is not None else {}
    local: dict[str, Any] = {}
    missing: set[str] = set()
    out: list[Callable[..., Any]] = []
    if imports:
        package = g.get("__package__") or (g.get("__name__") or "").rpartition(".")[0]
        local = {
            binding[0]: _imported_object(binding, package, missing, out) for binding in imports
        }
    for name, attributes in calls:
        global_obj = (
            fn.module.lookup(name, missing, out) if isinstance(fn, _SourceFunction) else g.get(name)
        )
        for obj in (local.get(name), global_obj):
            for attribute in attributes:
                if obj is None:
                    break
                obj = _attribute(obj, attribute, missing, out)
            if isinstance(obj, _UnknownValue):
                missing.add(obj.name)
            if callable(obj) and (getattr(obj, "__module__", "") or "").startswith(_PACKAGE):
                out.append(obj)
    if missing:
        _LOG.warning(
            "Write audit fails closed for %s.%s: could not resolve import(s): %s",
            fn.__module__,
            fn.__qualname__,
            ", ".join(sorted(missing)),
        )
        if unresolved is not None:
            unresolved.update(missing)
    return out


def write_verbs_for(fn: Callable[..., Any]) -> set[str]:
    """Transitive write verbs; unresolved imports count as POST (never read-only)."""
    verbs: set[str] = set()
    seen: set[Any] = set()
    stack: list[Callable[..., Any]] = [fn]
    while stack:
        cur = stack.pop()
        key = cur
        if key in seen:
            continue
        seen.add(key)
        verbs |= _direct_write_verbs(cur)
        unresolved: set[str] = set()
        stack.extend(_called_package_functions(cur, unresolved=unresolved))
        if unresolved:
            verbs.add("POST")  # Unknown call graph: never advertise read-only.
    return verbs


#: Source evidence that a function talks to the UniFi upstream: it obtains the client
#: through ``_require()``, calls a method on a ``client``, or resolves a host or site through
#: the ``registry`` (``registry.resolve_*`` reads the console list or a console's sites
#: through the client). ``client._key_configs()`` only reads the configured (or
#: request-supplied) key list: local state, not the upstream.
_UPSTREAM_RE = re.compile(
    r"\b_require\(|\bclient\.(?!_key_configs\()\w+\(|\bregistry\.resolve_\w+\("
)


@functools.cache
def _cached_reaches_upstream(src: str) -> bool:
    return bool(_UPSTREAM_RE.search(src))


def reaches_upstream(fn: Callable[..., Any]) -> bool:
    """Whether ``fn`` or a package function it calls (transitively) uses the UniFi client.

    Unresolved imports count as upstream access, with a diagnostic naming the import.
    The same call-graph walk as :func:`write_verbs_for`. A tool that only reads local
    configuration (``list_configured_api_keys``) or the local tool catalog (the discovery
    search and describe tools) does not reach the upstream.
    """
    seen: set[Any] = set()
    stack: list[Callable[..., Any]] = [fn]
    while stack:
        cur = stack.pop()
        key = cur
        if key in seen:
            continue
        seen.add(key)
        target = inspect.unwrap(cur)
        try:
            src = _function_source(getattr(target, "__func__", target))
        except (OSError, TypeError):
            continue
        if _cached_reaches_upstream(src):
            return True
        unresolved: set[str] = set()
        stack.extend(_called_package_functions(cur, unresolved=unresolved))
        if unresolved:
            return True
    return False


def classify_tool_verbs(tools: list[Any]) -> dict[str, set[str]]:
    """Map every registered tool name → the set of write verbs it can issue."""
    return {tool.name: write_verbs_for(tool.fn) for tool in tools}


def derive_write_tools(tools: list[Any]) -> set[str]:
    """Derive write/action names once per catalog, returning an independent set.

    Names and callable identities form an immutable key: listing/copying the same
    tools hits the cache, while filtering, renaming or replacing implementations
    recomputes it. Keep the callables themselves, not their ids (which can be reused
    after collection). Tool implementations and their call graphs are fixed for a
    registered catalog; reloaded/re-registered functions form a new catalog.
    """
    catalog = frozenset({tool.name: tool.fn for tool in tools}.items())
    return set(_derive_write_tools(catalog))


@lru_cache(maxsize=256)
def _derive_write_tools(catalog: frozenset[tuple[str, Callable[..., Any]]]) -> frozenset[str]:
    """Bound retained catalogs, and never expose a mutable cached result."""
    return frozenset(name for name, fn in catalog if write_verbs_for(fn))


def _direct_delete_command(fn: Callable[..., Any]) -> bool:
    """True when ``fn``'s own body builds a Classic ``delete-*`` command body."""
    fn = inspect.unwrap(fn)
    try:
        return _source_facts(getattr(fn, "__func__", fn))[2]
    except (OSError, TypeError):
        return False


def is_destructive(fn: Callable[..., Any]) -> bool:
    """True when ``fn`` can remove upstream state: an HTTP ``DELETE`` or a Classic
    ``delete-*`` command POST is reachable from it (transitively, like
    :func:`write_verbs_for`)."""
    if "DELETE" in write_verbs_for(fn):
        return True
    seen: set[Any] = set()
    stack: list[Callable[..., Any]] = [fn]
    while stack:
        cur = stack.pop()
        key = cur
        if key in seen:
            continue
        seen.add(key)
        if _direct_delete_command(cur):
            return True
        stack.extend(_called_package_functions(cur))
    return False
