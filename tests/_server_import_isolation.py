"""Run reload/re-import tests in disposable interpreters, preserving pytest reports."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import pytest
from _pytest.reports import TestReport

_CHILD_REPORTS = "_FABRIC_ISOLATED_REPORTS"
_LIFECYCLE_METHODS = frozenset(
    {
        "setup_method",
        "teardown_method",
        "setup_class",
        "teardown_class",
        "setUp",
        "tearDown",
        "setUpClass",
        "tearDownClass",
        "asyncSetUp",
        "asyncTearDown",
    }
)
_MODULE_HOOKS = frozenset(
    {
        "setup_module",
        "teardown_module",
        "setup_function",
        "teardown_function",
        "setUpModule",
        "tearDownModule",
    }
)


@dataclass(frozen=True)
class _ModuleIsolationPlan:
    whole_module: bool
    tainted_classes: frozenset[str]
    tainted_funcs: frozenset[tuple[str | None, str]]
    tainted_fixtures: frozenset[str]


def _importlib_aliases(tree: ast.AST) -> tuple[set[str], set[str]]:
    """Return (importlib module aliases, direct reload function aliases) imported in ``tree``."""
    mod_aliases: set[str] = set()
    reload_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "importlib":
                    mod_aliases.add(alias.asname or "importlib")
                elif alias.name.startswith("importlib.") and alias.asname is None:
                    # `import importlib.util` binds `importlib` in the module namespace.
                    mod_aliases.add("importlib")
        elif isinstance(node, ast.ImportFrom) and node.module == "importlib":
            for alias in node.names:
                if alias.name == "reload":
                    reload_aliases.add(alias.asname or "reload")
                elif alias.name == "*":
                    reload_aliases.add("reload")
    return mod_aliases, reload_aliases


def _is_server_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value == "unifi_fabric.server"


def _call_mentions_server(call: ast.Call) -> bool:
    return any(_is_server_const(arg) for arg in call.args) or any(
        _is_server_const(kw.value) for kw in call.keywords
    )


def _is_sys_modules_expr(node: ast.AST) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == "modules") or (
        isinstance(node, ast.Name) and node.id == "modules"
    )


def _has_reload_trigger(node: ast.AST, mod_aliases: set[str], reload_aliases: set[str]) -> bool:
    """True when ``node`` directly reloads a module or mutates/re-imports unifi_fabric.server."""
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            func = child.func
            if isinstance(func, ast.Attribute) and func.attr == "reload":
                if isinstance(func.value, ast.Name) and func.value.id in mod_aliases:
                    return True
            elif isinstance(func, ast.Name) and func.id in reload_aliases:
                return True
            # Fail closed on getattr(importlib, "reload") or dynamic getattr(importlib, ...).
            if (
                isinstance(func, ast.Name)
                and func.id == "getattr"
                and len(child.args) >= 2
                and isinstance(child.args[0], ast.Name)
                and child.args[0].id in mod_aliases
            ):
                attr_arg = child.args[1]
                if not isinstance(attr_arg, ast.Constant) or attr_arg.value == "reload":
                    return True
            name = getattr(func, "attr", getattr(func, "id", ""))
            if name in {"import_module", "__import__"} and _call_mentions_server(child):
                return True
            # Destructive sys.modules mutation: sys.modules.pop("unifi_fabric.server", ...)
            # or operator.delitem(sys.modules, "unifi_fabric.server").
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "pop"
                and _is_sys_modules_expr(func.value)
                and _call_mentions_server(child)
            ):
                return True
            if name == "delitem" and _call_mentions_server(child):
                return True
        if (
            isinstance(child, ast.Subscript)
            and isinstance(child.ctx, (ast.Store, ast.Del))
            and _is_server_const(child.slice)
        ):
            return True
    return False


def _fixture_info(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[bool, bool, str | None, bool]:
    """Return (is_fixture, is_autouse, registered_name, fail_closed_whole_module)."""
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        name = getattr(target, "attr", getattr(target, "id", ""))
        if name != "fixture":
            continue
        autouse = False
        reg_name: str | None = fn.name
        fail_closed = False
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg is None:
                    # **kwargs: cannot prove autouse=False or static name.
                    autouse = True
                    fail_closed = True
                elif kw.arg == "autouse":
                    if isinstance(kw.value, ast.Constant):
                        autouse = bool(kw.value.value)
                    else:
                        autouse = True
                elif kw.arg == "name":
                    if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        reg_name = kw.value.value
                    else:
                        fail_closed = True
        return True, autouse, reg_name, fail_closed
    return False, False, None, False


def _referenced_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Names and attribute names referenced inside ``fn`` (plus its fixture parameter names)."""
    refs: set[str] = {arg.arg for arg in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)}
    for node in ast.walk(fn):
        if isinstance(node, ast.Name):
            refs.add(node.id)
        elif isinstance(node, ast.Attribute):
            refs.add(node.attr)
    return refs


@cache
def _module_plan(path: Path) -> _ModuleIsolationPlan:
    """Compute which individual tests/classes/fixtures in ``path`` can reach a server reload."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    mod_aliases, reload_aliases = _importlib_aliases(tree)

    # Check module-level statements outside defs/classes: fail closed to whole-module isolation.
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if _has_reload_trigger(stmt, mod_aliases, reload_aliases):
            return _ModuleIsolationPlan(True, frozenset(), frozenset(), frozenset())

    funcs: dict[tuple[str | None, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
    fixtures: dict[tuple[str | None, str], tuple[bool, str]] = {}  # key -> (autouse, reg_name)
    fail_closed_fixtures: set[tuple[str | None, str]] = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs[(None, stmt.name)] = stmt
            is_fix, autouse, reg_name, fc = _fixture_info(stmt)
            if is_fix:
                fixtures[(None, stmt.name)] = (autouse, reg_name or stmt.name)
                if fc:
                    fail_closed_fixtures.add((None, stmt.name))
        elif isinstance(stmt, ast.ClassDef):
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    funcs[(stmt.name, item.name)] = item
                    is_fix, autouse, reg_name, fc = _fixture_info(item)
                    if is_fix:
                        fixtures[(stmt.name, item.name)] = (autouse, reg_name or item.name)
                        if fc:
                            fail_closed_fixtures.add((stmt.name, item.name))
                elif _has_reload_trigger(item, mod_aliases, reload_aliases):
                    return _ModuleIsolationPlan(True, frozenset(), frozenset(), frozenset())

    tainted: set[tuple[str | None, str]] = {
        key for key, fn in funcs.items() if _has_reload_trigger(fn, mod_aliases, reload_aliases)
    }
    refs_by_key = {key: _referenced_names(fn) for key, fn in funcs.items()}

    # Transitive closure: propagate tainted function, helper, class-method, and registered fixture
    # names across all defs/classes so base-class methods, cross-class helpers, and named fixtures
    # always fail closed.
    changed = True
    while changed:
        changed = False
        tainted_names: set[str] = {name for _, name in tainted}
        for key in tainted:
            if key in fixtures:
                tainted_names.add(fixtures[key][1])
        for key, refs in refs_by_key.items():
            if key in tainted:
                continue
            if refs & tainted_names:
                tainted.add(key)
                changed = True

    if tainted & fail_closed_fixtures:
        return _ModuleIsolationPlan(True, frozenset(), frozenset(), frozenset())

    # Module-level autouse fixture or setup_module/setUpModule reaching reload -> whole module.
    for (cls, name), (autouse, _reg) in fixtures.items():
        if cls is None and autouse and (None, name) in tainted:
            return _ModuleIsolationPlan(True, frozenset(), frozenset(), frozenset())
    for mod_hook in _MODULE_HOOKS:
        if (None, mod_hook) in tainted:
            return _ModuleIsolationPlan(True, frozenset(), frozenset(), frozenset())

    tainted_classes: set[str] = set()
    for cls, name in tainted:
        if cls is None:
            continue
        fix = fixtures.get((cls, name))
        if (fix is not None and fix[0]) or name in _LIFECYCLE_METHODS:
            tainted_classes.add(cls)

    tainted_fixtures = frozenset(fixtures[key][1] for key in tainted if key in fixtures)
    return _ModuleIsolationPlan(
        whole_module=False,
        tainted_classes=frozenset(tainted_classes),
        tainted_funcs=frozenset(tainted),
        tainted_fixtures=tainted_fixtures,
    )


@cache
def needs_isolation(path: Path) -> bool:
    """True when any test in ``path`` reaches a module reload or server re-import."""
    plan = _module_plan(path)
    return bool(plan.whole_module or plan.tainted_classes or plan.tainted_funcs)


def item_needs_isolation(item: pytest.Item) -> bool:
    """True when this specific pytest item (or its fixtures/class hierarchy) can reach a reload."""
    plan = _module_plan(item.path)
    if plan.whole_module:
        return True
    cls = getattr(item, "cls", None)
    orig_name = getattr(item, "originalname", None) or item.name.split("[", 1)[0]
    if cls is not None:
        mro_names = [base.__name__ for base in cls.__mro__ if base is not object]
        if any(name in plan.tainted_classes for name in mro_names):
            return True
        if any((name, orig_name) in plan.tainted_funcs for name in mro_names):
            return True
    if (None, orig_name) in plan.tainted_funcs:
        return True
    fixturenames = getattr(item, "fixturenames", ())
    return any(name in plan.tainted_fixtures for name in fixturenames)


def run_isolated_test(nodeid: str, root: Path) -> list[TestReport]:
    """Only reports cross back; logging, caches and registries die with the child."""
    with tempfile.TemporaryDirectory(prefix="fabric-import-test-") as directory:
        report_path = Path(directory) / "reports.jsonl"
        env = os.environ.copy()
        env[_CHILD_REPORTS] = str(report_path)
        # Do not inherit caller item selectors, outer shard collection, or an outer pytest basetemp.
        env.pop("PYTEST_ADDOPTS", None)
        for key in [k for k in env if k.endswith("_COLLECT_DIR")]:
            env.pop(key, None)
        result = subprocess.run(  # noqa: S603 -- pytest node id, no shell
            [
                sys.executable,
                "-m",
                "pytest",
                "-n",
                "0",
                "-c",
                str(root / "pyproject.toml"),
                "-o",
                "addopts=",
                "-p",
                "no:cacheprovider",
                "-p",
                "tests._server_import_isolation",
                nodeid,
            ],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
        )
        reports = (
            [
                TestReport._from_json(json.loads(line))
                for line in report_path.read_text().splitlines()
            ]
            if report_path.exists()
            else []
        )
        if not reports or (result.returncode != 0 and not any(r.failed for r in reports)):
            raise AssertionError(
                f"isolated pytest exited {result.returncode}:\n{result.stdout}\n{result.stderr}"
            )
        assert any(r.when == "teardown" for r in reports), "incomplete child protocol"
        return reports


def pytest_runtest_logreport(report: TestReport) -> None:
    path = os.environ.get(_CHILD_REPORTS)
    if path:
        with Path(path).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(report._to_json()) + "\n")


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item: pytest.Item, nextitem: pytest.Item | None) -> bool | None:
    if os.environ.get(_CHILD_REPORTS) or not item_needs_isolation(item):
        return None
    # Preserve scheduler order and the original setup/call/teardown outcomes.
    item.ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    try:
        reports = run_isolated_test(item.nodeid, item.config.rootpath)
    except (AssertionError, OSError) as error:
        reports = [
            TestReport(
                item.nodeid, item.location, dict(item.keywords), "failed", str(error), "call"
            )
        ]
    for report in reports:
        item.ihook.pytest_runtest_logreport(report=report)
    # The child ran this item, so the parent's runner never tore down after the one before it.
    # Do that here, or the next item's setup finds collectors that are not in its chain.
    teardown = pytest.CallInfo.from_call(
        lambda: item.session._setupstate.teardown_exact(nextitem), when="teardown"
    )
    if teardown.excinfo is not None:
        item.ihook.pytest_runtest_logreport(
            report=TestReport(
                item.nodeid,
                item.location,
                dict(item.keywords),
                "failed",
                str(teardown.excinfo.getrepr()),
                "teardown",
            )
        )
    item.ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True
