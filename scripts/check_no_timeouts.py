#!/usr/bin/env python3
"""Reject elapsed-time caps in tracked source, tests, scripts, and workflows."""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST = Path("docs/no-timeouts-allowlist.json")
SCAN_ROOTS = (
    "src/",
    "tests/",
    "scripts/",
    "docs/",
    ".github/scripts/",
    ".github/workflows/",
    ".github/",
)
TOML_GATE = Path("scripts/doc_links.toml")
#: pytest reads its ini options (a pytest-timeout ``timeout`` key or ``--timeout`` in
#: ``addopts``) from here.
PYPROJECT = Path("pyproject.toml")
DOCKERFILE = Path("Dockerfile")
#: Sandbox-runtime duration settings (pydantic-monty ResourceLimits/OSPolicy keys and pool
#: arguments). Any non-None value is a duration cap; Code Mode's one interpreter-CPU entry is
#: the reviewed exception in docs/no-timeouts-allowlist.json.
SANDBOX_DURATION_KEYS = frozenset(
    {
        "max_feed_duration_secs",
        "max_turn_duration_secs",
        "max_total_sleep_secs",
        "sleep_system_max",
    }
)
SANDBOX_DURATION_KEYWORDS = frozenset(
    {
        "request_timeout",
        "checkout_timeout",
        "feed_duration_limit_grace",
        "turn_duration_limit_grace",
    }
)
CODE_MODE_PATH = "src/unifi_fabric/code_mode.py"
CODE_MODE_CPU_PATTERN = '"max_feed_duration_secs": CPU_SECONDS_LIMIT,'
CODE_MODE_CPU_CITATION = (
    "https://github.com/pydantic/monty/blob/1.4.0/packages/pydantic-monty/README.md#resource-limits"
)
#: Calls whose arguments set an elapsed-time cap: asyncio/anyio/trio scopes, SIGALRM timers
#: and socket timeouts. None sets no cap. Zero only disables alarms/timers or makes
#: sockets non-blocking; scope deadlines still enforce a cap at zero. For setitimer
#: the first argument names the timer.
CAP_CALLS = frozenset(
    {
        "timeout",
        "timeout_at",
        "fail_after",
        "fail_at",
        "move_on_after",
        "move_on_at",
        "alarm",
        "setitimer",
        "settimeout",
        "setdefaulttimeout",
    }
)
ZERO_NO_CAP_CALLS = frozenset({"alarm", "setitimer", "settimeout", "setdefaulttimeout"})
#: The release approval await (a source-repository workflow) raises GitHub's 360-minute job
#: default to 1380 minutes, inside the 24-hour life of the job's GITHUB_TOKEN, so a late
#: approval is not cut off at 6 h. The exception exists only while that file does.
AWAIT_PATH = ".github/workflows/public-release-await.yml"
AWAIT_PATTERN = "timeout-minutes: 1380"
AWAIT_CITATION = (
    "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax"
    "#jobsjob_idtimeout-minutes"
)
MARKDOWN_CODE = re.compile(r"```([A-Za-z0-9_+-]*)\s*\n(.*?)```", re.DOTALL)

SHELL_CAPS = re.compile(
    r"(?:^|[;&|]\s*|:\s*|\s)(?:g?timeout)(?:\s|$)"
    r"|curl\b(?:[^\n]*\\\n)*[^\n]*(?:--max-time|--connect-timeout|(?:^|\s)-[mM](?:\s|[0-9]))",
    re.MULTILINE,
)


def _is_none(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _is_no_cap(node: ast.expr) -> bool:
    return _is_none(node) or (
        isinstance(node, ast.Constant)
        and not isinstance(node.value, bool)
        and isinstance(node.value, (int, float))
        and node.value == 0
    )


def _is_pytest_mark(func: ast.expr) -> bool:
    """Return True for ``<...>.mark.<name>`` (``pytest.mark.timeout`` and its aliases)."""
    if not isinstance(func, ast.Attribute):
        return False
    owner = func.value
    return (isinstance(owner, ast.Attribute) and owner.attr == "mark") or (
        isinstance(owner, ast.Name) and owner.id == "mark"
    )


def _is_qualified_timeout(func: ast.expr) -> bool:
    if isinstance(func, ast.Name):
        return func.id == "Timeout"
    if isinstance(func, ast.Attribute):
        return func.attr == "Timeout"
    return False


TIME_KEY = re.compile(r"^[a-z0-9]+(?:_[a-z0-9]+)*_(?:timeout|deadline)(?:_secs?|_seconds|_ms)?$")


def _is_time_key(node: ast.expr) -> bool:
    """A string-literal mapping key that names an elapsed-time budget (``recovery_timeout``).

    A budget read from a config mapping is a cap however it is later used, so a poll or
    retry bound must be a count (``recovery_polls``) and carry no seconds-derived value.
    """
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and TIME_KEY.search(node.value) is not None
    )


def _is_time_arg(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (int, float)) and not isinstance(node.value, bool)
    if isinstance(node, (ast.Name, ast.Attribute)):
        name = node.id if isinstance(node, ast.Name) else node.attr
        return _contains_time_word(name)
    if isinstance(node, ast.BinOp):
        numeric_pair = (
            isinstance(node.left, ast.Constant)
            and isinstance(node.right, ast.Constant)
            and _is_time_arg(node.left)
            and _is_time_arg(node.right)
        )
        return _contains_time_name(node) or numeric_pair
    if isinstance(node, ast.Call):
        function = node.func
        call_name = function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")
        if call_name in {"getenv", "get"}:
            return any(
                isinstance(arg, ast.Constant)
                and isinstance(arg.value, str)
                and _contains_time_word(arg.value)
                for arg in node.args
            )
        if call_name in {"int", "float", "Decimal"}:
            return any(_is_time_arg(arg) for arg in node.args)
        return any(_is_time_arg(arg) for arg in node.args)
    return False


def _contains_time_word(name: str) -> bool:
    return any(
        word in name.casefold()
        for word in (
            "timeout",
            "deadline",
            "budget",
            "limit",
            "seconds",
            "duration",
            "delay",
            "grace",
            "interval",
        )
    )


def _contains_time_name(node: ast.AST) -> bool:
    return any(
        isinstance(item, (ast.Name, ast.Attribute))
        and _contains_time_word(item.id if isinstance(item, ast.Name) else item.attr)
        for item in ast.walk(node)
    )


def _is_waitable_receiver(node: ast.expr) -> bool:
    if not isinstance(node, ast.Name):
        return False
    name = node.id.casefold()
    return any(
        token in name
        for token in (
            "thread",
            "worker",
            "process",
            "proc",
            "future",
            "task",
            "event",
            "lock",
            "semaphore",
            "condition",
            "server",
            "child",
        )
    )


def _call_path(node: ast.expr, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        owner = _call_path(node.value, aliases)
        return f"{owner}.{node.attr}" if owner else node.attr
    return ""


def _loop_body_nodes(body: list[ast.stmt]):
    """Nodes executed by this loop, excluding deferred bodies and nested loops."""

    def walk(node: ast.AST):
        if isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.Lambda,
                ast.For,
                ast.AsyncFor,
                ast.While,
            ),
        ):
            return
        yield node
        for child in ast.iter_child_nodes(node):
            yield from walk(child)

    for statement in body:
        yield from walk(statement)


def _numeric_literal(node: ast.expr) -> int | float | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.UnaryOp):
        value = _numeric_literal(node.operand)
        if value is not None and isinstance(node.op, (ast.UAdd, ast.USub)):
            return -value if isinstance(node.op, ast.USub) else value
    return None


def _counter_moves(body: list[ast.stmt], counter: str, upward: bool) -> bool:
    for item in _loop_body_nodes(body):
        delta = None
        if isinstance(item, ast.AugAssign) and isinstance(item.target, ast.Name):
            if item.target.id != counter:
                continue
            value = _numeric_literal(item.value)
            if value is not None and isinstance(item.op, (ast.Add, ast.Sub)):
                delta = -value if isinstance(item.op, ast.Sub) else value
        elif isinstance(item, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == counter for target in item.targets
        ):
            for value in _loop_body_nodes([ast.Expr(value=item.value)]):
                if (
                    isinstance(value, ast.BinOp)
                    and isinstance(value.left, ast.Name)
                    and value.left.id == counter
                ):
                    step = _numeric_literal(value.right)
                    if step is not None and isinstance(value.op, (ast.Add, ast.Sub)):
                        delta = -step if isinstance(value.op, ast.Sub) else step
                        if delta > 0 if upward else delta < 0:
                            return True
        if delta is not None and (delta > 0 if upward else delta < 0):
            return True
    return False


def _counter_comparison(test: ast.expr, body: list[ast.stmt], *, stopping: bool) -> bool:
    if isinstance(test, ast.BoolOp) and (
        (isinstance(test.op, ast.And) and not stopping)
        or (isinstance(test.op, ast.Or) and stopping)
    ):
        return any(_counter_comparison(value, body, stopping=stopping) for value in test.values)
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    left, right, operation = test.left, test.comparators[0], test.ops[0]
    if not isinstance(left, ast.Name):
        # 3 > counter is the same bound as counter < 3.
        if not isinstance(right, ast.Name):
            return False
        left, right = right, left
        inverse = {ast.Lt: ast.Gt, ast.LtE: ast.GtE, ast.Gt: ast.Lt, ast.GtE: ast.LtE}
        swapped = inverse.get(type(operation))
        if swapped is None:
            return False
        operation = swapped()
    if not isinstance(right, (ast.Constant, ast.Name, ast.Attribute)):
        return False
    if isinstance(right, ast.Constant) and _numeric_literal(right) is None:
        return False
    if isinstance(operation, (ast.Lt, ast.LtE)):
        upward = not stopping
    elif isinstance(operation, (ast.Gt, ast.GtE)):
        upward = stopping
    elif (isinstance(operation, ast.Eq) and stopping) or (
        isinstance(operation, ast.NotEq) and not stopping
    ):
        return _counter_moves(body, left.id, True) or _counter_moves(body, left.id, False)
    else:
        return False
    return _counter_moves(body, left.id, upward)


def _literal_sequence(node: ast.expr, tree: ast.Module, aliases: dict[str, str]) -> bool:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return True
    if isinstance(node, ast.Name):
        # Resolve module-level sequence constants, not arbitrary work iterators.
        return any(
            isinstance(item, (ast.Assign, ast.AnnAssign))
            and any(
                isinstance(t, ast.Name) and t.id == node.id
                for t in (item.targets if isinstance(item, ast.Assign) else [item.target])
            )
            and isinstance(item.value, (ast.List, ast.Tuple, ast.Set))
            for item in tree.body
        )
    return (
        isinstance(node, ast.Call)
        and _call_path(node.func, aliases) in {"enumerate", "builtins.enumerate"}
        and bool(node.args)
        and _literal_sequence(node.args[0], tree, aliases)
    )


def _iteration_pause(loop: ast.For, pauses: list[ast.Call]) -> bool:
    derived = {n.id for n in ast.walk(loop.target) if isinstance(n, ast.Name)}
    for item in _loop_body_nodes(loop.body):
        if isinstance(item, (ast.Assign, ast.AnnAssign)):
            targets = item.targets if isinstance(item, ast.Assign) else [item.target]
            names = {n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)}
            depends = (
                any(
                    isinstance(n, ast.Name) and n.id in derived
                    for n in ast.walk(item.value)
                    if item.value is not None
                )
                if item.value is not None
                else False
            )
            derived.difference_update(names)
            if depends:
                derived.update(names)
        elif isinstance(item, ast.Call) and item in pauses:
            values = item.args + [kw.value for kw in item.keywords]
            if any(
                isinstance(n, ast.Name) and n.id in derived
                for value in values
                for n in ast.walk(value)
            ):
                return True
    return False


def _bounded_loop(
    node: ast.For | ast.While,
    aliases: dict[str, str],
    tree: ast.Module,
    pauses: list[ast.Call],
) -> bool:
    if isinstance(node, ast.For):
        return (
            (
                isinstance(node.iter, ast.Call)
                and _call_path(node.iter.func, aliases) in {"range", "builtins.range"}
            )
            or _literal_sequence(node.iter, tree, aliases)
            or _iteration_pause(node, pauses)
        )
    if _counter_comparison(node.test, node.body, stopping=False):
        return True
    for item in _loop_body_nodes(node.body):
        if (
            isinstance(item, ast.If)
            and _terminal(item.body)
            and _counter_comparison(item.test, node.body, stopping=True)
        ):
            return True
    return False


def _terminal(nodes: list[ast.stmt]) -> bool:
    for node in nodes:
        if isinstance(node, (ast.Return, ast.Break, ast.Raise)):
            return True
        if isinstance(node, (ast.With, ast.AsyncWith)) and _terminal(node.body):
            return True
        if isinstance(node, ast.If) and _terminal(node.body) and _terminal(node.orelse):
            return True
    return False


def _validated_marker(loop, tree, text, aliases, pauses):
    """Validate site-local declarations against the operation and exit shape.

    Markers are deliberately local, never file exemptions. Retry declarations name
    the operation; a status/error exit or a transient exception handler must pair
    that operation with the pause. Sampling must use caller controls and report work.
    """
    lines = text.splitlines()
    marker = lines[loop.lineno - 2].strip() if loop.lineno > 1 else ""
    if not marker.startswith("# no-timeouts:"):
        return False
    nodes = list(_loop_body_nodes(loop.body))
    calls = [n for n in nodes if isinstance(n, ast.Call)]
    if marker == "# no-timeouts: sampling":
        owner = next(
            (
                n
                for n in ast.walk(tree)
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                and n.lineno < loop.lineno <= n.end_lineno
            ),
            None,
        )
        if owner is None:
            return False
        args = {n.arg for n in owner.args.args + owner.args.kwonlyargs}
        if not {"poll_count", "poll_interval_seconds"} <= args:
            return False
        bound = loop.iter if isinstance(loop, ast.For) else loop.test
        count_control = any(
            isinstance(n, ast.Name) and n.id == "poll_count" for n in ast.walk(bound)
        )
        if isinstance(loop, ast.While):
            count_control = any(
                isinstance(n, ast.Compare)
                and any(isinstance(c, ast.Name) and c.id == "poll_count" for c in ast.walk(n))
                for n in nodes
            )
        interval = all(
            p.args and isinstance(p.args[0], ast.Name) and p.args[0].id == "poll_interval_seconds"
            for p in pauses
        )
        keys = {
            n.value
            for n in ast.walk(owner)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
        }
        accumulates = any(
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in {"append", "extend", "update", "setdefault"}
            for n in nodes
        )
        return count_control and interval and accumulates and {"_poll_count", "_polls"} <= keys
    match = re.fullmatch(
        r"# no-timeouts: retry transient=([\w,]+) attempts=([\w+]+) operation=([\w.]+)(?:; .+)?",
        marker,
    )
    if not match:
        return False
    transient, _, operation = match.groups()
    if not set(transient.split(",")) <= {
        "429",
        "5xx",
        "408",
        "transport",
        "BodyUnproven",
        "overload",
    }:
        return False
    try:
        operation_node = ast.parse(operation, mode="eval").body
    except SyntaxError:
        return False
    operation = _call_path(operation_node, aliases)
    operations = [c for c in calls if _call_path(c.func, aliases) == operation]
    if not operations or any(min(c.lineno for c in operations) >= p.lineno for p in pauses):
        return False

    def must_call(node):
        if node in operations:
            return True
        if isinstance(node, (ast.BoolOp, ast.IfExp, ast.Lambda, ast.comprehension)):
            return False
        return any(must_call(child) for child in ast.iter_child_nodes(node))

    def sends(statements):
        for statement in statements:
            if isinstance(statement, (ast.With, ast.AsyncWith)) and any(
                must_call(item.context_expr) for item in statement.items
            ):
                return True
            if isinstance(statement, (ast.Try, ast.With, ast.AsyncWith)):
                if sends(statement.body):
                    return True
            elif isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
                if statement.value is not None and must_call(statement.value):
                    return True
        return False

    if not sends(loop.body):
        return False
    # Tie the status to the result of the declared operation, never an unrelated
    # readiness predicate. A 200-only exit would retry permanent errors and fails.
    classifiers = {
        n.name
        for n in tree.body
        if isinstance(n, ast.FunctionDef)
        and any(token in n.name.casefold() for token in ("throttl", "transient"))
    }

    def stores(node):
        """Every name a statement binds: assignment, with/for target, walrus, except, match."""
        names = set()
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store):
                names.add(item.id)
            elif isinstance(item, ast.ExceptHandler) and item.name:
                names.add(item.name)
            elif isinstance(item, (ast.MatchAs, ast.MatchStar)) and item.name:
                names.add(item.name)
        return names

    def straight_line(statements):
        """Statements run in order before what follows them. A try with no handler (only
        finally) runs its body, then its finally, or raises out of the loop."""
        for statement in statements:
            if isinstance(statement, ast.Try) and all(
                _terminal(h.body) for h in statement.handlers
            ):
                yield from straight_line(statement.body)
                yield from straight_line(statement.orelse)
                yield from straight_line(statement.finalbody)
            elif (
                isinstance(statement, ast.AsyncWith)
                and len(statement.items) == 1
                and statement.items[0].optional_vars is None
                and isinstance(statement.items[0].context_expr, ast.Call)
                and _call_path(statement.items[0].context_expr.func, aliases) == "self._paced_slot"
                and any(
                    isinstance(node, ast.AsyncFunctionDef)
                    and node.name == "_paced_slot"
                    and any(isinstance(part, ast.Yield) for part in ast.walk(node))
                    and not any(
                        isinstance(part, (ast.ExceptHandler, ast.Return)) for part in ast.walk(node)
                    )
                    for node in ast.walk(tree)
                )
            ):
                # This local async context manager only yields and releases in finally;
                # it cannot suppress the operation exception on exit.
                yield from straight_line(statement.body)
            else:
                yield statement

    def classifier_exit(guard):
        # A top-level guard is reached on every path to the following pauses.
        if guard not in loop.body:
            return False
        # A walrus in the guard rebinds the value the classifier judges.
        if any(isinstance(n, ast.NamedExpr) for n in ast.walk(guard.test)):
            return False
        bound_results = set()
        for statement in straight_line(loop.body[: loop.body.index(guard)]):
            # Any binding of a name clears it; only the operation's assignment sets it.
            bound_results.difference_update(stores(statement))
            if (
                isinstance(statement, (ast.Assign, ast.AnnAssign))
                and statement.value is not None
                and must_call(statement.value)
            ):
                targets = (
                    statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                )
                bound_results.update(t.id for t in targets if isinstance(t, ast.Name))

        def negative_classifier(expr):
            if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
                return any(negative_classifier(value) for value in expr.values)
            if not isinstance(expr, ast.UnaryOp) or not isinstance(expr.op, ast.Not):
                return False
            call = expr.operand
            return (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id in classifiers
                and len(call.args) == 1
                and not call.keywords
                and isinstance(call.args[0], ast.Name)
                and call.args[0].id in bound_results
            )

        return negative_classifier(guard.test)

    for test in (n for n in loop.body if isinstance(n, ast.If)):
        if test.lineno >= min(p.lineno for p in pauses) or not _terminal(test.body):
            continue
        if classifier_exit(test):
            return True
        bound_results = set()
        for statement in straight_line(loop.body[: loop.body.index(test)]):
            alias_of_result = (
                isinstance(statement, (ast.Assign, ast.AnnAssign))
                and isinstance(statement.value, ast.Name)
                and statement.value.id in bound_results
            )
            bound_results.difference_update(stores(statement))
            if (
                isinstance(statement, (ast.Assign, ast.AnnAssign))
                and statement.value is not None
                and (must_call(statement.value) or alias_of_result)
            ):
                targets = (
                    statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                )
                bound_results.update(t.id for t in targets if isinstance(t, ast.Name))
        alternatives = (
            test.test.values
            if isinstance(test.test, ast.BoolOp) and isinstance(test.test.op, ast.Or)
            else [test.test]
        )
        for comparison in (n for n in alternatives if isinstance(n, ast.Compare)):
            left = comparison.left
            if (
                isinstance(left, ast.Attribute)
                and left.attr in {"status_code", "http"}
                and isinstance(left.value, ast.Name)
                and left.value.id in bound_results
                and len(comparison.ops) == 1
                and isinstance(comparison.ops[0], ast.NotEq)
                and isinstance(comparison.comparators[0], ast.Constant)
                and comparison.comparators[0].value == 429
            ):
                return True
    for block in (n for n in nodes if isinstance(n, ast.Try)):
        if not any(c in list(ast.walk(block)) for c in operations) or not _terminal(block.body):
            continue
        handlers = [
            h
            for h in block.handlers
            if not (
                _terminal(h.body)
                and not any(isinstance(n, ast.Continue) or n in pauses for n in ast.walk(h))
            )
        ]
        names = set()
        for handler in handlers:
            kind = handler.type
            if kind is None:
                names.add("*")
            else:
                kinds = kind.elts if isinstance(kind, ast.Tuple) else [kind]
                names.update(_call_path(k, aliases).split(".")[-1] for k in kinds)
        if not names or not names <= {
            "HTTPError",
            "URLError",
            "TimeoutError",
            "ConnectionError",
            "OSError",
            "BodyUnproven",
            "urllib",
            "error",
        }:
            continue
        if "HTTPError" in names:
            # Permanent HTTP errors must leave before a sleep, or a classifier must
            # return None and be followed by a terminal guard.
            handler_nodes = [n for h in handlers for n in ast.walk(h)]
            classified = any(
                isinstance(n, ast.Call) and _call_path(n.func, aliases).endswith("retry_delay")
                for n in handler_nodes
            )

            def status_condition(test):
                return any(
                    isinstance(c, ast.Constant) and c.value in {408, 429, 500}
                    for c in ast.walk(test)
                ) and any(
                    (isinstance(c, ast.Attribute) and c.attr == "code")
                    or (isinstance(c, ast.Name) and c.id == "status")
                    for c in ast.walk(test)
                )

            def rejects_permanent(test):
                if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
                    return any(rejects_permanent(value) for value in test.values)
                return (
                    isinstance(test, ast.Compare)
                    and status_condition(test)
                    and len(test.ops) == 1
                    and isinstance(test.ops[0], (ast.NotIn, ast.NotEq))
                )

            status_guard = any(
                isinstance(n, ast.If) and rejects_permanent(n.test) and _terminal(n.body)
                for n in handler_nodes
            )
            # A positive retry gate must contain every pause and continue, with a
            # terminal answer after it for the permanent-error path.
            for handler in handlers:
                handler_pauses = [p for p in pauses if p in list(ast.walk(handler))]
                if handler_pauses and _terminal(handler.body):
                    status_guard |= any(
                        isinstance(n, ast.If)
                        and status_condition(n.test)
                        and all(p in list(ast.walk(n)) for p in handler_pauses)
                        and any(isinstance(c, ast.Continue) for c in ast.walk(n))
                        for n in ast.walk(handler)
                    )
            if not classified and not status_guard:
                continue
        return True
    return False


def _bounded_pause_findings(
    path: Path, tree: ast.Module, text: str, approved: set[int]
) -> list[str]:
    """Report count limits paired with pauses, including retry waiting allowances.

    Validated transient retries and caller-requested sampling are operation bounds.
    Unmarked counted sleeps remain forbidden; zero-delay yields stay allowed.
    """
    aliases: dict[str, str] = {}
    for item in ast.walk(tree):
        if isinstance(item, ast.Import):
            for name in item.names:
                aliases[name.asname or name.name.split(".", 1)[0]] = name.name
        elif isinstance(item, ast.ImportFrom) and item.module:
            for name in item.names:
                aliases[name.asname or name.name] = f"{item.module}.{name.name}"
        elif isinstance(item, ast.Assign) and isinstance(item.value, (ast.Name, ast.Attribute)):
            resolved = _call_path(item.value, aliases)
            if resolved.endswith((".sleep", ".wait")) or resolved == "sleep":
                for target in item.targets:
                    if isinstance(target, ast.Name):
                        aliases[target.id] = resolved
    found: list[str] = []
    for loop in ast.walk(tree):
        if not isinstance(loop, (ast.For, ast.While)):
            continue
        pauses = []
        for item in _loop_body_nodes(loop.body):
            if not isinstance(item, ast.Call):
                continue
            target = _call_path(item.func, aliases)
            sleep = target in {"sleep", "time.sleep", "asyncio.sleep"}
            wait = target.endswith(".wait") and target != "asyncio.wait"
            if not sleep and not wait:
                continue
            value = (
                item.args[0]
                if item.args
                else next(
                    (kw.value for kw in item.keywords if kw.arg in {"delay", "seconds", "timeout"}),
                    None,
                )
            )
            if value is None or _is_no_cap(value):
                continue
            pauses.append(item)
        if not pauses or not _bounded_loop(loop, aliases, tree, pauses):
            continue
        if _validated_marker(loop, tree, text, aliases, pauses):
            approved.update(p.lineno for p in pauses)
            continue
        for item in pauses:
            pause = "sleep" if _call_path(item.func, aliases).endswith("sleep") else "wait"
            found.append(
                f"{path}:{item.lineno}: bounded loop uses {pause} (loop at line {loop.lineno})"
            )
    return found


def python_findings(path: Path, text: str) -> list[str]:
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        return [f"{path}:{exc.lineno or 1}: Python parse error during timeout scan"]
    found: list[str] = []
    waitable_names: set[str] = set()
    # Fixtures in tests/ spell other tools' settings; harness and source code must not.
    budget_keys = path.parts[:1] != ("tests",)

    def raw_helper_findings(value: ast.Constant) -> list[str]:
        nested = python_findings(path, value.value)
        physical_lines = (value.end_lineno or value.lineno) - value.lineno

        def source_line(relative: int) -> int:
            return value.lineno + min(relative - 1, physical_lines)

        mapped = []
        for finding in nested:
            match = re.match(r"^.+?:(\d+):(.*)$", finding)
            if match:
                detail = re.sub(
                    r"\(loop at line (\d+)\)",
                    lambda item: f"(loop at line {source_line(int(item.group(1)))})",
                    match.group(2),
                )
                mapped.append(f"{path}:{source_line(int(match.group(1)))}:{detail}")
            else:
                mapped.append(finding)
        return mapped

    class Visitor(ast.NodeVisitor):
        def visit_Assign(self, node: ast.Assign) -> None:
            if isinstance(node.value, ast.Call):
                constructor = node.value.func
                constructor_name = (
                    constructor.id
                    if isinstance(constructor, ast.Name)
                    else constructor.attr
                    if isinstance(constructor, ast.Attribute)
                    else ""
                )
                if constructor_name in {
                    "Thread",
                    "Process",
                    "Popen",
                    "Future",
                    "Event",
                    "Condition",
                    "Semaphore",
                }:
                    waitable_names.update(
                        target.id for target in node.targets if isinstance(target, ast.Name)
                    )
            raw_helper = any(
                isinstance(target, ast.Name) and target.id == "RAW_HELPER"
                for target in node.targets
            )
            if (
                raw_helper
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                found.extend(raw_helper_findings(node.value))
            self.generic_visit(node)

        def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
            raw_helper = isinstance(node.target, ast.Name) and node.target.id == "RAW_HELPER"
            if (
                raw_helper
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                found.extend(raw_helper_findings(node.value))
            self.generic_visit(node)

        def visit_Call(self, node: ast.Call) -> None:
            func = node.func
            name = (
                func.attr
                if isinstance(func, ast.Attribute)
                else (func.id if isinstance(func, ast.Name) else "")
            )
            for keyword in node.keywords:
                if keyword.arg in SANDBOX_DURATION_KEYWORDS and not _is_none(keyword.value):
                    found.append(f"{path}:{node.lineno}: sandbox duration argument")
                if keyword.arg in SANDBOX_DURATION_KEYS and not _is_none(keyword.value):
                    found.append(f"{path}:{node.lineno}: sandbox duration limit")
                if keyword.arg == "deadline" and not _is_none(keyword.value):
                    found.append(f"{path}:{node.lineno}: deadline keyword")
                if keyword.arg in {
                    "timeout",
                    "timeout_minutes",
                    "max_time",
                    "connect_timeout",
                } and not _is_none(keyword.value):
                    found.append(f"{path}:{node.lineno}: {keyword.arg} argument")
            if _is_qualified_timeout(func) and any(not _is_none(arg) for arg in node.args):
                found.append(f"{path}:{node.lineno}: positional HTTP client timeout")
            if name == "Timeout":
                for keyword in node.keywords:
                    if keyword.arg in {"connect", "read", "write", "pool"} and not _is_none(
                        keyword.value
                    ):
                        found.append(f"{path}:{node.lineno}: HTTP client timeout component")
            if (
                budget_keys
                and name in {"get", "pop", "setdefault"}
                and node.args
                and _is_time_key(node.args[0])
            ):
                found.append(f"{path}:{node.lineno}: time-budget configuration key")
            if name == "wait_for":
                found.append(f"{path}:{node.lineno}: wait_for call")
            if name in CAP_CALLS and not _is_pytest_mark(func):
                cap_args = node.args[1:] if name == "setitimer" else node.args
                values = [*cap_args, *(keyword.value for keyword in node.keywords)]
                is_no_cap = _is_no_cap if name in ZERO_NO_CAP_CALLS else _is_none
                if any(not is_no_cap(value) for value in values):
                    found.append(f"{path}:{node.lineno}: {name} call")
            if name in {"wait", "join", "communicate", "result", "exception"} and node.args:
                receiver = func.value if isinstance(func, ast.Attribute) else None
                asyncio_wait = (
                    name == "wait" and isinstance(receiver, ast.Name) and receiver.id == "asyncio"
                )
                if (
                    not asyncio_wait
                    and any(_is_time_arg(arg) for arg in node.args)
                    or (
                        not asyncio_wait
                        and receiver is not None
                        and (
                            _is_waitable_receiver(receiver)
                            or (isinstance(receiver, ast.Name) and receiver.id in waitable_names)
                        )
                        and node.args
                    )
                ):
                    if node.lineno not in approved:
                        found.append(f"{path}:{node.lineno}: timed {name} call")
            self.generic_visit(node)

        def visit_Attribute(self, node: ast.Attribute) -> None:
            if node.attr == "timeout" and _is_pytest_mark(node):
                found.append(f"{path}:{node.lineno}: pytest timeout mark")
            self.generic_visit(node)

        def visit_Subscript(self, node: ast.Subscript) -> None:
            if budget_keys and _is_time_key(node.slice):
                found.append(f"{path}:{node.lineno}: time-budget configuration key")
            self.generic_visit(node)

        def visit_Dict(self, node: ast.Dict) -> None:
            for key in node.keys:
                if budget_keys and key is not None and _is_time_key(key):
                    found.append(f"{path}:{key.lineno}: time-budget configuration key")
            for key, value in zip(node.keys, node.values, strict=True):
                if (
                    isinstance(key, ast.Constant)
                    and key.value in SANDBOX_DURATION_KEYS
                    and not _is_none(value)
                ):
                    found.append(f"{path}:{key.lineno}: sandbox duration limit")
            self.generic_visit(node)

        def visit_BinOp(self, node: ast.BinOp) -> None:
            if isinstance(node.op, ast.Add) and (
                is_monotonic(node.left) or is_monotonic(node.right)
            ):
                found.append(f"{path}:{node.lineno}: monotonic clock plus budget")
            self.generic_visit(node)

        def visit_Compare(self, node: ast.Compare) -> None:
            if any(
                is_monotonic(expr) or is_monotonic_arithmetic(expr)
                for expr in [node.left, *node.comparators]
            ):
                found.append(f"{path}:{node.lineno}: monotonic clock comparison")
            self.generic_visit(node)

    approved: set[int] = set()
    bounded = _bounded_pause_findings(path, tree, text, approved)
    Visitor().visit(tree)
    found.extend(bounded)
    return found


def is_monotonic(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "monotonic"
    )


def is_monotonic_arithmetic(node: ast.expr) -> bool:
    return isinstance(node, ast.BinOp) and (is_monotonic(node.left) or is_monotonic(node.right))


def workflow_findings(path: Path, text: str) -> list[str]:
    found: list[str] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if re.match(r"^\s*(?:timeout-minutes|deadline)\s*:", line):
            found.append(f"{path}:{line_number}: workflow cap setting")
    for line_number, command in _logical_shell_lines(text):
        if SHELL_CAPS.search(command):
            found.append(f"{path}:{line_number}: shell time cap")
    return found


def toml_findings(path: Path, text: str) -> list[str]:
    return [
        f"{path}:{line_number}: TOML time cap setting"
        for line_number, line in enumerate(text.splitlines(), 1)
        if re.match(r"\s*(?:timeout(?:[-_]minutes)?|deadline|max_time|connect_timeout)\s*=", line)
        or re.search(r"""(?:^|[\s"'])--(?:session-)?timeout(?:[=\s"']|$)""", line)
    ]


def scan_text(path: Path, text: str) -> list[str]:
    if path == ALLOWLIST:
        return []
    suffix = path.suffix.casefold()
    if suffix == ".py":
        return python_findings(path, text)
    if suffix in {".yml", ".yaml"}:
        return workflow_findings(path, text)
    if suffix == ".toml":
        return toml_findings(path, text)
    if suffix == ".sh":
        return [
            f"{path}:{line_number}: shell time cap"
            for line_number, command in _logical_shell_lines(text)
            if SHELL_CAPS.search(command)
        ]
    if suffix == ".md":
        findings: list[str] = []
        extensions = {
            "python": ".py",
            "py": ".py",
            "bash": ".sh",
            "sh": ".sh",
            "shell": ".sh",
            "yaml": ".yml",
            "yml": ".yml",
            "toml": ".toml",
            "dockerfile": ".dockerfile",
        }
        for match in MARKDOWN_CODE.finditer(text):
            language = match.group(1).casefold()
            extension = extensions.get(language)
            if extension is None:
                continue
            block = textwrap.dedent(match.group(2))
            block_findings = scan_text(path.with_suffix(extension), block)
            if extension == ".py" and any("Python parse error" in item for item in block_findings):
                if re.search(
                    r"\b(?:timeout|deadline)\s*=|\bwait_for\s*\(|\bTimeout\s*\("
                    r"|\.(?:join|wait|communicate|result|exception)\s*\("
                    r"|\btime\.monotonic\s*\([^)]*\)\s*[+<>=-]",
                    block,
                ):
                    block_findings = [
                        f"{path.with_suffix(extension)}:1: timeout token in Python fence"
                    ]
                else:
                    block_findings = []
            line_offset = text[: match.start(2)].count("\n")
            for finding in block_findings:
                relative = re.match(r"^.+?:(\d+):(.*)$", finding)
                if relative:
                    findings.append(
                        f"{path}:{line_offset + int(relative.group(1))}:{relative.group(2)}"
                    )
                else:
                    findings.append(finding.replace(str(path.with_suffix(extension)), str(path)))
        return findings
    if path == DOCKERFILE or suffix == ".dockerfile":
        return [
            f"{path}:{line_number}: Docker HEALTHCHECK cap"
            for line_number, line in enumerate(text.splitlines(), 1)
            if re.match(r"\s*HEALTHCHECK\b", line, re.IGNORECASE)
            and re.search(r"(?:^|\s)--(?:timeout|start-period|interval|retries)(?:=|\s)", line)
        ]
    return []


def _logical_shell_lines(text: str) -> list[tuple[int, str]]:
    commands: list[tuple[int, str]] = []
    start: int | None = None
    parts: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        if start is None:
            start = number
        if not parts and line.lstrip().startswith("#"):
            start = None
            continue
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            parts.append(stripped[:-1] + " ")
            continue
        parts.append(line)
        commands.append((start, "".join(parts)))
        start = None
        parts = []
    if parts and start is not None:
        commands.append((start, "".join(parts)))
    return commands


def tracked_paths(root: Path) -> list[Path]:
    result = subprocess.run(["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True)
    paths = [Path(item.decode()) for item in result.stdout.split(b"\0") if item]
    return [
        path
        for path in paths
        if (
            path in {TOML_GATE, PYPROJECT}
            or path.as_posix().startswith(".github/")
            or path.as_posix().startswith(SCAN_ROOTS)
            or path == Path("docs/no-timeouts-allowlist.json")
            or path == DOCKERFILE
        )
        and path != ALLOWLIST
        and (
            path == DOCKERFILE
            or path.suffix.casefold() in {".py", ".sh", ".yml", ".yaml", ".toml"}
            or (
                path.suffix.casefold() == ".md"
                and (path.parts[:1] == ("docs",) or path.parent == Path("."))
            )
        )
    ]


def check_allowlist(root: Path) -> list[str]:
    try:
        entries = json.loads((root / ALLOWLIST).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{ALLOWLIST}: invalid JSON ({exc})"]
    if not isinstance(entries, list):
        return [f"{ALLOWLIST}: root must be a JSON array"]
    required = {"path", "pattern", "class", "citation", "verdict", "added"}
    expected_pattern = "HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3"
    expected_citation = "https://docs.docker.com/reference/dockerfile/#healthcheck"

    private_verdict = "public-platform-healthcheck"
    public_verdict = "public-platform-healthcheck"
    # Code Mode interpreter-CPU exception (30 s of sandbox execution time only; waits on
    # UniFi are never capped). One entry, one line of src/unifi_fabric/code_mode.py.
    private_cpu_verdict = "public-code-mode-interpreter-cpu"
    public_cpu_verdict = "public-code-mode-interpreter-cpu"
    await_verdict = "public-approval-await"
    healthcheck = (
        expected_pattern,
        "platform-mandated-maximum",
        expected_citation,
        {private_verdict, public_verdict},
        "2026-10-23",
    )
    approved = {
        "Dockerfile": healthcheck,
        "docs/TLS.md": healthcheck,
        "src/unifi_fabric/client.py": (
            "GUARD_CAPACITY_SECONDS",
            "console-pre-handoff-capacity",
            "docs/RETRY.md#connector-pacing",
            {"console-mutation-pre-handoff-capacity"},
            "2026-11-23",
        ),
        CODE_MODE_PATH: (
            CODE_MODE_CPU_PATTERN,
            "sandbox-interpreter-cpu",
            CODE_MODE_CPU_CITATION,
            {private_cpu_verdict, public_cpu_verdict},
            "2026-11-03",
        ),
    }
    if (root / AWAIT_PATH).is_file():
        approved[AWAIT_PATH] = (
            AWAIT_PATTERN,
            "platform-default-raised",
            AWAIT_CITATION,
            {await_verdict},
            "2026-11-11",
        )
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != required:
            return [f"{ALLOWLIST}[{index}]: entry must use the exact six-field schema"]
        if entry["path"] == AWAIT_PATH and AWAIT_PATH not in approved:
            continue  # the await workflow is source-only; its entry is inert where it is absent
        expected = approved.get(entry["path"])
        if (
            expected is None
            or entry["path"] in seen
            or entry["pattern"] != expected[0]
            or entry["class"] != expected[1]
            or entry["citation"] != expected[2]
            or entry["verdict"] not in expected[3]
            or entry["added"] != expected[4]
        ):
            return [f"{ALLOWLIST}[{index}]: entry does not match an approved exception"]
        seen.add(entry["path"])
    if seen != set(approved):
        return [f"{ALLOWLIST}: approved exception entries are missing"]
    return []


def repository_findings(root: Path) -> list[str]:
    allowlist_findings = check_allowlist(root)
    findings: list[str] = []
    for path in tracked_paths(root):
        try:
            text = (root / path).read_text()
        except (OSError, UnicodeDecodeError):
            continue
        findings.extend(scan_text(path, text))
    if allowlist_findings:
        return allowlist_findings + findings
    entries = json.loads((root / ALLOWLIST).read_text())
    approved_locations: set[tuple[str, int]] = set()
    stale: list[str] = []
    for entry in entries:
        path = entry["path"]
        source = root / path
        if path == AWAIT_PATH and not source.is_file():
            continue  # source-only workflow: check_allowlist already treats its entry as inert
        try:
            lines = source.read_text().splitlines()
        except (OSError, UnicodeDecodeError):
            stale.append(f"{ALLOWLIST}: stale exception for missing {path}")
            continue
        line_numbers = {number for number, line in enumerate(lines, 1) if entry["pattern"] in line}
        matching = {
            location
            for finding in findings
            if (location := finding_location(finding)) is not None
            and location[0] == path
            and location[1] in line_numbers
        }
        if not matching:
            stale.append(f"{ALLOWLIST}: stale exception pattern for {path}")
        approved_locations.update(matching)
    remaining = [
        finding
        for finding in findings
        if (location := finding_location(finding)) not in approved_locations
    ]
    return stale + remaining


def finding_location(finding: str) -> tuple[str, int] | None:
    match = re.match(r"^(.+?):(\d+):", finding)
    return (match.group(1), int(match.group(2))) if match else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    # Accepted for older callers. The public tree is this tree minus whole files, so the
    # scan of this tree already covers every line the public tree ships.
    parser.add_argument("--public-transform", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    root = args.root.resolve()
    findings = repository_findings(root)
    if findings:
        print("\n".join(findings), file=sys.stderr)
        return 1
    print("No elapsed-time caps found in tracked source, tests, scripts, or workflows.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
