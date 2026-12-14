"""The trace method allowlist names every JSON-RPC method this server serves.

A span's ``mcp.method.name`` is exported only when it is in ``tracing.KNOWN_METHODS``;
anything else is caller text and is exported as ``unknown``. A method the server itself
binds must be in the list, or its own spans export as ``unknown``.
"""

from __future__ import annotations

import ast
from pathlib import Path

import unifi_fabric
from unifi_fabric import tracing

SRC = Path(unifi_fabric.__file__).resolve().parent


def _bound_methods() -> dict[str, str]:
    """Every literal method name a ``MethodBinding(...)`` in the package serves."""
    found: dict[str, str] = {}
    for path in sorted(SRC.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and node.args):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            first = node.args[0]
            if name == "MethodBinding" and isinstance(first, ast.Constant):
                found[str(first.value)] = f"{path.name}:{node.lineno}"
    return found


def test_tasks_update_is_exported_under_its_own_name() -> None:
    exported = tracing._safe_attributes({"mcp.method.name": "tasks/update"})
    assert exported == {"mcp.method.name": "tasks/update"}


def test_every_method_the_server_binds_is_a_known_trace_method() -> None:
    bound = _bound_methods()
    assert {"tasks/get", "tasks/cancel", "tasks/update"} <= set(bound)  # the scan finds them
    assert {m: where for m, where in bound.items() if m not in tracing.KNOWN_METHODS} == {}


def test_a_method_a_caller_invents_is_still_exported_as_unknown() -> None:
    exported = tracing._safe_attributes({"mcp.method.name": "tasks/update/../secret"})
    assert exported == {"mcp.method.name": tracing.UNKNOWN}
