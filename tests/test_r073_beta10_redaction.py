"""``redaction`` holds no dead masking code.

The error-text mask is ``mask_error_text`` -> ``_mask_embedded_json`` ->
``_fail_closed_error_text``. A private helper nothing in the package reaches is dead
code whose docstring describes behaviour the server no longer has.
"""

from __future__ import annotations

import ast
from pathlib import Path

from unifi_fabric import redaction

SRC = Path(redaction.__file__).resolve().parent
MODULE = Path(redaction.__file__).resolve()

#: The pair scanner and the helpers only it used.
REMOVED = (
    "_mask_error_pairs",
    "_quoted_error_key",
    "_error_key_forms",
    "_structure_end",
    "_ERROR_KEY",
    "_ERROR_KEY_ESCAPE",
    "_ERROR_KEY_MAX",
    "_ERROR_KEY_SEPARATOR",
    "_ERROR_PAIR_BARE_VALUE",
    "_ERROR_LITERAL_PREFIX",
)


def _private_definitions(tree: ast.Module) -> dict[str, ast.stmt]:
    """Module-level private functions, classes and assignments, by name."""
    found: dict[str, ast.stmt] = {}
    for node in tree.body:
        names: list[str] = []
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        for name in names:
            if name.startswith("_") and not name.startswith("__"):
                found[name] = node
    return found


def _references(tree: ast.AST, skip: set[int]) -> set[str]:
    """Every name or attribute read in ``tree`` outside the nodes in ``skip``."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if id(node) in skip:
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            out.add(node.id)
        elif isinstance(node, ast.Attribute):
            out.add(node.attr)
        elif isinstance(node, ast.alias):
            out.add(node.name)
    return out


def unreferenced_private_names() -> list[str]:
    """Private module-level names of ``redaction`` that the package never reads.

    A read inside the name's own definition (recursion) does not count.
    """
    module_tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    defined = _private_definitions(module_tree)
    elsewhere: set[str] = set()
    for path in sorted(SRC.rglob("*.py")):
        if path != MODULE:
            elsewhere |= _references(ast.parse(path.read_text(encoding="utf-8")), set())
    dead: list[str] = []
    for name, node in defined.items():
        own = {id(child) for child in ast.walk(node)}
        if name not in elsewhere and name not in _references(module_tree, own):
            dead.append(name)
    return sorted(dead)


def test_redaction_has_no_unreferenced_private_helper() -> None:
    assert unreferenced_private_names() == []


def test_the_pair_scanner_and_its_helpers_are_gone() -> None:
    assert [name for name in REMOVED if hasattr(redaction, name)] == []


def test_the_error_mask_docstring_describes_the_current_scan() -> None:
    doc = " ".join((redaction.mask_error_text.__doc__ or "").split())
    # What the text mask does today: complete literals are re-rendered masked, and a
    # credential key outside one withholds the rest of the message.
    assert "_mask_embedded_json" in doc
    assert "_fail_closed_error_text" in doc
    assert "to the end of the message" in doc


def test_masking_behaviour_is_unchanged_by_the_removal() -> None:
    mask = redaction.REDACTION_MASK
    marker = "synthetic-boundary-marker-0001"
    assert redaction.mask_error_text(f'failed: {{"password": "{marker}", "id": 7}} (HTTP 400)') == (
        f'failed: {{"password": "{mask}", "id": 7}} (HTTP 400)'
    )
    assert redaction.mask_error_text(f"call(password={marker!r}) failed") == f"call({mask}"
    assert redaction.mask_error_text(f"token={marker}; retry later") == mask
    plain = "HTTP 404 from GET /v1/hosts: not found"
    assert redaction.mask_error_text(plain) == plain
