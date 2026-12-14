"""Every refusal the body guard audits has a code in the closed reason vocabulary.

``audit_vocabulary.reason_code`` maps a reason outside the closed list to ``other`` and
moves its text to the server log. A code the server itself passes must be in the list.
"""

from __future__ import annotations

import ast
import inspect
import textwrap

from unifi_fabric import write_body
from unifi_fabric.audit_vocabulary import OTHER_REASON, REASON_CODES, reason_code


def _audited_reasons() -> set[str]:
    """Every literal reason ``EmptyUpdateMiddleware`` passes to its audit hook."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(write_body.EmptyUpdateMiddleware)))
    found: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "_audit"
            and len(node.args) == 2
            and isinstance(node.args[1], ast.Constant)
        ):
            found.add(str(node.args[1].value))
    return found


def test_required_body_fields_is_a_closed_reason_code() -> None:
    assert "required_body_fields" in REASON_CODES
    assert reason_code("required_body_fields") == ("required_body_fields", None)


def test_every_reason_the_body_guard_audits_is_a_closed_code() -> None:
    audited = _audited_reasons()
    assert {"empty_update", "required_body_fields"} <= audited  # the scan finds them
    assert {reason: reason_code(reason) for reason in audited} == {
        reason: (reason, None) for reason in audited
    }


def test_free_text_is_still_recorded_as_other() -> None:
    text = "Missing required field(s) orderedAclRuleIds in a body"
    assert reason_code(text) == (OTHER_REASON, text)
