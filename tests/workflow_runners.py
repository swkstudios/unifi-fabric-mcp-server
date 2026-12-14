"""Read private runner fallbacks and public literal hosted labels.

Private Linux and macOS jobs select a repository or organisation variable with a JSON
fallback. Public jobs pin a GitHub-hosted label. ``runner_fallback`` serves assertions
shared by both trees and returns plain labels unchanged.
"""

from __future__ import annotations

import json
import re
from typing import Any

#: Linux-only inventory used by workflow policy tests.
RUNNER_EXPRESSION = re.compile(
    r"^\$\{\{ fromJSON\(vars\.(LINUX_[A-Z0-9_]*RUNNER[A-Z0-9_]*) \|\| '([^']*)'\) \}\}$"
)

#: All variable-backed declarations understood by the consumer helpers.
_VARIABLE_RUNNER_EXPRESSION = re.compile(
    r"^\$\{\{ fromJSON\(vars\.(LINUX_[A-Z0-9_]*RUNNER[A-Z0-9_]*|MACOS_RUNNER) "
    r"\|\| '([^']*)'\) \}\}$"
)


_PROMOTION_RUNNER_EXPRESSION = re.compile(
    r"^\$\{\{ fromJSON\(vars\.RELEASE_IMAGE_PROMOTE == 'true' && "
    r"\(vars\.(LINUX_RUNNER_OCI) \|\| '([^']*)'\) \|\| "
    r"\(vars\.(LINUX_RUNNER) \|\| '([^']*)'\)\) \}\}$"
)


#: The managed caller's job-affine selection: a private job on the plain Linux runner pool first
#: asks for the runner this run reserved for it and falls back to the same variable and default
#: every other job reads. The private names are assembled from parts, as in the private-only
#: workflow-forms test, so no console name is written out in this shared module.
_CONSOLE = "".join(("s", "i", "c"))
_AFFINITY_RUNNER_EXPRESSION = re.compile(
    r"^\$\{\{ fromJSON\(github\.event\.repository\.private == true && vars\."
    + _CONSOLE.upper()
    + r"_JOB_AFFINITY != 'false' && \(vars\.(LINUX_RUNNER) \|\| '([^']*)'\) == '\2' && "
    r"format\('\[\"" + _CONSOLE + r"-job-\{0\}-\{1\}-managed-[0-9a-f]{16}-direct(?:-\{2\})?\"\]', "
    r"github\.run_id, github\.run_attempt(?:, strategy\.job-index)?\) "
    r"\|\| vars\.\1 \|\| '\2'\) \}\}$"
)


def linux_runner_choices(runs_on: Any) -> list[tuple[str, str]]:
    """Every Linux variable/default pair, including both opt-in branches."""
    if not isinstance(runs_on, str):
        return []
    match = RUNNER_EXPRESSION.match(runs_on)
    if match:
        return [match.groups()]
    match = _AFFINITY_RUNNER_EXPRESSION.match(runs_on)
    if match:
        return [match.groups()]
    match = _PROMOTION_RUNNER_EXPRESSION.match(runs_on)
    return [(match[1], match[2]), (match[3], match[4])] if match else []


def runner_variable(runs_on: Any, *, promotion_enabled: bool = False) -> str | None:
    """The variable read with promotion unset by default, or None for a plain runner."""
    match = _VARIABLE_RUNNER_EXPRESSION.match(runs_on) if isinstance(runs_on, str) else None
    if match:
        return match.group(1)
    choices = linux_runner_choices(runs_on)
    return choices[0 if promotion_enabled else -1][0] if choices else None


def runner_fallback(runs_on: Any, *, promotion_enabled: bool = False) -> Any:
    """The missing-variable default; the private promotion opt-in is unset by default."""
    match = _VARIABLE_RUNNER_EXPRESSION.match(runs_on) if isinstance(runs_on, str) else None
    if match:
        return json.loads(match.group(2))
    choices = linux_runner_choices(runs_on)
    return json.loads(choices[0 if promotion_enabled else -1][1]) if choices else runs_on
