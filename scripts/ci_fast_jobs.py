"""The documentation-contract list CI's docs-contract job runs, and the workflow-expression model.

``DOCS_CONTRACT`` is the one list of documentation-reading tests. ``--docs-contract`` prints
the ones this tree carries (``--shard K/N``: one CI shard of them). ``--verify-docs-contract``
and ``--verify-docs-contract-report`` check a run's reported test files against the list, and
``--merge-docs-contract-reports`` joins the shard reports (``ci.yml`` and
``scripts/readme_contracts.py`` use them). ``CI_ONLY`` classifies the jobs of every
pull-request workflow that stay in CI. ``load_workflow``, ``condition`` and ``substitute``
evaluate workflow ``if`` conditions and ``${{ }}`` expressions for the tests that pin them.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
WORKFLOW = WORKFLOWS / "ci.yml"

#: Every workflow that runs for a pull request, mapped to the jobs that stay in CI and
#: why. A listed workflow the tree does not carry is skipped (the public tree has no
#: private-only workflows); ci.yml is required.
CI_ONLY: dict[str, dict[str, str]] = {
    "ci.yml": {
        "classify": "requires GitHub event SHA contexts",
        "test-selected": "selected test path comes from the CI classifier",
        "codeql-context": "reports the verified security run under the protected context",
        "public-artifact-dry-run": "reports the signed proof under the protected context",
        "ci-required": "aggregates GitHub Actions needs results",
        # The org ruleset global-ci requires this context on dev and main.
        "ci": "requires the GitHub Actions CI aggregate",
        "docs-contract-shard": "one shard of the documentation-reading tests (a matrix); "
        "the docs-contract job proves the shards",
        "test-prep": "fixes the shard count and computes the test selection for the shards",
        "test-shard": "one shard of the full suite (a matrix)",
        "test": "proves the shards and applies the coverage gate to their combined data",
        "install-proof": "fresh hash-checked install of the lock on LOCKED_PYTHON, pip check, "
        "installed == lock and the full collection (classifier-chosen)",
        "scrub-oracle-prep": "fixes the scrub oracle's shard count",
        "scrub-oracle-shard": "one shard of the 210,000-case scrubber corpus (a matrix)",
        "scrub-oracle": "proves the scrub oracle's shards and gates the corpus coverage floor",
        "newest-dependencies-prep": "resolves and installs the newest supported dependency "
        "versions once and collects their anchor for the shards",
        "newest-dependencies-shard": "one shard of the full suite against the newest "
        "supported dependency versions (a matrix)",
        "newest-dependencies": "proves the newest-dependency shards and applies the coverage "
        "gate to their combined data",
        "docker-build": "requires both container image halves (GitHub Actions needs results)",
        "docker-build-arm64": "native arm64 container image build on a hosted arm64 runner",
        "docker-build-amd64": "two-platform container image build and amd64 boot",
        "docker-image-candidate": "registry-backed transformed public image candidate",
        "notify-matrix": "failure notification",
        "ci-red-issue": "opens or updates a GitHub issue for a failed train, release or "
        "protected-branch run",
        "lint-public-language": "public repository text scan",
    },
    "ci-relabel.yml": {
        "rerun": "re-runs the pull request CI through the Actions API (hosted, repository token)",
    },
    "codeql-advanced.yml": {
        "analyze": "CodeQL analysis and SARIF upload require the scanner matrix and GitHub context",
    },
    "codeql.yml": {
        "analyze": "CodeQL analysis of the Python, Ruby and Actions languages (a matrix)",
    },
    "conformance.yml": {
        "conformance": "builds the locked MCP conformance suite and runs it against a live "
        "server once per tool mode",
    },
    "dependency-refresh.yml": {
        "refresh-check": "re-resolves the seven managed pin files against PyPI",
        "pip-audit": "queries the vulnerability database for the seven managed pin files",
        "cap-report": "relaxed-cap resolution against PyPI, weekly and manual runs only",
    },
    "dependabot-auto-merge.yml": {
        "dependabot-auto-merge": "approves and merges dependency updates with a repository token",
        "reconcile-holds": "disarms held dependency PRs through the API with a repository token",
    },
    "docs-checks.yml": {
        "reference-report": "scheduled external reference report, never run for a pull request",
    },
    "install-smoke.yml": {
        "linux": "installs the built package through every documented launcher "
        "(about 13 minutes measured locally)",
        "linux-docker": "Docker install paths, run for a release or a protected manual run",
        "release-rehearsal": "hosted macOS install rehearsal, manual runs only",
    },
    "homebrew-proof.yml": {
        "macos-proof": "hosted macOS runner: brew audit, install and test of the formula",
    },
    "lint-public-language.yml": {"lint-public-language": "public repository text scan"},
    "lint-public-language-dev.yml": {
        "lint-public-language": "calls the shared text scan for a private repository pull request"
    },
    "public-artifact-dry-run.yml": {
        "public-artifact-dry-run": "installs a secret scanner with root rights and resolves "
        "issue references with the repository token",
        "public-tests": "calls the reusable public-test-shards.yml: the release's tree, anchor, "
        "20 shards and proof aggregate (22 CI jobs)",
        "public-retransform-check": "re-transforms the public tree in a second job and requires "
        "the digest the shards tested, with the repository token",
        "release-evidence": "records the pull request run's public-suite proof for the release, "
        "which reuses it; it needs the public-tests aggregate",
    },
}

#: The ci.yml jobs that stay in CI.
CI_ONLY_JOBS = CI_ONLY["ci.yml"]


#: The documentation-reading tests ci.yml's docs-contract job runs on every change (a docs
#: edit has broken each of these, or a test like it, outside the doc's own tests).
#: ``python scripts/ci_fast_jobs.py --docs-contract`` prints the ones this tree carries.
DOCS_CONTRACT: tuple[str, ...] = (
    "tests/test_front_page_docs.py",
    "tests/test_docs_references.py",
    "tests/test_docs_claim_ledger.py",
    "tests/test_r073_p19_review.py",
    "tests/test_docs_currency.py",
    "tests/test_docs_facts.py",
    "tests/test_docs_ai_files.py",
    "tests/test_docs_usage_claims.py",
    "tests/test_docs_pending.py",
    "tests/test_docs_impact.py",
    "tests/test_pypi_readme.py",
    "tests/test_release_sanitizer_docs.py",
    "tests/test_dependency_versions_docs.py",
    "tests/test_released_changelog_verbatim.py",
    "tests/test_page_cap_exemption_docs.py",
    "tests/test_official_only_recipe.py",
    "tests/test_readme_filter_tools.py",
    "tests/test_changelog_fold.py",
    "tests/test_changelog_size_projection.py",
    "tests/test_release_state_contract.py",
    "tests/test_doc_counts_generated.py",
    "tests/test_testing_doc_coverage.py",
)


#: The files that get a docs-contract shard to themselves, in shard order. The last shard
#: is every other DOCS_CONTRACT file, so a newly listed file lands there.
DOCS_CONTRACT_OWN_SHARDS: tuple[tuple[str, ...], ...] = (("tests/test_release_state_contract.py",),)
#: The docs-contract-shard matrix in ci.yml is 1..DOCS_CONTRACT_SHARDS.
DOCS_CONTRACT_SHARDS = len(DOCS_CONTRACT_OWN_SHARDS) + 1


def docs_contract(root: Path = ROOT) -> list[str]:
    """The DOCS_CONTRACT tests this tree carries."""
    return [name for name in DOCS_CONTRACT if (root / name).is_file()]


def docs_contract_shard(shard: int, root: Path = ROOT) -> list[str]:
    """The tests of shard ``shard`` (1-based) that this tree carries."""
    if not 1 <= shard <= DOCS_CONTRACT_SHARDS:
        raise ValueError(f"shard {shard} is not in 1..{DOCS_CONTRACT_SHARDS}")
    if shard < DOCS_CONTRACT_SHARDS:
        own = DOCS_CONTRACT_OWN_SHARDS[shard - 1]
        return [name for name in docs_contract(root) if name in own]
    taken = {name for files in DOCS_CONTRACT_OWN_SHARDS for name in files}
    return [name for name in docs_contract(root) if name not in taken]


_STATUS_FUNCTIONS = ("success()", "always()", "cancelled()", "failure()")


class WorkflowError(Exception):
    """The workflow uses something this local runner cannot reproduce faithfully."""


# --------------------------------------------------------------------------------------
# Expressions (the subset of the GitHub Actions expression language the workflow uses)
# --------------------------------------------------------------------------------------


class Strict(dict):
    """A context object whose missing keys are an error, not a silent null."""

    def __init__(self, name: str, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.name = name


def strict(name: str, value: Any) -> Any:
    """Recursively wrap mappings so a property the expression model lacks is an error."""
    if isinstance(value, dict):
        return Strict(name, {k: strict(f"{name}.{k}", v) for k, v in value.items()})
    if isinstance(value, list):
        return [strict(name, v) for v in value]
    return value


class _Filtered(list):
    """Result of an object filter (``a.*``); property access maps over the elements."""


_TOKEN = re.compile(
    r"\s*(?:(?P<number>\d+(?:\.\d+)?)|'(?P<string>(?:[^']|'')*)'"
    r"|(?P<op>==|!=|<=|>=|&&|\|\||[!<>().\[\],*])|(?P<name>[A-Za-z_][A-Za-z0-9_-]*))"
)


def _tokens(text: str) -> list[tuple[str, Any]]:
    result, position = [], 0
    while position < len(text):
        if text[position:].strip() == "":
            break
        match = _TOKEN.match(text, position)
        if not match:
            raise WorkflowError(f"cannot parse expression near {text[position:]!r}")
        position = match.end()
        if match.group("number") is not None:
            result.append(("literal", float(match.group("number"))))
        elif match.group("string") is not None:
            result.append(("literal", match.group("string").replace("''", "'")))
        elif match.group("op") is not None:
            result.append(("op", match.group("op")))
        else:
            name = match.group("name")
            keyword = {"true": True, "false": False, "null": None}
            result.append(("literal", keyword[name]) if name in keyword else ("name", name))
    return result


def _truthy(value: Any) -> bool:
    if isinstance(value, float) and math.isnan(value):
        return False
    return value not in (None, False, 0, "")


def _number(value: Any) -> float:
    if value is None:
        return 0.0
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip() or 0)
        except ValueError:
            return math.nan
    return math.nan


def _equal(left: Any, right: Any) -> bool:
    if isinstance(left, str) and isinstance(right, str):
        return left.casefold() == right.casefold()
    if type(left) is type(right) or (left is None and right is None):
        return left == right
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        return left is right
    return _number(left) == _number(right)


def to_string(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else repr(value)
    if isinstance(value, (dict, list)):
        return json.dumps(value, indent=2)
    return str(value)


def _contains(search: Any, item: Any) -> bool:
    if isinstance(search, list):
        return any(_equal(element, item) for element in search)
    return to_string(item).casefold() in to_string(search).casefold()


def _format(template: Any, *args: Any) -> str:
    def replace(match: re.Match[str]) -> str:
        if match.group(0) in ("{{", "}}"):
            return match.group(0)[0]
        return to_string(args[int(match.group(1))])

    return re.sub(r"\{\{|\}\}|\{(\d+)\}", replace, to_string(template))


_FUNCTIONS: dict[str, Callable[..., Any]] = {
    "contains": _contains,
    "startswith": lambda s, p: to_string(s).casefold().startswith(to_string(p).casefold()),
    "endswith": lambda s, p: to_string(s).casefold().endswith(to_string(p).casefold()),
    "format": _format,
    "join": lambda items, sep=",": to_string(sep).join(
        to_string(i) for i in (items if isinstance(items, list) else [items])
    ),
    "tojson": lambda value: json.dumps(value, indent=2),
    "fromjson": lambda value: json.loads(to_string(value)),
    # The run stops at the first failure, so every evaluation happens while the
    # run is succeeding and has not been cancelled.
    "success": lambda: True,
    "always": lambda: True,
    "cancelled": lambda: False,
    "failure": lambda: False,
}


class _Parser:
    def __init__(self, text: str, context: dict[str, Any]) -> None:
        self.text = text
        self.tokens = _tokens(text)
        self.index = 0
        self.context = context

    def peek(self) -> tuple[str, Any] | None:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def take(self, op: str | None = None) -> tuple[str, Any]:
        token = self.peek()
        if token is None or (op is not None and token != ("op", op)):
            raise WorkflowError(f"malformed expression {self.text!r}")
        self.index += 1
        return token

    def at(self, *ops: str) -> str | None:
        token = self.peek()
        return token[1] if token and token[0] == "op" and token[1] in ops else None

    def parse(self) -> Any:
        value = self.or_()
        if self.peek() is not None:
            raise WorkflowError(f"malformed expression {self.text!r}")
        return value

    def or_(self) -> Any:
        value = self.and_()
        while self.at("||"):
            self.take()
            right = self.and_()
            value = value if _truthy(value) else right
        return value

    def and_(self) -> Any:
        value = self.equality()
        while self.at("&&"):
            self.take()
            right = self.equality()
            value = right if _truthy(value) else value
        return value

    def equality(self) -> Any:
        value = self.comparison()
        while op := self.at("==", "!="):
            self.take()
            equal = _equal(value, self.comparison())
            value = equal if op == "==" else not equal
        return value

    def comparison(self) -> Any:
        value = self.unary()
        while op := self.at("<", ">", "<=", ">="):
            self.take()
            left, right = _number(value), _number(self.unary())
            value = {
                "<": left < right,
                ">": left > right,
                "<=": left <= right,
                ">=": left >= right,
            }[op]
        return value

    def unary(self) -> Any:
        if self.at("!"):
            self.take()
            return not _truthy(self.unary())
        return self.postfix()

    def postfix(self) -> Any:
        value, path = self.primary()
        while op := self.at(".", "["):
            self.take()
            if op == ".":
                kind, key = self.take()
                if (kind, key) == ("op", "*"):
                    value = _Filtered(value.values() if isinstance(value, dict) else value or [])
                    path += ".*"
                    continue
                if kind != "name":
                    raise WorkflowError(f"malformed expression {self.text!r}")
            else:
                key = self.or_()
                self.take("]")
            path += f".{key}"
            value = self.member(value, key, path)
        return value

    def member(self, value: Any, key: Any, path: str) -> Any:
        if isinstance(value, _Filtered):
            return _Filtered(item[key] for item in value if isinstance(item, dict) and key in item)
        if isinstance(value, Strict):
            if key not in value:
                raise WorkflowError(f"{path} is not available to the local run")
            return value[key]
        if isinstance(value, dict):
            return value.get(key)
        if isinstance(value, list) and isinstance(key, float) and key.is_integer():
            return value[int(key)] if 0 <= key < len(value) else None
        return None

    def primary(self) -> tuple[Any, str]:
        kind, value = self.take()
        if kind == "literal":
            return value, "literal"
        if (kind, value) == ("op", "("):
            inner = self.or_()
            self.take(")")
            return inner, "(...)"
        if kind != "name":
            raise WorkflowError(f"malformed expression {self.text!r}")
        if self.at("("):
            self.take()
            args = []
            while not self.at(")"):
                args.append(self.or_())
                if self.at(","):
                    self.take()
            self.take(")")
            function = _FUNCTIONS.get(value.lower())
            if function is None:
                raise WorkflowError(f"function {value}() is not available to the local run")
            return function(*args), f"{value}()"
        if value not in self.context:
            raise WorkflowError(f"context {value!r} is not available to the local run")
        return self.context[value], value


def evaluate(expression: str, context: dict[str, Any]) -> Any:
    """Evaluate one expression body (without the ``${{ }}`` delimiters)."""
    return _Parser(expression, context).parse()


_TEMPLATE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)


def substitute(text: str, context: dict[str, Any]) -> str:
    """Replace every ``${{ expression }}`` in a string, as the runner does."""
    return _TEMPLATE.sub(lambda m: to_string(evaluate(m.group(1), context)), text)


def condition(value: Any, context: dict[str, Any]) -> bool:
    """Evaluate a job or step ``if`` (always an expression, delimiters optional)."""
    if value is None:
        return True
    if isinstance(value, bool):
        return value
    text = str(value).strip()
    whole = _TEMPLATE.fullmatch(text)
    return _truthy(evaluate(whole.group(1) if whole else text, context))


def uses_status_function(value: Any) -> bool:
    return any(function in str(value or "") for function in _STATUS_FUNCTIONS)


# --------------------------------------------------------------------------------------
# Workflow model
# --------------------------------------------------------------------------------------


def load_workflow(path: Path = WORKFLOW) -> dict[str, Any]:
    # Imported here: the CI verify paths run on a bare python3 without PyYAML.
    import yaml

    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _reported_files(path: Path) -> list[str] | None:
    """The files of one shard report, or None unless it is one well-formed record."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    if len(lines) != 1 or not lines[0].startswith("tested_files="):
        return None
    reported = lines[0].removeprefix("tested_files=").split()
    if len(reported) != len(set(reported)) or not set(reported) <= set(DOCS_CONTRACT):
        return None
    return reported


def _merge_reports(directory: Path) -> list[str] | None:
    """The files every shard reported, from ``tested-files-<shard>-<attempt>.txt``.

    Each shard counts its latest attempt: a re-run of only the failed jobs leaves the passed
    shards' reports at an earlier attempt. A missing shard is left to the coverage check, and
    a file two shards report stays twice, so that check rejects it.
    """
    latest: dict[int, tuple[int, Path]] = {}
    for path in directory.glob("tested-files-*.txt"):
        match = re.fullmatch(r"tested-files-(\d+)-(\d+)\.txt", path.name)
        if match:
            shard, attempt = int(match[1]), int(match[2])
            if attempt >= latest.get(shard, (attempt, path))[0]:
                latest[shard] = (attempt, path)
    merged: list[str] = []
    for shard in sorted(latest):
        reported = _reported_files(latest[shard][1])
        if reported is None:
            return None
        merged += reported
    return merged


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) == 2 and args[0] == "--verify-docs-contract-report":
        if _reported_files(Path(args[1])) is None:
            print("docs-contract: incomplete or malformed passing results", file=sys.stderr)
            return 1
        return 0
    if len(args) == 2 and args[0] == "--merge-docs-contract-reports":
        merged = _merge_reports(Path(args[1]))
        if merged is None:
            print("docs-contract: incomplete or malformed passing results", file=sys.stderr)
            return 1
        print("tested_files=" + " ".join(merged))
        return 0
    if len(args) == 3 and args[:2] == ["--docs-contract", "--shard"]:
        match = re.fullmatch(r"([1-9]\d*)/([1-9]\d*)", args[2])
        if match and int(match[2]) == DOCS_CONTRACT_SHARDS >= int(match[1]):
            for name in docs_contract_shard(int(match[1])):
                print(name)
            return 0
    if args == ["--verify-docs-contract"]:
        reported = os.environ.get("TESTED_FILES", "").split()
        expected = set(DOCS_CONTRACT)
        if (
            len(reported) != len(set(reported))
            or set(reported) != expected
            or any(not (ROOT / name).is_file() for name in expected)
        ):
            print("docs-contract: incomplete or malformed passing results", file=sys.stderr)
            return 1
        return 0
    if args == ["--docs-contract"]:
        for name in docs_contract():
            print(name)
        return 0
    print(
        "usage: ci_fast_jobs.py --docs-contract [--shard K/N] | --verify-docs-contract"
        " | --verify-docs-contract-report FILE | --merge-docs-contract-reports DIR",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
