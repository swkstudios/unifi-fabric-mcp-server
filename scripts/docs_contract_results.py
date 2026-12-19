"""Report files whose required nodes all passed in the docs-contract pytest run."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest

PHASES = frozenset({"setup", "call", "teardown"})


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--docs-contract-output", type=Path, help="Append passing files to this output."
    )


def pytest_configure(config: pytest.Config) -> None:
    output = config.getoption("docs_contract_output")
    if output is not None:
        config.pluginmanager.register(_Results(config, output))


class _Results:
    def __init__(self, config: pytest.Config, output: Path) -> None:
        self.config = config
        self.output = output
        self.is_worker = hasattr(config, "workerinput")
        self.required: set[str] = set()
        self.passed: dict[str, set[str]] = defaultdict(set)
        self.unsuccessful: set[str] = set()

    def pytest_itemcollected(self, item: pytest.Item) -> None:
        # Record nodes before -k, -m and --deselect can remove them.
        self.required.add(item.nodeid)

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        if self.is_worker:
            self.config.workeroutput["docs_contract_required"] = sorted(self.required)

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node: Any, error: object) -> None:
        if not error:
            output = getattr(node, "workeroutput", None) or {}
            self.required.update(output.get("docs_contract_required", ()))

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if not self.is_worker:
            if report.passed and not hasattr(report, "wasxfail"):
                self.passed[report.nodeid].add(report.when)
            else:
                self.unsuccessful.add(report.nodeid)

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        if self.is_worker or exitstatus != pytest.ExitCode.OK:
            return
        if (
            # These modes can prune items before pytest_itemcollected sees them.
            self.config.getoption("lf", default=False)
            or self.config.getoption("shard", default=None) is not None
            or any("::" in argument for argument in self.config.args)
        ):
            with self.output.open("a", encoding="utf-8") as output:
                print("tested_files=", file=output)
            return
        complete = {node.split("::", 1)[0] for node in self.required}
        review = "tests/" + "test_description_review_ledger.py"
        primary = {
            f"{review}::{name}"
            for name in (
                "test_every_served_tool_has_a_current_review",
                "test_large_schema_review_matches_advertised_bytes",
            )
        }
        if not primary <= self.required:
            complete.discard(review)
        incomplete = {
            node.split("::", 1)[0]
            for node in self.required
            if node in self.unsuccessful or self.passed.get(node) != PHASES
        }
        with self.output.open("a", encoding="utf-8") as output:
            print("tested_files=" + " ".join(sorted(complete - incomplete)), file=output)
