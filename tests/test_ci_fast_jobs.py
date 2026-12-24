"""The kept surface of scripts/ci_fast_jobs.py: the CI-only classification, the workflow
expression model and the PR concurrency groups."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest
import yaml

from tests.workflow_yaml import load_workflow

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts" / "ci_fast_jobs.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"
_spec = importlib.util.spec_from_file_location("ci_fast_jobs", HELPER)
assert _spec and _spec.loader
fast = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("ci_fast_jobs", fast)
_spec.loader.exec_module(fast)
WORKFLOWS = ROOT / ".github" / "workflows"
WORKFLOW = load_workflow("ci.yml")


def test_ci_only_jobs_are_the_reviewed_set():
    # Only the full suites, the image build, the secret scan and steps that need a
    # repository token, a secret or the public repository stay out of the local run.
    assert set(fast.CI_ONLY_JOBS) == {
        "classify",
        "ci-red-issue",
        "codeql-context",
        "public-artifact-dry-run",
        "test-selected",
        "ci-required",
        "ci",
        "docs-contract-shard",
        "test-prep",
        "test-shard",
        "test",
        "install-proof",
        "newest-dependencies-prep",
        "newest-dependencies-shard",
        "newest-dependencies",
        "scrub-oracle-prep",
        "scrub-oracle-shard",
        "scrub-oracle",
        "docker-build",
        "docker-build-arm64",
        "docker-build-amd64",
        "docker-image-candidate",
        "notify-matrix",
        "lint-public-language",
    }


def test_docs_contract_shards_are_a_disjoint_cover_of_the_list():
    shards = [fast.docs_contract_shard(k) for k in range(1, fast.DOCS_CONTRACT_SHARDS + 1)]
    names = [name for shard in shards for name in shard]
    assert all(shards)
    assert len(names) == len(set(names))
    assert set(names) == set(fast.docs_contract())
    assert shards[0] == ["tests/test_release_state_contract.py"]


def test_a_newly_listed_docs_contract_file_lands_in_the_last_shard(tmp_path, monkeypatch):
    added = "tests/test_added_later.py"
    (tmp_path / "tests").mkdir()
    (tmp_path / added).write_text("")
    monkeypatch.setattr(fast, "DOCS_CONTRACT", (*fast.DOCS_CONTRACT, added))
    assert fast.docs_contract_shard(fast.DOCS_CONTRACT_SHARDS, tmp_path) == [added]


def test_docs_contract_matrix_is_every_shard():
    if "classify" not in WORKFLOW["jobs"]:
        pytest.skip("the public workflow runs the whole list in one job")
    job = WORKFLOW["jobs"]["docs-contract-shard"]
    assert job["strategy"]["matrix"]["shard"] == list(range(1, fast.DOCS_CONTRACT_SHARDS + 1))


def test_shard_selector_prints_one_shard(capsys):
    assert fast.main(["--docs-contract", "--shard", f"1/{fast.DOCS_CONTRACT_SHARDS}"]) == 0
    assert capsys.readouterr().out.splitlines() == fast.docs_contract_shard(1)


@pytest.mark.parametrize("shard", ["0/2", "3/2", "1/3", "1/1", "1", "a/2", "1/2/3", "-1/2", ""])
def test_shard_selector_rejects_a_bad_k_or_n(shard, capsys):
    assert fast.main(["--docs-contract", "--shard", shard]) == 2
    assert capsys.readouterr().out == ""


def test_merged_reports_take_each_shards_latest_attempt(tmp_path, capsys):
    first, second = fast.DOCS_CONTRACT[:2]
    for name, files in {
        "tested-files-1-1.txt": first,
        "tested-files-2-1.txt": "",
        "tested-files-2-2.txt": second,
    }.items():
        (tmp_path / name).write_text(f"tested_files={files}\n")
    assert fast.main(["--merge-docs-contract-reports", str(tmp_path)]) == 0
    assert capsys.readouterr().out == f"tested_files={first} {second}\n"


def test_merged_reports_refuse_a_malformed_report(tmp_path, capsys):
    (tmp_path / "tested-files-1-1.txt").write_text("tested_files=bad=value\n")
    assert fast.main(["--merge-docs-contract-reports", str(tmp_path)]) == 1
    assert "incomplete or malformed passing results" in capsys.readouterr().err


def _pull_request_workflows():
    """Independent enumeration: every workflow file a pull request starts or ci.yml calls."""
    called = {
        job["uses"].removeprefix("./.github/workflows/")
        for job in (WORKFLOW.get("jobs") or {}).values()
        if isinstance(job, dict)
        and isinstance(job.get("uses"), str)
        and job["uses"].startswith("./.github/workflows/")
    }
    names = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        workflow = yaml.safe_load(path.read_text())
        on = workflow.get("on", workflow.get(True))
        events = {on} if isinstance(on, str) else set(on or ())
        if events & {"pull_request", "pull_request_target"} or (
            path.name in called and "workflow_call" in events
        ):
            names.append(path.name)
    return names


def test_every_pull_request_workflow_is_classified():
    """Every workflow that runs for a pull request is classified in CI_ONLY."""
    names = _pull_request_workflows()
    assert "ci.yml" in names
    for name in names:
        assert name in fast.CI_ONLY, name
        jobs = load_workflow(name)["jobs"]
        for job, reason in fast.CI_ONLY[name].items():
            assert reason.strip(), (name, job)
            # ci.yml's CI-only set is pinned by test_ci_only_jobs_are_the_reviewed_set
            # (the public tree drops some of those jobs).
            assert name == "ci.yml" or job in jobs, (name, job)
    # Entries for a workflow this tree lacks are dormant (the public tree strips the
    # private-only ones); every listed workflow that exists runs for pull requests.
    for name in fast.CI_ONLY:
        assert (
            name in names
            or not (WORKFLOWS / name).exists()
            or (
                name
                in {
                    "codeql-advanced.yml",
                    "codeql.yml",
                    "conformance.yml",
                    "homebrew-proof.yml",
                    "public-artifact-dry-run.yml",
                }
            )
        ), name


def test_ci_fast_jobs_sources_carry_no_issue_references():
    # Public-tree rule: a bare issue number in a shipped comment resolves to nothing there.
    pattern = re.compile(r"[Ii]ssues? #\d+|\(#\d+\)")
    for path in (HELPER, Path(__file__)):
        assert not pattern.search(path.read_text()), path


def test_lint_ruff_pin_is_the_locked_ruff():
    # Public CI installs the hash-pinned ruff subset from requirements.lock; shared CI
    # installs the full requirements.lock inside the reusable python workflow.
    jobs = WORKFLOW["jobs"]
    if "lint" not in jobs and "python" in jobs:
        py_with = jobs["python"].get("with") or {}
        assert py_with.get("requirements-file") == "requirements.lock"
        assert "ruff check" in str(py_with.get("checks", ""))
        return
    install = next(
        step["run"]
        for step in jobs["lint"]["steps"]
        if step.get("name") == "Install ruff (hash-pinned)"
    )
    generate = 'scripts/extract_ruff_requirements.py --lock requirements.lock --out "$RUFF_REQ"'
    assert generate in install
    assert "pip install --require-hashes --only-binary :all: --no-deps" in install
    assert install.index(generate) < install.index("pip install")
    assert "ruff==" not in install


def _concurrency_groups(workflow, event, sha, run_id="1", pr=None):
    groups = []
    blocks = [workflow.get("concurrency")] + [
        job.get("concurrency") for job in workflow["jobs"].values()
    ]
    for block in blocks:
        if block is None:
            continue
        group = block["group"] if isinstance(block, dict) else block
        event_payload = {"repository": {"default_branch": "dev"}}
        if pr is not None:
            event_payload["pull_request"] = {"number": pr}
        context = {
            "github": {
                "workflow": "ci",
                "event_name": event,
                "ref": "refs/heads/main",
                "sha": sha,
                "run_id": run_id,
                "run_attempt": "1",
                "event": event_payload,
            },
            "inputs": {"sq_candidate": ""},
        }
        groups.append(fast.substitute(str(group), context))
    return groups


def _no_pending_push_run_is_replaced(workflow):
    """Condition: two runs of different commits on a non-pull_request event never share
    a concurrency group (GitHub replaces a pending run in the same group even with
    cancel-in-progress false). No concurrency block means every run is its own group."""
    for event in ("push", "merge_group", "workflow_dispatch", "schedule", "release"):
        first = _concurrency_groups(workflow, event, "a" * 40, run_id="1")
        second = _concurrency_groups(workflow, event, "b" * 40, run_id="2")
        if set(first) & set(second):
            return False
    return True


# These workflow checks are private-only: the publication transform removes
# them, so they are exercised only where they exist (the private repository).
PR_CONCURRENCY_WORKFLOWS = tuple(
    name
    for name in (
        "ci",
        "changelog-size",
        "docs-checks",
        "install-smoke",
        "public-artifact-dry-run",
    )
    if (ROOT / ".github" / "workflows" / f"{name}.yml").exists()
)


@pytest.mark.parametrize("name", PR_CONCURRENCY_WORKFLOWS)
def test_pr_runs_share_a_group_and_other_runs_never_do(name):
    """Runs of one PR share a group that is cancelled in progress; for ci.yml each dev push gets
    its own group and is not cancelled (test_dev_push_runs_are_not_cancelled_in_progress); every
    other protected-branch event keeps a group unique per sha and run."""
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / f"{name}.yml").read_text())
    group = str(workflow["concurrency"]["group"])
    cancel = workflow["concurrency"]["cancel-in-progress"]
    if name != "ci":
        expected = "${{ github.event_name == 'pull_request' }}"
    elif "format('wd-{0}', github.ref)" in group:
        expected = (
            "${{ github.event_name == 'pull_request' || "
            "github.event_name == 'workflow_dispatch' && inputs.sq_candidate == '' && "
            "startsWith(github.ref, 'refs/heads/') && !startsWith(github.ref, 'refs/heads/sq/') && "
            "github.ref != format('refs/heads/{0}', github.event.repository.default_branch) && "
            "github.ref != 'refs/heads/main' && github.ref != 'refs/heads/dev' }}"
        )
    else:
        expected = (
            "${{ github.event_name == 'pull_request' && "
            "!contains(github.event.pull_request.labels.*.name, 'full-ci') }}"
        )
    assert cancel == expected
    pr_groups = [
        _concurrency_groups(workflow, "pull_request", sha, run_id=run, pr=7)
        for sha, run in (("a" * 40, "1"), ("b" * 40, "2"))
    ]
    assert pr_groups[0] == pr_groups[1] and len(pr_groups[0]) == 1
    other_pr = _concurrency_groups(workflow, "pull_request", "c" * 40, run_id="3", pr=8)
    assert set(other_pr).isdisjoint(pr_groups[0])
    assert _no_pending_push_run_is_replaced(workflow)
    for event in ("push", "workflow_dispatch"):
        groups = _concurrency_groups(workflow, event, "a" * 40, run_id="1")
        assert set(groups).isdisjoint(pr_groups[0])
        rerun = _concurrency_groups(workflow, event, "a" * 40, run_id="2")
        assert set(groups).isdisjoint(rerun)


def test_non_pull_request_runs_are_never_replaced_by_a_newer_commit():
    assert _no_pending_push_run_is_replaced(WORKFLOW)
    unique = {
        "concurrency": {"group": "${{ github.workflow }}-${{ github.ref }}-${{ github.sha }}"}
    }
    assert _no_pending_push_run_is_replaced({**unique, "jobs": {}})
    shared = {"concurrency": {"group": "${{ github.workflow }}-${{ github.ref }}"}}
    assert not _no_pending_push_run_is_replaced({**shared, "jobs": {}})


def test_dev_push_runs_are_not_cancelled_in_progress():
    """Every dev push has its own group (ci-run-<run_id>-<attempt>), so no dev push replaces
    another and none is cancelled in progress; PR runs cancel the same way and every other
    event keeps a unique, uncancelled group."""
    block = WORKFLOW["concurrency"]

    def context(event, ref, sha, run_id="1", sq_candidate=""):
        event_payload = {"repository": {"default_branch": "dev"}}
        if event == "pull_request":
            event_payload["pull_request"] = {"number": 7}
        return {
            "github": {
                "workflow": "ci",
                "event_name": event,
                "ref": ref,
                "sha": sha,
                "run_id": run_id,
                "run_attempt": "1",
                "event": event_payload,
            },
            "inputs": {"sq_candidate": sq_candidate},
        }

    def cancels(c):
        return fast.substitute(str(block["cancel-in-progress"]), c)

    dev_push = [
        context("push", "refs/heads/dev", sha, run_id=run)
        for sha, run in (("a" * 40, "1"), ("b" * 40, "2"))
    ]
    # Two dev heads land in two different groups: neither run replaces the other.
    groups = [fast.substitute(str(block["group"]), c) for c in dev_push]
    assert len(set(groups)) == 2 and all(group.startswith("ci-run-") for group in groups)
    # Dev pushes are never cancelled in progress.
    assert [cancels(c) for c in dev_push] == ["false", "false"]
    # Pull requests still cancel a superseded run of the same PR.
    assert cancels(context("pull_request", "refs/pull/7/merge", "c" * 40)) == "true"
    # No other event cancels either.
    for event in ("workflow_dispatch", "schedule", "release"):
        assert cancels(context(event, "refs/heads/main", "d" * 40)) == "false"


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("github.event_name == 'PULL_REQUEST'", True),
        ("github.base_ref != 'main' || 'fallback'", "fallback"),
        ("github.base_ref == 'main' && 'full' || 'targeted'", "full"),
        ("contains(github.event.pull_request.labels.*.name, 'ready')", True),
        ("contains(github.event.pull_request.labels.*.name, 'other')", False),
        ("!cancelled() && always() && success() && !failure()", True),
        ("format('{0}-{1}', github.base_ref, 3)", "main-3"),
        ("toJson(github.event.pull_request.labels.*.name)", '[\n  "ready"\n]'),
        ("needs.tier.outputs.tier == 'full'", True),
        ("needs.tier.outputs.missing == ''", True),
    ],
)
def test_expression_semantics(expression, expected):
    context = {
        "github": fast.strict(
            "github",
            {
                "event_name": "pull_request",
                "base_ref": "main",
                "event": {"pull_request": {"labels": [{"name": "ready"}]}},
            },
        ),
        "needs": {"tier": {"result": "success", "outputs": {"tier": "full"}}},
    }
    assert fast.evaluate(expression, context) == expected


@pytest.mark.parametrize(
    "expression",
    ["secrets.TOKEN", "github.event.pull_request.title", "hashFiles('x')", "a ="],
)
def test_unmodelled_expressions_fail_closed(expression):
    context = {"github": fast.strict("github", {"event": {"pull_request": {}}})}
    with pytest.raises(fast.WorkflowError):
        fast.evaluate(expression, context)
