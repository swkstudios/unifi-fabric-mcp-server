"""The shared release-ref validator and its use by both publish.yml build jobs."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.workflow_yaml import load_workflow

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which("bash") or "/bin/bash"
SCRIPT = ROOT / "scripts" / "validate_release_ref.sh"
PUBLISH = ROOT / ".github" / "workflows" / "publish.yml"
JOBS = ("build-amd64", "build-arm64")
# Where the build jobs check out the validator from the workflow's own commit.
VALIDATOR_DIR = "release-ref-validator"
# Workflow inputs reach the script only through environment variables, never inline in run:.
EXPECTED_ENV = {
    "EVENT_NAME": "${{ github.event_name }}",
    "INPUT_TAG": "${{ github.event.inputs.tag || github.ref_name }}",
    "INPUT_CORRELATION_NONCE": "${{ github.event.inputs.correlation_nonce }}",
    "INPUT_SOURCE_SHA": "${{ github.event.inputs.source_sha }}",
    "VALIDATOR_REPOSITORY": "${{ github.workspace }}/release-ref-validator",
    "WORKFLOW_REF": "${{ github.ref }}",
    "REPOSITORY_PRIVATE": "${{ github.event.repository.private }}",
}


def _steps(job: str) -> list[dict[str, Any]]:
    return load_workflow("publish.yml")["jobs"][job]["steps"]


def _tagged_repository(path: Path, tag: str) -> str:
    path.mkdir(parents=True, exist_ok=True)

    def git(*args: str) -> str:
        return subprocess.check_output(  # noqa: S603 - isolated local fixture
            ["/usr/bin/git", *args], cwd=path, text=True
        ).strip()

    git("init", "-q")
    git("config", "user.name", "Release test")
    git("config", "user.email", "release@example.invalid")
    (path / "source").write_text("approved\n")
    git("add", ".")
    git("commit", "-qm", "approved")
    git("tag", tag)
    return git("rev-parse", "HEAD")


def _validate(
    event: str,
    tag: str,
    ref: str,
    *,
    source_sha: str | None = None,
    repository: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    repository = repository or Path.cwd() / "validator-repository"
    if event == "workflow_dispatch" and source_sha is None:
        source_sha = _tagged_repository(repository, tag)
    env = {
        **os.environ,
        "EVENT_NAME": event,
        "INPUT_TAG": tag,
        "INPUT_CORRELATION_NONCE": "0" * 32 if event == "workflow_dispatch" else "",
        "WORKFLOW_REF": ref,
        "INPUT_SOURCE_SHA": source_sha or "",
        "VALIDATOR_REPOSITORY": str(repository),
    }
    return subprocess.run(  # noqa: S603 - fixed shell and repository script
        [BASH, str(SCRIPT)], env=env, capture_output=True, text=True, check=False
    )


def _validate_step(job: str) -> dict[str, Any]:
    (step,) = [s for s in _steps(job) if "validate_release_ref.sh" in str(s.get("run", ""))]
    return step


def _checkouts(job: str) -> list[tuple[int, dict[str, Any]]]:
    return [
        (i, s)
        for i, s in enumerate(_steps(job))
        if str(s.get("uses", "")).startswith("actions/checkout@")
    ]


@pytest.mark.parametrize("job", JOBS)
def test_job_calls_the_shared_script_once_with_env_only(job: str) -> None:
    step = _validate_step(job)
    assert step["env"] == EXPECTED_ENV
    assert step.get("if") == "github.event_name != 'workflow_run'"
    assert step["run"].split() == [
        "bash",
        f"{VALIDATOR_DIR}/scripts/validate_release_ref.sh",
        "rm",
        "-rf",
        VALIDATOR_DIR,
    ]
    names = [s.get("name") for s in _steps(job)]
    assert "Validate tag format" not in names
    assert "Require the release tag as the workflow ref" not in names


@pytest.mark.parametrize("job", JOBS)
def test_validator_comes_from_the_workflow_commit_before_the_release_checkout(job: str) -> None:
    """The check is never loaded from the ref it judges (the tag input's tree).

    Every checkout before the validation step is the workflow's own commit, sparse to the
    validator, in its own directory; the release ref is checked out only afterwards.
    """
    steps = _steps(job)
    validate = steps.index(_validate_step(job))
    before = [(i, s) for i, s in _checkouts(job) if i < validate]
    after = [(i, s) for i, s in _checkouts(job) if i > validate]
    assert len(before) == 1, before
    _, trusted = before[0]
    assert trusted.get("if") == "github.event_name != 'workflow_run'"
    assert trusted["with"] == {
        "persist-credentials": False,
        "ref": "${{ github.workflow_sha }}",
        "fetch-depth": 0,
        "path": VALIDATOR_DIR,
        "sparse-checkout": "scripts/validate_release_ref.sh",
        "sparse-checkout-cone-mode": False,
    }
    assert len(after) == 1, after
    _, release = after[0]
    assert "path" not in release["with"]
    assert release["with"]["ref"].startswith("${{ github.event.inputs.source_sha ||")
    # Nothing touches the release ref before it is validated.
    for step in steps[:validate]:
        assert "inputs.tag" not in str(step.get("with", {})), step


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.mark.parametrize("job", JOBS)
def test_validate_step_ignores_a_validator_in_the_checked_out_tree(
    job: str, tmp_path: Path
) -> None:
    """Run the workflow's validation step in a workspace whose root holds a validator that
    accepts anything (as a hostile ref's tree would) and whose validator directory holds
    the trusted script. A dispatch naming a branch as its tag must still be refused."""
    _write(tmp_path / "scripts" / "validate_release_ref.sh", "exit 0\n")
    trusted = tmp_path / VALIDATOR_DIR / "scripts" / "validate_release_ref.sh"
    _write(trusted, SCRIPT.read_text())
    step = _validate_step(job)
    env = {
        **os.environ,
        "EVENT_NAME": "workflow_dispatch",
        "INPUT_TAG": "dev",
        "INPUT_CORRELATION_NONCE": "0" * 32,
        "WORKFLOW_REF": "refs/tags/v0.7.1",
    }
    refused = subprocess.run(  # noqa: S603 - fixed shell and the workflow's own step text
        [BASH, "-e", "-c", step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert refused.returncode != 0, refused.stdout + refused.stderr
    assert "::error::" in refused.stdout
    env.update(
        INPUT_TAG="v0.7.1",
        INPUT_SOURCE_SHA=_tagged_repository(tmp_path / VALIDATOR_DIR, "v0.7.1"),
        VALIDATOR_REPOSITORY=str(tmp_path / VALIDATOR_DIR),
    )
    accepted = subprocess.run(  # noqa: S603 - fixed shell and the workflow's own step text
        [BASH, "-e", "-c", step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert accepted.returncode == 0, accepted.stdout + accepted.stderr
    # The validator directory is removed before the release checkout.
    assert not (tmp_path / VALIDATOR_DIR).exists()


def test_no_inline_tag_expression_reaches_a_shell() -> None:
    for job in JOBS:
        for step in _steps(job):
            assert "github.event.inputs.tag" not in str(step.get("run", ""))


@pytest.mark.parametrize("job", JOBS)
@pytest.mark.parametrize(
    ("event", "tag", "ref", "ok"),
    [
        # Clean release fixtures: created tag and dispatch on the tag.
        ("create", "v0.7.1", "refs/tags/v0.7.1", True),
        ("push", "v0.7.1", "refs/tags/v0.7.1", True),
        ("workflow_dispatch", "v0.7.1", "refs/tags/v0.7.1", True),
        # Pre-release fixtures: allowed on a created/pushed tag, never as a dispatched release.
        ("create", "v0.7.1-dev.3", "refs/tags/v0.7.1-dev.3", True),
        ("create", "v0.7.1-rc.1", "refs/tags/v0.7.1-rc.1", True),
        ("workflow_dispatch", "v0.7.1-dev.3", "refs/tags/v0.7.1-dev.3", False),
        # Dispatch must run on the tag itself.
        ("workflow_dispatch", "v0.7.1", "refs/heads/dev", False),
        ("workflow_dispatch", "v0.7.1", "refs/tags/v0.7.0", False),
        # A create event does not need the ref check but still needs a valid tag.
        ("create", "v0.7", "refs/tags/v0.7", False),
        ("create", "0.7.1", "refs/tags/0.7.1", False),
        ("create", "v0.7.1; touch pwned", "refs/tags/x", False),
        ("create", "v0.7.1-$(id)", "refs/tags/x", False),
        ("create", "", "refs/tags/", False),
    ],
)
def test_validator_fixtures(
    job: str, event: str, tag: str, ref: str, ok: bool, tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    # Both jobs use the same step, so the fixtures run against the env each job declares.
    step = _validate_step(job)
    assert set(step["env"]) == {
        "EVENT_NAME",
        "INPUT_TAG",
        "INPUT_CORRELATION_NONCE",
        "INPUT_SOURCE_SHA",
        "VALIDATOR_REPOSITORY",
        "WORKFLOW_REF",
        "REPOSITORY_PRIVATE",
    }
    done = _validate(event, tag, ref)
    assert (done.returncode == 0) is ok, done.stdout + done.stderr
    if not ok:
        assert "::error::" in done.stdout
    assert not (tmp_path / "pwned").exists()


def test_missing_event_name_is_rejected() -> None:
    env = {k: v for k, v in os.environ.items() if k != "EVENT_NAME"}
    done = subprocess.run(  # noqa: S603 - fixed shell and repository script
        [BASH, str(SCRIPT)], env=env, capture_output=True, text=True, check=False
    )
    assert done.returncode != 0


@pytest.mark.parametrize("nonce", ["", "0" * 31, "0" * 33, "G" * 32, "$(id)"])
def test_dispatch_correlation_nonce_is_validated(nonce: str) -> None:
    env = {
        **os.environ,
        "EVENT_NAME": "workflow_dispatch",
        "INPUT_TAG": "v0.7.1",
        "INPUT_CORRELATION_NONCE": nonce,
        "WORKFLOW_REF": "refs/tags/v0.7.1",
    }
    done = subprocess.run(  # noqa: S603 - fixed shell and repository script
        [BASH, str(SCRIPT)], env=env, capture_output=True, text=True, check=False
    )
    assert done.returncode != 0
    assert "::error::" in done.stdout


def test_dispatch_refuses_retagged_source(tmp_path: Path) -> None:
    approved = _tagged_repository(tmp_path, "v0.7.1")
    (tmp_path / "source").write_text("retagged\n")
    for args in (("commit", "-qam", "changed"), ("tag", "-f", "v0.7.1")):
        subprocess.run(["/usr/bin/git", *args], cwd=tmp_path, check=True)  # noqa: S603
    done = _validate(
        "workflow_dispatch", "v0.7.1", "refs/tags/v0.7.1", source_sha=approved, repository=tmp_path
    )
    assert done.returncode != 0
    assert "approved source SHA" in done.stdout


def _validate_integration(
    *,
    tag: str = "v0.7.3",
    ref: str = "refs/heads/integration/0.7.3",
    source_sha: str = "a" * 40,
    head: str = "a" * 40,
    private: str = "true",
    nonce: str = "0" * 32,
) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "EVENT_NAME": "workflow_dispatch",
        "INPUT_TAG": tag,
        "INPUT_CORRELATION_NONCE": nonce,
        "WORKFLOW_REF": ref,
        "INPUT_SOURCE_SHA": source_sha,
        "GITHUB_SHA": head,
        "REPOSITORY_PRIVATE": private,
        "VALIDATOR_REPOSITORY": "/nonexistent",
    }
    return subprocess.run(  # noqa: S603 - fixed shell and repository script
        [BASH, str(SCRIPT)], env=env, capture_output=True, text=True, check=False
    )


def test_integration_dispatch_builds_only_the_private_branch_head() -> None:
    """The integration route: integration/X.Y.Z, tag vX.Y.Z, the dispatched head, private only."""
    done = _validate_integration()
    assert done.returncode == 0, done.stdout + done.stderr
    assert "integration ref ok: v0.7.3 (refs/heads/integration/0.7.3, " in done.stdout


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"private": "false"}, "private source repository"),
        ({"private": ""}, "private source repository"),
        ({"ref": "refs/heads/integration/0.7.4"}, "integration/0.7.3"),
        ({"ref": "refs/heads/integration/0.7.3b"}, "integration/0.7.3"),
        ({"tag": "v0.7.3-rc.1", "ref": "refs/heads/integration/0.7.3-rc.1"}, "Invalid tag"),
        ({"head": "b" * 40}, "dispatched branch head"),
        ({"source_sha": "A" * 40, "head": "A" * 40}, "dispatched branch head"),
        ({"source_sha": "a" * 39}, "dispatched branch head"),
        ({"source_sha": "", "head": ""}, "dispatched branch head"),
        ({"nonce": "0" * 31}, "correlation"),
    ],
)
def test_integration_dispatch_refusals(change: dict[str, str], message: str) -> None:
    done = _validate_integration(**change)
    assert done.returncode != 0
    assert "::error::" in done.stdout and message in done.stdout


@pytest.mark.parametrize("ref", ["refs/heads/dev", "refs/heads/main", "refs/heads/feat/x"])
def test_other_branch_dispatch_still_refused_in_the_private_repository(ref: str) -> None:
    done = _validate_integration(ref=ref)
    assert done.returncode != 0
    assert "Dispatch this workflow on the release tag" in done.stdout
