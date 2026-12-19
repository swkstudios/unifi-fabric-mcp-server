"""Replay landed dev pull requests through the SubmitQueue candidate selection (read-only).

For each of the last N pull requests landed on dev, run ``resolve_candidate`` as the queue
would (base = the landing commit's first parent, candidate = the landing commit, files =
the landing commit's tree) and compare it with what the repository actually needed:

* ``ran``: the tests of the pull request's last run (its ``pr-selection-<run>-<n>`` artifact;
  when that is expired, the pull request rule replayed on the pull request's own diff, marked
  ``reconstructed``);
* ``failed``: the test files that failed on dev's push run of the landing commit while the
  run of its parent was green.

A pull request passes when the candidate runs everything (``test=true``) or its selection is a
superset of ``ran`` and ``failed``. A failed push run with no parsable test is reported as a
gap, never dropped. One pass over history: no polling.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_classify_changes as classifier  # noqa: E402

FAILED_LINE = re.compile(r"(?:FAILED|ERROR)\s+((?:[\w.+-]+/)*test_[\w.+-]*\.py)")


@dataclass
class Row:
    number: int
    landing: str
    full: bool = False
    selected: list[str] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)
    ran_source: str = ""
    failed: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    #: Required tests this tree no longer has (retired since): no candidate can run them.
    retired: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)


def missing_tests(full: bool, selected: Iterable[str], required: Iterable[str]) -> list[str]:
    """The required test files the candidate would not run (none when it runs everything)."""
    if full:
        return []
    return sorted(set(required) - set(selected))


def failed_tests(log: str) -> list[str]:
    """Test files named by FAILED/ERROR lines of a pytest log."""
    return sorted(set(FAILED_LINE.findall(log)))


def _run(*cmd: str, cwd: Path | None = None) -> bytes:
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True).stdout


class Hub:
    def __init__(self, repo: str, gh: str) -> None:
        self.repo, self.gh = repo, gh

    def get(self, path: str) -> object:
        return json.loads(_run(self.gh, "api", f"repos/{self.repo}/{path}"))

    def raw(self, path: str) -> bytes:
        return _run(self.gh, "api", f"repos/{self.repo}/{path}")

    def landed(self, count: int) -> list[Mapping[str, object]]:
        out = _run(
            self.gh, "pr", "list", "-R", self.repo, "--state", "merged", "--base", "dev",
            "--limit", str(count), "--json", "number,headRefOid,mergeCommit",
        )  # fmt: skip
        return json.loads(out)

    def push_run(self, sha: str) -> Mapping[str, object] | None:
        data = self.get(f"actions/workflows/ci.yml/runs?event=push&head_sha={sha}&per_page=20")
        runs = [r for r in data["workflow_runs"] if r["head_branch"] == "dev"]  # type: ignore[index]
        return max(runs, key=lambda r: r["id"]) if runs else None

    def pr_run_tests(self, head: str) -> tuple[set[str], str] | None:
        data = self.get(
            f"actions/workflows/ci.yml/runs?event=pull_request&head_sha={head}&per_page=30"
        )
        for run in sorted(data["workflow_runs"], key=lambda r: r["id"], reverse=True):  # type: ignore[index]
            arts = self.get(f"actions/runs/{run['id']}/artifacts?per_page=100")["artifacts"]  # type: ignore[index]
            for art in sorted(arts, key=lambda a: a["id"], reverse=True):
                if art["expired"] or not re.fullmatch(
                    rf"pr-selection-{run['id']}-[1-9][0-9]*", art["name"]
                ):
                    continue
                with zipfile.ZipFile(
                    io.BytesIO(self.raw(f"actions/artifacts/{art['id']}/zip"))
                ) as z:
                    plan = json.loads(z.read("selection.json"))
                return set(plan["suites"]["selected"]), art["name"]
        return None

    def failed_files(self, run_id: int) -> tuple[set[str], list[str]]:
        jobs = self.get(f"actions/runs/{run_id}/jobs?per_page=100")["jobs"]  # type: ignore[index]
        files: set[str] = set()
        gaps: list[str] = []
        for job in jobs:
            if job["conclusion"] != "failure":
                continue
            try:
                log = self.raw(f"actions/jobs/{job['id']}/logs").decode("utf-8", "replace")
            except subprocess.CalledProcessError:
                gaps.append(f"job {job['name']} failed and its log is gone")
                continue
            found = failed_tests(log)
            if found:
                files.update(found)
            elif job["name"].startswith("test"):
                gaps.append(f"job {job['name']} failed with no parsable test id")
        return files, gaps


def replay(hub: Hub, repo_dir: Path, count: int, durations_file: Path | None) -> list[Row]:
    durations = None
    if durations_file:
        durations = classifier.parse_durations(json.loads(durations_file.read_text("utf-8")))
    rows: list[Row] = []
    for pr in hub.landed(count):
        landing = pr["mergeCommit"]["oid"]  # type: ignore[index]
        row = Row(int(pr["number"]), landing)  # type: ignore[call-overload]
        rows.append(row)
        try:
            base = _run("git", "rev-parse", f"{landing}^", cwd=repo_dir).decode().strip()
            with tempfile.TemporaryDirectory(prefix="sq-replay-") as tmp:
                tree = Path(tmp) / "tree"
                _run("git", "worktree", "add", "--detach", str(tree), landing, cwd=repo_dir)
                try:
                    ctx = classifier.Context(
                        event="workflow_dispatch", sq_candidate=True, sq_base_sha=base, scope="auto"
                    )
                    res = classifier.resolve_candidate(ctx, landing, root=tree, durations=durations)
                    row.full, row.selected = res.suites.test, sorted(res.suites.selected)
                    ran = hub.pr_run_tests(str(pr["headRefOid"]))
                    if ran:
                        row.ran, row.ran_source = sorted(ran[0]), ran[1]
                    else:
                        diff = _run(
                            "git",
                            "diff",
                            "--no-renames",
                            "--name-only",
                            f"{base}..{landing}",
                            cwd=tree,
                        )
                        paths = [x for x in diff.decode().splitlines() if x]
                        pr_ctx = classifier.Context(event="pull_request", base_ref="dev")
                        pr_res = classifier.resolve(paths, pr_ctx, root=tree, durations=durations)
                        row.ran, row.ran_source = sorted(pr_res.suites.selected), "reconstructed"
                finally:
                    _run("git", "worktree", "remove", "--force", str(tree), cwd=repo_dir)
            run, parent_run = hub.push_run(landing), hub.push_run(base)
            if run and run["conclusion"] == "failure":
                files, gaps = hub.failed_files(int(run["id"]))  # type: ignore[call-overload]
                if parent_run and parent_run["conclusion"] == "failure":
                    row.gaps.append("push run of the parent also failed: failures not attributed")
                else:
                    row.failed = sorted(files)
                    row.gaps.extend(gaps)
            elif run is None:
                row.gaps.append("no dev push run found for the landing commit")
        except (
            subprocess.CalledProcessError,
            classifier.ClassificationError,
            KeyError,
            ValueError,
        ) as exc:
            row.gaps.append(f"replay error: {exc}")
            row.full = False
            continue
        required = {*row.ran, *row.failed}
        row.retired = sorted(t for t in required if not (classifier.ROOT / t).is_file())
        row.missing = missing_tests(row.full, row.selected, required - set(row.retired))
    return rows


def table(rows: Sequence[Row]) -> str:
    lines = [
        "| PR | landing | candidate | selected | ran (source) | failed on dev "
        "| missing | retired | gaps |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| #{r.number} | {r.landing[:10]} | {'full' if r.full else 'selection'} "
            f"| {len(r.selected)} "
            f"| {len(r.ran)} ({r.ran_source or '-'}) | {', '.join(r.failed) or '-'} "
            f"| {', '.join(r.missing) or '-'} | {', '.join(r.retired) or '-'} "
            f"| {'; '.join(r.gaps) or '-'} |"
        )
    full = sum(r.full for r in rows)
    bad = sum(bool(r.missing) for r in rows)
    gaps = sum(bool(r.gaps) for r in rows)
    lines.append(
        f"\n{len(rows)} PRs: {full} full, {len(rows) - full} narrow, "
        f"{bad} with a missing test, {gaps} with a gap"
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY"),
        required=not os.environ.get("GITHUB_REPOSITORY"),
        help="owner/name; defaults to GITHUB_REPOSITORY",
    )
    p.add_argument("--git-dir", type=Path, required=True, help="a clone holding dev's full history")
    p.add_argument("--count", type=int, default=100)
    p.add_argument("--gh", default="gh")
    p.add_argument("--durations-file", type=Path)
    p.add_argument("--json-out", type=Path)
    args = p.parse_args(argv)
    rows = replay(Hub(args.repo, args.gh), args.git_dir, args.count, args.durations_file)
    if args.json_out:
        args.json_out.write_text(json.dumps([r.__dict__ for r in rows], indent=1), "utf-8")
    print(table(rows))
    return 1 if any(r.missing for r in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
