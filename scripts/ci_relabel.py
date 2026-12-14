#!/usr/bin/env python3
"""Re-run the pull request's CI after a label that changes what CI does.

``ci.yml`` runs on ``opened``, ``synchronize`` and ``reopened`` only. A ``labeled`` or
``unlabeled`` trigger started a second run of the same commit within a second of the first
whenever a pull request was opened with a label: the older run was cancelled by the
concurrency group, and its always-on aggregate jobs (``docker-build``, ``ci-required``)
reported FAILURE on the commit, so a green pull request looked red. Only three labels change
what CI does (CI reads ``full-ci`` and ``skip-heavy`` live;
``changelog-check`` reads ``skip-changelog`` live), so ``ci-relabel.yml`` calls this script
for those three and ignores every other label.

The script finds the newest ``ci.yml`` pull request run of the head commit and re-runs it
(the labels are read live, so the re-run sees the new set). A run still in progress is
force-cancelled first (the aggregates run on ``!cancelled()``, so the cancelled attempt
queues no further job and leaves no failing check behind) and the script waits for
it to complete: there is no deadline, the same unbounded-wait rule as the rest of the
workflows. A run not yet listed is awaited while the pull request remains open at the same
head. Every lookup is logged; a moved head, a closed pull request or an interrupt ends the
wait.

    python3 scripts/ci_relabel.py --repo OWNER/REPO --head SHA --label NAME
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from fnmatch import fnmatchcase
from typing import Any


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects for authenticated API requests."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_API_OPENER = urllib.request.build_opener(NoRedirect)


def open_api(request: urllib.request.Request):
    """Open a GitHub API request without following redirects."""
    return _API_OPENER.open(request)


#: The labels CI reads. ci_classify_changes.LABEL_FULL / LABEL_SKIP_HEAVY and the
#: changelog-check job; a test pins this set to those readers.
CI_LABELS = frozenset({"full-ci", "skip-heavy", "skip-changelog"})
CI_BASE_BRANCHES = frozenset({"dev", "main", "integration/**"})
WORKFLOW = "ci.yml"
POLL_SECONDS = 5
LOOKUP_SPACING_CEILING = 60


def call(method: str, path: str, *, allow_fork_403: bool = False) -> Any:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise SystemExit("ci_relabel: no GH_TOKEN")
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    request = urllib.request.Request(
        f"{base}{path}",
        method=method,
        data=b"" if method == "POST" else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with open_api(request) as response:
            body = response.read()
    except urllib.error.HTTPError as exc:
        if method == "POST" and exc.code == 403 and allow_fork_403:
            # A pull request from a fork gets a read-only token: nothing to re-run here.
            print(f"ci_relabel: {method} {path}: HTTP 403, this token cannot re-run: nothing done")
            raise SystemExit(0) from exc
        raise SystemExit(f"ci_relabel: {method} {path}: HTTP {exc.code}") from exc
    return json.loads(body) if body else {}


def current_head(repo: str, number: int) -> str:
    """The head commit of the pull request right now (the event payload is a snapshot)."""
    return str(call("GET", f"/repos/{repo}/pulls/{number}")["head"]["sha"])


def newest_run(repo: str, head: str, pr: int) -> dict[str, Any] | None:
    """Select only this PR's run, paging through all runs sharing the head."""
    page = 1
    matching = []
    while True:
        listing = call(
            "GET",
            f"/repos/{repo}/actions/workflows/{WORKFLOW}/runs?head_sha={head}&event=pull_request&per_page=100&page={page}",
        )
        runs = listing.get("workflow_runs", [])
        matching.extend(
            run
            for run in runs
            if len(run.get("pull_requests") or []) == 1
            and isinstance(run["pull_requests"][0], dict)
            and run["pull_requests"][0].get("number") == pr
        )
        if len(runs) < 100:
            break
        page += 1
    return max(matching, key=lambda run: (run["created_at"], run["id"])) if matching else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--head", required=True, help="the pull request head commit")
    parser.add_argument("--label", required=True, help="the label that was added or removed")
    parser.add_argument("--pr", type=int, required=True, help="the pull request number")
    args = parser.parse_args(argv)
    if args.label not in CI_LABELS:
        print(f"label {args.label!r} does not change CI: nothing to re-run")
        return 0
    if current_head(args.repo, args.pr) != args.head:
        print(f"the pull request moved past {args.head[:8]}: the newer push has its own run")
        return 0
    try:
        lookup_spacing = POLL_SECONDS
        while True:
            print(
                f"looking up {WORKFLOW} run for {args.head}: {args.repo} PR #{args.pr}", flush=True
            )
            run = newest_run(args.repo, args.head, args.pr)
            if run is not None:
                break
            print("run not listed; reading the pull request head and state", flush=True)
            pull = call("GET", f"/repos/{args.repo}/pulls/{args.pr}")
            if pull.get("state") == "closed":
                print(f"pull request #{args.pr} closed: no run to re-run", flush=True)
                return 0
            observed = pull["head"]["sha"]
            if observed != args.head:
                print(
                    f"pull request #{args.pr} moved to {observed}: its push has its own run",
                    flush=True,
                )
                return 0
            base = pull["base"]["ref"]
            if not any(fnmatchcase(base, pattern) for pattern in CI_BASE_BRANCHES):
                print(f"ci.yml does not run for base {base}; no run to re-run", flush=True)
                return 0
            print(
                f"pull request #{args.pr} remains open at {observed}; waiting for its run",
                flush=True,
            )
            # Rate spacing only: the lookup has no count cap or deadline.
            time.sleep(lookup_spacing)
            lookup_spacing = min(lookup_spacing * 2, LOOKUP_SPACING_CEILING)
    except KeyboardInterrupt:
        print(
            f"interrupted waiting for {WORKFLOW} run for {args.head}", file=sys.stderr, flush=True
        )
        return 130
    run_id = run["id"]
    if run["status"] != "completed":
        print(f"run {run_id} is {run['status']}: force-cancel, then re-run with the new labels")
        call("POST", f"/repos/{args.repo}/actions/runs/{run_id}/force-cancel", allow_fork_403=True)
        while call("GET", f"/repos/{args.repo}/actions/runs/{run_id}")["status"] != "completed":
            time.sleep(POLL_SECONDS)
    # A push during the cancel wait started a run of the newer commit; re-running the old
    # commit would be redundant and, in the shared group, would cancel that run.
    if current_head(args.repo, args.pr) != args.head:
        print(f"the pull request moved past {args.head[:8]} while waiting: not re-running it")
        return 0
    call(
        "POST",
        f"/repos/{args.repo}/actions/runs/{run_id}/rerun",
        allow_fork_403=(run["status"] == "completed"),
    )
    print(f"re-ran run {run_id} for label {args.label!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
