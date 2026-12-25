#!/usr/bin/env python3
"""Skip a CI run when the tree already passed Full CI.

The guard reads the tree SHA of `github.event.pull_request.head.sha`. It does not
read the ephemeral merge commit. It finds the last successful `ci.yml` run of the
same pull request, ignores the current run, and reads the tree SHA of that run's
head commit (`head_sha` of that run). Equal trees set `skip=true`. Each other
case sets `skip=false`.

The script always exits 0. A missing token, a lookup error, or an unreadable run
fails open: the pipeline runs.

A push to `develop` skips the same way. The guard reads the tree SHA of the pushed
commit (`github.sha`). It lists the pull requests that contain that commit and
keeps the merged ones whose base is `develop`. For each of them it finds the last
successful `ci.yml` run of that pull request whose `Full CI` job succeeded, and
reads the tree SHA of the head that run tested. When one of those trees equals the
tree of the pushed commit, the pipeline skips and `Full CI` reports success. A push
to `main` never skips.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

WORKFLOW = "ci.yml"
FULL_CI = "Full CI"
PER_PAGE = 100
MAX_PAGES = 10


class LookupError(Exception):
    """The GitHub API did not return a body that the guard can read."""


def emit(skip: str) -> None:
    line = f"skip={skip}\n"
    sys.stdout.write(line)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(line)


def _sha(value: object) -> str:
    text = str(value or "").strip().lower()
    if len(text) == 40 and all(char in "0123456789abcdef" for char in text):
        return text
    return ""


def _tree_sha(commit: object) -> str:
    if not isinstance(commit, dict):
        return ""
    tree = commit.get("tree")
    if not isinstance(tree, dict):
        return ""
    return _sha(tree.get("sha"))


def _run_id(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _matches_pr(run: dict[str, Any], pr_number: int, head_ref: str) -> bool:
    pulls = run.get("pull_requests")
    if isinstance(pulls, list) and pulls:
        return any(isinstance(item, dict) and item.get("number") == pr_number for item in pulls)
    return str(run.get("head_branch") or "") == head_ref


def _previous_head_sha(run: dict[str, Any]) -> str:
    # For a pull_request run, head_sha is the head that this run tested.
    # pull_requests[].head.sha is the current head of the open pull request.
    return _sha(run.get("head_sha"))


def _full_ci_succeeded(jobs_body: object) -> bool:
    if not isinstance(jobs_body, dict):
        return False
    jobs = jobs_body.get("jobs")
    if not isinstance(jobs, list):
        return False
    return any(
        isinstance(job, dict) and job.get("name") == FULL_CI and job.get("conclusion") == "success"
        for job in jobs
    )


def _pr_tree_passed(
    get: Callable[[str], object],
    repo: str,
    pr_number: int,
    head_ref: str,
    current_run: int,
    tree: str,
) -> bool:
    """True when the last successful Full CI run of the pull request tested `tree`."""
    query = urllib.parse.urlencode(
        {
            "branch": head_ref,
            "event": "pull_request",
            "status": "success",
            "per_page": str(PER_PAGE),
        }
    )
    previous: dict[str, Any] | None = None
    for page in range(1, MAX_PAGES + 1):
        path = f"/repos/{repo}/actions/workflows/{WORKFLOW}/runs?{query}"
        if page > 1:
            path = f"{path}&page={page}"
        body = get(path)
        if not isinstance(body, dict):
            return False
        runs = body.get("workflow_runs")
        if not isinstance(runs, list):
            return False
        for run in runs:
            if not isinstance(run, dict):
                continue
            run_id = _run_id(run.get("id"))
            if run_id is None or run_id == current_run:
                continue
            if run.get("conclusion") != "success":
                continue
            if not _matches_pr(run, pr_number, head_ref):
                continue
            previous = run
            break
        if previous is not None or len(runs) < PER_PAGE:
            break
    if previous is None:
        return False

    previous_id = _run_id(previous.get("id"))
    if previous_id is None:
        return False
    jobs = get(f"/repos/{repo}/actions/runs/{previous_id}/jobs?per_page={PER_PAGE}")
    if not _full_ci_succeeded(jobs):
        return False

    previous_sha = _previous_head_sha(previous)
    if not previous_sha:
        return False
    previous_tree = _tree_sha(get(f"/repos/{repo}/git/commits/{previous_sha}"))
    return bool(previous_tree) and previous_tree == tree


def _decide_push(env: dict[str, str], get: Callable[[str], object]) -> str:
    """Return `true` only when a merged pull request passed Full CI on the pushed tree."""
    if env.get("CI_PUSH_REF") != "refs/heads/develop":
        return "false"
    token = env.get("GITHUB_TOKEN", "").strip()
    repo = env.get("GITHUB_REPOSITORY", "").strip()
    sha = _sha(env.get("CI_PUSH_SHA"))
    current_run = _run_id(env.get("GITHUB_RUN_ID"))
    if not token or not repo or not sha or not current_run:
        return "false"

    tree = _tree_sha(get(f"/repos/{repo}/git/commits/{sha}"))
    if not tree:
        return "false"

    pulls = get(f"/repos/{repo}/commits/{sha}/pulls?per_page={PER_PAGE}")
    if not isinstance(pulls, list):
        return "false"
    for pull in pulls:
        if not isinstance(pull, dict) or not pull.get("merged_at"):
            continue
        base = pull.get("base")
        head = pull.get("head")
        if not isinstance(base, dict) or base.get("ref") != "develop":
            continue
        if not isinstance(head, dict):
            continue
        pr_number = _run_id(pull.get("number")) or 0
        head_ref = str(head.get("ref") or "").strip()
        if pr_number <= 0 or not head_ref:
            continue
        if _pr_tree_passed(get, repo, pr_number, head_ref, current_run, tree):
            return "true"
    return "false"


def decide(env: dict[str, str], get: Callable[[str], object]) -> str:
    """Return `true` only when the earlier Full CI tree equals the current tree."""
    try:
        if env.get("CI_EVENT_NAME") == "push":
            return _decide_push(env, get)
        if env.get("CI_EVENT_NAME") != "pull_request":
            return "false"
        token = env.get("GITHUB_TOKEN", "").strip()
        repo = env.get("GITHUB_REPOSITORY", "").strip()
        head_sha = _sha(env.get("CI_PR_HEAD_SHA"))
        head_ref = env.get("CI_PR_HEAD_REF", "").strip()
        current_run = _run_id(env.get("GITHUB_RUN_ID"))
        try:
            pr_number = int(env.get("CI_PR_NUMBER", ""))
        except ValueError:
            pr_number = 0
        if not token or not repo or not head_sha or not head_ref or not current_run or pr_number <= 0:
            return "false"

        current_tree = _tree_sha(get(f"/repos/{repo}/git/commits/{head_sha}"))
        if not current_tree:
            return "false"

        if _pr_tree_passed(get, repo, pr_number, head_ref, current_run, current_tree):
            return "true"
        return "false"
    except Exception:
        return "false"


def github_get(env: dict[str, str]) -> Callable[[str], object]:
    api = env.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    token = env.get("GITHUB_TOKEN", "")

    def get(path: str) -> object:
        request = urllib.request.Request(
            f"{api}{path}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "rvc-ci-noop-guard",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = response.read()
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            raise LookupError(str(exc)) from exc
        try:
            return json.loads(payload.decode())
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LookupError("the API body is not JSON") from exc

    return get


def main() -> int:
    env = dict(os.environ)
    skip = decide(env, github_get(env))
    emit(skip)
    return 0


if __name__ == "__main__":
    sys.exit(main())
