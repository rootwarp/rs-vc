"""`scripts/ci_noop_guard.py`: skip a pull-request CI run when the tree did not change.

A rebase writes new commit hashes. When the tree SHA of the pull-request head is the
same as the tree SHA of the last successful Full CI run of that pull request, the
pipeline does not run again. Each other case runs the pipeline. A lookup error runs
the pipeline.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci_noop_guard.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"
sys.path.insert(1, str(ROOT / "scripts"))

try:
    import ci_noop_guard  # noqa: E402
except ImportError:
    ci_noop_guard = None  # type: ignore[assignment]
import ci_result  # noqa: E402

REPO = "rootwarp/rvc"
PR = 42
CURRENT_RUN = 900
PREVIOUS_RUN = 800
HEAD_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
PREVIOUS_SHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
TREE = "cccccccccccccccccccccccccccccccccccccccc"
OTHER_TREE = "dddddddddddddddddddddddddddddddddddddddd"
MOVED_TREE = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
HEAD_REF = "feature"


class FakeGitHub:
    """In-memory GitHub API. Each path maps to one JSON body or to an error."""

    def __init__(self, routes: dict[str, object]):
        self.routes = routes
        self.calls: list[str] = []

    def get(self, path: str) -> object:
        self.calls.append(path)
        if path not in self.routes:
            error = getattr(ci_noop_guard, "LookupError", RuntimeError)
            raise error(f"missing {path}")
        body = self.routes[path]
        if isinstance(body, Exception):
            raise body
        return body


def _commit(sha: str, tree: str) -> dict:
    return {"sha": sha, "tree": {"sha": tree}}


def _run(
    run_id: int,
    head_sha: str,
    *,
    conclusion: str = "success",
    pr: int | None = PR,
    branch: str = HEAD_REF,
) -> dict:
    pull_requests = []
    if pr is not None:
        # Live API: the association head is the current pull-request head.
        pull_requests = [{"number": pr, "head": {"sha": HEAD_SHA, "ref": branch}}]
    return {
        "id": run_id,
        "head_sha": head_sha,
        "head_branch": branch,
        "event": "pull_request",
        "status": "completed",
        "conclusion": conclusion,
        "pull_requests": pull_requests,
    }


def _jobs(full_ci: str) -> dict:
    return {
        "jobs": [
            {"name": "Changes", "conclusion": "success"},
            {"name": "Full CI", "conclusion": full_ci},
            {"name": "Fast CI", "conclusion": "skipped"},
        ]
    }


def _routes(
    *,
    current_tree: str = TREE,
    previous_tree: str = TREE,
    previous_full_ci: str = "success",
    runs: list[dict] | None = None,
    previous_sha: str = PREVIOUS_SHA,
) -> dict[str, object]:
    if runs is None:
        runs = [_run(PREVIOUS_RUN, previous_sha)]
    return {
        f"/repos/{REPO}/git/commits/{HEAD_SHA}": _commit(HEAD_SHA, current_tree),
        f"/repos/{REPO}/git/commits/{previous_sha}": _commit(previous_sha, previous_tree),
        (
            f"/repos/{REPO}/actions/workflows/ci.yml/runs"
            f"?branch={HEAD_REF}&event=pull_request&status=success&per_page=100"
        ): {"workflow_runs": runs},
        f"/repos/{REPO}/actions/runs/{PREVIOUS_RUN}/jobs?per_page=100": _jobs(previous_full_ci),
        f"/repos/{REPO}/actions/runs/{CURRENT_RUN}/jobs?per_page=100": _jobs("success"),
    }


def _decide(api: FakeGitHub, **overrides: str) -> str:
    env = {
        "CI_EVENT_NAME": "pull_request",
        "CI_PR_NUMBER": str(PR),
        "CI_PR_HEAD_SHA": HEAD_SHA,
        "CI_PR_HEAD_REF": HEAD_REF,
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_RUN_ID": str(CURRENT_RUN),
        "GITHUB_TOKEN": "token",
    }
    env.update(overrides)
    assert ci_noop_guard is not None, "scripts/ci_noop_guard.py is missing"
    return ci_noop_guard.decide(env, api.get)


def test_a_no_op_rebase_skips_the_pipeline():
    """The rebase writes a new head hash. The tree SHA stays the same."""
    api = FakeGitHub(_routes())
    assert _decide(api) == "true"
    assert f"/repos/{REPO}/git/commits/{HEAD_SHA}" in api.calls
    assert f"/repos/{REPO}/git/commits/{PREVIOUS_SHA}" in api.calls


def test_a_real_code_change_runs_the_pipeline():
    api = FakeGitHub(_routes(current_tree=OTHER_TREE, previous_tree=TREE))
    assert _decide(api) == "false"


def test_the_earlier_tree_comes_from_the_head_that_run_tested():
    """GitHub sets pull_requests[].head.sha to the current pull-request head.

    The earlier run tested a different commit. The guard must read that run's
    head_sha, not the current association head.
    """
    previous = _run(PREVIOUS_RUN, PREVIOUS_SHA)
    previous["pull_requests"] = [{"number": PR, "head": {"sha": HEAD_SHA, "ref": HEAD_REF}}]
    routes = _routes(current_tree=OTHER_TREE, previous_tree=TREE, runs=[previous])
    api = FakeGitHub(routes)
    assert _decide(api) == "false"
    assert f"/repos/{REPO}/git/commits/{PREVIOUS_SHA}" in api.calls
    assert api.calls.count(f"/repos/{REPO}/git/commits/{HEAD_SHA}") == 1


def test_a_rebase_onto_a_moved_develop_runs_the_pipeline():
    """The rebase brings in new develop commits, so the tree SHA changes."""
    api = FakeGitHub(_routes(current_tree=MOVED_TREE, previous_tree=TREE))
    assert _decide(api) == "false"


def test_a_missing_earlier_run_runs_the_pipeline():
    api = FakeGitHub(_routes(runs=[]))
    assert _decide(api) == "false"


def test_an_unreadable_earlier_run_runs_the_pipeline():
    routes = _routes()
    error = getattr(ci_noop_guard, "LookupError", RuntimeError)
    routes[f"/repos/{REPO}/actions/runs/{PREVIOUS_RUN}/jobs?per_page=100"] = error("HTTP 403")
    api = FakeGitHub(routes)
    assert _decide(api) == "false"


def test_an_api_error_on_the_current_tree_runs_the_pipeline():
    routes = _routes()
    error = getattr(ci_noop_guard, "LookupError", RuntimeError)
    routes[f"/repos/{REPO}/git/commits/{HEAD_SHA}"] = error("HTTP 500")
    assert _decide(FakeGitHub(routes)) == "false"


def test_the_current_run_is_not_the_earlier_successful_run():
    """The run in progress must not count as the last successful run."""
    api = FakeGitHub(_routes(runs=[_run(CURRENT_RUN, HEAD_SHA), _run(PREVIOUS_RUN, PREVIOUS_SHA)]))
    assert _decide(api) == "true"
    assert f"/repos/{REPO}/actions/runs/{CURRENT_RUN}/jobs?per_page=100" not in api.calls


def test_a_fast_run_without_full_ci_success_runs_the_pipeline():
    """A later full-ci label must still run Full CI on the same tree."""
    api = FakeGitHub(_routes(previous_full_ci="skipped"))
    assert _decide(api) == "false"


PUSH_SHA = "1212121212121212121212121212121212121212"


def _pull(number: int = PR, *, merged: bool = True, base: str = "develop", branch: str = HEAD_REF) -> dict:
    return {
        "number": number,
        "merged_at": "2026-12-24T05:46:21Z" if merged else None,
        "base": {"ref": base},
        "head": {"ref": branch, "sha": PREVIOUS_SHA},
    }


def _push_routes(
    *,
    pushed_tree: str = TREE,
    passed_tree: str = TREE,
    pulls: object = None,
    previous_full_ci: str = "success",
    runs: list[dict] | None = None,
) -> dict[str, object]:
    routes = _routes(previous_tree=passed_tree, previous_full_ci=previous_full_ci, runs=runs)
    routes[f"/repos/{REPO}/git/commits/{PUSH_SHA}"] = _commit(PUSH_SHA, pushed_tree)
    routes[f"/repos/{REPO}/commits/{PUSH_SHA}/pulls?per_page=100"] = [_pull()] if pulls is None else pulls
    return routes


def _decide_push(api: FakeGitHub, **overrides: str) -> str:
    push = {"CI_EVENT_NAME": "push", "CI_PUSH_REF": "refs/heads/develop", "CI_PUSH_SHA": PUSH_SHA}
    push.update(overrides)
    return _decide(api, **push)


def test_a_push_event_runs_the_pipeline():
    """A push without the develop ref, and a push to main, never skip."""
    api = FakeGitHub(_push_routes())
    assert _decide(api, CI_EVENT_NAME="push") == "false"
    assert api.calls == []
    api = FakeGitHub(_push_routes())
    assert _decide_push(api, CI_PUSH_REF="refs/heads/main") == "false"
    assert api.calls == []


def test_a_push_to_develop_skips_when_the_merged_pull_request_passed_the_same_tree():
    api = FakeGitHub(_push_routes())
    assert _decide_push(api) == "true"


def test_a_push_to_develop_runs_when_the_tree_differs_from_the_passed_tree():
    api = FakeGitHub(_push_routes(passed_tree=OTHER_TREE))
    assert _decide_push(api) == "false"


def test_a_push_to_develop_runs_when_the_pull_request_did_not_pass_full_ci():
    api = FakeGitHub(_push_routes(previous_full_ci="skipped"))
    assert _decide_push(api) == "false"


def test_a_push_to_develop_runs_when_no_merged_pull_request_has_the_commit():
    for pulls in ([], [_pull(merged=False)], [_pull(base="main")]):
        api = FakeGitHub(_push_routes(pulls=pulls))
        assert _decide_push(api) == "false"


def test_a_push_to_develop_runs_on_a_lookup_error():
    routes = _push_routes()
    routes[f"/repos/{REPO}/commits/{PUSH_SHA}/pulls?per_page=100"] = RuntimeError("boom")
    assert _decide_push(FakeGitHub(routes)) == "false"
    routes = _push_routes()
    del routes[f"/repos/{REPO}/git/commits/{PUSH_SHA}"]
    assert _decide_push(FakeGitHub(routes)) == "false"
    routes = _push_routes(pulls={"message": "not a list"})
    assert _decide_push(FakeGitHub(routes)) == "false"
    assert _decide_push(FakeGitHub(_push_routes()), GITHUB_TOKEN="") == "false"


def test_a_missing_token_runs_the_pipeline():
    api = FakeGitHub(_routes())
    assert _decide(api, GITHUB_TOKEN="") == "false"


def test_the_guard_reads_the_pull_request_head_and_not_the_merge_commit():
    merge_sha = "ffffffffffffffffffffffffffffffffffffffff"
    api = FakeGitHub(_routes())
    assert _decide(api, CI_MERGE_SHA=merge_sha) == "true"
    assert f"/repos/{REPO}/git/commits/{merge_sha}" not in api.calls


def _run_script(**extra: str) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("CI_")}
    env.pop("GITHUB_TOKEN", None)
    env.update(extra)
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def test_the_script_fails_open_and_exits_zero_when_it_cannot_read_github():
    proc = _run_script(
        CI_EVENT_NAME="pull_request",
        CI_PR_NUMBER=str(PR),
        CI_PR_HEAD_SHA=HEAD_SHA,
        CI_PR_HEAD_REF=HEAD_REF,
        GITHUB_REPOSITORY=REPO,
        GITHUB_RUN_ID=str(CURRENT_RUN),
        GITHUB_API_URL="https://example.invalid",
        GITHUB_TOKEN="token",
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "skip=false"


def test_github_output_matches_stdout(tmp_path: Path):
    output = tmp_path / "github-output"
    proc = _run_script(CI_EVENT_NAME="push", GITHUB_OUTPUT=str(output))
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == "skip=false\n"
    assert output.read_text(encoding="utf-8") == proc.stdout


def _workflow() -> dict:
    return yaml.safe_load(CI.read_text(encoding="utf-8"))


NOT_ANOTHER_LABEL = "github.event.action != 'labeled' || github.event.label.name == 'full-ci'"
SKIP = "needs.noop-guard.outputs.skip == 'true'"
NOT_SKIP = "needs.noop-guard.outputs.skip != 'true'"


def test_the_guard_job_runs_at_the_start_of_a_pull_request():
    job = _workflow()["jobs"]["noop-guard"]
    assert job["name"] == "No-op rebase guard"
    assert job.get("if") == NOT_ANOTHER_LABEL
    assert job["permissions"] == {
        "contents": "read",
        "actions": "read",
        "pull-requests": "read",
    }
    assert job["outputs"] == {"skip": "${{ steps.guard.outputs.skip }}"}
    checkout = next(step for step in job["steps"] if "uses" in step)
    assert checkout["with"]["persist-credentials"] is False
    step = next(step for step in job["steps"] if step.get("id") == "guard")
    assert step["run"] == "python3 scripts/ci_noop_guard.py"
    assert step["env"]["CI_PUSH_SHA"] == "${{ github.sha }}"
    assert step["env"]["CI_PUSH_REF"] == "${{ github.ref }}"
    assert step["env"]["CI_PR_HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}"
    assert step["env"]["GITHUB_TOKEN"] == "${{ github.token }}"
    assert "secrets." not in json.dumps(step)


def test_the_changes_job_runs_when_the_guard_does_not_skip():
    job = _workflow()["jobs"]["changes"]
    assert job["needs"] == "noop-guard"
    assert "always()" in job["if"]
    assert NOT_ANOTHER_LABEL in job["if"]
    assert NOT_SKIP in job["if"] or "needs.noop-guard.result != 'success'" in job["if"]


def test_full_ci_succeeds_when_the_guard_skips():
    jobs = _workflow()["jobs"]
    job = jobs["full-result"]
    assert "noop-guard" in job["needs"]
    assert SKIP in job["if"]
    step = job["steps"][-1]
    assert step["env"]["SKIP"] == "${{ needs.noop-guard.outputs.skip }}"
    assert step["run"] == "python3 scripts/ci_result.py"


def test_fast_ci_succeeds_when_the_guard_skips():
    job = _workflow()["jobs"]["fast-result"]
    assert "noop-guard" in job["needs"]
    assert SKIP in job["if"]
    assert job["steps"][-1]["env"]["SKIP"] == "${{ needs.noop-guard.outputs.skip }}"


def test_a_skipped_pipeline_makes_the_full_result_succeed():
    needs = {job: {"result": "skipped", "outputs": {}} for job in ci_result.ALWAYS}
    needs["noop-guard"] = {"result": "success", "outputs": {"skip": "true"}}
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "ci_result.py")],
        check=False,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "LEVEL": "",
            "RUN_SCRIPTS": "",
            "SKIP": "true",
            "NEEDS": json.dumps(needs),
        },
    )
    assert proc.returncode == 0, proc.stderr


def test_top_level_permissions_stay_contents_read():
    assert _workflow()["permissions"] == {"contents": "read"}
