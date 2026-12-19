"""Contract tests for the cost of CI (issue #1800).

Runners are the limit. These tests keep the rules that hold the job-minutes down, and
they name the place of each check that moved.

A repository has 10 GB of Actions cache, and GitHub removes the entry with the oldest
access first. A pull request can restore a cache of its own ref or of its base branch, not
of a different pull request. Thus a save from a pull request removes the entries that all
pull requests share.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
SUMMARY = ROOT / "scripts" / "coverage-summary.sh"
SAVE_ON_DEVELOP = "${{ github.ref == 'refs/heads/develop' }}"
NOT_CANCELLED = "${{ !cancelled() }}"


def _load(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _events(doc: dict) -> dict:
    # PyYAML reads the `on:` key as True.
    return doc[True]


def _cache_steps() -> list:
    """(file, job, branches that it runs on, `with`) of each rust-cache step.

    A schedule runs on the default branch, `main`. "pull request" is a pull request.
    """
    found = []
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        doc = _load(path.name)
        events = _events(doc)
        push = set((events.get("push") or {}).get("branches") or [])
        for job_id, job in doc["jobs"].items():
            # The level of a push is `full`, so a job of the fast set never runs on one.
            only_pull_request = "needs.changes.outputs.level == 'fast'" in str(job.get("if", ""))
            runs_on = set() if only_pull_request else set(push)
            if "schedule" in events:
                runs_on.add("main")
            if "pull_request" in events:
                runs_on.add("pull request")
            for step in job.get("steps") or []:
                if str(step.get("uses", "")).startswith("Swatinem/rust-cache@"):
                    found.append((path.name, job_id, runs_on, step["with"]))
    return found


CACHE_STEPS = _cache_steps()


def test_the_cache_scan_finds_the_test_job():
    runs_on = {step[:2]: step[2] for step in CACHE_STEPS}
    assert runs_on.get(("ci.yml", "test-all-features")) == {"develop", "main", "pull request"}
    assert runs_on.get(("ci.yml", "fast-tests")) == {"pull request"}
    assert runs_on.get(("replay-nightly.yml", "replay")) == {"main"}


def _saves_on(runs_on: set[str], options: dict) -> set[str]:
    """The branches on which this step saves. Without `save-if`, each run saves."""
    save_if = options.get("save-if")
    if save_if is None:
        return runs_on
    return runs_on & {"develop"} if save_if == SAVE_ON_DEVELOP else set()


@pytest.mark.parametrize(
    ("file", "job_id", "runs_on", "options"),
    CACHE_STEPS,
    ids=[f"{step[0]}:{step[1]}" for step in CACHE_STEPS],
)
def test_no_pull_request_saves_a_rust_cache(file, job_id, runs_on, options):
    assert options.get("save-if") in (None, SAVE_ON_DEVELOP, "false")
    assert "pull request" not in _saves_on(runs_on, options)


@pytest.mark.parametrize(
    ("file", "job_id", "runs_on", "options"),
    CACHE_STEPS,
    ids=[f"{step[0]}:{step[1]}" for step in CACHE_STEPS],
)
def test_each_rust_cache_has_a_job_that_saves_it(file, job_id, runs_on, options):
    """A run restores a cache of its own branch, of its base branch or of `main`."""
    saved_on = set()
    for _, _, other_runs_on, other in CACHE_STEPS:
        if other["shared-key"] == options["shared-key"]:
            saved_on |= _saves_on(other_runs_on, other)
    readable = {"main"}
    if runs_on & {"develop", "pull request"}:
        readable.add("develop")
    assert saved_on & readable


def test_a_new_push_to_a_pull_request_cancels_the_old_ci_run():
    """The group of a pull request is its number.

    A push run has a group of its own: GitHub also cancels a waiting run when a
    newer run joins the group, so `cancel-in-progress: false` is not sufficient.
    A label other than `full-ci` runs no job, so it must not cancel a run either.
    """
    assert _load("ci.yml")["concurrency"] == {
        "group": "ci-${{ github.event.action == 'labeled'"
        " && github.event.label.name != 'full-ci' && github.run_id"
        " || github.event.pull_request.number || github.run_id }}",
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
    }


# These jobs run on a tag, on a schedule or by hand.
NOT_ON_A_PULL_REQUEST = {
    ("release.yml", "double-build-left"),
    ("release.yml", "double-build-right"),
    ("release.yml", "double-build-compare"),
}


def _pull_request_jobs() -> list:
    return [
        (path.name, job_id, job)
        for path in sorted(WORKFLOWS.glob("*.y*ml"))
        if "pull_request" in _events(doc := _load(path.name))
        for job_id, job in doc["jobs"].items()
        if (path.name, job_id) not in NOT_ON_A_PULL_REQUEST
    ]


def _runs(job: dict) -> list[str]:
    return [str(step.get("run", "")).strip() for step in job.get("steps") or []]


def test_the_pull_request_scan_finds_the_release_input_check():
    found = {(file, job_id) for file, job_id, _ in _pull_request_jobs()}
    assert {("ci.yml", "check"), ("release.yml", "inputs")} <= found


def test_no_pull_request_job_deletes_the_runner_image():
    """The runner has 86 GB free. The deletion took two minutes in each job."""
    slow = [
        (file, job_id)
        for file, job_id, job in _pull_request_jobs()
        if any("rm -rf /usr/" in run for run in _runs(job))
    ]
    assert slow == []


def test_coverage_runs_on_develop_and_not_on_a_pull_request():
    doc = _load("coverage.yml")
    assert _events(doc) == {"push": {"branches": ["develop"]}}
    assert doc["concurrency"] == {
        "group": "coverage-${{ github.ref }}",
        "cancel-in-progress": True,
    }
    assert doc["permissions"] == {"contents": "read"}
    assert list(doc["jobs"]) == ["coverage"]
    in_pull_requests = [
        (file, job_id)
        for file, job_id, job in _pull_request_jobs()
        if any("cargo llvm-cov" in run for run in _runs(job))
    ]
    assert in_pull_requests == []


def test_coverage_runs_the_workspace_tests_with_default_features():
    """This run is the only one of the workspace tests with default features."""
    steps = _load("coverage.yml")["jobs"]["coverage"]["steps"]
    lines = [
        line.strip()
        for step in steps
        for line in str(step.get("run", "")).splitlines()
        if "cargo llvm-cov" in line
    ]
    assert lines == [
        "cargo llvm-cov nextest --locked --workspace --no-report",
        "cargo llvm-cov report --json --summary-only --output-path coverage.json",
    ]
    assert not any("continue-on-error" in step for step in steps)
    report = next(step["run"] for step in steps if "cargo llvm-cov report" in step.get("run", ""))
    assert report.splitlines()[-1] == "bash -eo pipefail scripts/coverage-summary.sh"
    assert steps[-2]["run"] == 'cat coverage-summary.md >> "$GITHUB_STEP_SUMMARY"'


def test_the_test_job_has_the_architecture_gates():
    """rvc-architecture-tests is a workspace member, so the workspace run has its tests."""
    job = _load("ci.yml")["jobs"]["test-all-features"]
    steps = {step["run"]: step for step in job["steps"] if "run" in step}
    assert "cargo nextest run --workspace --all-features --locked" in steps
    assert not any("continue-on-error" in step for step in job["steps"])

    contract = (
        "bash scripts/tests/check-contract-tests.test.sh && bash scripts/check-contract-tests.sh"
    )
    assert contract in steps
    assert steps[contract].get("if") == NOT_CANCELLED
    assert "make check-fork-transition" in steps
    assert steps["make check-fork-transition"].get("if") == NOT_CANCELLED


def test_the_check_job_has_the_signer_dvt_gate():
    """A run of this crate alone links rvc-signer without test-utils."""
    job = _load("ci.yml")["jobs"]["check"]
    steps = {step["run"]: step for step in job["steps"] if "run" in step}
    assert not any("continue-on-error" in step for step in job["steps"])
    dvt = steps[
        "cargo nextest run --locked -p rvc-signer-server --features dvt --final-status-level pass"
    ]
    assert dvt.get("if") == NOT_CANCELLED
    # A lint failure must not hide the gate, so nextest is there before the first check.
    names = [step.get("name") for step in job["steps"]]
    assert names.index("Install cargo-nextest") < names.index("Workflow hardening")
    assert dvt["env"] == {"RVC_TEST_EXPECT_SIGNER_PRODUCTION_ARMS": "1"}


def test_the_fork_transition_check_fails_without_a_match():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    recipe = makefile.split("\ncheck-fork-transition:\n", 1)[1].split("\n\n", 1)[0]
    run = "\tcargo nextest run --locked --workspace --all-features --no-tests fail -E "
    smoke = "test_startup_reaches_ready_against_gloas_mock_bn"
    assert recipe.splitlines() == [
        f"{run}'package(rvc) & test(fork_transition)'",
        f"{run}'package(rvc-bin) & test({smoke})'",
    ]


def test_the_coverage_summary_gives_the_numbers_of_the_report(tmp_path: Path):
    """The input has the shape of `cargo llvm-cov report --json --summary-only`."""
    report = {
        "data": [
            {
                "files": [
                    {
                        "filename": "/w/crates/vc/timing/src/lib.rs",
                        "summary": {"lines": {"count": 8, "covered": 6, "percent": 75.0}},
                    },
                    {
                        "filename": "/w/crates/vc/timing/src/empty.rs",
                        "summary": {"lines": {"count": 0, "covered": 0, "percent": 0}},
                    },
                ],
                "totals": {"lines": {"count": 8, "covered": 6, "percent": 75.0}},
            }
        ]
    }
    (tmp_path / "coverage.json").write_text(json.dumps(report), encoding="utf-8")
    output = tmp_path / "output"
    subprocess.run(
        ["bash", "-eo", "pipefail", str(SUMMARY)],
        check=True,
        cwd=tmp_path,
        env={**os.environ, "GITHUB_OUTPUT": str(output)},
    )
    key, _, value = output.read_text(encoding="utf-8").strip().partition("=")
    assert (key, float(value)) == ("coverage", 75.0)
    body = (tmp_path / "coverage-summary.md").read_text(encoding="utf-8")
    assert "**Total: 75.00%** (6 / 8 lines)" in body
    assert "| `src/lib.rs` | 75.0% | 6/8 |" in body
    assert "empty.rs" not in body
