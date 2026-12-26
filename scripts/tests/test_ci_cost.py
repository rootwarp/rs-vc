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
TEST_GROUP = "${{ env.TEST_GROUP }}"
TEST_GROUPS = ("bn-1", "bn-2", "vc")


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
                if not str(step.get("uses", "")).startswith("Swatinem/rust-cache@"):
                    continue
                key = step["with"]["shared-key"]
                for group in TEST_GROUPS if TEST_GROUP in key else ("",):
                    options = step["with"] | {"shared-key": key.replace(TEST_GROUP, group)}
                    found.append((path.name, job_id, runs_on, options))
    return found


CACHE_STEPS = _cache_steps()


def test_the_cache_scan_finds_the_test_job():
    runs_on = {step[:2]: step[2] for step in CACHE_STEPS}
    assert runs_on.get(("ci.yml", "test-all-features")) == {"develop", "main", "pull request"}
    assert runs_on.get(("ci.yml", "fast-tests")) == {"pull request"}
    assert runs_on.get(("replay-nightly.yml", "replay")) == {"main"}
    keys = [step[3]["shared-key"] for step in CACHE_STEPS if step[1] == "test-all-features"]
    assert keys == ["test-bn-1", "test-bn-2", "test-vc"]


def test_the_fast_tests_have_the_environment_of_the_cache_that_they_restore():
    """The key of a Rust cache has a hash of each `CARGO*` variable."""
    doc = _load("ci.yml")
    jobs = doc["jobs"]
    fast, full = (
        {
            name: value
            for name, value in (doc["env"] | jobs[job].get("env", {})).items()
            if name.startswith(("CARGO", "RUST"))
        }
        for job in ("fast-tests", "test-all-features")
    )
    assert fast == full
    key = next(step[3]["shared-key"] for step in CACHE_STEPS if step[1] == "fast-tests")
    assert key == "test-bn-1"
    fallback = next(
        step
        for step in doc["jobs"]["fast-tests"]["steps"]
        if step.get("name") == "Restore the cache of the beacon-node test job"
    )
    assert fallback["if"] == "steps.rust-cache.outputs.cache-hit != 'true'"
    assert fallback["with"]["restore-keys"].strip() == "v0-rust-test-bn-Linux-x64-"


def _saves_on(runs_on: set[str], options: dict) -> set[str]:
    """The branches on which this step saves. Without `save-if`, each run saves."""
    save_if = options.get("save-if")
    if save_if is None:
        return runs_on
    return runs_on & {"develop"} if save_if == SAVE_ON_DEVELOP else set()


@pytest.mark.parametrize(
    ("file", "job_id", "runs_on", "options"),
    CACHE_STEPS,
    ids=[f"{step[0]}:{step[1]}:{step[3]['shared-key']}" for step in CACHE_STEPS],
)
def test_no_pull_request_saves_a_rust_cache(file, job_id, runs_on, options):
    assert options.get("save-if") in (None, SAVE_ON_DEVELOP, "false")
    assert "pull request" not in _saves_on(runs_on, options)


@pytest.mark.parametrize(
    ("file", "job_id", "runs_on", "options"),
    CACHE_STEPS,
    ids=[f"{step[0]}:{step[1]}:{step[3]['shared-key']}" for step in CACHE_STEPS],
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


def test_coverage_uses_the_pinned_toolchain() -> None:
    """`RUSTUP_TOOLCHAIN` hides `rust-toolchain.toml`. Coverage must compile with the pin.

    `llvm-tools-preview` must be on that same pin. A component on `stable` is not enough
    when `stable` is a different release.
    """
    doc = _load("coverage.yml")
    env = doc.get("env") or {}
    assert "RUSTUP_TOOLCHAIN" not in env, (
        "coverage.yml must not set RUSTUP_TOOLCHAIN. That name selects a toolchain "
        "and ignores rust-toolchain.toml."
    )
    job = doc["jobs"]["coverage"]
    job_env = job.get("env") or {}
    assert "RUSTUP_TOOLCHAIN" not in job_env, (
        "the coverage job must not set RUSTUP_TOOLCHAIN."
    )
    runs = [str(step.get("run", "")) for step in job["steps"]]
    assert any("rustup component add llvm-tools-preview" in run for run in runs), (
        "coverage.yml must add llvm-tools-preview to the toolchain that "
        "rust-toolchain.toml selects."
    )


def test_the_test_job_runs_each_part_of_the_two_groups():
    """The groups have each workspace crate (`test_ci_test_group.py`)."""
    job = _load("ci.yml")["jobs"]["test-all-features"]
    assert job["strategy"]["fail-fast"] is False
    assert job["strategy"]["matrix"] == {
        "side": ["validator client", "beacon node 1", "beacon node 2"]
    }
    group = (
        "${{ matrix.side == 'validator client' && 'vc'"
        " || matrix.side == 'beacon node 1' && 'bn-1' || 'bn-2' }}"
    )
    assert job["env"]["TEST_GROUP"] == group
    assert not any("continue-on-error" in step for step in job["steps"])
    parts = {
        step["run"]: step.get("if")
        for step in job["steps"]
        if "ci-test-group.sh" in step.get("run", "")
    }
    script = "bash scripts/ci-test-group.sh"
    assert parts == {
        f"{script} tests": None,
        f"{script} doctests": None,
        f"{script} fork-transition": "${{ !cancelled() && env.TEST_GROUP == 'vc' }}",
        f"{script} contract": "${{ !cancelled() && startsWith(env.TEST_GROUP, 'bn-') }}",
    }
    fallback = next(
        step
        for step in job["steps"]
        if step.get("name") == "Restore the cache of the beacon-node test job"
    )
    assert fallback["if"] == (
        "steps.rust-cache.outputs.cache-hit != 'true' && startsWith(env.TEST_GROUP, 'bn-')"
    )
    assert fallback["with"]["restore-keys"].strip() == "v0-rust-test-bn-Linux-x64-"


def test_a_short_job_has_the_signer_dvt_gate():
    """A run of this crate alone links rvc-signer without test-utils."""
    job = _load("ci.yml")["jobs"]["vc-bn-e2e"]
    steps = {step["run"]: step for step in job["steps"] if "run" in step}
    assert not any("continue-on-error" in step for step in job["steps"])
    dvt = steps[
        "cargo nextest run --locked -p rvc-signer-server --features dvt --final-status-level pass"
    ]
    # A failed test before this step must not hide the gate.
    assert dvt.get("if") == NOT_CANCELLED
    assert dvt["env"] == {"RVC_TEST_EXPECT_SIGNER_PRODUCTION_ARMS": "1"}


# The jobs that run these scripts at the same time, and the scripts.
PARALLEL = {
    "scripts": {
        "ops/ref-node/tests/ref-node.test.sh",
        "ops/collector/tests/collector-unit.test.sh",
        "ops/tests/early-exit-guard.test.sh",
        "testing/kurtosis/tests/check-devnet.test.sh",
        "testing/kurtosis/tests/run-pair.test.sh",
        "testing/kurtosis/tests/exit8.test.sh",
        "testing/kurtosis/tests/chaos.test.sh",
        "testing/kurtosis/tests/fulu-to-gloas.test.sh",
        "testing/kurtosis/tests/exit9.test.sh",
        "testing/kurtosis/tests/exit1e.test.sh",
        "testing/kurtosis/tests/memload.test.sh",
        "testing/kurtosis/tests/exit7.test.sh",
        "testing/kurtosis/tests/run-node.test.sh",
        "scripts/tests/compare-build-artifacts.test.sh",
        "scripts/tests/double-build-one.test.sh",
    },
    "fuzz-build": {
        f"scripts/tests/{kind}-{gate}.test.sh"
        for kind in ("run", "check")
        for gate in ("m2a-gate", "gate1", "gate2a")
    }
    | {
        "scripts/tests/gate2b-gate.test.sh",
        "scripts/tests/prefilter-gate.test.sh",
        "scripts/tests/requests-gate.test.sh",
        "scripts/tests/store-gate.test.sh",
        "scripts/tests/contracts-gate.test.sh",
    },
}


def test_the_check_job_keeps_clippy_and_the_graph_job_keeps_the_other_gates():
    jobs = _load("ci.yml")["jobs"]
    check = [str(step.get("run", "")).strip() for step in jobs["check"]["steps"]]
    graph = [str(step.get("run", "")).strip() for step in jobs["check-deps"]["steps"]]
    assert "cargo clippy --locked --workspace --all-targets -- -D warnings" in check
    assert "cargo clippy --locked --workspace --all-features --all-targets -- -D warnings" in check
    assert "cargo doc --locked --workspace --no-deps --lib" not in check
    assert "cargo doc --locked --workspace --no-deps --lib" in graph
    assert "cargo doc --locked --workspace --all-features --no-deps --lib" in graph
    assert "cargo --locked audit" in graph
    assert "cargo --locked deny check advisories bans sources" in graph
    assert "cargo --locked machete" in graph
    assert "bash scripts/build-mdbx-chk.sh" in graph
    keys = {
        job_id: step["with"]["shared-key"]
        for job_id in ("check", "check-deps")
        for step in jobs[job_id]["steps"]
        if str(step.get("uses", "")).startswith("Swatinem/rust-cache@")
    }
    assert keys == {"check": "check", "check-deps": "check-deps"}
    fallback = next(
        step
        for step in jobs["check-deps"]["steps"]
        if step.get("name") == "Restore the cache of Check (validator client)"
    )
    assert fallback["if"] == "steps.rust-cache.outputs.cache-hit != 'true'"
    assert fallback["with"]["restore-keys"].strip() == "v0-rust-check-Linux-x64-"


def test_the_fuzz_job_builds_each_shard_and_keeps_the_lock_check():
    job = _load("ci.yml")["jobs"]["fuzz-build"]
    assert job["strategy"]["fail-fast"] is False
    assert job["strategy"]["matrix"] == {"shard": [1, 2]}
    runs = [str(step.get("run", "")).strip() for step in job["steps"]]
    assert "bash scripts/tests/check-fuzz-lock.test.sh && bash scripts/check-fuzz-lock.sh" in runs
    assert "bash scripts/fuzz-ci-build.sh" in runs
    keys = [
        step["with"]["shared-key"]
        for step in job["steps"]
        if str(step.get("uses", "")).startswith("Swatinem/rust-cache@")
    ]
    assert keys == ["fuzz-${{ matrix.shard }}"]
    fallback = next(
        step
        for step in job["steps"]
        if step.get("name") == "Restore the cache of the fuzz job"
    )
    assert fallback["if"] == "steps.rust-cache.outputs.cache-hit != 'true'"
    assert fallback["with"]["restore-keys"].strip() == "v0-rust-fuzz-Linux-x64-"
    seed = next(step for step in job["steps"] if step.get("run") == "cargo test --locked")
    assert seed.get("if") == "${{ matrix.shard == 1 }}"
    gates = next(
        step
        for step in job["steps"]
        if str(step.get("run", "")).startswith("bash scripts/run-parallel.sh ")
    )
    assert gates.get("if") == "${{ matrix.shard == 2 }}"


@pytest.mark.parametrize("job_id", sorted(PARALLEL))
def test_a_parallel_step_runs_each_script(job_id: str):
    job = _load("ci.yml")["jobs"][job_id]
    runs = [run.split() for run in _runs(job) if run.startswith("bash scripts/run-parallel.sh ")]
    assert len(runs) == 1
    assert runs[0][2] == "4"
    assert sorted(runs[0][3:]) == sorted(PARALLEL[job_id])


def test_the_fork_transition_check_fails_without_a_match():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    recipe = makefile.split("\ncheck-fork-transition:\n", 1)[1].split("\n\n", 1)[0]
    assert "\nNEXTEST_PACKAGES ?= --workspace\n" in makefile
    run = "\tcargo nextest run --locked $(NEXTEST_PACKAGES) --all-features --no-tests fail -E "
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
