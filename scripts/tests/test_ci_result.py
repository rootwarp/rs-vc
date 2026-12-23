"""`scripts/ci_result.py`: the one result of a CI run."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci_result.py"

FAST = {
    "noop-guard": "success",
    "changes": "success",
    "proto": "success",
    "secret-scan": "success",
    "fast-lint": "success",
    "fast-tests": "success",
    "scripts": "skipped",
    "check": "skipped",
    "check-deps": "skipped",
    "test-all-features": "skipped",
}
FULL = {job: "success" for job in FAST} | {"fast-lint": "skipped", "fast-tests": "skipped"}


def _run(level: str, run_scripts: str, results: dict[str, str]) -> subprocess.CompletedProcess[str]:
    needs = {job: {"result": result, "outputs": {}} for job, result in results.items()}
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        check=False,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "LEVEL": level,
            "RUN_SCRIPTS": run_scripts,
            "NEEDS": json.dumps(needs),
        },
    )


def test_a_level_passes_when_each_of_its_jobs_succeeded():
    assert _run("fast", "false", FAST).returncode == 0
    assert _run("fast", "true", FAST | {"scripts": "success"}).returncode == 0
    assert _run("full", "true", FULL).returncode == 0


@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped"])
@pytest.mark.parametrize(
    "job", ["changes", "proto", "scripts", "check", "check-deps", "test-all-features"]
)
def test_the_full_set_fails_when_one_job_did_not_succeed(job: str, result: str):
    proc = _run("full", "true", FULL | {job: result})
    assert proc.returncode == 1
    assert f"{job}: {result}, not success" in proc.stderr


@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped"])
@pytest.mark.parametrize("job", ["changes", "proto", "secret-scan", "fast-lint", "fast-tests"])
def test_the_fast_set_fails_when_one_job_did_not_succeed(job: str, result: str):
    proc = _run("fast", "false", FAST | {job: result})
    assert proc.returncode == 1
    assert f"{job}: {result}, not success" in proc.stderr


def test_the_fast_set_fails_when_the_script_tests_are_skipped_for_a_script_change():
    proc = _run("fast", "true", FAST)
    assert proc.returncode == 1
    assert "scripts: skipped, not success" in proc.stderr


@pytest.mark.parametrize("level", ["", "FULL", "none"])
def test_a_run_without_a_level_fails(level: str):
    proc = _run(level, "true", FULL)
    assert proc.returncode == 1
    assert "the changes job gave no level" in proc.stderr


def test_a_job_that_the_level_needs_must_be_in_the_input():
    results = {job: result for job, result in FULL.items() if job != "secret-scan"}
    proc = _run("full", "true", results)
    assert proc.returncode == 1
    assert "secret-scan: missing" in proc.stderr
