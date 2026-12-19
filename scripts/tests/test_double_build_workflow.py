"""The double-build jobs in release.yml, and the Scripts job that tests them."""

from __future__ import annotations

from pathlib import Path

from test_workflow_hardening import action_name, iter_use_steps, load_workflow

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / ".github" / "workflows" / "release.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"

WHEN = (
    "github.event_name == 'schedule' "
    "|| startsWith(github.ref, 'refs/tags/v') "
    "|| (github.event_name == 'workflow_dispatch' && inputs.double_build)"
)
CHECKOUT_REF = "${{ github.event_name == 'schedule' && 'develop' || github.ref }}"


def _load(path: Path) -> tuple[str, dict]:
    text = path.read_text(encoding="utf-8")
    return text, load_workflow(text)


def _runs(job: dict) -> list[str]:
    return [str(step.get("run", "")) for step in job.get("steps") or [] if "run" in step]


def _checkout(job: dict) -> dict:
    steps = [step for step in iter_use_steps(job) if action_name(step["uses"]) == "actions/checkout"]
    assert len(steps) == 1
    return steps[0]


def test_double_build_runs_on_tags_and_the_develop_nightly() -> None:
    text, doc = _load(RELEASE)
    assert "secrets." not in text

    triggers = doc["on"]
    assert triggers["push"]["tags"] == ["v*"]
    assert triggers["schedule"] == [{"cron": "45 6 * * *"}]
    assert doc["permissions"] == {"contents": "read"}
    dispatch = triggers["workflow_dispatch"]["inputs"]["double_build"]
    assert dispatch["type"] == "boolean"
    assert dispatch["default"] is False

    group = doc["concurrency"]["group"]
    assert "github.event_name" in group
    cancel = doc["concurrency"]["cancel-in-progress"]
    assert cancel is not True
    assert "refs/tags/v" in str(cancel)

    jobs = doc["jobs"]
    assert jobs["inputs"]["if"] == "github.event_name != 'schedule'"
    assert "bash scripts/release-repro-build.sh" in _runs(jobs["inputs"])

    left = jobs["double-build-left"]
    right = jobs["double-build-right"]
    compare = jobs["double-build-compare"]
    assert left["if"] == WHEN
    assert right["if"] == WHEN
    assert WHEN in compare["if"]
    assert "needs.double-build-left.result == 'success'" in compare["if"]
    assert "needs.double-build-right.result == 'success'" in compare["if"]
    assert compare["needs"] == ["double-build-left", "double-build-right"]
    assert left["runs-on"] == right["runs-on"] == "ubuntu-24.04"
    assert left["timeout-minutes"] >= 180
    assert right["timeout-minutes"] >= 180
    assert compare["timeout-minutes"] >= 20
    assert "continue-on-error" not in left
    assert "continue-on-error" not in right
    assert "continue-on-error" not in compare
    assert "permissions" not in left
    assert "permissions" not in right
    assert "permissions" not in compare

    for job in (left, right):
        checkout = _checkout(job)
        assert checkout["with"]["persist-credentials"] is False
        assert checkout["with"]["ref"] == CHECKOUT_REF
        assert checkout["with"]["path"] == "src"
        names = [action_name(step["uses"]) for step in iter_use_steps(job)]
        assert "Swatinem/rust-cache" not in names
        assert "actions/cache" not in names
        assert "dtolnay/rust-toolchain" not in names
        assert "actions/upload-artifact" in names
        runs = "\n".join(_runs(job))
        assert "cache-from" not in runs
        assert "bash scripts/source-date-epoch.sh" in runs
        assert "bash scripts/double-build-one.sh" in runs
        upload = next(step for step in job["steps"] if "uses" in step and action_name(step["uses"]) == "actions/upload-artifact")
        assert upload["with"]["if-no-files-found"] == "error"
        build = next(step for step in job["steps"] if step.get("run") == "bash scripts/double-build-one.sh")
        assert build["env"].get("OUT_DIR") == upload["with"]["path"]

    assert left["env"]["BUILD_HOME"] == "/var/lib/double-build-left"
    assert right["env"]["BUILD_HOME"] == "/var/lib/double-build-right"
    assert left["env"]["BUILD_USER"] == "builder-left"
    assert right["env"]["BUILD_USER"] == "builder-right"
    assert left["env"]["BUILD_HOME"] != right["env"]["BUILD_HOME"]
    assert left["env"]["BUILD_USER"] != right["env"]["BUILD_USER"]

    compare_checkout = _checkout(compare)
    assert compare_checkout["with"]["ref"] == CHECKOUT_REF
    assert compare_checkout["with"]["persist-credentials"] is False
    names = [action_name(step["uses"]) for step in iter_use_steps(compare)]
    assert names.count("actions/download-artifact") == 2
    runs = _runs(compare)
    install = next(run for run in runs if "diffoscope" in run)
    assert "--no-install-recommends" in install
    compare_run = next(run for run in runs if "compare-build-artifacts.sh" in run)
    assert compare_run == (
        "bash scripts/compare-build-artifacts.sh --require-files "
        "--report ../mismatch/diffoscope.txt ../left ../right"
    )
    assert runs.index(install) < runs.index(compare_run)
    failed_upload = [
        step
        for step in compare["steps"]
        if step.get("if") == "failure()" and "uses" in step and action_name(step["uses"]) == "actions/upload-artifact"
    ]
    assert len(failed_upload) == 1
    uploaded = failed_upload[0]["with"]["path"]
    assert "left" in uploaded
    assert "right" in uploaded
    assert "mismatch/diffoscope.txt" in uploaded
    assert failed_upload[0]["with"]["if-no-files-found"] == "error"


def test_scripts_job_runs_the_double_build_tests() -> None:
    _text, doc = _load(CI)
    commands = _runs(doc["jobs"]["scripts"])
    parallel = [run.split() for run in commands if run.startswith("bash scripts/run-parallel.sh ")]
    assert len(parallel) == 1
    # After the script and the number of jobs.
    suites = parallel[0][3:]
    assert suites.count("scripts/tests/compare-build-artifacts.test.sh") == 1
    assert suites.count("scripts/tests/double-build-one.test.sh") == 1
    runs = "\n".join(commands)
    assert "shellcheck scripts/compare-build-artifacts.sh" in runs
    assert "shellcheck scripts/double-build-one.sh" in runs
    assert "shellcheck scripts/tests/compare-build-artifacts.test.sh" in runs
    assert "shellcheck scripts/tests/double-build-one.test.sh" in runs
