"""The two levels of CI: the fast set and the full set.

`scripts/ci-area.sh` selects the level and says whether the script tests run.
`scripts/ci_result.py` (test_ci_result.py) gives the result of a run.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
AREA = ROOT / "scripts" / "ci-area.sh"
CI = ROOT / ".github" / "workflows" / "ci.yml"
sys.path.insert(1, str(ROOT / "scripts"))

import ci_result  # noqa: E402

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}

# The files of a pull request, and whether the script tests run in the fast set.
SCRIPT_CASES = [
    ({"crates/vc/a.rs": "a\n"}, "false"),
    ({"Cargo.toml": "[workspace]\n", "docs/a.md": "x\n"}, "false"),
    ({"crates/vc/scripts/a.sh": "x\n"}, "false"),
    ({"scripts-old/a.sh": "x\n"}, "false"),
    ({"scripts/a.sh": "x\n"}, "true"),
    ({"ops/collector/a.service": "x\n"}, "true"),
    ({".github/workflows/ci.yml": "x\n"}, "true"),
    ({"testing/kurtosis/run-pair.sh": "x\n"}, "true"),
    ({"crates/vc/a.rs": "a\n", "scripts/a.sh": "x\n"}, "true"),
]


def _bash_major(path: str) -> int | None:
    proc = subprocess.run(
        [path, "-c", 'printf "%s" "${BASH_VERSINFO[0]}"'],
        check=False,
        capture_output=True,
        text=True,
    )
    major = proc.stdout.strip()
    if proc.returncode != 0 or not major.isdigit():
        return None
    return int(major)


def _bash4() -> str:
    which = shutil.which("bash")
    candidates = [
        path
        for path in (
            which,
            "/usr/bin/bash",
            "/bin/bash",
            "/opt/homebrew/bin/bash",
            "/usr/local/bin/bash",
        )
        if path is not None
    ]
    for candidate in candidates:
        major = _bash_major(candidate)
        if major is not None and major >= 4:
            return candidate
    pytest.fail("bash 4 or newer is not installed")


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, **GIT_ENV},
    )
    return proc.stdout.strip()


def _init(repo: Path) -> str:
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "develop")
    (repo / "README.md").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "base")
    return _git(repo, "rev-parse", "HEAD")


def _commit(repo: Path, files: dict[str, str]) -> str:
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        _git(repo, "add", "--", name)
    _git(repo, "commit", "-q", "-m", "change")
    return _git(repo, "rev-parse", "HEAD")


def _run_area(repo: Path, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("CI_")}
    return subprocess.run(
        [_bash4(), str(AREA), *args],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
        env={**env, **GIT_ENV, **extra},
    )


def _parse(proc: subprocess.CompletedProcess[str]) -> dict[str, str]:
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    keys = dict(line.split("=", 1) for line in lines)
    assert len(lines) == 2 and set(keys) == {"level", "run_scripts"}, proc.stdout
    return keys


FULL = {"level": "full", "run_scripts": "true"}


@pytest.mark.parametrize(("files", "run_scripts"), SCRIPT_CASES)
def test_a_pull_request_runs_the_fast_set(tmp_path: Path, files: dict[str, str], run_scripts: str):
    repo = tmp_path / "repo"
    base = _init(repo)
    head = _commit(repo, files)
    proc = _run_area(repo, "--event", "pull_request", "--base", base, "--head", head)
    assert _parse(proc) == {"level": "fast", "run_scripts": run_scripts}


def test_a_pull_request_with_the_label_runs_the_full_set(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init(repo)
    head = _commit(repo, {"crates/vc/a.rs": "a\n"})
    common = {"CI_EVENT_NAME": "pull_request", "CI_BASE_SHA": base, "CI_HEAD_SHA": head}
    assert _parse(_run_area(repo, **common, CI_FULL_LABEL="true")) == FULL
    assert _parse(_run_area(repo, **common, CI_FULL_LABEL="false"))["level"] == "fast"
    assert _parse(_run_area(repo, **common))["level"] == "fast"


@pytest.mark.parametrize("event", ["push", "workflow_dispatch", "schedule", ""])
def test_each_other_event_runs_the_full_set(tmp_path: Path, event: str):
    repo = tmp_path / "repo"
    base = _init(repo)
    proc = _run_area(repo, "--event", event, "--base", base, "--head", base)
    assert _parse(proc) == FULL


def test_a_script_that_moves_away_runs_the_script_tests(tmp_path: Path):
    repo = tmp_path / "repo"
    _init(repo)
    base = _commit(repo, {"scripts/a.sh": "one\ntwo\nthree\n"})
    (repo / "crates").mkdir()
    _git(repo, "mv", "scripts/a.sh", "crates/a.sh")
    _git(repo, "commit", "-q", "-m", "rename")
    head = _git(repo, "rev-parse", "HEAD")
    proc = _run_area(repo, "--event", "pull_request", "--base", base, "--head", head)
    assert _parse(proc)["run_scripts"] == "true"


@pytest.mark.parametrize("base", ["", "0123456789abcdef0123456789abcdef01234567"])
def test_a_diff_that_git_cannot_read_runs_the_script_tests(tmp_path: Path, base: str):
    repo = tmp_path / "repo"
    _init(repo)
    _git(repo, "checkout", "-q", "--orphan", "other")
    _git(repo, "commit", "-q", "-m", "no common commit")
    proc = _run_area(repo, "--event", "pull_request", "--base", base, "--head", "develop")
    assert _parse(proc)["run_scripts"] == "true"


@pytest.mark.parametrize("missing", ["--base", "--head"])
def test_an_empty_commit_runs_the_script_tests(tmp_path: Path, missing: str):
    """The checkout is normal. `git diff` reads an empty name as HEAD."""
    repo = tmp_path / "repo"
    base = _init(repo)
    head = _commit(repo, {"crates/vc/a.rs": "a\n"})
    commits = {"--base": base, "--head": head, missing: ""}
    args = [arg for option in commits.items() for arg in option]
    proc = _run_area(repo, "--event", "pull_request", *args)
    assert _parse(proc) == {"level": "fast", "run_scripts": "true"}


def test_github_output_matches_stdout(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init(repo)
    output = tmp_path / "github-output"
    proc = _run_area(
        repo, "--event", "push", "--base", base, "--head", base, GITHUB_OUTPUT=str(output)
    )
    assert _parse(proc) == FULL
    assert output.read_text(encoding="utf-8") == proc.stdout


def test_unknown_argument_fails(tmp_path: Path):
    proc = _run_area(tmp_path, "--nope")
    assert proc.returncode == 2
    assert "unknown argument" in proc.stderr


def test_bash3_fails_when_the_reexec_binary_is_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    system = Path("/bin/bash")
    if not system.is_file() or _bash_major(str(system)) is None:
        pytest.skip("this check needs bash 3")
    if _bash_major(str(system)) >= 4:
        pytest.skip("system bash is already 4 or newer")
    monkeypatch.setenv("CI_AREA_BASH4", str(tmp_path / "missing-bash"))
    proc = subprocess.run(
        [str(system), str(AREA), "--event", "push"],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, **GIT_ENV, "CI_AREA_BASH4": str(tmp_path / "missing-bash")},
    )
    assert proc.returncode == 1
    assert "bash 4 or newer is required" in proc.stderr


def _workflow() -> dict:
    return yaml.safe_load(CI.read_text(encoding="utf-8"))


NOT_ANOTHER_LABEL = "github.event.action != 'labeled' || github.event.label.name == 'full-ci'"


def test_the_changes_job_reads_a_full_clone_and_the_label():
    job = _workflow()["jobs"]["changes"]
    assert job["needs"] == "noop-guard"
    assert job.get("if") == (
        "always() && !cancelled() && (github.event.action != 'labeled' || "
        "github.event.label.name == 'full-ci') && (needs.noop-guard.result != 'success' || "
        "needs.noop-guard.outputs.skip != 'true')"
    )
    assert job["outputs"] == {
        key: f"${{{{ steps.area.outputs.{key} }}}}" for key in ("level", "run_scripts")
    }
    checkout = next(step for step in job["steps"] if "uses" in step)
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}
    step = next(step for step in job["steps"] if step.get("id") == "area")
    assert step["run"] == "scripts/ci-area.sh"
    assert step["env"] == {
        "CI_EVENT_NAME": "${{ github.event_name }}",
        "CI_FULL_LABEL": "${{ contains(github.event.pull_request.labels.*.name, 'full-ci') }}",
        "CI_BASE_SHA": "${{ github.event.pull_request.base.sha }}",
        "CI_HEAD_SHA": "${{ github.sha }}",
    }


def test_the_label_starts_a_run():
    # PyYAML reads the `on:` key as True.
    assert _workflow()[True]["pull_request"]["types"] == [
        "opened",
        "synchronize",
        "reopened",
        "labeled",
    ]


def test_each_job_has_the_condition_of_its_level():
    """The sets of ci_result.py and the `if` of each job agree."""
    jobs = _workflow()["jobs"]
    for job_id, job in jobs.items():
        if job_id in {"changes", "noop-guard"} or job_id in RESULTS:
            continue
        assert job["needs"] == "changes", job_id
        if job_id in ci_result.ALWAYS:
            expected = None
        elif job_id in ci_result.FAST_ONLY:
            expected = "needs.changes.outputs.level == 'fast'"
        elif job_id == ci_result.SCRIPTS:
            expected = "needs.changes.outputs.run_scripts == 'true'"
        else:
            expected = "needs.changes.outputs.level == 'full'"
        assert job.get("if") == expected, job_id
        assert "continue-on-error" not in job, job_id


RESULTS = {"full-result": "Full CI", "fast-result": "Fast CI"}


def test_no_job_name_is_an_expression():
    """A cancelled run shows the text of the expression as the name of the check."""
    assert [job["name"] for job in _workflow()["jobs"].values() if "${{" in job["name"]] == []


@pytest.mark.parametrize(
    ("job_id", "level", "condition"),
    [
        (
            "full-result",
            "full",
            "(needs.noop-guard.outputs.skip == 'true' || needs.changes.outputs.level == 'full')",
        ),
        (
            "fast-result",
            "${{ needs.changes.outputs.level }}",
            "(needs.noop-guard.outputs.skip == 'true' || "
            f"(needs.changes.outputs.level != 'full' && ({NOT_ANOTHER_LABEL})))",
        ),
    ],
)
def test_each_level_has_a_result_job_that_needs_each_job(job_id: str, level: str, condition: str):
    jobs = _workflow()["jobs"]
    job = jobs[job_id]
    assert job["name"] == RESULTS[job_id]
    assert [other["name"] for other in jobs.values()].count(job["name"]) == 1
    assert set(job["needs"]) == jobs.keys() - RESULTS.keys()
    assert job["if"] == f"always() && !cancelled() && {condition}"
    assert "continue-on-error" not in job
    step = job["steps"][-1]
    assert "continue-on-error" not in step
    assert step["run"] == "python3 scripts/ci_result.py"
    assert step["env"] == {
        "LEVEL": level,
        "RUN_SCRIPTS": "${{ needs.changes.outputs.run_scripts }}",
        "SKIP": "${{ needs.noop-guard.outputs.skip }}",
        "NEEDS": "${{ toJSON(needs) }}",
    }


def _runs(job_id: str) -> list[str]:
    return [str(step.get("run", "")).strip() for step in _workflow()["jobs"][job_id]["steps"]]


def test_the_fast_set_formats_lints_and_tests_the_changed_crates():
    lint = _runs("fast-lint")
    assert "cargo fmt --all -- --check" in lint
    assert (
        "cargo clippy --locked --workspace --all-features --all-targets -- -D warnings" in lint
    )
    steps = _workflow()["jobs"]["fast-lint"]["steps"]
    docs = [step for step in steps if "cargo doc" in step.get("run", "")]
    assert [step["run"] for step in docs] == [
        "cargo doc --locked --workspace --no-deps --lib",
        "cargo doc --locked --workspace --all-features --no-deps --lib",
    ]
    assert all(step["env"] == {"RUSTDOCFLAGS": "-D warnings"} for step in docs)
    assert "bash scripts/ci-source-checks.sh" in lint
    step = _workflow()["jobs"]["fast-tests"]["steps"][-1]
    assert step["run"] == "bash scripts/ci-fast-tests.sh"
    assert step["env"] == {
        "CI_BASE_SHA": "${{ github.event.pull_request.base.sha }}",
        "CI_HEAD_SHA": "${{ github.sha }}",
    }


def test_the_full_set_runs_each_source_check_of_the_fast_set():
    text = (ROOT / "scripts" / "ci-source-checks.sh").read_text(encoding="utf-8")
    checks = text.split("checks=(\n", 1)[1].split("\n)", 1)[0].split()
    assert "stamped-commits" in checks
    jobs = _workflow()["jobs"]
    runs = "\n".join(run for job in jobs if job != "fast-lint" for run in _runs(job))
    for check in checks:
        assert f"bash scripts/check-{check}.sh" in runs, check


def test_the_gates_job_runs_each_gate_and_keeps_each_table():
    steps = _workflow()["jobs"]["gates"]["steps"]
    for gate in ("engine", "checkpoint", "da"):
        run = next(step for step in steps if step.get("run") == f"bash scripts/{gate}_gate.sh")
        assert run.get("if") == "${{ !cancelled() }}"
        upload = next(step for step in steps if step.get("with", {}).get("name") == f"{gate}-gate")
        assert upload["if"] == "always()"
        assert upload["with"]["path"] == f"target/{gate}-gate/summary.md"
        assert upload["with"]["if-no-files-found"] == "error"


def test_spec_vectors_job_runs_both_suites_from_one_cache():
    jobs = _workflow()["jobs"]
    assert "bn-spec-vectors" not in jobs
    job = jobs["spec-vectors"]
    runs = [str(step.get("run", "")).strip() for step in job["steps"]]
    assert "make spec-vectors" in runs
    assert "make spec-vectors-verify" in runs
    assert "cargo test -p spec-tests --locked --test vectors" in runs
    assert "cargo nextest run -p rvc-spec-vectors --locked --final-status-level pass" in runs
    cache = next(step for step in job["steps"] if step.get("id") == "spec-vector-cache")
    path = cache["with"]["path"]
    assert "target/spec-vectors/**/*.tar.gz" in path
    assert "target/spec-vectors/**/*.zip" in path
    assert "testing/vectors.manifest.toml" in cache["with"]["key"]
    assert cache["with"]["key"].endswith("-general-minimal")
    assert "restore-keys" not in cache["with"]


def test_the_scripts_job_runs_no_cargo():
    body = "\n".join(_runs("scripts"))
    assert "cargo" not in body.lower()
    assert "scripts/ci-area.sh" in body
    assert "scripts/check-dep-cycles.sh" in body


def test_credential_root_tests_job_is_privileged():
    """The node-key root job is privileged and runs only that crate.

    The container is digest-pinned.
    The toolchain is stable. The job does not use the eth-swarm Rust image
    or a rust-toolchain.toml file.
    """
    jobs = _workflow()["jobs"]
    assert "credential-root-tests" in jobs
    job = jobs["credential-root-tests"]
    assert job["timeout-minutes"] == 20
    assert job["runs-on"] == "ubuntu-24.04"
    container = job["container"]
    image = container["image"]
    assert image.startswith("ubuntu:24.04@sha256:")
    digest = image.split("@sha256:", 1)[1]
    assert len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)
    assert "rust:1.99.0" not in image
    assert container["options"] == "--user 0 --privileged"
    assert job["env"]["ETHSWARM_ROOT_TESTS"] == "1"
    assert job["env"]["ETHSWARM_REQUIRE_TMPFS_ACL"] == "1"
    body = "\n".join(str(step.get("run", "")) for step in job["steps"])
    assert "rust-toolchain.toml" not in body
    assert "rust:1.99.0" not in body
    checkout = next(
        step for step in job["steps"] if str(step.get("uses", "")).startswith("actions/checkout@")
    )
    assert checkout["with"]["persist-credentials"] is False
    toolchain = next(
        step
        for step in job["steps"]
        if "dtolnay/rust-toolchain@" in str(step.get("uses", ""))
    )
    assert toolchain["with"]["toolchain"] == "stable"
    cargo = [
        str(step.get("run", "")).strip()
        for step in job["steps"]
        if "cargo " in str(step.get("run", ""))
    ]
    assert cargo == ["cargo test -p node-key --locked"]
    assert "cargo nextest" not in body
    assert body.count("cargo test -p") == 1


def test_vc_bn_e2e_runs_its_crate():
    job = _workflow()["jobs"]["vc-bn-e2e"]
    assert job["runs-on"] == "ubuntu-latest"
    assert isinstance(job["timeout-minutes"], int) and job["timeout-minutes"] > 0
    assert "permissions" not in job
    runs = [str(step.get("run", "")).strip() for step in job["steps"]]
    cargo = [run for run in runs if "cargo" in run]
    dvt = "cargo nextest run --locked -p rvc-signer-server --features dvt --final-status-level pass"
    assert cargo == ["cargo nextest run -p vc-bn-e2e --locked", dvt]
    env = {str(step["run"]).strip(): step.get("env") for step in job["steps"] if "run" in step}
    assert env[dvt] == {"RVC_TEST_EXPECT_SIGNER_PRODUCTION_ARMS": "1"}


def test_beacon_node_job_runs_the_cycle_check():
    job = _workflow()["jobs"]["bn-check"]
    assert isinstance(job["timeout-minutes"], int) and job["timeout-minutes"] > 0
    runs = [str(step.get("run", "")).strip() for step in job["steps"]]
    assert "cargo fmt --all -- --check" in runs
    assert "bash scripts/check-dep-cycles.sh" in runs
    text = CI.read_text(encoding="utf-8")
    assert text.count("bash scripts/check-dep-cycles.sh") == 1
