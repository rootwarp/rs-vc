"""Path filter for CI jobs.

`scripts/ci-area.sh` reads `git diff` and selects the validator-client jobs,
the beacon-node jobs, or every job. `scripts/ci-area-result.sh` is the
required-check result. A skipped work job still reports success.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
AREA = ROOT / "scripts" / "ci-area.sh"
RESULT = ROOT / "scripts" / "ci-area-result.sh"
CI = ROOT / ".github" / "workflows" / "ci.yml"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}

KEYS = ("run_vc", "run_bn", "run_all", "vc_selected", "bn_selected")

# A pull request that touches only these files selects these outputs.
# `run_all` forces both areas in the script, so the expected rows include that.
PULL_CASES = [
    (
        {"crates/vc/a.rs": "a\n"},
        {"run_vc": "true", "run_bn": "false", "run_all": "false"},
    ),
    (
        {"bin/rvc/src/main.rs": "fn main() {}\n"},
        {"run_vc": "true", "run_bn": "false", "run_all": "false"},
    ),
    (
        {"crates/vc/foo/Cargo.toml": "[package]\n"},
        {"run_vc": "true", "run_bn": "false", "run_all": "false"},
    ),
    (
        {"crates/bn/a.rs": "a\n"},
        {"run_vc": "false", "run_bn": "true", "run_all": "false"},
    ),
    (
        {"crates/vc/a.rs": "a\n", "crates/bn/b.rs": "b\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "false"},
    ),
    (
        {"crates/common/a.rs": "a\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"crates/tools/a.rs": "a\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"Cargo.toml": "[workspace]\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"Cargo.lock": "# lock\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"deny.toml": "x\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {".cargo/config.toml": "x\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"proto/a.proto": "x\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"scripts/a.sh": "x\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {".github/workflows/ci.yml": "x\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {".gitleaks.toml": "x\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {".gitleaks-extra.toml": "x\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"Makefile": "all:\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"docs/readme.md": "x\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"crates/vc-extra/a.rs": "a\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
    (
        {"crates/vc/a.rs": "a\n", "Makefile": "all:\n"},
        {"run_vc": "true", "run_bn": "true", "run_all": "true"},
    ),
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


def _parse(stdout: str) -> dict[str, str]:
    lines = [line for line in stdout.splitlines() if line]
    assert len(lines) == len(KEYS), stdout
    keys: dict[str, str] = {}
    for line in lines:
        key, value = line.split("=", 1)
        assert key not in keys, stdout
        keys[key] = value
    assert tuple(keys) == KEYS, stdout
    for value in keys.values():
        assert value in {"true", "false"}, stdout
    all_selected = keys["run_all"] == "true"
    assert keys["run_vc"] == ("true" if all_selected or keys["run_vc"] == "true" else "false")
    if all_selected:
        assert keys["run_vc"] == "true"
        assert keys["run_bn"] == "true"
    assert keys["vc_selected"] == keys["run_vc"]
    assert keys["bn_selected"] == keys["run_bn"]
    return keys


def _run_area(repo: Path, *args: str, output: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, **GIT_ENV}
    if output is not None:
        env["GITHUB_OUTPUT"] = str(output)
    return subprocess.run(
        [_bash4(), str(AREA), *args],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def _selected(flags: dict[str, str]) -> dict[str, str]:
    """Add the two selected flags. `run_all` selects both areas."""
    run_all = flags["run_all"] == "true"
    return {
        **flags,
        "vc_selected": "true" if run_all or flags["run_vc"] == "true" else "false",
        "bn_selected": "true" if run_all or flags["run_bn"] == "true" else "false",
    }


@pytest.mark.parametrize(("files", "flags"), PULL_CASES)
def test_pull_request_paths_select_the_area(tmp_path: Path, files: dict[str, str], flags: dict[str, str]):
    repo = tmp_path / "repo"
    base = _init(repo)
    head = _commit(repo, files)
    proc = _run_area(repo, "--event", "pull_request", "--base", base, "--head", head)
    assert proc.returncode == 0, proc.stderr
    assert _parse(proc.stdout) == _selected(flags)


def test_deleted_beacon_node_file_selects_the_beacon_node(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "develop")
    path = repo / "crates" / "bn" / "a.rs"
    path.parent.mkdir(parents=True)
    path.write_text("a\n", encoding="utf-8")
    _git(repo, "add", "crates/bn/a.rs")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    path.unlink()
    _git(repo, "add", "--", "crates/bn/a.rs")
    _git(repo, "commit", "-q", "-m", "delete")
    head = _git(repo, "rev-parse", "HEAD")
    proc = _run_area(repo, "--event", "pull_request", "--base", base, "--head", head)
    assert proc.returncode == 0, proc.stderr
    assert _parse(proc.stdout)["bn_selected"] == "true"
    assert _parse(proc.stdout)["run_all"] == "false"
    assert _parse(proc.stdout)["vc_selected"] == "false"


def test_rename_from_a_shared_path_selects_every_job(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "develop")
    (repo / "Makefile").write_text("all:\n", encoding="utf-8")
    _git(repo, "add", "Makefile")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "crates" / "vc").mkdir(parents=True)
    _git(repo, "mv", "Makefile", "crates/vc/was-make")
    _git(repo, "commit", "-q", "-m", "rename")
    head = _git(repo, "rev-parse", "HEAD")
    proc = _run_area(repo, "--event", "pull_request", "--base", base, "--head", head)
    assert proc.returncode == 0, proc.stderr
    assert _parse(proc.stdout)["run_all"] == "true"


def test_empty_diff_selects_every_job(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init(repo)
    proc = _run_area(repo, "--event", "pull_request", "--base", base, "--head", base)
    assert proc.returncode == 0, proc.stderr
    assert _parse(proc.stdout)["run_all"] == "true"


def test_missing_base_selects_every_job(tmp_path: Path):
    repo = tmp_path / "repo"
    _init(repo)
    proc = _run_area(
        repo,
        "--event",
        "pull_request",
        "--base",
        "0123456789abcdef0123456789abcdef01234567",
        "--head",
        "HEAD",
    )
    assert proc.returncode == 0, proc.stderr
    assert _parse(proc.stdout)["run_all"] == "true"


def test_shallow_clone_selects_every_job(tmp_path: Path):
    repo = tmp_path / "src"
    base = _init(repo)
    head = _commit(repo, {"crates/vc/a.rs": "a\n"})
    shallow = tmp_path / "shallow"
    cloned = subprocess.run(
        ["git", "clone", "--depth", "1", "--no-local", str(repo), str(shallow)],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, **GIT_ENV},
    )
    assert cloned.returncode == 0, cloned.stderr
    assert _git(shallow, "cat-file", "-e", f"{head}^{{commit}}") == ""
    missing = subprocess.run(
        ["git", "-C", str(shallow), "cat-file", "-e", f"{base}^{{commit}}"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert missing.returncode != 0
    proc = _run_area(shallow, "--event", "pull_request", "--base", base, "--head", head)
    assert proc.returncode == 0, proc.stderr
    assert _parse(proc.stdout)["run_all"] == "true"


def test_directory_that_is_not_a_checkout_selects_every_job(tmp_path: Path):
    proc = _run_area(tmp_path, "--event", "pull_request", "--base", "HEAD", "--head", "HEAD")
    assert proc.returncode == 0, proc.stderr
    assert _parse(proc.stdout)["run_all"] == "true"


@pytest.mark.parametrize("ref", ["refs/heads/develop", "refs/heads/main", "refs/heads/feature"])
def test_push_selects_every_job(tmp_path: Path, ref: str):
    repo = tmp_path / "repo"
    base = _init(repo)
    head = _commit(repo, {"crates/vc/a.rs": "a\n"})
    proc = _run_area(
        repo,
        "--event",
        "push",
        "--ref",
        ref,
        "--base",
        base,
        "--head",
        head,
    )
    assert proc.returncode == 0, proc.stderr
    assert _parse(proc.stdout)["run_all"] == "true"


def test_unknown_event_selects_every_job(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init(repo)
    head = _commit(repo, {"crates/vc/a.rs": "a\n"})
    proc = _run_area(repo, "--event", "workflow_dispatch", "--base", base, "--head", head)
    assert proc.returncode == 0, proc.stderr
    assert _parse(proc.stdout)["run_all"] == "true"


def test_github_output_matches_stdout(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init(repo)
    head = _commit(repo, {"crates/bn/a.rs": "a\n"})
    output = tmp_path / "github-output"
    proc = _run_area(
        repo,
        "--event",
        "pull_request",
        "--base",
        base,
        "--head",
        head,
        output=output,
    )
    assert proc.returncode == 0, proc.stderr
    assert output.read_text(encoding="utf-8") == proc.stdout


def test_unknown_argument_fails(tmp_path: Path):
    repo = tmp_path / "repo"
    _init(repo)
    proc = _run_area(repo, "--nope")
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


def test_system_bash_3_reexecs_homebrew_bash(tmp_path: Path):
    system = Path("/bin/bash")
    homebrew = Path("/opt/homebrew/bin/bash")
    if not system.is_file() or not homebrew.is_file():
        pytest.skip("this check needs macOS bash 3.2 and Homebrew bash")
    if _bash_major(str(system)) is None or _bash_major(str(system)) >= 4:
        pytest.skip("system bash is already 4 or newer")
    repo = tmp_path / "repo"
    base = _init(repo)
    head = _commit(repo, {"crates/vc/a.rs": "a\n"})
    proc = subprocess.run(
        [
            str(system),
            str(AREA),
            "--event",
            "pull_request",
            "--base",
            base,
            "--head",
            head,
        ],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, **GIT_ENV},
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert _parse(proc.stdout)["vc_selected"] == "true"
    assert _parse(proc.stdout)["run_all"] == "false"


@pytest.mark.parametrize(
    ("changes", "work", "code"),
    [
        ("success", "success", 0),
        ("success", "skipped", 0),
        ("success", "failure", 1),
        ("success", "cancelled", 1),
        ("failure", "skipped", 1),
        ("failure", "success", 1),
        ("success", "", 1),
        ("", "", 1),
        ("success", "SUCCESS", 1),
    ],
)
def test_required_check_result(changes: str, work: str, code: int):
    proc = subprocess.run(
        [_bash4(), str(RESULT), changes, work],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == code, proc.stderr


def test_result_bash3_fails_when_the_reexec_binary_is_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    system = Path("/bin/bash")
    if not system.is_file() or _bash_major(str(system)) is None or _bash_major(str(system)) >= 4:
        pytest.skip("this check needs bash 3")
    monkeypatch.setenv("CI_AREA_BASH4", str(tmp_path / "missing-bash"))
    proc = subprocess.run(
        [str(system), str(RESULT), "success", "success"],
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "CI_AREA_BASH4": str(tmp_path / "missing-bash")},
    )
    assert proc.returncode == 1
    assert "bash 4 or newer is required" in proc.stderr


def _workflow() -> dict:
    return yaml.safe_load(CI.read_text(encoding="utf-8"))


# The name is the required check. The work job can be skipped.
# `pull_request` is true when the reporter runs only on a pull request.
REPORTERS = [
    ("check-result", "Check", "check", False),
    ("test-result", "Test (all features)", "test-all-features", False),
    ("coverage-result", "Coverage", "coverage", True),
    ("arch-result", "Architecture Gates", "arch-gates", True),
    ("spec-result", "Spec Vectors", "spec-vectors", True),
    ("scripts-result", "Scripts", "scripts", True),
    ("bn-result", "Check (beacon node)", "bn-check", False),
]

VC_JOBS = (
    "check",
    "test-all-features",
    "coverage",
    "arch-gates",
    "spec-vectors",
    "trace-e2e",
)
PR_ONLY_VC = {"coverage", "arch-gates", "spec-vectors", "trace-e2e"}


def test_changes_job_reads_a_full_clone_and_publishes_the_area():
    job = _workflow()["jobs"]["changes"]
    assert "if" not in job
    assert job["timeout-minutes"] == 10
    outputs = job["outputs"]
    for key in KEYS:
        assert outputs[key] == f"${{{{ steps.area.outputs.{key} }}}}"
    checkout = next(step for step in job["steps"] if "uses" in step)
    assert checkout["with"]["fetch-depth"] == 0
    assert checkout["with"]["persist-credentials"] is False
    step = next(step for step in job["steps"] if step.get("id") == "area")
    assert step["run"] == "scripts/ci-area.sh"
    env = step["env"]
    assert env["CI_EVENT_NAME"] == "${{ github.event_name }}"
    assert env["CI_BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
    assert env["CI_HEAD_SHA"] == "${{ github.sha }}"
    assert env["CI_REF"] == "${{ github.ref }}"


# These jobs compile, lint, test, or apply architecture gates, or they run
# the shared spec-vector cache. A beacon-node pull request runs them too.
# Coverage and the trace job stay on the validator-client area.
COMPILE_JOBS = {"check", "test-all-features", "arch-gates"}
BOTH_AREA_JOBS = COMPILE_JOBS | {"spec-vectors"}


@pytest.mark.parametrize("job_id", VC_JOBS)
def test_validator_client_jobs_run_only_when_that_area_is_selected(job_id: str):
    job = _workflow()["jobs"][job_id]
    assert job["needs"] == "changes"
    condition = job["if"]
    assert "needs.changes.outputs.vc_selected == 'true'" in condition
    if job_id in BOTH_AREA_JOBS:
        assert "needs.changes.outputs.bn_selected == 'true'" in condition
    else:
        assert "bn_selected" not in condition
    if job_id in PR_ONLY_VC:
        assert "github.event_name == 'pull_request'" in condition
    else:
        assert "pull_request" not in condition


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


def test_scripts_job_runs_on_every_pull_request():
    job = _workflow()["jobs"]["scripts"]
    assert job["needs"] == "changes"
    assert job["if"] == "github.event_name == 'pull_request'"
    body = "\n".join(str(step.get("run", "")) for step in job["steps"])
    assert "cargo" not in body.lower()
    assert "scripts/ci-area.sh" in body
    assert "scripts/check-dep-cycles.sh" in body


def test_secret_scan_has_no_path_filter():
    job = _workflow()["jobs"]["secret-scan"]
    assert "if" not in job
    assert "needs" not in job


def test_credential_root_tests_job_is_privileged_and_bn_scoped():
    """The node-key root job is privileged and runs only that crate.

    The beacon-node path filter selects it. The container is digest-pinned.
    The toolchain is stable. The job does not use the eth-swarm Rust image
    or a rust-toolchain.toml file.
    """
    jobs = _workflow()["jobs"]
    assert "credential-root-tests" in jobs
    job = jobs["credential-root-tests"]
    assert job["needs"] == "changes"
    assert job["if"] == "needs.changes.outputs.bn_selected == 'true'"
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


def test_vc_bn_e2e_runs_for_either_area():
    job = _workflow()["jobs"]["vc-bn-e2e"]
    assert job["needs"] == "changes"
    assert job["runs-on"] == "ubuntu-latest"
    assert job["if"] == (
        "needs.changes.outputs.vc_selected == 'true' || "
        "needs.changes.outputs.bn_selected == 'true'"
    )
    assert isinstance(job["timeout-minutes"], int) and job["timeout-minutes"] > 0
    assert "permissions" not in job
    assert "pull_request" not in job["if"]
    runs = [str(step.get("run", "")).strip() for step in job["steps"]]
    cargo = [run for run in runs if run.startswith("cargo")]
    assert cargo == ["cargo nextest run -p vc-bn-e2e --locked"]
    assert all("--locked" in run for run in cargo)


def test_beacon_node_job_runs_the_cycle_check():
    job = _workflow()["jobs"]["bn-check"]
    assert job["needs"] == "changes"
    assert job["if"] == "needs.changes.outputs.bn_selected == 'true'"
    assert isinstance(job["timeout-minutes"], int) and job["timeout-minutes"] > 0
    runs = [str(step.get("run", "")).strip() for step in job["steps"]]
    assert "cargo fmt --all -- --check" in runs
    assert "bash scripts/check-dep-cycles.sh" in runs
    text = CI.read_text(encoding="utf-8")
    assert text.count("bash scripts/check-dep-cycles.sh") == 1


@pytest.mark.parametrize(("job_id", "name", "work", "pull_request"), REPORTERS)
def test_required_check_reports_on_every_pull_request(job_id, name, work, pull_request):
    jobs = _workflow()["jobs"]
    job = jobs[job_id]
    assert job["name"] == name
    assert job["needs"] == ["changes", work]
    assert jobs[work]["name"] != name
    if pull_request:
        assert job["if"] == "always() && !cancelled() && github.event_name == 'pull_request'"
    else:
        assert job["if"] == "always() && !cancelled()"
    step = next(step for step in job["steps"] if step.get("run"))
    assert step["run"] == 'scripts/ci-area-result.sh "$CHANGES_RESULT" "$WORK_RESULT"'
    assert step["env"]["CHANGES_RESULT"] == "${{ needs.changes.result }}"
    assert step["env"]["WORK_RESULT"] == f"${{{{ needs.{work}.result }}}}"
    checkout = next(step for step in job["steps"] if str(step.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False


def test_trace_job_is_not_a_required_check():
    """The trace job says it is not a required check. A skip does not need a reporter."""
    jobs = _workflow()["jobs"]
    assert "trace-result" not in jobs
    assert jobs["trace-e2e"]["name"] == "Trace continuity (end to end)"


def test_a_new_push_to_a_pull_request_cancels_the_old_ci_run():
    """The group of a pull request is its number.

    A push run has a group of its own: GitHub also cancels a waiting run when a
    newer run joins the group, so `cancel-in-progress: false` is not sufficient.
    """
    assert _workflow()["concurrency"] == {
        "group": "ci-${{ github.event.pull_request.number || github.run_id }}",
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
    }
