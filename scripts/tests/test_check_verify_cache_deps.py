"""cl-verify-cache stays a leaf.

state-transition, crypto-bls, and blst are dev-dependencies only.
Fixture cases are path-only and offline. The real workspace runs in the check
job, with `cargo tree --target all` and without CARGO_NET_OFFLINE. The Coverage
job caches host-target crates only, so an offline real-workspace run cannot
resolve every target.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
BASH_TEST = ROOT / "scripts" / "tests" / "check-verify-cache-deps.test.sh"
SCRIPT = ROOT / "scripts" / "check-verify-cache-deps.sh"
CI_STEP = (
    "bash scripts/tests/check-verify-cache-deps.test.sh && "
    "bash scripts/check-verify-cache-deps.sh"
)


def test_ci_runs_the_guard_without_forcing_offline() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    shell_lines = [line.strip() for line in text.splitlines() if "shellcheck " in line]
    assert any("scripts/check-verify-cache-deps.sh" in line for line in shell_lines)
    assert any("scripts/tests/check-verify-cache-deps.test.sh" in line for line in shell_lines)
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "check-verify-cache-deps" in line and line.strip().startswith("run:")
    ]
    assert run_lines == [f"run: {CI_STEP}"]
    assert "CARGO_NET_OFFLINE" not in run_lines[0]


def test_bash_fixtures_reject_normal_edges_without_the_real_workspace() -> None:
    env = {
        **os.environ,
        "CARGO_NET_OFFLINE": "true",
        "VERIFY_CACHE_DEPS_SKIP_REAL": "1",
    }
    proc = subprocess.run(
        ["bash", str(BASH_TEST)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "real workspace" not in proc.stdout
    assert "8 passed, 0 failed" in proc.stdout


def test_script_checks_the_normal_graph_on_every_target() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "-e normal --all-features --target all" in text
    assert "-e normal,build,dev" not in text
    assert "for name in state-transition crypto-bls blst" in text
    assert "package=cl-verify-cache" in text


def test_root_tests_job_runs_persist_as_root_on_stable() -> None:
    """The unprivileged root-tests job runs the snapshot owner checks.

    The container user is root. The toolchain is stable.
    The job does not use the rust:1.99.0 image or rust-toolchain.toml.
    """
    doc = yaml.safe_load(CI.read_text(encoding="utf-8"))
    jobs = doc["jobs"]
    job = jobs["root-tests"]
    assert job["needs"] == "changes"
    assert job["if"] == "needs.changes.outputs.level == 'full'"
    assert isinstance(job["timeout-minutes"], int) and job["timeout-minutes"] > 0
    assert job["env"]["ETHSWARM_ROOT_TESTS"] == "1"
    container = job["container"]
    image = str(container["image"])
    options = str(container["options"])
    assert "rust:1.99.0" not in image
    assert "rust-toolchain.toml" not in image
    assert "--user 0" in options
    assert "privileged" not in options
    runs = [str(step.get("run", "")) for step in job["steps"]]
    assert any("cargo test -p cl-verify-cache --test persist --locked" in run for run in runs)
    assert any("cargo test -p ipc --test peercred --locked" in run for run in runs)
    assert any("cargo test -p svc-runtime --locked" in run for run in runs)
    uses = [str(step.get("uses", "")) for step in job["steps"]]
    assert "./.github/actions/install-protoc" in uses
    create = next(run for run in runs if "useradd" in run)
    assert "for user in other chain api" in create
    assert '"ethswarm-$user"' in create
    assert "ETHSWARM_${upper}_UID" in create
    assert "ETHSWARM_${upper}_GID" in create
    assert all("CARGO_NET_OFFLINE" not in run for run in runs)
    assert all("rust-toolchain.toml" not in run for run in runs)
    assert all("rust:1.99.0" not in str(step) for step in job["steps"])
    toolchain = next(
        step
        for step in job["steps"]
        if str(step.get("uses", "")).startswith("dtolnay/rust-toolchain@")
    )
    assert toolchain["with"]["toolchain"] == "stable"
    checkout = next(
        step
        for step in job["steps"]
        if str(step.get("uses", "")).startswith("actions/checkout@")
    )
    assert checkout["with"]["persist-credentials"] is False
