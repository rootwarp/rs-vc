"""Proto lint, baseline, and breaking checks.

The proto job installs buf 1.74.0 and runs the bash tests.
This file checks that job. It also runs the bash tests when that buf is on PATH.
A checkout without buf skips the bash tests. The proto job does not skip them.
The bash tests build their own git repositories, so a shallow checkout can run them.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
BREAKING = ROOT / "scripts" / "tests" / "buf-breaking-test.sh"
BASELINE = ROOT / "scripts" / "tests" / "check-proto-baseline-test.sh"

BUF_ACTION = "bufbuild/buf-action@37ac33d8960807670a6e9719080e885197b09cc6"
BUF_SHA256 = "92326d957d613712669fb55f9e4340946a8142a92120e09008459118778273d2"
BUF_SHA256_ARM64 = "d42b471501a85dbadb40062960492dd81ce5ca4e413f4133d514d3ae3c0af4df"
BUF_VERSION = "1.74.0"


def _workflow() -> dict:
    return yaml.safe_load(CI.read_text(encoding="utf-8"))


def _buf() -> str | None:
    buf = os.environ.get("BUF") or shutil.which("buf")
    if buf is None:
        return None
    path = Path(buf)
    if not path.is_absolute():
        path = Path.cwd() / path
    return str(path)


def _buf_version(buf: str) -> str:
    proc = subprocess.run([buf, "--version"], check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def test_workspace_registers_ethswarm_proto_at_0_9_0() -> None:
    """The crate is a member, and the workspace dependency pins version 0.9.0."""
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    assert "crates/bn/ethswarm-proto" in cargo["workspace"]["members"]
    dep = cargo["workspace"]["dependencies"]["ethswarm-proto"]
    assert dep["path"] == "crates/bn/ethswarm-proto"
    assert dep["version"] == "0.9.0"
    manifest = tomllib.loads(
        (ROOT / "crates/bn/ethswarm-proto/Cargo.toml").read_text(encoding="utf-8")
    )
    assert manifest["package"]["version"] == {"workspace": True}
    assert manifest["lints"] == {"workspace": True}
    ignored = manifest["package"]["metadata"]["cargo-machete"]["ignored"]
    assert ignored == ["prost", "tonic-prost"]


def test_proto_job_pins_buf_and_runs_the_gates() -> None:
    job = _workflow()["jobs"]["proto"]
    assert job["name"] == "Proto"
    assert job["timeout-minutes"] == 10
    assert "if" not in job
    checkout = next(step for step in job["steps"] if str(step.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False
    assert checkout["with"]["fetch-depth"] == 0
    text = CI.read_text(encoding="utf-8")
    assert f"uses: {BUF_ACTION} # v1.7.0" in text
    setup = next(step for step in job["steps"] if str(step.get("uses", "")).startswith("bufbuild/buf-action@"))
    assert setup["with"]["setup_only"] is True
    assert setup["with"]["version"] == BUF_VERSION
    assert setup["with"]["checksum"] == (
        "${{ runner.arch == 'ARM64' && '" + BUF_SHA256_ARM64 + "' || '" + BUF_SHA256 + "' }}"
    )
    runs = [str(step.get("run", "")).strip() for step in job["steps"]]
    assert "buf lint && buf build" in runs
    assert "bash scripts/buf-breaking.sh refs/remotes/origin/develop" in runs
    assert "bash scripts/check-proto-baseline.sh" in runs
    assert "bash scripts/tests/check-proto-baseline-test.sh" in runs
    assert "bash scripts/tests/buf-breaking-test.sh" in runs
    lint = next(step for step in job["steps"] if step.get("name") == "buf lint and build")
    assert lint["working-directory"] == "proto"


def test_scripts_job_shellchecks_the_proto_scripts() -> None:
    scripts = _workflow()["jobs"]["scripts"]["steps"]
    shell = next(item["run"] for item in scripts if item.get("name") == "Shellcheck")
    assert "shellcheck scripts/buf-breaking.sh scripts/check-proto-baseline.sh" in shell
    assert "shellcheck scripts/tests/check-proto-baseline-test.sh scripts/tests/buf-breaking-test.sh" in shell


def test_buf_breaking_script_covers_the_fallback_and_the_ref(tmp_path: Path) -> None:
    """Run the breaking tests when buf is installed.

    The cases use temp repositories. They do not need origin/develop.
    """
    buf = _buf()
    if buf is None:
        pytest.skip("buf is not installed; the proto job runs buf-breaking-test.sh")
    proc = subprocess.run(
        ["bash", str(BREAKING)],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "BUF": buf},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "missing buf.yaml uses the baseline" in proc.stdout
    assert "field delete fails against the ref" in proc.stdout


def test_proto_baseline_script_matches_buf_1_74_0(tmp_path: Path) -> None:
    """The committed image was built with buf 1.74.0."""
    buf = _buf()
    if buf is None or _buf_version(buf) != BUF_VERSION:
        pytest.skip("buf 1.74.0 is not on PATH; the proto job runs check-proto-baseline-test.sh")
    proc = subprocess.run(
        ["bash", str(BASELINE)],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "BUF": buf},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "signer.v2.proto edit does not move the baseline" in proc.stdout
