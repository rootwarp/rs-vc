"""The exit-8 job runs the Kurtosis script and keeps the log of the build SHA."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
SCRIPT = ROOT / "testing" / "kurtosis" / "exit8.sh"
CASES = ROOT / "scripts" / "exit8_cases.txt"


def _job() -> dict:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return doc["jobs"]["exit8"]


def test_the_cases_file_lists_the_three_exit_8_tests() -> None:
    rows = [
        line.split()
        for line in CASES.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    names = [row[1] for row in rows]
    assert names == ["per_ip_cap", "overall_cap", "anchor_mismatch"]


def test_the_exit8_job_runs_the_kurtosis_script() -> None:
    job = _job()
    assert job["if"] == "needs.changes.outputs.level == 'full'"
    runs = [str(step.get("run", "")) for step in job["steps"]]
    assert any("testing/kurtosis/exit8.sh" in run for run in runs)
    assert any("--preserve-env=PATH" in run for run in runs)
    assert any("kurtosis-cli_1.22.1_linux_${kurtosis_arch}.tar.gz" in run for run in runs)
    assert any("kurtosis_arch=amd64" in run for run in runs)
    assert any("kurtosis_arch=arm64" in run for run in runs)
    assert any(
        "05692f9ef8b00268f0c38f53c48885168f6d8d70c50b6417e0170df9fc63f400" in run
        for run in runs
    )
    assert any(
        "d0dc603bafc9faae853e89a7886c4d136c5af2e87661dbc312f1f09c02ea881f" in run
        for run in runs
    )
    uploads = [
        step
        for step in job["steps"]
        if str(step.get("uses", "")).startswith("actions/upload-artifact@")
    ]
    assert uploads, "the job uploads the exit-8 logs"
    assert uploads[0]["with"]["name"] == "exit8"
    assert "target/kurtosis/exit8" in str(uploads[0]["with"]["path"])


def test_full_ci_needs_the_exit8_job() -> None:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert "exit8" in doc["jobs"]["full-result"]["needs"]
    assert "exit8" in doc["jobs"]["fast-result"]["needs"]


def test_the_script_writes_the_build_sha() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "GITHUB_SHA" in text or "rev-parse HEAD" in text
    assert "summary.md" in text
