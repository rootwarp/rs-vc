"""The checkpoint-gate job fails when an expected exit-3 case is missing.

Dropping one case from a passing event log makes the checker exit non-zero.
The same log with every expected name passing exits 0. The cases file and
the checkpoint-gate catalog agree on the sixteen exit-3 tests.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from test_workflow_hardening import action_name, iter_use_steps, load_workflow

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import gate_check  # noqa: E402

CASES = ROOT / "scripts" / "checkpoint_gate_cases.txt"
SCRIPT = ROOT / "scripts" / "checkpoint_gate.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

ROWS = (
    ("stale", "stale_plus_one_epoch", "stale (+1 epoch)"),
    ("bound", "inclusive_bound_passes", "inclusive bound"),
    ("network", "wrong_genesis_root", "wrong network"),
    ("digest", "wrong_fork_digest", "wrong fork digest"),
    ("mismatch", "provider_mismatch", "provider mismatch"),
    ("oversize", "over_512mib", "> 512 MiB"),
    ("boundary", "empty_boundary_starts", "empty boundary"),
    ("boundary", "non_empty_boundary_starts", "non-empty boundary"),
    ("interrupt", "crash_at_download", "interrupted install: download"),
    ("interrupt", "crash_at_verify", "interrupted install: verify"),
    ("interrupt", "crash_at_write", "interrupted install: write"),
    ("interrupt", "crash_at_before_swap", "interrupted install: before swap"),
    ("interrupt", "crash_at_after_swap", "interrupted install: after swap"),
    ("quarantine", "byte_budget", "quarantine byte budget"),
    ("quarantine", "time_budget", "quarantine time budget"),
    ("quarantine", "disk_floor", "quarantine disk budget"),
)


def _events(names: list[str], *, drop: str = "", fail: str = "") -> str:
    lines = []
    for name in names:
        if name == drop:
            continue
        event = "failed" if name == fail else "ok"
        lines.append(json.dumps({"type": "test", "event": event, "name": f"pkg${name}"}))
    return "\n".join(lines) + "\n"


def _run_check(tmp_path: Path, events: str) -> subprocess.CompletedProcess[str]:
    path = tmp_path / "events.jsonl"
    path.write_text(events, encoding="utf-8")
    out = tmp_path / "out"
    env = os.environ.copy()
    # The tables of these tests must not go into the summary of the CI job.
    env.pop("GITHUB_STEP_SUMMARY", None)
    env["CHECKPOINT_GATE_OUT"] = str(out)
    env["CHECKPOINT_GATE_SHA"] = "deadbeef"
    return subprocess.run(
        ["bash", str(SCRIPT), "--check", str(path)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cases_are_the_exit_3_tests() -> None:
    assert set(gate_check.gates()) == {"engine-gate", "da-gate", "checkpoint-gate"}
    assert gate_check.catalog("checkpoint-gate").required == ROWS
    rows = gate_check.load_cases(CASES, gate="checkpoint-gate")
    assert [row.row() for row in rows] == list(ROWS)
    assert {row.kind for row in rows} == {
        "stale",
        "bound",
        "network",
        "digest",
        "mismatch",
        "oversize",
        "boundary",
        "interrupt",
        "quarantine",
    }


def test_a_dropped_case_row_is_rejected(tmp_path: Path) -> None:
    kept = [
        row
        for row in gate_check.load_cases(CASES, gate="checkpoint-gate")
        if row.name != "inclusive_bound_passes"
    ]
    try:
        gate_check.require_complete(kept, ROWS)
    except gate_check.CasesError as err:
        assert "inclusive_bound_passes" in str(err)
    else:
        raise AssertionError("a cases file without inclusive_bound_passes must be rejected")

    short = tmp_path / "cases.txt"
    short.write_text(
        "\n".join("\t".join(row) for row in ROWS if row[1] != "disk_floor") + "\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "gate_check.py"),
            "--gate",
            "checkpoint-gate",
            "--cases",
            str(short),
            "--filter",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "disk_floor" in proc.stderr


def test_check_passes_when_every_expected_name_passed(tmp_path: Path) -> None:
    names = [name for _, name, _ in ROWS]
    proc = _run_check(tmp_path, _events(names))
    assert proc.returncode == 0, proc.stderr
    assert "deadbeef" in proc.stdout
    assert "| missing |" not in proc.stdout
    assert proc.stderr == ""


def test_check_fails_when_a_case_is_missing(tmp_path: Path) -> None:
    """Red: drop inclusive_bound_passes from a passing log and the gate check fails."""
    names = [name for _, name, _ in ROWS]
    proc = _run_check(tmp_path, _events(names, drop="inclusive_bound_passes"))
    assert proc.returncode != 0
    assert "missing: inclusive_bound_passes" in proc.stderr
    assert "deadbeef" in proc.stdout
    assert "| missing | bound | inclusive bound | `inclusive_bound_passes` |" in proc.stdout


def test_check_fails_when_a_case_failed(tmp_path: Path) -> None:
    names = [name for _, name, _ in ROWS]
    proc = _run_check(tmp_path, _events(names, fail="crash_at_after_swap"))
    assert proc.returncode != 0
    assert "failed: crash_at_after_swap" in proc.stderr


def test_a_longer_name_does_not_cover_a_case(tmp_path: Path) -> None:
    names = [name for _, name, _ in ROWS]
    text = _events(names).replace(
        "pkg$stale_plus_one_epoch",
        "pkg$not_stale_plus_one_epoch",
        1,
    )
    proc = _run_check(tmp_path, text)
    assert proc.returncode != 0
    assert "missing: stale_plus_one_epoch" in proc.stderr


def test_filter_names_every_case() -> None:
    rows = gate_check.load_cases(CASES, gate="checkpoint-gate")
    expr = gate_check.filter_expr(rows)
    for row in rows:
        assert f"test(={row.name})" in expr
    assert " or " in expr


def test_unknown_gate_is_rejected() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "gate_check.py"),
            "--gate",
            "not-a-gate",
            "--cases",
            str(CASES),
            "--filter",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "not-a-gate" in proc.stderr


def test_script_locks_cargo_and_leaves_the_job_count_unset() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "cargo nextest run --locked --all-features -p cl-sync -p cl-chain " in text
    assert "NEXTEST_EXPERIMENTAL_LIBTEST_JSON=1" in text
    assert "--gate checkpoint-gate" in text
    assert "CARGO_BUILD_JOBS" not in text


def test_workflow_is_the_checkpoint_gate_job() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    doc = load_workflow(text)
    assert "CARGO_BUILD_JOBS" not in text
    assert doc["permissions"] == {"contents": "read"}
    job = doc["jobs"]["gates"]
    assert "permissions" not in job
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["timeout-minutes"] >= 45
    assert "continue-on-error" not in job

    checkout = next(
        step for step in iter_use_steps(job) if action_name(step["uses"]) == "actions/checkout"
    )
    assert checkout["with"]["persist-credentials"] is False

    gate = next(step for step in job["steps"] if step.get("run") == "bash scripts/checkpoint_gate.sh")
    assert "continue-on-error" not in gate
    assert "cargo" not in gate["run"]

    upload = next(
        step
        for step in job["steps"]
        if "uses" in step
        and action_name(step["uses"]) == "actions/upload-artifact"
        and step["with"]["name"] == "checkpoint-gate"
    )
    assert upload["if"] == "always()"
    assert "continue-on-error" not in upload
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["path"] == "target/checkpoint-gate/summary.md"
    assert upload["uses"].startswith("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9")

    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "shellcheck scripts/checkpoint_gate.sh" in ci
