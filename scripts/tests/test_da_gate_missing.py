"""The da-gate job fails when an expected exit-6 case is missing.

Dropping one case from a passing event log makes the checker exit non-zero.
The same log with every expected name passing exits 0. The cases file and
the da-gate catalog agree on the eight exit-6 tests.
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

CASES = ROOT / "scripts" / "da_gate_cases.txt"
SCRIPT = ROOT / "scripts" / "da_gate.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

ROWS = (
    (
        "withhold",
        "withheld_column_envelope_never_accepted",
        "withheld columns, EMPTY-only",
    ),
    ("invalid-kzg", "sender_disconnected", "invalid KZG: disconnect"),
    ("invalid-kzg", "rotated_out", "invalid KZG: rotation"),
    ("invalid-kzg", "retried_elsewhere", "invalid KZG: retry elsewhere"),
    ("invalid-kzg", "da_candidate_cooldown", "invalid KZG: cooldown"),
    ("invalid-kzg", "no_scoring_change", "invalid KZG: score unchanged"),
    ("timeout", "timeout_never_promotes", "timeout never available"),
    ("ptc", "ptc_votes_do_not_mark_available", "PTC votes never available"),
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
    env["DA_GATE_OUT"] = str(out)
    env["DA_GATE_SHA"] = "deadbeef"
    return subprocess.run(
        ["bash", str(SCRIPT), "--check", str(path)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cases_are_the_exit_6_tests() -> None:
    assert set(gate_check.gates()) == {"engine-gate", "da-gate", "checkpoint-gate"}
    assert gate_check.catalog("da-gate").required == ROWS
    rows = gate_check.load_cases(CASES, gate="da-gate")
    assert [row.row() for row in rows] == list(ROWS)
    assert {row.kind for row in rows} == {"withhold", "invalid-kzg", "timeout", "ptc"}


def test_a_dropped_case_row_is_rejected(tmp_path: Path) -> None:
    kept = [row for row in gate_check.load_cases(CASES, gate="da-gate") if row.name != "timeout_never_promotes"]
    try:
        gate_check.require_complete(kept, ROWS)
    except gate_check.CasesError as err:
        assert "timeout_never_promotes" in str(err)
    else:
        raise AssertionError("a cases file without timeout_never_promotes must be rejected")

    short = tmp_path / "cases.txt"
    short.write_text(
        "\n".join("\t".join(row) for row in ROWS if row[1] != "sender_disconnected") + "\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "gate_check.py"),
            "--gate",
            "da-gate",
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
    assert "sender_disconnected" in proc.stderr


def test_check_passes_when_every_expected_name_passed(tmp_path: Path) -> None:
    names = [name for _, name, _ in ROWS]
    proc = _run_check(tmp_path, _events(names))
    assert proc.returncode == 0, proc.stderr
    assert "deadbeef" in proc.stdout
    assert "| missing |" not in proc.stdout
    assert proc.stderr == ""


def test_check_fails_when_a_case_is_missing(tmp_path: Path) -> None:
    """Red: drop ptc_votes_do_not_mark_available from a passing log and the gate check fails."""
    names = [name for _, name, _ in ROWS]
    proc = _run_check(tmp_path, _events(names, drop="ptc_votes_do_not_mark_available"))
    assert proc.returncode != 0
    assert "missing: ptc_votes_do_not_mark_available" in proc.stderr
    assert "deadbeef" in proc.stdout
    assert "| missing | ptc | PTC votes never available | `ptc_votes_do_not_mark_available` |" in proc.stdout


def test_check_fails_when_a_case_failed(tmp_path: Path) -> None:
    names = [name for _, name, _ in ROWS]
    proc = _run_check(tmp_path, _events(names, fail="retried_elsewhere"))
    assert proc.returncode != 0
    assert "failed: retried_elsewhere" in proc.stderr


def test_a_longer_name_does_not_cover_a_case(tmp_path: Path) -> None:
    names = [name for _, name, _ in ROWS]
    text = _events(names).replace(
        "pkg$withheld_column_envelope_never_accepted",
        "pkg$not_withheld_column_envelope_never_accepted",
        1,
    )
    proc = _run_check(tmp_path, text)
    assert proc.returncode != 0
    assert "missing: withheld_column_envelope_never_accepted" in proc.stderr


def test_filter_names_every_case() -> None:
    rows = gate_check.load_cases(CASES, gate="da-gate")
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
    assert (
        "cargo nextest run --locked --all-features -p cl-chain -p cl-p2p -p fork-choice "
        in text
    )
    assert "NEXTEST_EXPERIMENTAL_LIBTEST_JSON=1" in text
    assert "--gate da-gate" in text
    assert "CARGO_BUILD_JOBS" not in text


def test_workflow_is_the_da_gate_job() -> None:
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

    gate = next(step for step in job["steps"] if step.get("run") == "bash scripts/da_gate.sh")
    assert "continue-on-error" not in gate
    assert "cargo" not in gate["run"]

    upload = next(
        step
        for step in job["steps"]
        if "uses" in step
        and action_name(step["uses"]) == "actions/upload-artifact"
        and step["with"]["name"] == "da-gate"
    )
    assert upload["if"] == "always()"
    assert "continue-on-error" not in upload
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["path"] == "target/da-gate/summary.md"
    assert upload["uses"].startswith("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9")

    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "shellcheck scripts/da_gate.sh" in ci
