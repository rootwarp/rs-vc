"""The engine-gate job fails when an expected case is missing.

Dropping one cell from a passing event log makes the checker exit non-zero.
The same log with every expected name passing exits 0. The cases file and
the checker agree on the eight matrix cells and the 5.21 fault tests.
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

import engine_gate_check  # noqa: E402

CASES = ROOT / "scripts" / "engine_gate_cases.txt"
SCRIPT = ROOT / "scripts" / "engine_gate.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

CELLS = (
    ("cell", "valid_full_head", "VALID x head FULL"),
    ("cell", "invalid_moves_head_to_empty", "INVALID x head FULL"),
    ("cell", "syncing_stays_optimistic", "SYNCING x head FULL"),
    ("cell", "accepted_stays_optimistic", "ACCEPTED x head FULL"),
    ("cell", "valid_empty_head", "VALID x head EMPTY"),
    ("cell", "invalid_empty_head", "INVALID x head EMPTY"),
    ("cell", "syncing_empty_head", "SYNCING x head EMPTY"),
    ("cell", "accepted_empty_head", "ACCEPTED x head EMPTY"),
)

FAULTS = (
    ("fault", "minus_38005_no_downgrade", "5.21a"),
    ("fault", "jwt_skew_59s_ok_61s_rejected", "5.21a"),
    ("fault", "jwt_bad_key_fails", "5.21a"),
    ("fault", "timeout_waits_full", "5.21a"),
    ("fault", "el_offline_sets_flag_and_206", "5.21a"),
    ("fault", "only_ok_counts_as_an_answer", "5.21a"),
    ("fault", "status_and_error_are_exclusive", "5.21a"),
    ("fault", "stale_generation_dropped", "5.21a"),
    ("fault", "capability_gate_refuses_missing_methods", "5.21a"),
    ("fault", "lvh_prunes_descendants", "5.21b"),
    ("fault", "lvh_null_invalidates_only_block", "5.21b"),
    ("fault", "malformed_not_verified", "5.21b"),
    ("fault", "contradictory_invalid_wins", "5.21b"),
    ("fault", "finalized_never_invalidated", "5.21b"),
    ("fault", "fcu_resent_after_invalidation", "5.21b"),
    ("fault", "unknown_lvh_keeps_the_justified_ancestor", "5.21b"),
    ("fault", "unknown_or_zero_lvh_stops_at_finality", "5.21b"),
)


def _events(names: list[str], *, drop: str = "", fail: str = "") -> str:
    lines = []
    for name in names:
        if name == drop:
            continue
        event = "failed" if name == fail else "ok"
        lines.append(
            json.dumps(
                {"type": "test", "event": event, "name": f"cl-chain::engine_invalid${name}"}
            )
        )
    return "\n".join(lines) + "\n"


def _run_check(tmp_path: Path, events: str, *extra: str) -> subprocess.CompletedProcess[str]:
    path = tmp_path / "events.jsonl"
    path.write_text(events, encoding="utf-8")
    out = tmp_path / "out"
    env = os.environ.copy()
    # The tables of these tests must not go into the summary of the CI job.
    env.pop("GITHUB_STEP_SUMMARY", None)
    env["ENGINE_GATE_OUT"] = str(out)
    env["ENGINE_GATE_SHA"] = "deadbeef"
    return subprocess.run(
        ["bash", str(SCRIPT), "--check", str(path), *extra],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cases_are_the_eight_cells_and_the_fault_tests() -> None:
    assert engine_gate_check.REQUIRED == CELLS + FAULTS
    rows = engine_gate_check.load_cases(CASES)
    assert [row.row() for row in rows] == list(CELLS + FAULTS)
    cells = [row for row in rows if row.kind == "cell"]
    assert len(cells) == 8
    assert {row.label for row in cells} == {
        "VALID x head FULL",
        "INVALID x head FULL",
        "SYNCING x head FULL",
        "ACCEPTED x head FULL",
        "VALID x head EMPTY",
        "INVALID x head EMPTY",
        "SYNCING x head EMPTY",
        "ACCEPTED x head EMPTY",
    }


def test_a_dropped_cell_row_is_rejected(tmp_path: Path) -> None:
    kept = [row for row in engine_gate_check.load_cases(CASES) if row.name != "valid_empty_head"]
    try:
        engine_gate_check.require_complete(kept)
    except engine_gate_check.CasesError as err:
        assert "valid_empty_head" in str(err)
    else:
        raise AssertionError("a cases file without valid_empty_head must be rejected")

    short = tmp_path / "cases.txt"
    short.write_text(
        "\n".join("\t".join(row) for row in CELLS + FAULTS if row[1] != "syncing_empty_head")
        + "\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "engine_gate_check.py"), "--cases", str(short), "--filter"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "syncing_empty_head" in proc.stderr


def test_check_passes_when_every_expected_name_passed(tmp_path: Path) -> None:
    names = [name for _, name, _ in CELLS + FAULTS]
    proc = _run_check(tmp_path, _events(names))
    assert proc.returncode == 0, proc.stderr
    assert "deadbeef" in proc.stdout
    assert "| missing |" not in proc.stdout
    assert proc.stderr == ""


def test_check_fails_when_a_cell_is_missing(tmp_path: Path) -> None:
    """Red: drop valid_empty_head from a passing log and the gate check fails."""
    names = [name for _, name, _ in CELLS + FAULTS]
    proc = _run_check(tmp_path, _events(names, drop="valid_empty_head"))
    assert proc.returncode != 0
    assert "missing: valid_empty_head" in proc.stderr
    assert "deadbeef" in proc.stdout
    assert "| missing | cell | VALID x head EMPTY | `valid_empty_head` |" in proc.stdout


def test_check_fails_when_a_case_failed(tmp_path: Path) -> None:
    names = [name for _, name, _ in CELLS + FAULTS]
    proc = _run_check(tmp_path, _events(names, fail="timeout_waits_full"))
    assert proc.returncode != 0
    assert "failed: timeout_waits_full" in proc.stderr


def test_a_longer_name_does_not_cover_a_cell(tmp_path: Path) -> None:
    names = [name for _, name, _ in CELLS + FAULTS]
    text = _events(names).replace(
        "cl-chain::engine_invalid$valid_full_head",
        "cl-chain::engine_invalid$not_valid_full_head",
        1,
    )
    proc = _run_check(tmp_path, text)
    assert proc.returncode != 0
    assert "missing: valid_full_head" in proc.stderr


def test_junit_failure_and_skip_are_not_passes(tmp_path: Path) -> None:
    cases = []
    for _, name, _ in CELLS + FAULTS:
        if name == "jwt_bad_key_fails":
            cases.append(f'<testcase name="{name}"><failure message="no"/></testcase>')
        elif name == "accepted_empty_head":
            cases.append(f'<testcase name="{name}"><skipped/></testcase>')
        else:
            cases.append(f'<testcase name="{name}"/>')
    xml = "<testsuite>" + "".join(cases) + "</testsuite>"
    proc = _run_check(tmp_path, xml)
    assert proc.returncode != 0
    assert "failed: jwt_bad_key_fails" in proc.stderr
    assert "ignored: accepted_empty_head" in proc.stderr


def test_a_list_without_results_does_not_pass(tmp_path: Path) -> None:
    suites = {
        "suites": [
            {
                "tests": [
                    {"name": name, "filter-match": True, "ignored": False}
                    for _, name, _ in CELLS + FAULTS
                ]
            }
        ]
    }
    proc = _run_check(tmp_path, json.dumps(suites))
    assert proc.returncode != 0
    assert "no result: valid_full_head" in proc.stderr

    listed = tmp_path / "listed.json"
    listed.write_text(json.dumps(suites), encoding="utf-8")
    out = tmp_path / "present.md"
    rc = engine_gate_check.main(
        [
            "--cases",
            str(CASES),
            "--events",
            str(listed),
            "--sha",
            "deadbeef",
            "--summary",
            str(out),
            "--require",
            "present",
        ]
    )
    assert rc == 0
    suites["suites"][0]["tests"] = [
        test for test in suites["suites"][0]["tests"] if test["name"] != "invalid_empty_head"
    ]
    listed.write_text(json.dumps(suites), encoding="utf-8")
    rc = engine_gate_check.main(
        [
            "--cases",
            str(CASES),
            "--events",
            str(listed),
            "--sha",
            "deadbeef",
            "--summary",
            str(out),
            "--require",
            "present",
        ]
    )
    assert rc != 0


def test_ignored_event_is_not_a_pass(tmp_path: Path) -> None:
    lines = []
    for _, name, _ in CELLS + FAULTS:
        event = "ignored" if name == "syncing_empty_head" else "ok"
        lines.append(json.dumps({"type": "test", "event": event, "name": name}))
    proc = _run_check(tmp_path, "\n".join(lines) + "\n")
    assert proc.returncode != 0
    assert "ignored: syncing_empty_head" in proc.stderr


def test_name_separators() -> None:
    assert engine_gate_check.name_matches(
        "cl-chain::engine_invalid$valid_full_head", "valid_full_head"
    )
    assert engine_gate_check.name_matches("engine_invalid::valid_full_head", "valid_full_head")
    assert engine_gate_check.name_matches("engine_invalid valid_full_head", "valid_full_head")
    assert not engine_gate_check.name_matches("not_valid_full_head", "valid_full_head")


def test_filter_names_every_case() -> None:
    rows = engine_gate_check.load_cases(CASES)
    expr = engine_gate_check.filter_expr(rows)
    for row in rows:
        assert f"test(={row.name})" in expr
    assert " or " in expr


def test_script_locks_cargo_and_leaves_the_job_count_unset() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "cargo nextest run --locked -p cl-chain -p cl-engine " in text
    assert "NEXTEST_EXPERIMENTAL_LIBTEST_JSON=1" in text
    assert "CARGO_BUILD_JOBS" not in text


def test_workflow_is_the_engine_gate_job() -> None:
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

    gate = next(step for step in job["steps"] if step.get("run") == "bash scripts/engine_gate.sh")
    assert "continue-on-error" not in gate
    assert "cargo" not in gate["run"]

    upload = next(
        step
        for step in job["steps"]
        if "uses" in step
        and action_name(step["uses"]) == "actions/upload-artifact"
        and step["with"]["name"] == "engine-gate"
    )
    assert upload["if"] == "always()"
    assert "continue-on-error" not in upload
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["path"] == "target/engine-gate/summary.md"
    assert upload["uses"].startswith("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9")

    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "shellcheck scripts/engine_gate.sh" in ci
