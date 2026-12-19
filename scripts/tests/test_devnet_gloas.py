"""Contract tests for scripts/devnet_gloas.py (#1101). No live BN, no sockets."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import HANG_LIMIT_S

SCRIPT = Path(__file__).resolve().parents[1] / "devnet_gloas.py"
CHAIN = {
    "window": {"from_epoch": 1, "to_epoch": 2},
    "aggregate": {
        "by_status": {"active_ongoing": 1},
        "participation_rate": 1.0,
        "proposals": {"scheduled": 8, "included": 8, "missed": 0},
    },
    "validators": [{"sync": {"participation_rate": 1.0}}],
    "degradations": [],
}
METRICS = {
    'rvc_ptc_attestations_total{status="success"}': 100,
    'rvc_ptc_attestations_total{status="failed"}': 0,
    'rvc_ptc_duties_total{outcome="scheduled"}': 100,
    'rvc_ptc_duties_total{outcome="dropped"}': 0,
    "rvc_validators_slashed_total": 0,
    'rvc_slashing_protection_checks_total{result="blocked"}': 0,
}


def judge(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    log = str(tmp_path / "rvc.log")
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--run-dir", str(tmp_path), "--rvc-log", log],
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_LIMIT_S,
    )


def run(tmp_path: Path, *, before=None, after=None, metrics=None, starts=1):
    docs = {
        "chain-before.json": before or CHAIN,
        "chain-after.json": after or CHAIN,
    }
    for name, doc in docs.items():
        (tmp_path / name).write_text(json.dumps(doc), encoding="utf-8")
    lines = [f"{key} {value}\n" for key, value in {**METRICS, **(metrics or {})}.items()]
    (tmp_path / "metrics-end.txt").write_text("".join(lines), encoding="utf-8")
    line = "2026-12-04T19:24:04Z  INFO rvc::cli: rvc starting version\n"
    (tmp_path / "rvc.log").write_text(line * starts, encoding="utf-8")
    proc = judge(tmp_path)
    out = tmp_path / "gloas.json"
    return proc, json.loads(out.read_text(encoding="utf-8")) if out.exists() else None


def failed(doc) -> list[str]:
    return [f"{c['phase']}:{c['check']}" for c in doc["checks"] if not c["pass"]]


def chain(**aggregate):
    doc = copy.deepcopy(CHAIN)
    doc["aggregate"].update(aggregate)
    return doc


def test_healthy_run_passes_each_duty_in_both_phases(tmp_path: Path):
    proc, doc = run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert doc["verdict"] == "pass"
    assert {(c["phase"], c["check"]) for c in doc["checks"]} == {
        ("before", "attestations"),
        ("before", "sync_messages"),
        ("before", "proposals"),
        ("after", "attestations"),
        ("after", "sync_messages"),
        ("after", "proposals"),
        ("after", "payload_attestations"),
        ("run", "slashable_events"),
        ("run", "no_restart"),
    }


@pytest.mark.parametrize("phase", ["before", "after"])
@pytest.mark.parametrize(
    ("bad", "check"),
    [
        (chain(participation_rate=0.9), "attestations"),
        (chain(participation_rate=None), "attestations"),
        (chain(proposals={"scheduled": 8, "included": 7, "missed": 1}), "proposals"),
        (chain(proposals={"scheduled": 0, "included": 0, "missed": 0}), "proposals"),
        # A failed block request leaves the proposal neither included nor missed.
        (chain(proposals={"scheduled": 8, "included": 0, "missed": 0}), "proposals"),
        (chain(proposals={"scheduled": 8, "included": 7, "missed": 0}), "proposals"),
        (chain(proposals={"scheduled": None, "included": 8, "missed": None}), "proposals"),
        ({**CHAIN, "validators": [{"sync": {"participation_rate": 0.5}}]}, "sync_messages"),
        ({**CHAIN, "validators": [{"sync": None}]}, "sync_messages"),
        # The rates of a window with missing epochs say nothing about those epochs.
        ({**CHAIN, "degradations": [{"metric": "attestation"}]}, "attestations"),
        ({**CHAIN, "degradations": [{"metric": "sync"}]}, "sync_messages"),
    ],
)
def test_a_bad_duty_fails_only_its_phase(tmp_path: Path, phase, bad, check):
    proc, doc = run(tmp_path, **{phase: bad})
    assert proc.returncode == 4, proc.stderr
    assert failed(doc) == [f"{phase}:{check}"]


@pytest.mark.parametrize(
    "ptc",
    [
        # #1051: each duty was dropped before the signature.
        {"success": 0, "scheduled": 0, "dropped": 123},
        {"success": 90, "scheduled": 100, "dropped": 10},
        {"success": 0, "scheduled": 0, "dropped": 0},
    ],
)
def test_dropped_or_absent_payload_attestations_fail(tmp_path: Path, ptc):
    proc, doc = run(
        tmp_path,
        metrics={
            'rvc_ptc_attestations_total{status="success"}': ptc["success"],
            'rvc_ptc_duties_total{outcome="scheduled"}': ptc["scheduled"],
            'rvc_ptc_duties_total{outcome="dropped"}': ptc["dropped"],
        },
    )
    assert proc.returncode == 4
    assert failed(doc) == ["after:payload_attestations"]


@pytest.mark.parametrize(
    "key",
    ["rvc_validators_slashed_total", 'rvc_slashing_protection_checks_total{result="blocked"}'],
)
def test_a_slashable_event_fails(tmp_path: Path, key):
    proc, doc = run(tmp_path, metrics={key: 1})
    assert proc.returncode == 4
    assert failed(doc) == ["run:slashable_events"]


def test_a_slashed_validator_on_chain_fails(tmp_path: Path):
    proc, doc = run(tmp_path, after=chain(by_status={"active_slashed": 1}))
    assert proc.returncode == 4
    assert failed(doc) == ["run:slashable_events"]


def test_a_second_start_in_the_log_is_a_restart(tmp_path: Path):
    proc, doc = run(tmp_path, starts=2)
    assert proc.returncode == 4
    assert failed(doc) == ["run:no_restart"]


@pytest.mark.parametrize(
    "name", ["chain-before.json", "chain-after.json", "metrics-end.txt", "rvc.log"]
)
def test_a_missing_input_is_an_error_and_not_a_pass(tmp_path: Path, name: str):
    run(tmp_path)
    (tmp_path / name).unlink()
    (tmp_path / "gloas.json").unlink()
    proc = judge(tmp_path)
    assert proc.returncode == 1
    assert proc.stderr.startswith("devnet_gloas.py: ")
    assert name in proc.stderr
    assert not (tmp_path / "gloas.json").exists()


@pytest.mark.parametrize(
    "name", ["chain-before.json", "chain-after.json", "metrics-end.txt", "rvc.log"]
)
@pytest.mark.parametrize("kind", ["symlink", "fifo"])
def test_an_input_that_is_not_a_regular_file_is_refused(tmp_path: Path, name, kind):
    run(tmp_path)
    (tmp_path / "gloas.json").unlink()
    path = tmp_path / name
    if kind == "symlink":
        path.rename(tmp_path / "target")
        path.symlink_to(tmp_path / "target")
    else:
        path.unlink()
        os.mkfifo(path)
    proc = judge(tmp_path)
    assert proc.returncode == 1
    assert name in proc.stderr
    assert not (tmp_path / "gloas.json").exists()


@pytest.mark.parametrize("name", ["gloas.json", "gloas.tmp"])
def test_a_symlink_at_the_output_is_not_followed(tmp_path: Path, name):
    victim = tmp_path / "victim"
    victim.write_text("untouched", encoding="utf-8")
    (tmp_path / name).symlink_to(victim)
    run(tmp_path)
    assert victim.read_text(encoding="utf-8") == "untouched"


def test_the_verdict_file_is_private(tmp_path: Path):
    run(tmp_path)
    assert (tmp_path / "gloas.json").stat().st_mode & 0o777 == 0o600
