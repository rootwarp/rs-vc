"""Pass or fail of the AC8 chaos runs (issues 1569 and 1618).

Reads DIR/<run>/samples.jsonl, DIR/<run>/timing.json and DIR/<run>/churn.log
for 1epoch-1, 1epoch-2, 2epoch-1, 2epoch-2 and 2epoch1slot. Prints the
criteria tables. Exit 0 on a pass, 1 on a fail, 2 on a usage or archive error.

Peer-churn logs are A3 evidence. The evaluator checks that each run archived
one. The 1-epoch and 2-epoch pass criteria are the peer floor, Goodbye reason
3, the outage duration, and head lag within 2 epochs of restart_issued_at.
The 2 epochs + 1 slot run passes when cl-p2p sends Goodbye reason 3 or
/eth/v1/node/syncing reports is_syncing true, and peers recover to 90 percent
of the pre-fault level within 2 epochs of the node returning to head.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

RUNS = ("1epoch-1", "1epoch-2", "2epoch-1", "2epoch-2")
PLUS_SLOT_RUN = "2epoch1slot"
ALL_RUNS = RUNS + (PLUS_SLOT_RUN,)
PEER_FLOOR_NUM = 9
PEER_FLOOR_DEN = 10
MAX_HEAD_LAG = 2
RECOVERY_EPOCHS = 2


def load_samples(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as fh:
        for no, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path} line {no}: not JSON ({exc})") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path} line {no}: not an object")
            rows.append(row)
    if not rows:
        raise ValueError(f"{path}: no samples")
    return rows


def as_int(row: dict, key: str, path: Path) -> int:
    value = row.get(key)
    if type(value) is not int:
        raise ValueError(f"{path}: {key} is not an integer")
    return value


def as_number(row: dict, key: str, path: Path) -> float:
    value = row.get(key)
    if type(value) is bool or type(value) not in (int, float):
        raise ValueError(f"{path}: {key} is not a number")
    return float(value)


def as_bool(row: dict, key: str, path: Path) -> bool:
    value = row.get(key)
    if type(value) is not bool:
        raise ValueError(f"{path}: {key} is not a boolean")
    return value


def load_timing(path: Path) -> dict:
    if not path.is_file():
        raise ValueError(f"{path}: missing timing")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not JSON ({exc})") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: not an object")
    return doc


def epochs_of(name: str) -> int:
    return 1 if name.startswith("1epoch-") else 2


def peer_floor_ok(peers: int, pre: int) -> bool:
    if pre <= 0:
        return False
    return peers * PEER_FLOOR_DEN >= pre * PEER_FLOOR_NUM


def judge_run(directory: Path, name: str) -> tuple[bool, str, str, str]:
    samples = directory / name / "samples.jsonl"
    churn = directory / name / "churn.log"
    timing_path = directory / name / "timing.json"
    if not samples.is_file():
        return False, "missing", "missing", "missing"
    if not churn.is_file() or churn.stat().st_size == 0:
        return False, "missing churn", "missing churn", "missing churn"
    try:
        timing = load_timing(timing_path)
        rows = load_samples(samples)
    except ValueError:
        return False, "missing timing", "missing timing", "missing timing"
    epochs = timing.get("epochs")
    slot_secs = timing.get("slot_secs")
    slots_per_epoch = timing.get("slots_per_epoch")
    if epochs != epochs_of(name) or type(slot_secs) is not int or type(slots_per_epoch) is not int:
        return False, "bad timing", "bad timing", "bad timing"
    try:
        kill_at = as_number(timing, "kill_at", timing_path)
        restart = as_number(timing, "restart_issued_at", timing_path)
    except ValueError:
        return False, "bad timing", "bad timing", "bad timing"
    expected = epochs * slots_per_epoch * slot_secs
    duration = restart - kill_at
    duration_ok = (expected - slot_secs) <= duration <= (expected + slot_secs)
    if epochs == 2 and duration > (2 * slots_per_epoch * slot_secs + slot_secs):
        duration_ok = False
    recover_deadline = restart + RECOVERY_EPOCHS * slots_per_epoch * slot_secs
    peer_ok = True
    goodbye_ok = True
    lag_ok = False
    saw_outage = False
    saw_recover = False
    min_peers = None
    max_goodbye = 0
    best_lag = None
    for row in rows:
        peers = as_int(row, "peers", samples)
        pre = as_int(row, "pre_fault_peers", samples)
        goodbye = as_int(row, "goodbye3", samples)
        lag = as_int(row, "head_lag", samples)
        sampled_at = as_number(row, "sampled_at", samples)
        phase = row.get("phase")
        if not peer_floor_ok(peers, pre):
            peer_ok = False
        if min_peers is None or peers < min_peers:
            min_peers = peers
        if goodbye > max_goodbye:
            max_goodbye = goodbye
        if goodbye != 0:
            goodbye_ok = False
        if phase == "outage":
            saw_outage = True
        if phase == "recover":
            saw_recover = True
            if sampled_at <= recover_deadline:
                if best_lag is None or lag < best_lag:
                    best_lag = lag
                if lag <= MAX_HEAD_LAG:
                    lag_ok = True
    if not saw_outage or not saw_recover or not duration_ok:
        lag_ok = False
    ok = peer_ok and goodbye_ok and lag_ok and duration_ok and saw_outage and saw_recover
    peer_cell = f"{min_peers} {'PASS' if peer_ok else 'FAIL'}"
    goodbye_cell = f"{max_goodbye} {'PASS' if goodbye_ok else 'FAIL'}"
    lag_cell = f"{best_lag if best_lag is not None else 'none'} {'PASS' if lag_ok else 'FAIL'}"
    return ok, peer_cell, goodbye_cell, lag_cell


def judge_plus_slot(directory: Path) -> tuple[bool, str, str]:
    name = PLUS_SLOT_RUN
    samples = directory / name / "samples.jsonl"
    churn = directory / name / "churn.log"
    timing_path = directory / name / "timing.json"
    if not samples.is_file():
        return False, "missing", "missing"
    if not churn.is_file() or churn.stat().st_size == 0:
        return False, "missing churn", "missing churn"
    try:
        timing = load_timing(timing_path)
        rows = load_samples(samples)
    except ValueError:
        return False, "missing timing", "missing timing"
    epochs = timing.get("epochs")
    extra_slots = timing.get("extra_slots")
    slot_secs = timing.get("slot_secs")
    slots_per_epoch = timing.get("slots_per_epoch")
    recorded_outage_slots = timing.get("outage_slots")
    if (
        epochs != 2
        or extra_slots != 1
        or type(slot_secs) is not int
        or type(slots_per_epoch) is not int
    ):
        return False, "bad timing", "bad timing"
    outage_slots = 2 * slots_per_epoch + 1
    if recorded_outage_slots != outage_slots:
        return False, "bad timing", "bad timing"
    try:
        kill_at = as_number(timing, "kill_at", timing_path)
        restart = as_number(timing, "restart_issued_at", timing_path)
    except ValueError:
        return False, "bad timing", "bad timing"
    expected = outage_slots * slot_secs
    duration = restart - kill_at
    two_epochs = 2 * slots_per_epoch * slot_secs
    duration_ok = two_epochs < duration <= (expected + slot_secs)
    saw_outage = False
    saw_recover = False
    max_goodbye = 0
    saw_syncing = False
    head_at = None
    last_recover_at = None
    recovered_peers = None
    for row in rows:
        peers = as_int(row, "peers", samples)
        pre = as_int(row, "pre_fault_peers", samples)
        goodbye = as_int(row, "goodbye3", samples)
        lag = as_int(row, "head_lag", samples)
        sampled_at = as_number(row, "sampled_at", samples)
        syncing = as_bool(row, "is_syncing", samples)
        phase = row.get("phase")
        if phase == "outage":
            saw_outage = True
            if goodbye > max_goodbye:
                max_goodbye = goodbye
            if syncing:
                saw_syncing = True
        if phase == "recover":
            saw_recover = True
            last_recover_at = sampled_at
            if head_at is None and lag <= MAX_HEAD_LAG:
                head_at = sampled_at
            if head_at is not None:
                window_end = head_at + RECOVERY_EPOCHS * slots_per_epoch * slot_secs
                if sampled_at <= window_end and peer_floor_ok(peers, pre):
                    recovered_peers = peers if recovered_peers is None else max(recovered_peers, peers)
    signal_ok = max_goodbye > 0 or saw_syncing
    window_ok = False
    if head_at is not None and last_recover_at is not None:
        window_end = head_at + RECOVERY_EPOCHS * slots_per_epoch * slot_secs
        window_ok = last_recover_at + slot_secs >= window_end
    peer_ok = recovered_peers is not None and window_ok
    ok = signal_ok and peer_ok and duration_ok and saw_outage and saw_recover and head_at is not None
    if max_goodbye > 0:
        signal_cell = f"Goodbye {max_goodbye} PASS"
    elif saw_syncing:
        signal_cell = "is_syncing PASS"
    else:
        signal_cell = "none FAIL"
    peer_cell = (
        f"{recovered_peers if recovered_peers is not None else 'none'} "
        f"{'PASS' if peer_ok else 'FAIL'}"
    )
    return ok, signal_cell, peer_cell


def churn_paths(directory: Path) -> list[str]:
    paths = []
    for name in ALL_RUNS:
        paths.append(str(directory / name / "churn.log"))
    return paths


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: chaos_eval.py DIR", file=sys.stderr)
        return 2
    directory = Path(argv[1])
    sha_path = directory / "sha"
    if not sha_path.is_file():
        print(f"{sha_path}: missing commit SHA", file=sys.stderr)
        return 2
    sha = sha_path.read_text(encoding="utf-8").strip()
    print(f"commit SHA: {sha}")
    print()
    print("| Run | Peer floor | Goodbye reason 3 | Head lag | Result |")
    print("|---|---|---|---|---|")
    all_ok = True
    try:
        for name in RUNS:
            ok, peers, goodbye, lag = judge_run(directory, name)
            result = "PASS" if ok else "FAIL"
            if not ok:
                all_ok = False
            print(f"| {name} | {peers} | {goodbye} | {lag} | {result} |")
        print()
        print("| Run | Goodbye or is_syncing | Peer recovery | Result |")
        print("|---|---|---|---|")
        ok, signal, peers = judge_plus_slot(directory)
        result = "PASS" if ok else "FAIL"
        if not ok:
            all_ok = False
        print(f"| {PLUS_SLOT_RUN} | {signal} | {peers} | {result} |")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print()
    print("verdict: PASS" if all_ok else "verdict: FAIL")
    print("criteria: for the 1-epoch and 2-epoch runs, peer count stays at or above")
    print("90 percent of the pre-fault level; no Goodbye reason 3; head lag is at")
    print("most 2 slots within 2 epochs of restart.")
    print("criteria: for the 2 epochs + 1 slot run, cl-p2p sends Goodbye or")
    print("/eth/v1/node/syncing returns is_syncing true; peers recover to 90 percent")
    print("of the pre-fault level within 2 epochs of the node returning to head.")
    print("peer-churn evidence:")
    for path in churn_paths(directory):
        print(f"  {path}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
