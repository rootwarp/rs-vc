"""Exit 1e of issue 1540: ARCH commit citation, disk exhaustion, and the run report.
Standard library only. Run with `python3 -I`.
"""
from __future__ import annotations

import json
import os
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

COMMIT = "99dff6b4272b905dfcfe6c104f6b9bf7938701ed"
FILL = "floor-fill.bin"
WINDOW = 1960
PRUNE_EPOCHS = 2
EPOCH_SECONDS = 48
TABLES = ("blocks", "states", "fc_snapshot", "envelopes", "columns", "column_roots", "column_links")
KINDS = ("blocks", "states", "fc_snapshots", "columns", "envelopes", "pending")
CAP_OF = {"blocks": "aggregate", "columns": "columns", "states": "states", "fc_snapshots": "fc_snapshots", "envelopes": "envelopes", "pending": "pending"}
def die(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)
def check_config(path: Path) -> None:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    commit = data.get("arch_7a_commit")
    if commit != COMMIT:
        die("the run config does not cite the ARCH §7a commit")
    if data.get("exit1e_window_epochs") != WINDOW:
        die("exit1e_window_epochs is not the exit 1e stall window")
    print(f"ARCH §7a commit {COMMIT}")
def fill_until_floor(run: Path, data_dir: Path) -> None:
    fill = data_dir / FILL
    data_dir.mkdir(parents=True, exist_ok=True)
    for _ in range(256):
        space = os.statvfs(data_dir)
        free = space.f_bavail * space.f_frsize
        total = space.f_blocks * space.f_frsize
        floor = max(10 * (1 << 30), total * 5 // 100)
        if free < floor:
            break
        chunk = min(1 << 30, max(free - floor + (1 << 20), 1 << 20))
        fd = os.open(fill, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            size = os.fstat(fd).st_size
            os.posix_fallocate(fd, size, chunk)
        finally:
            os.close(fd)
    for _ in range(60):
        if _floor_reached():
            (run / "exhaustion.json").write_text(json.dumps({"filled": True, "floor_reached": True}), encoding="utf-8")
            return
        time.sleep(2)
    die("import did not stop at disk exhaustion")
def clear_fill(run: Path) -> None:
    fill = Path("/var/lib/ethswarm-chain") / FILL
    if fill.exists():
        fill.unlink()
    (run / "fill-cleared").write_text("1\n", encoding="utf-8")
def _floor_reached() -> bool:
    try:
        text = urllib.request.urlopen("http://127.0.0.1:9102/metrics").read().decode()
    except OSError:
        return False
    for line in text.splitlines():
        if line.startswith("chain_disk_floor_reached ") and line.rsplit(" ", 1)[-1] not in {"0", "0.0"}:
            return True
    return False
def _samples(run: Path) -> list[dict]:
    return [json.loads(line) for line in (run / "samples.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
def _under_cap(row: dict) -> bool:
    caps = row.get("caps") or {}
    usage = row.get("usage") or {}
    for kind, cap_key in CAP_OF.items():
        cap = caps.get("aggregate" if kind == "blocks" else cap_key)
        if cap is None or int(usage.get(kind, 0)) > int(cap):
            return False
    return True
def _get(url: str) -> dict:
    with urllib.request.urlopen(url) as resp:
        return json.load(resp)
def _canon_states(ours: str) -> set[str]:
    head = _get(ours + "/eth/v1/beacon/headers/head")["data"]["root"]
    seen: set[str] = set()
    cur = head
    for _ in range(2048):
        try:
            header = _get(ours + "/eth/v1/beacon/headers/" + cur)
        except urllib.error.HTTPError as err:
            if err.code == 404:
                break
            raise
        seen.add(header["data"]["header"]["message"]["state_root"])
        parent = header["data"]["header"]["message"]["parent_root"]
        if parent == "0x" + "00" * 32 or parent in seen:
            break
        cur = parent
    return seen
def _side_pruned(run: Path) -> bool:
    ours = os.environ.get("EXIT9_API", "http://127.0.0.1:5052")
    side_path = run / "side-states"
    if not side_path.is_file():
        return False
    roots = [line.strip() for line in side_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not roots:
        return False
    canon = _canon_states(ours)
    for root in roots:
        if root in canon:
            continue
        try:
            urllib.request.urlopen(ours + "/eth/v1/beacon/states/" + root + "/root")
            return False
        except urllib.error.HTTPError as err:
            if err.code != 404:
                raise
        except OSError:
            return False
    return True
def recovery_ready(run: Path) -> None:
    samples = _samples(run)
    if not samples:
        die("the run has no sample for recovery")
    if not _under_cap(samples[-1]):
        die("usage is not under the cap after finality returns", 1)
    if not _side_pruned(run):
        die("the side branch is not pruned after finality returns", 1)
    (run / "recovery_complete").write_text("1\n", encoding="utf-8")
    print("recovery is complete")
def assert_exhaustion(run: Path) -> None:
    rows = [row for row in _samples(run) if row.get("phase") == "exhaustion"]
    if len(rows) < 2:
        die("the run has fewer than two disk-exhaustion samples")
    first, last = rows[0], rows[-1]
    if int((last.get("alerts") or {}).get("floor_reached", 0)) != 1:
        die("import is not stopped at disk exhaustion")
    if first.get("import", {}).get("head_slot") != last.get("import", {}).get("head_slot"):
        die("our node head advances while import is stopped")
    if first.get("head_a") == last.get("head_a") and first.get("head_b") == last.get("head_b"):
        die("the devnet heads do not advance while import is stopped")
    if first.get("finalized_served") is not True or last.get("finalized_served") is not True:
        die("finalized reads are not served while import is stopped")
    print("finalized reads served while import is stopped")
def evaluate(run: Path, report: Path) -> None:
    samples = _samples(run)
    fails: list[str] = []
    stall = [row for row in samples if row.get("phase") == "nonfinality"]
    exhaust = [row for row in samples if row.get("phase") == "exhaustion"]
    held = [row for row in samples if row.get("phase") in {"nonfinality", "exhaustion"}]
    if not stall:
        fails.append("the run has no non-finality sample")
    refusals = max((int(row.get("refusals", 0)) for row in stall), default=0)
    alerted = any(int((row.get("alerts") or {}).get("budget_reached", 0)) for row in stall)
    if refusals < 1:
        fails.append("new-branch objects are not IGNOREd at the budget")
    if not alerted:
        fails.append("the budget alert did not fire")
    start_final = stall[0].get("finalized_state_root") if stall else None
    start_ckpt = stall[0].get("checkpoint_state_root") if stall else None
    for row in held:
        if start_final and row.get("finalized_state_root") != start_final:
            fails.append("a finalized state was deleted or replaced")
            break
    for row in samples:
        if start_ckpt and row.get("checkpoint_state_root") != start_ckpt:
            fails.append("the trusted checkpoint was deleted or replaced")
            break
        if row.get("checkpoint_state_served") is not True:
            fails.append("the trusted checkpoint state is not served")
            break
        digest = row.get("checkpoint_anchor_hash")
        start_hash = samples[0].get("checkpoint_anchor_hash")
        if not digest:
            fails.append("a sample has no hash of the trusted checkpoint state")
            break
        if start_hash and digest != start_hash:
            fails.append("the trusted checkpoint was deleted or replaced")
            break
        if "tables" not in row or "db" not in row or "import_p99_s" not in row:
            fails.append("a sample has no table size, DB size or import p99")
            break
        tables = row.get("tables") or {}
        if any(name not in tables for name in TABLES):
            fails.append("a sample has no size for each MDBX table")
            break
    if len(exhaust) < 2:
        fails.append("the run has fewer than two disk-exhaustion samples")
    else:
        first, last = exhaust[0], exhaust[-1]
        if int((last.get("alerts") or {}).get("floor_reached", 0)) != 1:
            fails.append("import is not stopped at disk exhaustion")
        if first.get("import", {}).get("head_slot") != last.get("import", {}).get("head_slot"):
            fails.append("our node head advances while import is stopped")
        if first.get("head_a") == last.get("head_a") and first.get("head_b") == last.get("head_b"):
            fails.append("the devnet heads do not advance while import is stopped")
        if first.get("finalized_served") is not True or last.get("finalized_served") is not True:
            fails.append("finalized reads are not served while import is stopped")
    recovery = (run / "recovery_seconds").read_text(encoding="utf-8").strip() if (run / "recovery_seconds").is_file() else ""
    if not recovery.isdigit():
        fails.append("the run has no recovery time after finality returns")
    elif int(recovery) > PRUNE_EPOCHS * EPOCH_SECONDS:
        fails.append("recovery took longer than 2 epochs after finality returns")
    if not (run / "recovery_complete").is_file():
        fails.append("recovery did not finish: usage is not under the cap or the side branch is not pruned")
    resume = [row for row in samples if row.get("phase") == "resume"]
    if resume and not _under_cap(resume[-1]):
        fails.append("usage is not under the cap after recovery")
    extra = ["", "## Exit 1e", "", f"ARCH §7a commit: `{COMMIT}`", "", "## DB size per table", "", "| Epoch | Phase | " + " | ".join(TABLES) + " | store file | columns file | import p99 s |", "|---|---|" + "|".join("---" for _ in TABLES) + "|---|---|---|"]
    for row in samples:
        tables = row.get("tables") or {}
        db = row.get("db") or {}
        cells = [str(tables.get(name, 0)) for name in TABLES]
        extra.append(f"| {row.get('epoch')} | {row.get('phase')} | " + " | ".join(cells) + f" | {db.get('store', 0)} | {db.get('columns', 0)} | {row.get('import_p99_s', 0)} |")
    extra.extend(["", "## Unfinalized budget bytes", "", "These values are unfinalized budget bytes, not MDBX table sizes.", "", "| Epoch | Phase | " + " | ".join(KINDS) + " |", "|---|---|" + "|".join("---" for _ in KINDS) + "|"])
    for row in samples:
        usage = row.get("usage") or {}
        extra.append(f"| {row.get('epoch')} | {row.get('phase')} | " + " | ".join(str(usage.get(kind, 0)) for kind in KINDS) + " |")
    extra.extend(["", "## Alerts", "", f"- refusals during non-finality: {refusals}", f"- budget alert: {alerted}", "", "## Recovery", "", f"- recovery time after finality returns: {recovery or 'missing'} s", ""])
    text = report.read_text(encoding="utf-8") if report.is_file() else ""
    if fails:
        extra.append("exit 1e verdict: FAIL")
        extra.extend(f"- {item}" for item in fails)
        report.write_text(text + "\n".join(extra) + "\n", encoding="utf-8")
        die(fails[0])
    extra.append("exit 1e verdict: PASS")
    report.write_text(text + "\n".join(extra) + "\n", encoding="utf-8")
    print(f"wrote {report}")
def main(argv: list[str]) -> None:
    usage = "usage: exit1e.py check-config FILE | evaluate RUN_DIR REPORT | fill-until-floor RUN_DIR DATA_DIR | clear-fill RUN_DIR | assert-exhaustion RUN_DIR | recovery-ready RUN_DIR"
    cmds = {
        ("check-config", 3): lambda: check_config(Path(argv[2])),
        ("evaluate", 4): lambda: evaluate(Path(argv[2]), Path(argv[3])),
        ("fill-until-floor", 4): lambda: fill_until_floor(Path(argv[2]), Path(argv[3])),
        ("clear-fill", 3): lambda: clear_fill(Path(argv[2])),
        ("assert-exhaustion", 3): lambda: assert_exhaustion(Path(argv[2])),
        ("recovery-ready", 3): lambda: recovery_ready(Path(argv[2])),
    }
    if len(argv) >= 2 and (argv[1], len(argv)) in cmds:
        cmds[(argv[1], len(argv))]()
        return
    die(usage, 2)
if __name__ == "__main__":
    main(sys.argv)
