"""Exit 1e of issue 1540: the commit citation, the evaluator, and the CI wiring.
The live Kurtosis window is a dedicated-host run. These tests stay offline.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
EVAL = ROOT / "testing" / "kurtosis" / "lib" / "exit1e.py"
EVAL9 = ROOT / "testing" / "kurtosis" / "lib" / "exit9.py"
CONFIG = ROOT / "testing" / "kurtosis" / "arch-7a.toml"
ARGS = ROOT / "testing" / "kurtosis" / "gloas-nonfinality.yaml"
ARGS1E = ROOT / "testing" / "kurtosis" / "gloas-nonfinality-1e.yaml"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
SCRIPT = ROOT / "testing" / "kurtosis" / "exit1e.sh"
SCRIPT9 = ROOT / "testing" / "kurtosis" / "exit9.sh"
COMMIT = "99dff6b4272b905dfcfe6c104f6b9bf7938701ed"
KINDS = ("blocks", "states", "fc_snapshots", "columns", "envelopes", "pending")
TABLES = (
    "blocks",
    "states",
    "fc_snapshot",
    "envelopes",
    "columns",
    "column_roots",
    "column_links",
)
AA, BB, CC = ("0x" + c * 32 for c in "abc")
# ARCH §7a columns cap is 32 GiB. README: 5.6 MB per slot at 21 blobs.
COLUMNS_CAP = 32 * (1 << 30)
BYTES_PER_SLOT = 5_767_168
SLOTS_PER_EPOCH = 8
ARCH_WINDOW = 190
# vc-3 and vc-4 stop, so 50% of the validators stay online. Each branch then
# proposes in about 25% of slots. The node stores columns of both branches.
ONLINE_SHARE_PERCENT = 50
# Harper sizes the stall at 18 blobs per block, under the 21-blob request.
BLOBS_PER_BLOCK = 18
REQUESTED_BLOBS = 21
# 1,780 epochs is the stall before margin. 1,960 adds about 10% margin.
HARPER_WINDOW = 1780
EXIT1E_WINDOW = 1960
PRUNE_EPOCHS = 2
EPOCH_SECONDS = 48
def _run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run([sys.executable, "-I", str(EVAL), *args], capture_output=True, text=True, env=merged)
def _run9(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run([sys.executable, "-I", str(EVAL9), *args], capture_output=True, text=True, env=merged)
def _sample(
    epoch: int,
    phase: str,
    *,
    refusals: int = 4,
    budget: int = 1,
    floor: int = 0,
    finalized_root: str = BB,
    head_slot: int | None = None,
    head_a: str = "0x" + "11" * 32,
    head_b: str = "0x" + "22" * 32,
    columns: int = 100,
) -> dict:
    usage = {kind: 100 for kind in KINDS}
    usage["columns"] = columns
    return {
        "epoch": epoch,
        "phase": phase,
        "timestamp": f"2026-12-22T04:{epoch % 60:02d}:00Z",
        "finalized_epoch": 3,
        "branches": 2,
        "head_a": head_a,
        "head_b": head_b,
        "usage": usage,
        "caps": {kind: 1000 for kind in ("aggregate",) + KINDS[1:]},
        "alerts": {"budget_reached": budget, "floor_reached": floor},
        "refusals": refusals,
        "import": {"head_slot": epoch * 8 if head_slot is None else head_slot, "gate": "closed" if floor else "open"},
        "checkpoint_state_root": AA,
        "checkpoint_state_served": True,
        "checkpoint_anchor_hash": "ab" * 32,
        "finalized_state_root": finalized_root,
        "db": {"store": 10, "columns": 20},
        "tables": {name: 8 for name in TABLES},
        "import_p99_s": 0.05,
        "finalized_served": True,
    }
def _write_run(tmp: Path, samples: list[dict], recovery: str | None = "12") -> Path:
    run = tmp / "run"
    run.mkdir()
    (run / "samples.jsonl").write_text("".join(json.dumps(row) + "\n" for row in samples), encoding="utf-8")
    (run / "config.toml").write_text(CONFIG.read_text(encoding="utf-8"), encoding="utf-8")
    (run / "end.json").write_text(json.dumps({"side_branch_pruned": True}), encoding="utf-8")
    (run / "summary.md").write_text("# Exit 9\n", encoding="utf-8")
    if recovery is not None:
        (run / "recovery_seconds").write_text(recovery + "\n", encoding="utf-8")
        (run / "recovery_complete").write_text("1\n", encoding="utf-8")
    return run
def _passing() -> list[dict]:
    return [
        _sample(3, "follow", refusals=0, budget=0, finalized_root=CC),
        _sample(4, "nonfinality", columns=1000),
        _sample(5, "exhaustion", floor=1, head_slot=40, head_a="0x" + "11" * 32, head_b="0x" + "22" * 32),
        _sample(5, "exhaustion", floor=1, head_slot=40, head_a="0x" + "33" * 32, head_b="0x" + "44" * 32),
        _sample(6, "resume", refusals=4, budget=0, columns=50),
    ]
def test_the_script_reuses_exit9() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "exit9.sh" in text and "EXIT_HARNESS=exit1e" in text
def test_check_config_requires_the_arch_commit() -> None:
    out = _run("check-config", str(CONFIG))
    assert out.returncode == 0, out.stderr + out.stdout
    assert COMMIT in out.stdout
def test_check_config_fails_when_the_commit_differs(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text(CONFIG.read_text(encoding="utf-8").replace(COMMIT, "0" * 40), encoding="utf-8")
    out = _run("check-config", str(bad))
    assert out.returncode != 0
    assert "ARCH §7a commit" in (out.stderr + out.stdout)
def test_the_exit1e_load_can_bind_the_columns_cap() -> None:
    text = CONFIG.read_text(encoding="utf-8")
    assert "budget_window_epochs = 190" in text, "the ARCH §7a window stays 190 epochs"
    assert f"exit1e_window_epochs = {EXIT1E_WINDOW}" in text, "exit 1e uses a longer stall window"
    assert ARGS1E.is_file(), "exit 1e has its own devnet args"
    load = yaml.safe_load(ARGS1E.read_text(encoding="utf-8"))
    blobs = load["spamoor_params"]["spammers"][0]["config"]
    assert blobs["throughput"] * blobs["sidecars"] >= 21, "exit 1e sends 21 blobs per slot"
    base = yaml.safe_load(ARGS.read_text(encoding="utf-8"))
    assert base["spamoor_params"]["spammers"][0]["config"]["sidecars"] == 2, "exit 9 keeps the original blob load"
    bytes_per_block = BYTES_PER_SLOT * BLOBS_PER_BLOCK // REQUESTED_BLOBS
    proposed = EXIT1E_WINDOW * SLOTS_PER_EPOCH * ONLINE_SHARE_PERCENT // 100
    assert proposed * bytes_per_block > COLUMNS_CAP, "proposed blocks fill the 32 GiB columns cap"
    short = 960 * SLOTS_PER_EPOCH * ONLINE_SHARE_PERCENT // 100
    assert short * bytes_per_block < COLUMNS_CAP, "a 960-epoch stall cannot bind the columns cap"
    assert EXIT1E_WINDOW > HARPER_WINDOW, "the stall window has margin over 1,780 epochs"
    raw_slots = EXIT1E_WINDOW * SLOTS_PER_EPOCH * BYTES_PER_SLOT
    assert raw_slots > COLUMNS_CAP, "the stall is longer than a raw-slot count of one branch"
    arch_slots = ARCH_WINDOW * SLOTS_PER_EPOCH
    assert arch_slots * BYTES_PER_SLOT * 2 < COLUMNS_CAP, "the ARCH 190-epoch window cannot bind the columns cap"
    assert "columns_mib = 32768" in text, "the ARCH §7a columns cap stays 32 GiB"
    script = SCRIPT9.read_text(encoding="utf-8")
    assert "gloas-nonfinality-1e.yaml" in script, "exit 1e starts the high-blob args"
    assert "exit1e_window_epochs" in script, "exit 1e reads the longer stall window"
def test_a_passing_run_writes_the_exit_1e_report(tmp_path: Path) -> None:
    run = _write_run(tmp_path, _passing())
    report = tmp_path / "summary.md"
    report.write_text("# Exit 9\n", encoding="utf-8")
    out = _run("evaluate", str(run), str(report))
    assert out.returncode == 0, out.stderr + out.stdout
    text = report.read_text(encoding="utf-8")
    assert "DB size per table" in text and "import p99" in text and "recovery time" in text
    assert "column_roots" in text and "column_links" in text, "the report prints column index tables"
    assert "unfinalized budget bytes" in text, "the report labels budget usage apart from table size"
    assert "exit 1e verdict: PASS" in text
def test_missing_ignore_or_alert_fails(tmp_path: Path) -> None:
    samples = _passing()
    samples[1]["refusals"] = 0
    run = _write_run(tmp_path, samples)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "IGNORE" in (out.stderr + out.stdout)
def test_exhaustion_must_serve_finalized_reads(tmp_path: Path) -> None:
    samples = _passing()
    samples[2]["finalized_served"] = False
    run = _write_run(tmp_path, samples)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "finalized" in (out.stderr + out.stdout).lower()
def test_a_changed_checkpoint_fails(tmp_path: Path) -> None:
    samples = _passing()
    samples[2]["checkpoint_state_root"] = "0x" + "dd" * 32
    run = _write_run(tmp_path, samples)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "checkpoint" in (out.stderr + out.stdout).lower()
def test_a_follow_sample_may_keep_an_earlier_finalized_root(tmp_path: Path) -> None:
    run = _write_run(tmp_path, _passing())
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode == 0, "a follow sample with an earlier finalized root is not a deletion"
def test_a_changed_finalized_root_during_the_stall_fails(tmp_path: Path) -> None:
    samples = _passing()
    samples[1]["finalized_state_root"] = "0x" + "ee" * 32
    run = _write_run(tmp_path, samples)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "finalized" in (out.stderr + out.stdout).lower()
def test_recovery_needs_prune_and_usage_under_the_cap(tmp_path: Path) -> None:
    run = _write_run(tmp_path, _passing())
    (run / "recovery_complete").unlink()
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "recovery" in (out.stderr + out.stdout).lower()
def test_one_exhaustion_sample_fails(tmp_path: Path) -> None:
    samples = [row for row in _passing() if row["phase"] != "exhaustion"]
    samples.insert(2, _sample(5, "exhaustion", floor=1, head_slot=40))
    run = _write_run(tmp_path, samples)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "exhaustion" in (out.stderr + out.stdout).lower()
def test_exhaustion_fails_when_our_head_advances(tmp_path: Path) -> None:
    samples = _passing()
    samples[3]["import"]["head_slot"] = 48
    run = _write_run(tmp_path, samples)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "head" in (out.stderr + out.stdout).lower()
def test_exhaustion_fails_when_the_devnet_head_stays_still(tmp_path: Path) -> None:
    samples = _passing()
    samples[3]["head_a"] = samples[2]["head_a"]
    samples[3]["head_b"] = samples[2]["head_b"]
    run = _write_run(tmp_path, samples)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "devnet" in (out.stderr + out.stdout).lower()
def test_a_missing_checkpoint_state_fails(tmp_path: Path) -> None:
    samples = _passing()
    samples[1]["checkpoint_state_served"] = False
    run = _write_run(tmp_path, samples)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "checkpoint" in (out.stderr + out.stdout).lower()
def test_exit9_evaluate_in_exit1e_mode_accepts_headroom_and_refused_side_roots(tmp_path: Path) -> None:
    from test_exit9 import _passing_samples, _write_run as write9

    samples = _passing_samples()
    for row in samples:
        if row["phase"] == "nonfinality":
            row["usage"]["columns"] = row["caps"]["columns"] + 1
            row["ours_serves_head_b"] = False
            row["branches"] = 1
            row["alerts"]["budget_reached"] = 1
            row["refusals"] = 3
    run = write9(tmp_path, samples)
    blocked = _run9("evaluate", str(run), str(tmp_path / "nine.md"))
    assert blocked.returncode != 0, "exit 9 still fails a refused side-branch root"
    allowed = _run9("evaluate", str(run), str(tmp_path / "one.md"), env={"EXIT_HARNESS": "exit1e"})
    assert allowed.returncode == 0, allowed.stderr + allowed.stdout
def test_the_scripts_job_runs_the_offline_exit1e_tests() -> None:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    runs = "\n".join(str(step.get("run", "")) for step in doc["jobs"]["scripts"]["steps"])
    assert "testing/kurtosis/tests/exit1e.test.sh" in runs
    assert "exit1e.sh" in runs
    assert "exit1e" not in doc["jobs"], "the long window stays on a dedicated host"
def test_exit9_check_config_still_passes() -> None:
    out = subprocess.run([sys.executable, "-I", str(EVAL9), "check-config", str(CONFIG)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr + out.stdout
def test_exit1e_recovery_uses_the_final_resume_row(tmp_path: Path) -> None:
    from test_exit9 import _passing_samples, _write_run as write9

    samples = _passing_samples()
    resume = [row for row in samples if row["phase"] == "resume"]
    held = [row for row in samples if row["phase"] != "resume"]
    over = dict(resume[0])
    over["usage"] = dict(over["usage"])
    over["usage"]["columns"] = over["caps"]["columns"] + 1
    over["usage"]["aggregate_store"] = over["caps"]["aggregate"] + 1
    under = dict(resume[-1])
    # Four 6 s polls: poll 2 is still over the cap, and the last poll is under it.
    rebuilt = held + [over, over, over, under]
    run = write9(tmp_path, rebuilt)
    blocked = _run9("evaluate", str(run), str(tmp_path / "nine.md"))
    assert blocked.returncode != 0, "exit 9 still judges the second resume sample"
    allowed = _run9("evaluate", str(run), str(tmp_path / "one.md"), env={"EXIT_HARNESS": "exit1e"})
    assert allowed.returncode == 0, allowed.stderr + allowed.stdout
def test_exit1e_recovery_fails_after_two_epochs(tmp_path: Path) -> None:
    run = _write_run(tmp_path, _passing(), recovery=str(PRUNE_EPOCHS * EPOCH_SECONDS + 1))
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "recovery" in (out.stderr + out.stdout).lower()
def test_a_changed_anchor_state_hash_fails(tmp_path: Path) -> None:
    samples = _passing()
    samples[2]["checkpoint_anchor_hash"] = "cd" * 32
    run = _write_run(tmp_path, samples)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0
    assert "checkpoint" in (out.stderr + out.stdout).lower()
def _load9():
    spec = importlib.util.spec_from_file_location("exit9", EVAL9)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
def test_the_anchor_dir_uses_the_block_root_hex_without_0x() -> None:
    mod = _load9()
    root = "0x" + "ab" * 32
    name = mod.anchor_dir_name(root)
    assert name == "anchor-" + "ab" * 32, "the durable dir is anchor- and 64 lowercase hex characters"
    assert "0x" not in name
    assert mod.anchor_dir_name("AB" * 32) == name
def test_exit9_sample_reads_the_checkpoint_header() -> None:
    text = EVAL9.read_text(encoding="utf-8")
    sample = text.split("def sample_row", 1)[1].split("def finish_run", 1)[0]
    assert "/eth/v1/beacon/headers/" in sample, "a sample reads the checkpoint header"
    assert 'states/" + ckpt_state + "/root"' not in sample, "exit 9 does not read the anchor state from MDBX"
def test_exit1e_sample_hashes_the_durable_anchor_state(tmp_path: Path) -> None:
    mod = _load9()
    durable = tmp_path / "durable"
    root = "0x" + "11" * 32
    state = durable / mod.anchor_dir_name(root) / "state.ssz"
    state.parent.mkdir(parents=True)
    state.write_bytes(b"anchor-state")
    digest = mod.anchor_state_hash(root, durable)
    assert digest == hashlib.sha256(b"anchor-state").hexdigest()
    state.write_bytes(b"changed")
    assert mod.anchor_state_hash(root, durable) != digest
def test_mdbx_stat_reads_each_table_of_a_real_env(tmp_path: Path) -> None:
    if shutil.which("cargo") is None:
        pytest.skip("the scripts job has no Rust toolchain")
    build = subprocess.run(["bash", str(ROOT / "scripts" / "build-mdbx-chk.sh"), str(tmp_path / "bin")], capture_output=True, text=True)
    assert build.returncode == 0, build.stderr + build.stdout
    env_dir = tmp_path / "env"
    filled = subprocess.run(["cargo", "run", "--quiet", "--locked", "-p", "cl-chain-columns", "--example", "fill_env", "--", str(env_dir)], capture_output=True, text=True, cwd=ROOT)
    assert filled.returncode == 0, filled.stderr + filled.stdout
    stat = tmp_path / "bin" / "mdbx_stat"
    all_tables = subprocess.run([str(stat), "-a", str(env_dir)], capture_output=True, text=True)
    assert all_tables.returncode != 0, "mdbx_stat -a exits 1 on libmdbx 0.12.13"
    one = subprocess.run([str(stat), "-s", "blocks", str(env_dir)], capture_output=True, text=True)
    assert one.returncode == 0, one.stderr + one.stdout
    mod = _load9()
    os.environ["MDBX_STAT"] = str(stat)
    try:
        sizes = mod._table_bytes(env_dir, ("blocks", "columns", "column_roots", "column_links", "states", "meta"))
    finally:
        os.environ.pop("MDBX_STAT", None)
    assert sizes["blocks"] > 0, "the filled env has a blocks table"
    assert sizes["columns"] > 0, "the filled env has a columns table"
    text = EVAL9.read_text(encoding="utf-8")
    assert '"-s"' in text or "'-s'" in text, "table sizes come from mdbx_stat -s"
    assert '"-a"' not in text and "'-a'" not in text, "table sizes do not call mdbx_stat -a"
