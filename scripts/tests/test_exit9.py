"""Exit 9 of issue 1530: the run config, the evaluator, and the CI wiring.
The live Kurtosis window is a dedicated-host run. These tests stay offline.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml
from pytest_socket import enable_socket

ROOT = Path(__file__).resolve().parents[2]
EVAL = ROOT / "testing" / "kurtosis" / "lib" / "exit9.py"
CONFIG = ROOT / "testing" / "kurtosis" / "arch-7a.toml"
ARGS = ROOT / "testing" / "kurtosis" / "gloas-nonfinality.yaml"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
BUDGET = ROOT / "crates" / "bn" / "cl-chain" / "tests" / "fixtures" / "budget.toml"
README = ROOT / "crates" / "bn" / "cl-chain" / "README.md"
KINDS = ("blocks", "states", "fc_snapshots", "columns", "envelopes", "pending")
MIB = 1 << 20
AA, BB, CC, DD = ("0x" + c * 32 for c in "abcd")
def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", str(EVAL), *args], capture_output=True, text=True)
def _caps() -> dict[str, int]:
    values = {}
    for line in BUDGET.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" in line and not line.startswith("["):
            key, raw = (part.strip() for part in line.split("=", 1))
            values[key] = int(raw)
    return {k: values[f"{k}_mib"] * MIB for k in ("aggregate", "columns", "states", "fc_snapshots", "envelopes", "pending")}
def _sample(epoch: int, phase: str, *, finalized: int = 3, branches: int = 2, envelopes: int = 1000) -> dict:
    usage = {kind: 100 for kind in KINDS}
    usage["envelopes"] = envelopes
    usage["columns"] = 200
    if phase == "nonfinality":
        usage = {kind: int(usage[kind]) + 50 for kind in KINDS}
        usage["columns"] += 50
    return {
        "epoch": epoch, "phase": phase, "timestamp": f"2026-12-22T04:{epoch % 60:02d}:00Z",
        "finalized_epoch": finalized, "branches": branches, "head_a": "0x" + "11" * 32,
        "head_b": "0x" + "22" * 32, "ancestor_of_other": False, "ours_serves_head_a": True,
        "ours_serves_head_b": True, "usage": usage, "caps": _caps(),
        "alerts": {"budget_reached": 0, "floor_reached": 0}, "refusals": 0,
        "import": {"head_slot": epoch * 8, "gate": "open"},
        "checkpoint_state_root": AA, "finalized_state_root": BB,
    }
def _window() -> int:
    for line in CONFIG.read_text(encoding="utf-8").splitlines():
        if line.startswith("budget_window_epochs"):
            return int(line.split("=", 1)[1].split("#", 1)[0].strip())
    raise AssertionError("the run config names budget_window_epochs")
def _passing_samples() -> list[dict]:
    window = _window()
    rows = [_sample(3, "follow", branches=1, envelopes=0)]
    rows += [_sample(epoch, "nonfinality") for epoch in range(4, 4 + window)]
    last = 3 + window
    rows += [_sample(last + 1, "resume", finalized=last, branches=1), _sample(last + 2, "resume", finalized=last + 1, branches=1)]
    return rows
def _write_run(tmp: Path, samples: list[dict], extra: dict | None = None) -> Path:
    run = tmp / "run"
    run.mkdir()
    (run / "samples.jsonl").write_text("".join(json.dumps(row) + "\n" for row in samples), encoding="utf-8")
    queried = {"block_root": AA, "state_root": AA}
    end = {
        "checkpoint_state_root": AA, "trusted_checkpoint_block_root": AA, "trusted_checkpoint_state_root": AA,
        "checkpoint_at_window_end": dict(queried), "checkpoint_at_run_end": dict(queried),
        "finalized_state_root": samples[-1]["finalized_state_root"], "side_branch_pruned": True,
        "side_roots_remaining": [], "oldest_unfinalized_root": CC,
        "envelopes_by_root": {"root": CC, "answered": True, "beacon_block_root": CC, "slot": 32, "finalized_slot": 24},
    }
    if extra:
        end.update(extra)
    (run / "end.json").write_text(json.dumps(end), encoding="utf-8")
    (run / "config.toml").write_text(CONFIG.read_text(encoding="utf-8"), encoding="utf-8")
    return run
def _fail_eval(tmp_path: Path, samples=None, extra=None, needle: str = "") -> None:
    run = _write_run(tmp_path, samples or _passing_samples(), extra=extra)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0, "the evaluator must fail this run"
    if needle:
        blob = out.stderr + out.stdout
        assert needle in blob.lower() or needle in blob
def test_the_evaluator_exists() -> None:
    assert EVAL.is_file(), "testing/kurtosis/lib/exit9.py is missing"
def test_the_run_config_cites_the_arch_7a_revision() -> None:
    text = CONFIG.read_text(encoding="utf-8")
    assert "ARCH §7a" in text, "the run config cites ARCH §7a"
    assert "arch_7a_revision" in text, "the run config names the ARCH §7a revision"
    assert "Non-finality disk budget" in README.read_text(encoding="utf-8")
def test_check_config_passes_on_the_recorded_values() -> None:
    out = _run("check-config", str(CONFIG))
    assert out.returncode == 0, out.stderr + out.stdout
    assert "ARCH §7a" in out.stdout
def test_check_config_fails_when_any_value_differs(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text(CONFIG.read_text(encoding="utf-8").replace("aggregate_mib = 49152", "aggregate_mib = 49151"), encoding="utf-8")
    out = _run("check-config", str(bad))
    assert out.returncode != 0, "a run on other values fails"
    assert "aggregate_mib" in (out.stderr + out.stdout)
def test_check_config_fails_when_the_revision_is_absent(tmp_path: Path) -> None:
    bad = tmp_path / "norev.toml"
    lines = [line for line in CONFIG.read_text(encoding="utf-8").splitlines() if not line.startswith("arch_7a_revision")]
    bad.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert _run("check-config", str(bad)).returncode != 0, "a config without the ARCH §7a revision fails"
def test_the_nonfinality_args_keep_the_base_pins_and_add_participants() -> None:
    base = yaml.safe_load((ROOT / "testing" / "kurtosis" / "gloas-genesis.yaml").read_text(encoding="utf-8"))
    override = yaml.safe_load(ARGS.read_text(encoding="utf-8"))
    assert len(override["participants"]) >= 4, "the override has enough participants to split"
    keys = override["network_params"]["num_validator_keys_per_node"]
    assert keys * 2 * 3 > keys * len(override["participants"]), "more than one third of the validators can go offline"
    for key in ("cl_image", "el_image", "vc_image"):
        assert override["participants"][0][key] == base["participants"][0][key]
    assert override["ethereum_genesis_generator_params"]["image"] == base["ethereum_genesis_generator_params"]["image"]
def test_a_passing_run_writes_the_report(tmp_path: Path) -> None:
    run = _write_run(tmp_path, _passing_samples())
    report = tmp_path / "summary.md"
    out = _run("evaluate", str(run), str(report))
    assert out.returncode == 0, out.stderr + out.stdout
    text = report.read_text(encoding="utf-8")
    assert "Per-type usage" in text and "checkpoint" in text.lower() and "finalized state root" in text.lower()
    for kind in KINDS:
        assert kind in text
def test_one_branch_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    for row in samples:
        if row["phase"] == "nonfinality": row["branches"] = 1
    _fail_eval(tmp_path, samples, needle="branch")
def test_finality_during_the_window_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    for row in samples:
        if row["phase"] == "nonfinality" and row["epoch"] > 5: row["finalized_epoch"] = 4
    _fail_eval(tmp_path, samples, needle="final")
def test_usage_over_a_cap_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[2]["usage"]["columns"] = samples[2]["caps"]["columns"] + 1
    _fail_eval(tmp_path, samples, needle="columns")
def test_a_changed_checkpoint_fails(tmp_path: Path) -> None:
    _fail_eval(tmp_path, extra={"checkpoint_at_run_end": {"block_root": AA, "state_root": DD}}, needle="checkpoint")
def test_missing_envelopes_fail(tmp_path: Path) -> None:
    samples = _passing_samples()
    for row in samples:
        if row["phase"] == "nonfinality": row["usage"]["envelopes"] = 0
    _fail_eval(tmp_path, samples, needle="envelope")
def test_envelopes_by_root_must_answer(tmp_path: Path) -> None:
    _fail_eval(tmp_path, extra={"envelopes_by_root": {"root": CC, "answered": False, "beacon_block_root": CC, "slot": 32, "finalized_slot": 24}}, needle="EnvelopesByRoot")
def test_usage_must_fall_within_two_epochs_after_finality(tmp_path: Path) -> None:
    samples = _passing_samples()
    for row in samples:
        if row["phase"] == "resume":
            row["usage"]["aggregate_store"] = row["caps"]["aggregate"] + 1
            row["usage"]["columns"] = row["caps"]["columns"]
    _fail_eval(tmp_path, samples, needle="budget")
def test_the_scripts_job_runs_the_offline_exit9_tests() -> None:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    runs = "\n".join(str(step.get("run", "")) for step in doc["jobs"]["scripts"]["steps"])
    assert "testing/kurtosis/tests/exit9.test.sh" in runs
    assert "testing/kurtosis/lib/exit9.py" in runs or "check-config" in runs
    assert "exit9.sh" in runs and "exit9.test.sh" in runs
def test_the_live_window_is_not_a_full_ci_job() -> None:
    assert "exit9" not in yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"], "the long window stays on a dedicated host"
def test_render_anchor_uses_distinct_non_loopback_ips(tmp_path: Path) -> None:
    out = tmp_path / "anchor-fetch.toml"
    proc = _run("render-anchor", str(out), "172.18.0.2", "4000", "172.18.0.3", "4000")
    assert proc.returncode == 0, proc.stderr + proc.stdout
    text = out.read_text(encoding="utf-8")
    assert "http://172.18.0.2:4000" in text, "provider a uses the first container IP"
    assert "http://172.18.0.3:4000" in text, "provider b uses the second container IP"
    assert "127.0.0.1" not in text, "a provider URL is not a loopback address"
    assert _run("render-anchor", str(out), "172.18.0.2", "4000", "172.18.0.2", "4000").returncode != 0, "two providers on one IP fail"
    assert _run("render-anchor", str(out), "127.0.0.1", "4000", "172.18.0.3", "4000").returncode != 0, "a loopback provider IP fails"
def test_finalized_epoch_comes_from_the_header_slot() -> None:
    proc = _run("epoch-from-slot", "24")
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert proc.stdout.strip() == "3", "slot 24 is epoch 3 on the minimal preset"
def test_branch_checks_fail_when_the_split_is_not_real(tmp_path: Path) -> None:
    samples = _passing_samples()
    for row in samples:
        if row["phase"] == "nonfinality":
            row["ancestor_of_other"] = True
    _fail_eval(tmp_path, samples, needle="ancestor")
    samples = _passing_samples()
    for row in samples:
        if row["phase"] == "nonfinality":
            row["ours_serves_head_b"] = False
    other = tmp_path / "serve"
    other.mkdir()
    _fail_eval(other, samples, needle="serve")
def test_checkpoint_and_envelope_faults_fail(tmp_path: Path) -> None:
    _fail_eval(tmp_path, extra={"checkpoint_at_run_end": None}, needle="checkpoint")
    tamper = tmp_path / "tamper"
    tamper.mkdir()
    _fail_eval(tamper, extra={"checkpoint_at_window_end": {"block_root": AA, "state_root": DD}}, needle="checkpoint")
    slot = tmp_path / "slot"
    slot.mkdir()
    _fail_eval(slot, extra={"envelopes_by_root": {"root": CC, "answered": True, "beacon_block_root": CC, "slot": 24, "finalized_slot": 24}}, needle="finalized")
    root = tmp_path / "root"
    root.mkdir()
    _fail_eval(root, extra={"envelopes_by_root": {"root": CC, "answered": True, "beacon_block_root": "0x" + "ee" * 32, "slot": 32, "finalized_slot": 24}}, needle="root")
def test_resume_must_drop_usage_and_prune_side_roots(tmp_path: Path) -> None:
    samples = _passing_samples()
    peak = None
    for row in samples:
        if row["phase"] == "nonfinality":
            peak = dict(row["usage"])
        if row["phase"] == "resume" and peak is not None:
            row["usage"] = dict(peak)
    _fail_eval(tmp_path, samples, needle="peak")
    other = tmp_path / "prune"
    other.mkdir()
    _fail_eval(other, extra={"side_branch_pruned": False}, needle="side")
def test_the_report_prints_each_cap_and_alert_timestamp(tmp_path: Path) -> None:
    run = _write_run(tmp_path, _passing_samples())
    (run / "node.log").write_text("2026-12-22T04:00:00Z WARN disk_budget_reached: unfinalized writes ignored\n2026-12-22T04:00:01Z WARN disk_floor_reached: import stops\n", encoding="utf-8")
    report = tmp_path / "summary.md"
    out = _run("evaluate", str(run), str(report))
    assert out.returncode == 0, out.stderr + out.stdout
    text = report.read_text(encoding="utf-8")
    assert " / " in text, "the report prints each per-type cap"
    assert "2026-12-22T04:00:00Z" in text, "the report prints the budget alert timestamp"
    assert "2026-12-22T04:00:01Z" in text, "the report prints the floor alert timestamp"
    assert "refus" in text.lower(), "the report prints the refusal count"
def _stall(*pairs: tuple[int, int]) -> subprocess.CompletedProcess[str]:
    body = "".join(f"{ts} {epoch}\n" for ts, epoch in pairs)
    return subprocess.run([sys.executable, "-I", str(EVAL), "stall-ready"], input=body, capture_output=True, text=True)
def test_stall_baseline_waits_one_full_epoch() -> None:
    assert _stall((0, 3), (6, 3)).returncode != 0, "two equal readings 6 s apart are not a stall baseline"
    assert _stall((0, 3), (48, 4), (54, 4)).returncode != 0, "a later epoch must stay unchanged for 48 s"
    assert _stall((0, 3), (24, 3), (48, 3)).returncode == 0, "an unchanged finalized epoch for 48 s is the stall baseline"
def _root(n: int) -> str:
    return "0x" + f"{n:02x}" * 32
class _FakeNode(BaseHTTPRequestHandler):
    """A checkpoint-synced node that stores slots 1 to 40 and not slot 0."""
    side_state = False
    def log_message(self, *_args: object) -> None:
        return
    def do_GET(self) -> None:  # noqa: N802
        path = self.path
        key = path.split("/states/", 1)[1][: -len("/root")] if "/states/" in path and path.endswith("/root") else path.rsplit("/", 1)[-1]
        slot = 40 if key == "head" else 8 if key == "finalized" else int(key) if key.isdigit() else next((n for n in range(1, 41) if key == _root(n)), 0)
        if "/headers/" in path and slot:
            parent = _root(0xA0) if slot == 1 else _root(slot - 1)
            self._send(200, {"data": {"root": _root(slot), "header": {"message": {"slot": str(slot), "parent_root": parent, "state_root": _root(slot)}}}})
        elif key == _root(0xEE):
            self._send(200, {"data": {"root": key, "header": {"message": {"slot": "20", "parent_root": _root(19), "state_root": _root(0xEF)}}}})
        elif "/blocks/" in path and key.isdigit() and 1 <= int(key) <= 40:
            self._send(200, {"data": {"message": {"body": {"execution_payload": {"block_hash": "0x1"}}}}})
        elif path.endswith("/states/finalized/root") or ("/states/" in path and path.endswith("/root") and not (key == _root(0xEF) and not self.side_state)):
            self._send(200, {"data": {"root": _root(8) if path.endswith("/finalized/root") else key}})
        else:
            self._send(404, {"message": "not found"})
    def _send(self, code: int, body: dict) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
def _finish(tmp_path: Path, *, side_state: bool) -> dict:
    enable_socket()
    _FakeNode.side_state = side_state
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeNode)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    run = tmp_path / "run"
    run.mkdir()
    (run / "side-states").write_text(_root(0xEF) + "\n", encoding="utf-8")
    env = os.environ.copy()
    env["EXIT9_API"] = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        out = subprocess.run([sys.executable, "-I", str(EVAL), "finish-run", str(run), AA, AA, AA, AA, AA, AA, AA], capture_output=True, text=True, env=env)
        assert out.returncode == 0, out.stderr + out.stdout
        return json.loads((run / "end.json").read_text(encoding="utf-8"))
    finally:
        server.shutdown()
        thread.join(timeout=2)
def test_finish_run_stops_ancestry_at_http_404(tmp_path: Path) -> None:
    assert _finish(tmp_path, side_state=False)["oldest_unfinalized_root"] == _root(9), "finish-run writes end.json after a genesis 404"
def test_finish_run_probes_pruned_side_state_not_the_block(tmp_path: Path) -> None:
    assert _finish(tmp_path, side_state=False)["side_branch_pruned"] is True, "a missing side-branch state snapshot is pruned"
    kept = tmp_path / "kept"
    kept.mkdir()
    assert _finish(kept, side_state=True)["side_branch_pruned"] is False, "a served side-branch state snapshot is not pruned"
SCRIPT = ROOT / "testing" / "kurtosis" / "exit9.sh"
FEED = ROOT / "crates" / "tools" / "testkit" / "src" / "bin" / "exit9-envelopes.rs"
def test_split_keeps_host_p2p_cut_and_does_not_alternate() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "import_both" not in text and "wait_ours" not in text and "block_host" not in text, "the split does not alternate a host block"
    assert "cut_host_p2p" in text and "ss -K" in text, "the split cuts host p2p to both partitions and closes those connections"
    assert "exit9-envelopes feed" in text, "the split starts the one-way feeder"
    sample = text.split("sample() {", 1)[1].split("}", 1)[0]
    assert "iptables" not in sample and "import_both" not in sample, "a sample does not block a partition"
    assert "seq 1 60" not in text, "the script has no 60 s wait that aborts the run"
def test_feeder_reads_http_and_dials_only_our_node() -> None:
    text = FEED.read_text(encoding="utf-8")
    assert "--api" in text and "--addr" in text and "beacon_block" in text, "the feeder reads blocks over HTTP and publishes them to our node"
    assert "execution_payload_envelopes" in text and "data_column_sidecars" in text, "the feeder reads envelopes and columns over HTTP"
    assert "tcp-discovery" not in text and ":9000/p2p" not in text, "the feeder does not dial a partition p2p port"
