"""Issue 1610: the ARCH §9 memory load-test sampler, evaluator, and CI wiring.

The live Kurtosis flood and full-sync run stays on a soak host. These tests
stay offline.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
EVAL = ROOT / "testing" / "kurtosis" / "lib" / "memload.py"
SCRIPT = ROOT / "testing" / "kurtosis" / "memload.sh"
TEST = ROOT / "testing" / "kurtosis" / "tests" / "memload.test.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
README = ROOT / "testing" / "kurtosis" / "README.md"
GOLDEN = ROOT / "crates" / "bn" / "cl-node" / "tests" / "golden"
CL_API = ROOT / "crates" / "bn" / "cl-api" / "src"
MIB = 1 << 20
GIB = 1 << 30
SERVICES = ("verify", "engine", "chain", "store", "discv5", "p2p", "sync", "api")
# Independent copies of the golden MemoryMax values. The harness must not raise a cap.
CAPS = {
    "verify": 512 * MIB,
    "engine": 256 * MIB,
    "chain": 3 * GIB,
    "store": 512 * MIB,
    "discv5": 128 * MIB,
    "p2p": 1152 * MIB,
    "sync": 1536 * MIB,
    "api": 1 * GIB,
}
CHAIN_HIGH = 2 * GIB
SHA = "25c1f78f7d482cc5e0560f2339c6ac5c7aad3ed7"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(EVAL), *args],
        capture_output=True,
        text=True,
    )


def _events(**overrides: int) -> dict[str, int]:
    row = {"low": 0, "high": 0, "max": 0, "oom": 0, "oom_kill": 0}
    row.update(overrides)
    return row


def _service(
    name: str,
    current: int | None = None,
    rss: int | None = None,
    pid: int | None = None,
    nrestarts: int = 0,
    peak: int | None = None,
    **events: int,
) -> dict:
    cap = CAPS[name]
    used = current if current is not None else cap // 4
    return {
        "pid": pid if pid is not None else 100 + SERVICES.index(name),
        "nrestarts": nrestarts,
        "rss_bytes": rss if rss is not None else used // 2,
        "memory_current": used,
        "memory_peak": peak if peak is not None else used,
        "memory_events": _events(**events),
        "memory_max": cap,
    }


def _sample(t: float, **chain: int) -> dict:
    services = {name: _service(name) for name in SERVICES}
    if chain:
        services["chain"] = _service("chain", **chain)
    return {
        "t": t,
        "timestamp": "2026-12-22T07:00:00Z",
        "syncing": True,
        "head_slot": 16,
        "ref_head_slot": 24,
        "services": services,
    }


def _passing_samples() -> list[dict]:
    return [_sample(1000.0), _sample(1005.0), _sample(1010.0)]


def _end(**overrides: object) -> dict:
    row = {
        "flood_started": True,
        "flood_ok": 12,
        "checkpoint_slot": 8,
        "head_slot": 24,
        "ref_head_slot": 24,
        "is_syncing": False,
        "block_backfill": True,
        "column_backfill": True,
        "columns_at_head": True,
    }
    row.update(overrides)
    return row


def _write_run(tmp: Path, samples: list[dict] | None = None, end: dict | None = None) -> Path:
    run = tmp / "run"
    run.mkdir()
    rows = samples if samples is not None else _passing_samples()
    (run / "samples.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )
    (run / "end.json").write_text(json.dumps(end or _end()), encoding="utf-8")
    (run / "sha").write_text(SHA + "\n", encoding="utf-8")
    return run


def _fail_eval(tmp_path: Path, samples=None, end=None, needle: str = "") -> None:
    run = _write_run(tmp_path, samples, end)
    out = _run("evaluate", str(run), str(tmp_path / "summary.md"))
    assert out.returncode != 0, "the evaluator must fail this run"
    if needle:
        blob = (out.stderr + out.stdout).lower()
        assert needle.lower() in blob, blob


def _write_cgroup(root: Path, service: str, pid: int, current: int, events: dict[str, int]) -> None:
    unit = root / "system.slice" / f"ethswarm-{service}.service"
    unit.mkdir(parents=True)
    (unit / "memory.current").write_text(f"{current}\n", encoding="utf-8")
    (unit / "memory.events").write_text(
        "".join(f"{key} {events[key]}\n" for key in ("low", "high", "max", "oom", "oom_kill")),
        encoding="utf-8",
    )
    (unit / "memory.max").write_text(f"{CAPS[service]}\n", encoding="utf-8")
    (unit / "memory.peak").write_text(f"{current}\n", encoding="utf-8")
    (unit / "cgroup.procs").write_text(f"{pid}\n", encoding="utf-8")
    proc = root.parent / "proc" / str(pid)
    proc.mkdir(parents=True)
    (proc / "status").write_text(
        f"Name:\tcl-{service}\nVmRSS:\t{current // 2048} kB\n", encoding="utf-8"
    )
    (proc / "cgroup").write_text(f"0::/system.slice/ethswarm-{service}.service\n", encoding="utf-8")


def test_the_harness_files_exist() -> None:
    assert EVAL.is_file(), "testing/kurtosis/lib/memload.py is missing"
    assert SCRIPT.is_file(), "testing/kurtosis/memload.sh is missing"
    assert TEST.is_file(), "testing/kurtosis/tests/memload.test.sh is missing"


def test_the_caps_match_the_golden_units() -> None:
    for name, cap in CAPS.items():
        text = (GOLDEN / f"ethswarm-{name}.service").read_text(encoding="utf-8")
        line = next(row for row in text.splitlines() if row.startswith("MemoryMax="))
        raw = line.split("=", 1)[1]
        if raw.endswith("G"):
            got = int(raw[:-1]) * GIB
        elif raw.endswith("M"):
            got = int(raw[:-1]) * MIB
        else:
            raise AssertionError(f"{name}: MemoryMax={raw} is not <n>G or <n>M")
        assert got == cap, f"{name}: golden MemoryMax is {raw}, the harness copy is {cap}"
    chain = (GOLDEN / "ethswarm-chain.service").read_text(encoding="utf-8")
    assert "MemoryHigh=2G" in chain, "cl-chain MemoryHigh stays 2G"


def test_a_passing_run_writes_the_report(tmp_path: Path) -> None:
    run = _write_run(tmp_path)
    report = tmp_path / "summary.md"
    out = _run("evaluate", str(run), str(report))
    assert out.returncode == 0, out.stderr + out.stdout
    text = report.read_text(encoding="utf-8")
    assert SHA in text, "the report names the commit SHA"
    assert "timeline" in text.lower(), "the report has a timeline"
    for name in SERVICES:
        assert name in text, f"the report names {name}"
    assert "memory.current" in text, "the report names memory.current"
    assert "memory.peak" in text, "the report names memory.peak"
    assert "nrestarts" in text.lower(), "the report names NRestarts"
    assert "rss" in text.lower(), "the report names RSS"


def test_a_service_over_its_cap_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[1]["services"]["api"]["memory_current"] = CAPS["api"] + 1
    _fail_eval(tmp_path, samples, needle="api")


def test_rss_over_the_cap_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[1]["services"]["store"]["rss_bytes"] = CAPS["store"] + 1
    _fail_eval(tmp_path, samples, needle="store")


def test_cl_chain_at_memory_high_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[1]["services"]["chain"]["memory_current"] = CHAIN_HIGH
    _fail_eval(tmp_path, samples, needle="memoryhigh")


def test_an_oom_kill_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[2]["services"]["p2p"]["memory_events"]["oom_kill"] = 1
    _fail_eval(tmp_path, samples, needle="oom_kill")


def test_a_missing_service_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    del samples[0]["services"]["discv5"]
    _fail_eval(tmp_path, samples, needle="discv5")


def test_samples_far_from_five_seconds_fail(tmp_path: Path) -> None:
    samples = [_sample(1000.0), _sample(1020.0)]
    _fail_eval(tmp_path, samples, needle="5")


def test_an_incomplete_sync_fails(tmp_path: Path) -> None:
    _fail_eval(tmp_path, end=_end(is_syncing=True), needle="sync")


def test_missing_column_backfill_fails(tmp_path: Path) -> None:
    _fail_eval(tmp_path, end=_end(column_backfill=False), needle="column")


def test_a_run_without_the_flood_fails(tmp_path: Path) -> None:
    _fail_eval(tmp_path, end=_end(flood_started=False), needle="flood")


def test_a_cl_chain_high_increase_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[1]["services"]["chain"]["memory_events"]["high"] = 1
    _fail_eval(tmp_path, samples, needle="high")


def test_a_max_increase_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[2]["services"]["api"]["memory_events"]["max"] = 1
    _fail_eval(tmp_path, samples, needle="max")


def test_an_oom_increase_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[1]["services"]["store"]["memory_events"]["oom"] = 1
    _fail_eval(tmp_path, samples, needle="oom")


def test_a_pid_change_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[1]["services"]["p2p"]["pid"] = 999
    _fail_eval(tmp_path, samples, needle="pid")


def test_a_nonzero_nrestarts_fails(tmp_path: Path) -> None:
    samples = _passing_samples()
    samples[0]["services"]["sync"]["nrestarts"] = 1
    _fail_eval(tmp_path, samples, needle="nrestarts")


def _cl_api_routes() -> list[str]:
    found: list[str] = []
    for path in CL_API.rglob("*.rs"):
        text = path.read_text(encoding="utf-8")
        found.extend(re.findall(r'\.route\(\s*"(/eth/[^"]+)"', text))
        if 'EVENTS_PATH: &str = "/eth/v1/events"' in text:
            found.append("/eth/v1/events")
    return found


def _route_matches(template: str, probe: str) -> bool:
    want = template.strip("/").split("/")
    got = probe.strip("/").split("/")
    if len(want) != len(got):
        return False
    for left, right in zip(want, got):
        if left.startswith("{") and left.endswith("}"):
            continue
        if left != right:
            return False
    return True


def _probe_paths(text: str) -> list[str]:
    raw = re.findall(r"/eth/v[0-9]/[A-Za-z0-9_./${}-]+", text)
    paths = []
    for item in raw:
        path = item.replace("$2", "1").rstrip(".,;:")
        if path not in paths:
            paths.append(path)
    return paths


def test_each_http_probe_path_matches_a_cl_api_route() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    routes = _cl_api_routes()
    assert routes, "cl-api registers Beacon API routes"
    probes = _probe_paths(text)
    assert probes, "the harness names HTTP probe paths"
    for path in probes:
        assert any(_route_matches(route, path) for route in routes), (
            f"{path} is not a route that cl-api registers"
        )


def test_the_script_does_not_probe_the_unserved_column_debug_path() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "data_column_sidecars" not in text, (
        "cl-api does not serve /eth/v1/debug/beacon/data_column_sidecars"
    )
    assert "column-backfill.json" in text, (
        "the harness reads the column backfill progress file"
    )


def test_sync_custody_group_count_equals_chain_custody_groups() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    chain = re.search(r"\[chain\][\s\S]*?custody_groups = (\d+)", text)
    sync = re.search(r"\[sync\][\s\S]*?custody_group_count = (\d+)", text)
    assert chain, "the [chain] table sets custody_groups"
    assert sync, "the [sync] table sets custody_group_count"
    assert chain.group(1) == sync.group(1), (
        f"[sync] custody_group_count {sync.group(1)} equals [chain] custody_groups {chain.group(1)}"
    )
    assert chain.group(1) == "128", "the supernode custody group count is 128"


def test_column_backfill_is_done_when_progress_reaches_the_checkpoint(tmp_path: Path) -> None:
    path = tmp_path / "column-backfill.json"
    missing = _run("columns", str(path))
    assert missing.returncode != 0, "a missing progress file is not complete"
    path.write_text(
        json.dumps({"checkpoint": 8, "earliest_available_slot": 16, "imported": [], "complete": []}),
        encoding="utf-8",
    )
    open_window = _run("columns", str(path))
    assert open_window.returncode != 0, "a window that is not filled is not complete"
    path.write_text(
        json.dumps({"checkpoint": 8, "earliest_available_slot": 8, "imported": [], "complete": []}),
        encoding="utf-8",
    )
    done = _run("columns", str(path))
    assert done.returncode == 0, done.stderr + done.stdout


def test_the_sampler_reads_rss_and_cgroup_files(tmp_path: Path) -> None:
    fake = tmp_path / "sys"
    proc = tmp_path / "proc"
    fake.mkdir()
    proc.mkdir()
    pids = {}
    for index, name in enumerate(SERVICES, start=100):
        pids[name] = index
        _write_cgroup(fake, name, index, CAPS[name] // 8, _events())
    spec = tmp_path / "pids.json"
    spec.write_text(json.dumps(pids), encoding="utf-8")
    restarts = tmp_path / "nrestarts.json"
    restarts.write_text(json.dumps({name: 0 for name in SERVICES}), encoding="utf-8")
    out_path = tmp_path / "samples.jsonl"
    out = _run(
        "sample",
        str(out_path),
        "--cgroup-root",
        str(fake),
        "--proc-root",
        str(proc),
        "--pids",
        str(spec),
        "--nrestarts",
        str(restarts),
    )
    assert out.returncode == 0, out.stderr + out.stdout
    row = json.loads(out_path.read_text(encoding="utf-8").splitlines()[0])
    for name in SERVICES:
        got = row["services"][name]
        assert got["memory_current"] == CAPS[name] // 8, f"{name} memory.current"
        assert got["rss_bytes"] == (CAPS[name] // 8) // 2, f"{name} RSS"
        assert got["memory_events"]["oom_kill"] == 0, f"{name} oom_kill"
        assert got["memory_peak"] == CAPS[name] // 8, f"{name} memory.peak"
        assert got["nrestarts"] == 0, f"{name} NRestarts"


def test_the_scripts_job_runs_the_offline_memload_tests() -> None:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    runs = "\n".join(str(step.get("run", "")) for step in doc["jobs"]["scripts"]["steps"])
    assert "testing/kurtosis/tests/memload.test.sh" in runs
    assert "memload.sh" in runs and "memload.test.sh" in runs


def test_the_live_run_is_not_a_full_ci_job() -> None:
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    assert "memload" not in jobs, "the soak-host memory load test stays off Full CI"


def test_the_readme_warns_that_the_script_deletes_host_paths() -> None:
    text = README.read_text(encoding="utf-8")
    assert "memload.sh" in text
    assert "throwaway host" in text
    assert ".memload-fixture" in text
    assert "soak" in text.lower()
