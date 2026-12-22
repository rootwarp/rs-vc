"""ARCH §9 memory load test of issue 1610: sample RSS and cgroup memory, then evaluate.

Standard library only. Run with `python3 -I`.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

MIB = 1 << 20
GIB = 1 << 30
SERVICES = ("verify", "engine", "chain", "store", "discv5", "p2p", "sync", "api")
# Independent copies of the golden MemoryMax values. A run never raises a cap.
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
INTERVAL = 5.0
INTERVAL_SLACK = 2.5
EVENT_KEYS = ("high", "max", "oom", "oom_kill")


def die(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def read_int(path: Path) -> int:
    text = path.read_text(encoding="utf-8").strip()
    if text == "max":
        die(f"{path} is unlimited")
    try:
        return int(text)
    except ValueError:
        die(f"{path} is not an integer")


def read_events(path: Path) -> dict[str, int]:
    found: dict[str, int] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in EVENT_KEYS:
            found[parts[0]] = int(parts[1])
    missing = [key for key in EVENT_KEYS if key not in found]
    if missing:
        die(f"{path} has no {missing[0]}")
    return found


def rss_bytes(proc_root: Path, pid: int) -> int:
    status = proc_root / str(pid) / "status"
    for line in status.read_text(encoding="utf-8").splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) < 2:
                die(f"{status} has a bad VmRSS line")
            return int(parts[1]) * 1024
    die(f"{status} has no VmRSS")


def cgroup_dir(cgroup_root: Path, proc_root: Path, pid: int, service: str) -> Path:
    proc_cgroup = proc_root / str(pid) / "cgroup"
    if proc_cgroup.is_file():
        for line in proc_cgroup.read_text(encoding="utf-8").splitlines():
            if line.startswith("0::"):
                rel = line[3:].lstrip("/")
                path = cgroup_root / rel
                if (path / "memory.current").is_file():
                    return path
    fallback = cgroup_root / "system.slice" / f"ethswarm-{service}.service"
    if (fallback / "memory.current").is_file():
        return fallback
    die(f"no cgroup memory.current for {service} pid {pid}")


def sample_row(args: argparse.Namespace) -> None:
    pids = json.loads(Path(args.pids).read_text(encoding="utf-8"))
    cgroup_root = Path(args.cgroup_root)
    proc_root = Path(args.proc_root)
    services = {}
    for name in SERVICES:
        if name not in pids:
            die(f"pids.json has no {name}")
        pid = int(pids[name])
        cg = cgroup_dir(cgroup_root, proc_root, pid, name)
        current = read_int(cg / "memory.current")
        events = read_events(cg / "memory.events")
        memory_max = CAPS[name]
        max_path = cg / "memory.max"
        if max_path.is_file():
            raw = max_path.read_text(encoding="utf-8").strip()
            if raw != "max":
                memory_max = int(raw)
        peak_path = cg / "memory.peak"
        if not peak_path.is_file():
            die(f"{cg} has no memory.peak")
        nrestarts = 0
        if args.nrestarts:
            restarts = json.loads(Path(args.nrestarts).read_text(encoding="utf-8"))
            if name not in restarts:
                die(f"nrestarts.json has no {name}")
            nrestarts = int(restarts[name])
        services[name] = {
            "pid": pid,
            "nrestarts": nrestarts,
            "rss_bytes": rss_bytes(proc_root, pid),
            "memory_current": current,
            "memory_peak": read_int(peak_path),
            "memory_events": events,
            "memory_max": memory_max,
        }
    now = time.time()
    row = {
        "t": now,
        "timestamp": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "services": services,
    }
    if args.head_slot is not None:
        row["head_slot"] = args.head_slot
    if args.ref_head_slot is not None:
        row["ref_head_slot"] = args.ref_head_slot
    if args.syncing is not None:
        row["syncing"] = args.syncing == "true"
    out = Path(args.out)
    with out.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


def column_backfill_done(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        earliest = int(data["earliest_available_slot"])
        checkpoint = int(data["checkpoint"])
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        return False
    return earliest <= checkpoint


def load_samples(path: Path) -> list[dict]:
    if not path.is_file():
        die(f"{path} is missing")
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(rows) < 2:
        die("samples.jsonl needs at least two samples")
    return rows


def evaluate(run: Path, report: Path) -> None:
    samples = load_samples(run / "samples.jsonl")
    end_path = run / "end.json"
    sha_path = run / "sha"
    if not end_path.is_file():
        die("end.json is missing")
    if not sha_path.is_file():
        die("the commit SHA is missing")
    sha = sha_path.read_text(encoding="utf-8").strip()
    end = json.loads(end_path.read_text(encoding="utf-8"))
    findings: list[str] = []
    max_rss = {name: 0 for name in SERVICES}
    max_current = {name: 0 for name in SERVICES}
    max_peak = {name: 0 for name in SERVICES}
    last_events = {name: {key: 0 for key in EVENT_KEYS} for name in SERVICES}
    last_restarts = {name: 0 for name in SERVICES}
    prev_t = None
    prev_events: dict[str, dict[str, int]] | None = None
    prev_pids: dict[str, int] | None = None
    for index, row in enumerate(samples):
        t = row.get("t")
        if not isinstance(t, (int, float)):
            findings.append(f"sample {index} has no time")
            continue
        if prev_t is not None:
            gap = float(t) - float(prev_t)
            if abs(gap - INTERVAL) > INTERVAL_SLACK:
                findings.append(f"sample interval {gap:.1f} s is not 5 s")
        prev_t = t
        services = row.get("services")
        if not isinstance(services, dict):
            findings.append(f"sample {index} has no services")
            continue
        for name in SERVICES:
            if name not in services:
                findings.append(f"sample {index} has no {name}")
                continue
            svc = services[name]
            rss = int(svc["rss_bytes"])
            current = int(svc["memory_current"])
            events = svc.get("memory_events") or {}
            cap = CAPS[name]
            peak = int(svc.get("memory_peak", current))
            max_rss[name] = max(max_rss[name], rss)
            max_current[name] = max(max_current[name], current)
            max_peak[name] = max(max_peak[name], peak)
            now_events = {key: int(events.get(key, 0)) for key in EVENT_KEYS}
            for key in EVENT_KEYS:
                last_events[name][key] = now_events[key]
            if "pid" not in svc:
                findings.append(f"sample {index} {name} has no pid")
                pid = None
            else:
                pid = int(svc["pid"])
            nrestarts = int(svc.get("nrestarts", 0))
            last_restarts[name] = nrestarts
            if nrestarts != 0:
                findings.append(f"{name} NRestarts is {nrestarts}")
            if prev_pids is not None and pid is not None and prev_pids.get(name) != pid:
                findings.append(
                    f"{name} PID changed from {prev_pids.get(name)} to {pid}"
                )
            if prev_events is not None:
                before = prev_events[name]
                if name == "chain" and now_events["high"] > before["high"]:
                    findings.append(
                        f"cl-chain memory.events high increased from {before['high']} "
                        f"to {now_events['high']}"
                    )
                if now_events["max"] > before["max"]:
                    findings.append(
                        f"{name} memory.events max increased from {before['max']} "
                        f"to {now_events['max']}"
                    )
                if now_events["oom"] > before["oom"]:
                    findings.append(
                        f"{name} memory.events oom increased from {before['oom']} "
                        f"to {now_events['oom']}"
                    )
            if current > cap:
                findings.append(f"{name} memory.current {current} exceeds the cap {cap}")
            if rss > cap:
                findings.append(f"{name} RSS {rss} exceeds the cap {cap}")
            if now_events["oom_kill"] > 0:
                findings.append(f"{name} has oom_kill {now_events['oom_kill']}")
            if name == "chain" and current >= CHAIN_HIGH:
                findings.append(
                    f"cl-chain memory.current {current} is not below MemoryHigh 2G"
                )
        prev_events = {}
        prev_pids = {}
        if isinstance(services, dict):
            for name in SERVICES:
                svc = services.get(name) or {}
                ev = svc.get("memory_events") or {}
                prev_events[name] = {key: int(ev.get(key, 0)) for key in EVENT_KEYS}
                if "pid" in svc:
                    prev_pids[name] = int(svc["pid"])
    if not end.get("flood_started"):
        findings.append("the [6.26] API/SSE flood did not start")
    if end.get("is_syncing") is not False:
        findings.append("full sync did not finish")
    if not end.get("block_backfill"):
        findings.append("block backfill did not finish")
    if not end.get("column_backfill") or not end.get("columns_at_head"):
        findings.append("column backfill did not finish")
    lines = [
        "# ARCH §9 memory load test",
        "",
        f"Commit SHA: `{sha}`",
        "",
        "The [6.26] API/SSE flood and a full sync from the checkpoint to the head run together.",
        "The sampler reads RSS and cgroup `memory.current` every 5 s.",
        "",
        "## Per-service max",
        "",
        "| Service | Cap | Max RSS | Max memory.current | Max memory.peak | oom_kill | NRestarts |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in SERVICES:
        lines.append(
            f"| {name} | {CAPS[name]} | {max_rss[name]} | {max_current[name]} | "
            f"{max_peak[name]} | {last_events[name]['oom_kill']} | {last_restarts[name]} |"
        )
    lines += ["", "## Timeline", "", "| Time | Head slot | Syncing | cl-chain memory.current |", "|---|---|---|---|"]
    for row in samples:
        chain = (row.get("services") or {}).get("chain") or {}
        lines.append(
            f"| {row.get('timestamp', row.get('t'))} | {row.get('head_slot', '')} | "
            f"{row.get('syncing', '')} | {chain.get('memory_current', '')} |"
        )
    lines += [
        "",
        "## End state",
        "",
        f"- Flood started: {end.get('flood_started')}",
        f"- Syncing: {end.get('is_syncing')}",
        f"- Head slot: {end.get('head_slot')} (reference {end.get('ref_head_slot')})",
        f"- Checkpoint slot: {end.get('checkpoint_slot')}",
        f"- Block backfill: {end.get('block_backfill')}",
        f"- Column backfill: {end.get('column_backfill')}",
        "",
    ]
    if findings:
        lines.append("## Findings")
        lines.append("")
        for item in findings:
            lines.append(f"- {item}")
        lines.append("")
        lines.append("verdict: FAIL")
    else:
        lines.append("verdict: PASS")
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if findings:
        die(findings[0])


def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="memload.py")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sample = sub.add_parser("sample")
    sample.add_argument("out")
    sample.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    sample.add_argument("--proc-root", default="/proc")
    sample.add_argument("--pids", required=True)
    sample.add_argument("--nrestarts", default=None)
    sample.add_argument("--head-slot", type=int, default=None)
    sample.add_argument("--ref-head-slot", type=int, default=None)
    sample.add_argument("--syncing", choices=("true", "false"), default=None)
    ev = sub.add_parser("evaluate")
    ev.add_argument("run_dir")
    ev.add_argument("report")
    col = sub.add_parser("columns")
    col.add_argument("path")
    args = parser.parse_args(argv[1:])
    if args.cmd == "sample":
        sample_row(args)
        return
    if args.cmd == "columns":
        raise SystemExit(0 if column_backfill_done(Path(args.path)) else 1)
    evaluate(Path(args.run_dir), Path(args.report))


if __name__ == "__main__":
    main(sys.argv)
