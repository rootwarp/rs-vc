"""Exit 9 of issue 1530: check the ARCH §7a run config and evaluate a run.
Standard library only. Run with `python3 -I`.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
README = ROOT / "crates" / "bn" / "cl-chain" / "README.md"
BUDGET = ROOT / "crates" / "bn" / "cl-chain" / "tests" / "fixtures" / "budget.toml"
SECTION = "Non-finality disk budget"
# The README estimate: a supernode columns cap binds after roughly 190 epochs.
WINDOW_EPOCHS = 190
PRUNE_EPOCHS = 2
SLOTS_PER_EPOCH = 8
SECONDS_PER_SLOT = 6
EPOCH_SECONDS = SLOTS_PER_EPOCH * SECONDS_PER_SLOT
KINDS = ("blocks", "states", "fc_snapshots", "columns", "envelopes", "pending")
STORE_KINDS = ("blocks", "states", "fc_snapshots", "envelopes", "pending")
CAP_OF = {"blocks": "aggregate", "columns": "columns", "states": "states", "fc_snapshots": "fc_snapshots", "envelopes": "envelopes", "pending": "pending"}
ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")
ALERT_LINE = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z).*(?P<name>disk_budget_reached|disk_floor_reached)")
def die(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)
def readme_revision() -> str:
    text = README.read_text(encoding="utf-8")
    if f"## {SECTION}" not in text: die(f"the README has no section {SECTION}")
    section = text.split(f"## {SECTION}", 1)[1].split("\n## ", 1)[0]
    return hashlib.sha256(section.encode()).hexdigest()
def recorded_budget() -> dict[str, int]:
    values: dict[str, int] = {}
    for line in BUDGET.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("[") or "=" not in line: continue
        key, raw = (part.strip() for part in line.split("=", 1))
        values[key] = int(raw)
    return values
def load_config(path: Path) -> dict:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as err:
        die(f"the run config is not readable: {err}")
    return data
def check_config(path: Path) -> dict:
    data = load_config(path)
    revision = data.get("arch_7a_revision")
    want = readme_revision()
    if revision != want: die("the run config does not cite the ARCH §7a revision")
    if data.get("budget_window_epochs") != WINDOW_EPOCHS: die("budget_window_epochs differs from the ARCH §7a window")
    if data.get("prune_epochs") != PRUNE_EPOCHS: die("prune_epochs differs from the ARCH §7a recovery window")
    got = data.get("disk_budget")
    if not isinstance(got, dict): die("the run config has no [disk_budget] table")
    recorded = recorded_budget()
    for key, value in recorded.items():
        if key not in got: die(f"{key} is missing from the run config")
        if int(got[key]) != value: die(f"{key} differs from the ARCH §7a value")
    extra = sorted(set(got) - set(recorded))
    if extra: die(f"{extra[0]} is not an ARCH §7a value")
    print(f"ARCH §7a revision {want}")
    print("every recorded value matches")
    return data
def load_samples(path: Path) -> list[dict]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not rows: die("samples.jsonl is empty")
    return rows
def usage_of(row: dict, kind: str) -> int:
    return int(row["usage"][kind])
def aggregate_store(row: dict) -> int:
    if "aggregate_store" in row["usage"]: return int(row["usage"]["aggregate_store"])
    return sum(usage_of(row, kind) for kind in STORE_KINDS)
def peak_usage(rows: list[dict], kind: str) -> int:
    return max((aggregate_store if kind == "aggregate_store" else lambda row: usage_of(row, kind))(row) for row in rows)
def loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return ip in {"localhost", "127.0.0.1", "::1"}
def render_anchor(path: Path, ip_a: str, port_a: str, ip_b: str, port_b: str) -> None:
    if ip_a == ip_b: die("the two providers share one host")
    if loopback(ip_a) or loopback(ip_b): die("a provider IP is a loopback address")
    path.write_text("allow_insecure_http = true\n[[provider]]\nname = \"a\"\noperator = \"lighthouse\"\n" f'url = "http://{ip_a}:{port_a}"\n' "[[provider]]\nname = \"b\"\noperator = \"lodestar\"\n" f'url = "http://{ip_b}:{port_b}"\n', encoding="utf-8")
def epoch_from_slot(slot: str) -> None:
    print(int(slot) // SLOTS_PER_EPOCH)
def stall_ready() -> None:
    pairs = [(int(a), int(b)) for a, b in (line.split() for line in sys.stdin if len(line.split()) == 2)]
    if len(pairs) < 2: die("the stall baseline needs two readings")
    last_t, last_e = pairs[-1]
    start = last_t
    for ts, epoch in reversed(pairs):
        if epoch != last_e: break
        start = ts
    if last_t - start < EPOCH_SECONDS: die("the finalized epoch has not stayed still for one epoch")
def alert_events(run: Path, samples: list[dict]) -> list[str]:
    events: list[str] = []
    log = run / "node.log"
    if log.is_file():
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            match = ALERT_LINE.search(line)
            if match:
                events.append(f"{match.group('ts')} {match.group('name')}")
    refusals = 0
    for row in samples:
        refusals = max(refusals, int(row.get("refusals", 0)))
        ts = row.get("timestamp")
        alerts = row.get("alerts") or {}
        if ts and (int(alerts.get("budget_reached", 0)) or int(alerts.get("floor_reached", 0))):
            events.append(
                f"{ts} sample budget_reached={alerts.get('budget_reached')} "
                f"floor_reached={alerts.get('floor_reached')}"
            )
    events.append(f"refusals_total={refusals}")
    return events
def checkpoint_pair(end: dict, key: str) -> tuple[str | None, str | None]:
    value = end.get(key)
    if not isinstance(value, dict): return None, None
    return value.get("block_root"), value.get("state_root")
def evaluate(run: Path, report: Path) -> None:
    config = check_config(run / "config.toml")
    samples = load_samples(run / "samples.jsonl")
    end = json.loads((run / "end.json").read_text(encoding="utf-8"))
    window = int(config["budget_window_epochs"])
    prune = int(config["prune_epochs"])
    exit1e = os.environ.get("EXIT_HARNESS") == "exit1e"
    headroom = int(config["disk_budget"]["canonical_headroom_percent"])
    fails: list[str] = []
    follow = [row for row in samples if row["phase"] == "follow"]
    stall = [row for row in samples if row["phase"] == "nonfinality"]
    resume = [row for row in samples if row["phase"] == "resume"]
    if not follow: fails.append("the run has no follow sample")
    if len(stall) < window: fails.append("the non-finality window is shorter than the ARCH §7a budget window")
    if len(resume) < prune: fails.append("the run has fewer than 2 epochs after finality resumes")
    for row in samples:
        ts = row.get("timestamp")
        if not isinstance(ts, str) or not ISO_TS.fullmatch(ts):
            fails.append("a sample has no UTC ISO-8601 timestamp")
            break
    start_final = stall[0]["finalized_epoch"] if stall else None
    start_final_root = stall[0]["finalized_state_root"] if stall else None
    window_end_final = stall[-1]["finalized_state_root"] if stall else None
    envelope_seen = False
    for row in stall:
        refused = exit1e and (int(row.get("refusals", 0)) > 0 or int((row.get("alerts") or {}).get("budget_reached", 0)) > 0)
        if int(row["branches"]) < 2 and not refused: fails.append(f"epoch {row['epoch']} has fewer than 2 branches")
        if row.get("ancestor_of_other"): fails.append(f"epoch {row['epoch']} has one head as an ancestor of the other")
        if (row.get("ours_serves_head_a") is False or row.get("ours_serves_head_b") is False) and not refused:
            fails.append(f"epoch {row['epoch']} our node does not serve both branch roots")
        if start_final is not None and int(row["finalized_epoch"]) != int(start_final): fails.append(f"epoch {row['epoch']} finalized during the budget window")
        caps = row["caps"]
        store_limit = int(caps["aggregate"]) * (100 + headroom) // 100 if exit1e else int(caps["aggregate"])
        if aggregate_store(row) > store_limit: fails.append(f"epoch {row['epoch']} store aggregate is over the cap")
        if usage_of(row, "columns") > store_limit: fails.append(f"epoch {row['epoch']} columns aggregate is over the cap")
        for kind, cap_key in CAP_OF.items():
            if kind == "blocks": continue
            limit = store_limit if exit1e else int(caps[cap_key])
            if usage_of(row, kind) > limit: fails.append(f"epoch {row['epoch']} {kind} is over the cap")
        if usage_of(row, "envelopes") > 0: envelope_seen = True
    if stall and not envelope_seen: fails.append("envelope storage is not counted on the competing branches")
    if resume and stall:
        last = resume[-1] if exit1e else resume[min(len(resume), prune) - 1]
        caps = last["caps"]
        under = aggregate_store(last) <= int(caps["aggregate"]) and usage_of(last, "columns") <= int(caps["columns"])
        if not under: fails.append("usage is not back under the budget within 2 epochs")
        dropped = aggregate_store(last) < peak_usage(stall, "aggregate_store") and usage_of(last, "columns") < peak_usage(stall, "columns")
        if not dropped: fails.append("unfinalized usage did not drop below the non-finality peak")
        for kind, cap_key in CAP_OF.items():
            cap = int(caps["aggregate"] if kind == "blocks" else caps[cap_key])
            if usage_of(last, kind) > cap: fails.append(f"resume {kind} is over the cap")
    trusted_block = end.get("trusted_checkpoint_block_root")
    trusted_state = end.get("trusted_checkpoint_state_root")
    win_block, win_state = checkpoint_pair(end, "checkpoint_at_window_end")
    run_block, run_state = checkpoint_pair(end, "checkpoint_at_run_end")
    if not trusted_block or not trusted_state: fails.append("the trusted checkpoint root is missing")
    elif (win_block, win_state) != (trusted_block, trusted_state) or (run_block, run_state) != (trusted_block, trusted_state): fails.append("the checkpoint state root changed")
    if start_final_root and window_end_final != start_final_root: fails.append("the finalized state root changed during the budget window")
    if end.get("side_branch_pruned") is not True: fails.append("a side-branch root is still served after finality resumes")
    by_root = end.get("envelopes_by_root") or {}
    oldest = end.get("oldest_unfinalized_root")
    slot = by_root.get("slot")
    finalized_slot = by_root.get("finalized_slot")
    if not by_root.get("answered"): fails.append("EnvelopesByRoot did not answer for the oldest unfinalized root")
    elif oldest and by_root.get("root") != oldest:
        fails.append("EnvelopesByRoot answered for a different root")
    elif by_root.get("beacon_block_root") != oldest:
        fails.append("EnvelopesByRoot answered for a different root")
    if slot is None or finalized_slot is None or int(slot) <= int(finalized_slot): fails.append("the EnvelopesByRoot slot is not above the finalized slot")
    alerts = alert_events(run, samples)
    header = "| Epoch | Phase | Branches | Finalized | Timestamp | " + " | ".join(f"{kind} / cap" for kind in KINDS) + " |"
    lines = ["# Exit 9", "", f"ARCH §7a revision: `{config['arch_7a_revision']}`", f"Budget window: {window} epochs", "", "## Per-type usage against each cap", "", header, "|---|---|---|---|---|" + "|".join("---" for _ in KINDS) + "|"]
    for row in samples:
        cells = [f"{row['usage'][kind]} / {row['caps']['aggregate' if kind == 'blocks' else CAP_OF[kind]]}" for kind in KINDS]
        lines.append(f"| {row['epoch']} | {row['phase']} | {row['branches']} | {row['finalized_epoch']} | {row.get('timestamp', '')} | " + " | ".join(cells) + " |")
    lines.extend(["", "## Alert timestamps", ""] + [f"- {item}" for item in alerts])
    lines.extend(["", "## Checkpoint and finalized state root", "", f"- checkpoint at start: `{trusted_state}`", f"- checkpoint at end: `{run_state}`", f"- finalized state root at start: `{start_final_root}`", f"- finalized state root at end: `{end.get('finalized_state_root')}`", "", "## EnvelopesByRoot", "", f"- oldest unfinalized root: `{oldest}`", f"- slot: `{slot}`", f"- finalized slot: `{finalized_slot}`", f"- answered: {by_root.get('answered')}", f"- beacon_block_root: `{by_root.get('beacon_block_root')}`", ""])
    if fails:
        lines.append("verdict: FAIL")
        for item in fails:
            lines.append(f"- {item}")
        report.write_text("\n".join(lines) + "\n", encoding="utf-8")
        die(fails[0])
    lines.append("verdict: PASS")
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {report}")
def _get(url: str) -> dict:
    with urllib.request.urlopen(url) as resp:
        return json.load(resp)
def _exists(url: str) -> bool:
    try:
        with urllib.request.urlopen(url):
            return True
    except urllib.error.HTTPError as err:
        if err.code == 404: return False
        raise
def _ancestry(api: str, root: str) -> list[str]:
    seen, cur = [], root
    for _ in range(2048):
        try:
            header = _get(api + "/eth/v1/beacon/headers/" + cur)
        except urllib.error.HTTPError as err:
            if err.code == 404: break
            raise
        seen.append(cur)
        parent = header["data"]["header"]["message"]["parent_root"]
        if parent == "0x" + "00" * 32 or parent in seen: break
        cur = parent
    return seen
def _side_state(api: str, ours: str, head: str) -> str | None:
    slot = int(_get(api + "/eth/v1/beacon/headers/" + head)["data"]["header"]["message"]["slot"])
    boundary = slot - slot % SLOTS_PER_EPOCH
    try:
        state_root = _get(api + f"/eth/v1/beacon/headers/{boundary}")["data"]["header"]["message"]["state_root"]
    except urllib.error.HTTPError as err:
        if err.code == 404: return None
        raise
    if _exists(ours + "/eth/v1/beacon/states/" + state_root + "/root"): return state_root
    return None
def _db_sizes() -> dict[str, int]:
    sizes = {}
    for name, path in (
        ("store", Path("/var/lib/ethswarm-chain/store/mdbx.dat")),
        ("columns", Path("/var/lib/ethswarm-chain/columns/env/mdbx.dat")),
    ):
        sizes[name] = path.stat().st_size if path.is_file() else 0
    return sizes
STORE_TABLES = ("blocks", "states", "fc_snapshot", "envelopes", "block_index", "meta")
COLUMN_TABLES = ("columns", "column_roots", "column_links", "meta")
def _mdbx_stat() -> str:
    env = os.environ.get("MDBX_STAT")
    if env: return env
    root = Path(__file__).resolve().parents[3]
    built = root / "target" / "mdbx-chk" / "mdbx_stat"
    return str(built) if built.is_file() else "mdbx_stat"
def _one_table_bytes(text: str) -> int:
    pagesize = 4096
    pages = 0
    for line in text.splitlines():
        if line.startswith("  Pagesize:"):
            pagesize = int(line.split(":", 1)[1].strip())
        elif line.strip().startswith("Branch pages:") or line.strip().startswith("Leaf pages:") or line.strip().startswith("Overflow pages:"):
            pages += int(line.split(":", 1)[1].strip())
    return pages * pagesize
def _table_bytes(env: Path, names: tuple[str, ...]) -> dict[str, int]:
    sizes: dict[str, int] = {}
    for name in names:
        text = subprocess_stat(env, name)
        if f"Status of {name}" not in text: die(f"mdbx_stat has no size for {name}")
        sizes[name] = _one_table_bytes(text)
    return sizes
def subprocess_stat(env: Path, table: str) -> str:
    proc = subprocess.run([_mdbx_stat(), "-s", table, str(env)], capture_output=True, text=True)
    if proc.returncode != 0: die(f"mdbx_stat failed for {env}")
    return proc.stdout
def anchor_dir_name(block_root: str) -> str:
    hexroot = block_root[2:] if block_root[:2].lower() == "0x" else block_root
    hexroot = hexroot.lower()
    if len(hexroot) != 64 or any(c not in "0123456789abcdef" for c in hexroot):
        die("the checkpoint block root is not 32 bytes")
    return "anchor-" + hexroot
def durable_dir() -> Path:
    return Path(os.environ.get("EXIT1E_DURABLE", "/var/lib/ethswarm-chain/durable"))
def anchor_state_hash(block_root: str, durable: Path | None = None) -> str:
    path = (durable or durable_dir()) / anchor_dir_name(block_root) / "state.ssz"
    if not path.is_file():
        die("the trusted checkpoint state is not served")
    return hashlib.sha256(path.read_bytes()).hexdigest()
def _table_sizes() -> dict[str, int]:
    sizes = _table_bytes(Path("/var/lib/ethswarm-chain/store"), STORE_TABLES)
    sizes.update(_table_bytes(Path("/var/lib/ethswarm-chain/columns/env"), COLUMN_TABLES))
    return sizes
def _import_p99(vals: dict[str, str]) -> float:
    buckets = []
    count = 0.0
    for key, raw in vals.items():
        if key.startswith("chain_block_import_seconds_bucket"):
            le = key.split('le="', 1)[-1].rstrip('"}')
            if le != "+Inf":
                buckets.append((float(le), float(raw)))
        elif key == "chain_block_import_seconds_count":
            count = float(raw)
    if count <= 0 or not buckets:
        return 0.0
    buckets.sort()
    want = count * 0.99
    for bound, seen in buckets:
        if seen >= want:
            return bound
    return buckets[-1][0]
def sample_row(argv: list[str]) -> None:
    run, epoch, phase, api1, api2, ckpt_block = argv
    ours = "http://127.0.0.1:5052"
    vals = {}
    for line in urllib.request.urlopen("http://127.0.0.1:9102/metrics").read().decode().splitlines():
        if not line.startswith("#") and " " in line:
            key, raw = line.rsplit(" ", 1)
            vals[key] = raw
    mget = lambda prefix: next((int(float(raw)) for key, raw in vals.items() if key.startswith(prefix)), 0)
    head1 = head2 = ""
    serves_a = serves_b = False
    for _ in range(6):
        head1 = _get(api1 + "/eth/v1/beacon/headers/head")["data"]["root"]
        head2 = _get(api2 + "/eth/v1/beacon/headers/head")["data"]["root"]
        serves_a, serves_b = _exists(ours + "/eth/v1/beacon/headers/" + head1), _exists(ours + "/eth/v1/beacon/headers/" + head2)
        if serves_a and serves_b: break
        time.sleep(1)
    ancestor = head1 in _ancestry(api2, head2) or head2 in _ancestry(api1, head1)
    slot = int(_get(ours + "/eth/v1/beacon/headers/finalized")["data"]["header"]["message"]["slot"])
    ckpt = _get(ours + "/eth/v1/beacon/headers/" + ckpt_block)
    ckpt_state = ckpt["data"]["header"]["message"]["state_root"]
    exit1e = os.environ.get("EXIT_HARNESS") == "exit1e"
    anchor_hash = None
    if exit1e:
        anchor_hash = anchor_state_hash(ckpt_block)
        stamp = Path(run, "checkpoint_anchor.sha256")
        if stamp.is_file():
            if stamp.read_text(encoding="utf-8").strip() != anchor_hash:
                die("the trusted checkpoint state changed")
        else:
            stamp.write_text(anchor_hash + "\n", encoding="utf-8")
    row = {
        "epoch": int(epoch), "phase": phase, "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "finalized_epoch": slot // SLOTS_PER_EPOCH,
        "branches": 2 if head1 != head2 and not ancestor and serves_a and serves_b else 1,
        "head_a": head1, "head_b": head2, "ancestor_of_other": ancestor,
        "ours_serves_head_a": serves_a, "ours_serves_head_b": serves_b,
        "usage": {kind: mget(f'chain_disk_budget_bytes{{kind="{kind}"}}') for kind in KINDS},
        "caps": {key: mget(f'chain_disk_budget_cap_bytes{{kind="{key}"') for key in ("aggregate",) + KINDS[1:]},
        "alerts": {"budget_reached": mget("chain_disk_budget_reached"), "floor_reached": mget("chain_disk_floor_reached")},
        "refusals": sum(int(float(raw)) for key, raw in vals.items() if key.startswith("chain_disk_budget_refusals_total")),
        "import": {"head_slot": int(_get(ours + "/eth/v1/beacon/headers/head")["data"]["header"]["message"]["slot"]), "gate": "closed" if mget("chain_disk_floor_reached") else "open"},
        "checkpoint_block_root": ckpt["data"]["root"],
        "checkpoint_state_root": ckpt_state,
        "checkpoint_state_served": True,
        "finalized_state_root": _get(ours + "/eth/v1/beacon/states/finalized/root")["data"]["root"],
        "db": _db_sizes(),
        "import_p99_s": _import_p99(vals),
        "finalized_served": _exists(ours + "/eth/v1/beacon/headers/finalized"),
    }
    if exit1e:
        row["tables"] = _table_sizes()
        row["checkpoint_anchor_hash"] = anchor_hash
    Path(run, "samples.jsonl").open("a", encoding="utf-8").write(json.dumps(row) + "\n")
    if phase == "nonfinality":
        kept = [root for root in (_side_state(api1, ours, head1), _side_state(api2, ours, head2)) if root]
        if kept:
            Path(run, "side-states").open("a", encoding="utf-8").write("".join(root + "\n" for root in kept))
def finish_run(argv: list[str]) -> None:
    run, ckpt_block, ckpt_root, win_block, win_state, end_block, end_state, end_final = argv
    ours = os.environ.get("EXIT9_API", "http://127.0.0.1:5052")
    side_path = Path(run, "side-states")
    side_states = {line.strip() for line in side_path.read_text().splitlines() if line.strip()} if side_path.is_file() else set()
    canon = _ancestry(ours, _get(ours + "/eth/v1/beacon/headers/head")["data"]["root"])
    canon_states = set()
    for root in canon:
        try:
            canon_states.add(_get(ours + "/eth/v1/beacon/headers/" + root)["data"]["header"]["message"]["state_root"])
        except urllib.error.HTTPError as err:
            if err.code != 404:
                raise
    remaining = [root for root in side_states if root not in canon_states and _exists(ours + "/eth/v1/beacon/states/" + root + "/root")]
    final_slot = int(_get(ours + "/eth/v1/beacon/headers/finalized")["data"]["header"]["message"]["slot"])
    head_slot = int(_get(ours + "/eth/v1/beacon/headers/head")["data"]["header"]["message"]["slot"])
    oldest = oldest_slot = None
    for slot in range(final_slot + 1, head_slot + 1):
        try:
            body = _get(f"{ours}/eth/v2/beacon/blocks/{slot}")["data"]["message"]["body"]
        except (urllib.error.HTTPError, urllib.error.URLError, KeyError, TimeoutError):
            continue
        if body.get("signed_execution_payload_bid") or body.get("execution_payload"):
            oldest, oldest_slot = _get(f"{ours}/eth/v1/beacon/headers/{slot}")["data"]["root"], slot
            break
    if oldest is None: die("no unfinalized canonical block with a payload")
    Path(run, "end.json").write_text(json.dumps({
        "checkpoint_state_root": end_state,
        "trusted_checkpoint_block_root": ckpt_block, "trusted_checkpoint_state_root": ckpt_root,
        "checkpoint_at_window_end": {"block_root": win_block, "state_root": win_state},
        "checkpoint_at_run_end": {"block_root": end_block, "state_root": end_state},
        "finalized_state_root": end_final, "oldest_unfinalized_root": oldest,
        "oldest_unfinalized_slot": oldest_slot, "finalized_slot": final_slot,
        "side_branch_pruned": bool(side_states) and not remaining, "side_roots_remaining": remaining,
        "envelopes_by_root": {"root": oldest, "answered": False, "slot": oldest_slot, "finalized_slot": final_slot},
    }), encoding="utf-8")
def record_envelope(path: str, text: str) -> None:
    end = json.loads(Path(path).read_text(encoding="utf-8"))
    fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    end["envelopes_by_root"]["answered"] = fields.get("beacon_block_root") == end["oldest_unfinalized_root"]
    end["envelopes_by_root"]["beacon_block_root"] = fields.get("beacon_block_root")
    Path(path).write_text(json.dumps(end), encoding="utf-8")
def main(argv: list[str]) -> None:
    usage = "usage: exit9.py check-config FILE | evaluate RUN_DIR REPORT | render-anchor FILE IP_A PORT_A IP_B PORT_B | epoch-from-slot SLOT"
    cmds = {
        ("check-config", 3): lambda: check_config(Path(argv[2])),
        ("evaluate", 4): lambda: evaluate(Path(argv[2]), Path(argv[3])),
        ("render-anchor", 7): lambda: render_anchor(Path(argv[2]), argv[3], argv[4], argv[5], argv[6]),
        ("epoch-from-slot", 3): lambda: epoch_from_slot(argv[2]),
        ("stall-ready", 2): stall_ready,
        ("finish-run", 10): lambda: finish_run(argv[2:]),
        ("record-envelope", 4): lambda: record_envelope(argv[2], argv[3]),
        ("sample", 8): lambda: sample_row(argv[2:]),
    }
    if len(argv) >= 2 and (argv[1], len(argv)) in cmds:
        cmds[(argv[1], len(argv))]()
        return
    die(usage, 2)
if __name__ == "__main__":
    main(sys.argv)
