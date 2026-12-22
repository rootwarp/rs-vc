"""Exit 7 of issue 1532: plan, sample and evaluate the adversarial ePBS run.
Standard library only. Run with `python3 -I`.
"""
from __future__ import annotations
import json, os, subprocess, sys, time, urllib.error, urllib.request
from pathlib import Path
SCENARIOS = ("withholding", "late_reveal", "substitution", "equivocation", "ptc_timing", "boost_manipulation")
SLOT_MS, PTC_DUE_MS, BOOST_CUTOFF_MS, WATCH_TAIL_S = 6_000, 4_500, 1_500, 4
MEMORY_MAX_BYTES, PTC_SIZE, REVEAL_DEADLINE_MS = 3 * (1 << 30), 16, 4_500
STOLEN, HELPER_DEFAULT = "0x" + "5b" * 32, "exit7-equivocate"
PLAN = [
    {"name": "withholding", "driver": "buildoor-action-plan", "reveal": {"mode": "disabled"}, "needed": ""},
    {"name": "late_reveal", "driver": "buildoor-action-plan", "reveal": {"mode": "custom", "reveal_time_ms": SLOT_MS + 1_000, "gate_mode": "time"}, "needed": ""},
    {"name": "substitution", "driver": "buildoor-action-plan", "transforms": {"bid": f'.block_hash = "{STOLEN}"'}, "needed": ""},
    {"name": "equivocation", "driver": "equivocate-helper", "needed": ""},
    {"name": "ptc_timing", "driver": "pause-vc", "needed": "stock VCs vote at the PTC deadline; the driver pauses the Lodestar VC across that deadline"},
    {"name": "boost_manipulation", "driver": "equivocate-helper", "needed": ""},
]
def die(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)
def plan() -> None:
    print(json.dumps(PLAN))
def plan_of(name: str) -> dict:
    for item in PLAN:
        if item["name"] == name:
            return item
    die(f"unknown scenario {name}", 2)
    raise AssertionError
def load_rows(path: Path) -> list[dict]:
    if not path.is_file():
        die("scenarios.jsonl is missing")
    rows = []
    for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as err:
            die(f"scenarios.jsonl line {no}: {err}")
        if not isinstance(row, dict):
            die(f"scenarios.jsonl line {no}: not an object")
        rows.append(row)
    return rows
def judge_row(row: dict) -> list[str]:
    fails, name = [], row.get("name", "?")
    if row.get("adversarial_seen") is not True:
        fails.append(f"{name}: the scenario did not occur ({row.get('needed') or 'the adversarial event was not observed'})")
    slot, check = row.get("slot"), row.get("check_slot")
    if not isinstance(slot, int) or not isinstance(check, int):
        fails.append(f"{name}: slot and check_slot must be integers")
    elif check > slot + 1 or check < slot:
        fails.append(f"{name}: the check is not within 1 slot")
    if row.get("ours_head") != row.get("ref_head"):
        fails.append(f"{name}: our head differs from the honest reference")
    if row.get("ours_payload_status") != row.get("ref_payload_status"):
        fails.append(f"{name}: our payload_status differs from the honest reference")
    if row.get("crashed") is True:
        fails.append(f"{name}: the node crashed")
    if row.get("restarted") is True:
        fails.append(f"{name}: the node restarted")
    return fails
def panic_in(log: Path) -> bool:
    if not log.is_file():
        return False
    text = log.read_text(encoding="utf-8", errors="replace").lower()
    return "panic" in text or "panicked" in text
def evaluate(run: Path, report: Path) -> None:
    rows = load_rows(run / "scenarios.jsonl")
    by_name = {row.get("name"): row for row in rows}
    sha = (run / "sha").read_text(encoding="utf-8").strip() if (run / "sha").is_file() else ""
    images = json.loads((run / "images.json").read_text(encoding="utf-8")) if (run / "images.json").is_file() else {}
    memory = json.loads((run / "memory.json").read_text(encoding="utf-8")) if (run / "memory.json").is_file() else {}
    fails: list[str] = []
    lines = ["# Exit 7", "", f"Build SHA: `{sha}`", "", "## Image digests", ""]
    if not sha:
        fails.append("the run has no build SHA")
    if not images:
        fails.append("the run has no image digests")
    lines.extend(f"- `{image}` `{digest}`" for image, digest in images.items())
    lines.extend(["", "## Scenarios", ""])
    missing = [name for name in SCENARIOS if name not in by_name]
    if missing:
        fails.append("missing scenario " + ", ".join(missing))
    scenario_fail = {name: [] for name in SCENARIOS}
    for name in SCENARIOS:
        row = by_name.get(name)
        scenario_fail[name] = [f"{name}: missing"] if row is None else judge_row(row)
        fails.extend(scenario_fail[name])
    if panic_in(run / "node.log"):
        fails.append("cl-chain logged a panic")
    rss, cap = memory.get("rss_bytes"), memory.get("memory_max_bytes", MEMORY_MAX_BYTES)
    if not isinstance(rss, int) or not isinstance(cap, int):
        fails.append("memory.json has no rss_bytes")
    elif rss >= cap:
        fails.append("cl-chain RSS is not under MemoryMax")
    if memory.get("n_restarts", 0):
        fails.append("cl-chain restarted")
    for name in SCENARIOS:
        verdict = "FAIL" if scenario_fail[name] or name in missing else "PASS"
        extra = f" ({(by_name.get(name) or {}).get('needed')})" if (by_name.get(name) or {}).get("needed") else ""
        lines.append(f"{name}: {verdict}{extra}")
        lines.extend(f"- {item}" for item in scenario_fail[name])
    lines.extend(["", "## Memory and panic", "", f"- rss_bytes: {rss}", f"- MemoryMax: {cap}", f"- panic: {panic_in(run / 'node.log')}", ""])
    if fails:
        lines.append("verdict: FAIL")
        lines.extend(f"- {item}" for item in fails)
        report.write_text("\n".join(lines) + "\n", encoding="utf-8")
        die(fails[0])
    lines.append("verdict: PASS")
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {report}")
def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return json.load(resp)
def head_of(api: str) -> tuple[str, int]:
    data = _get(api + "/eth/v1/beacon/headers/head")["data"]
    return data["root"], int(data["header"]["message"]["slot"])
def _event_data(frame: dict) -> dict:
    data = frame.get("data", frame)
    if not isinstance(data, dict):
        die("head_v2 data is not an object")
    return data
def payload_status_of(api: str, slot: int, root: str, heads: list[dict] | None = None) -> str:
    found = None
    if heads is not None:
        for item in heads:
            if int(item.get("slot", -1)) == slot and item.get("block") == root:
                found = str(item["payload_status"]).lower()
        if found is not None:
            return found
        die(f"no head_v2 event for slot {slot} and root {root}")
    req = urllib.request.Request(api + "/eth/v1/events?topics=head_v2", headers={"Accept": "text/event-stream"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            event, chunks = None, 0
            while chunks < 80:
                line = resp.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace").rstrip("\n")
                if text.startswith("event:"):
                    event = text.split(":", 1)[1].strip()
                elif text.startswith("data:") and event == "head_v2":
                    data = _event_data(json.loads(text.split(":", 1)[1].strip()))
                    if int(data["slot"]) == slot and data["block"] == root:
                        found = str(data["payload_status"]).lower()
                chunks += 1
            if found is not None:
                return found
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, ValueError) as err:
        die(f"head_v2 payload_status failed: {err}")
    die(f"no head_v2 event for slot {slot} and root {root}")
    raise AssertionError
def slot_root(api: str, slot: int) -> str:
    rows = _get(api + f"/eth/v1/beacon/headers?slot={slot}")["data"]
    if not rows:
        die(f"no header at slot {slot}")
    for row in rows:
        if row.get("canonical") is True:
            return str(row["root"])
    return str(rows[0]["root"])
def sample_row(argv: list[str]) -> None:
    dest, scenario, ours, ref, slot, crashed, restarted, seen, needed = argv[:9]
    watch = json.loads(Path(argv[9]).read_text(encoding="utf-8")) if len(argv) > 9 else None
    ours_head, ours_slot = head_of(ours)
    ref_head, ref_slot = head_of(ref)
    slot_i, root = int(slot), slot_root(ref, int(slot))
    heads = None if watch is None else watch.get("heads")
    ours_heads = None if heads is None else [h for h in heads if h.get("api") in (None, "ours")]
    ref_heads = None if heads is None else [h for h in heads if h.get("api") in (None, "ref")]
    row = {
        "name": scenario, "driver": plan_of(scenario)["driver"], "adversarial_seen": seen == "1",
        "slot": slot_i, "check_slot": max(ours_slot, ref_slot), "ours_head": ours_head, "ref_head": ref_head,
        "ours_payload_status": payload_status_of(ours, slot_i, root, ours_heads),
        "ref_payload_status": payload_status_of(ref, slot_i, root, ref_heads),
        "crashed": crashed == "1", "restarted": restarted == "1", "needed": needed,
    }
    Path(dest).open("a", encoding="utf-8").write(json.dumps(row) + "\n")
def drive_body(name: str, slot: int) -> dict:
    item, update = plan_of(name), {"slots": [slot]}
    if "reveal" in item:
        update["reveal"] = item["reveal"]
    if "transforms" in item:
        update["transforms"] = item["transforms"]
    return {"updates": [update]}
def helper_bin() -> str:
    env = os.environ.get("EXIT7_HELPER")
    if env:
        return env
    for candidate in (Path("target/debug") / HELPER_DEFAULT, Path("/usr/local/lib/ethswarm-exit7") / HELPER_DEFAULT):
        if candidate.is_file():
            return str(candidate)
    die(f"missing {HELPER_DEFAULT}")
    raise AssertionError
def drive(api: str, name: str, slot: str) -> None:
    item = plan_of(name)
    if item["driver"] == "equivocate-helper":
        cmd = [helper_bin(), name, slot]
        beacon = os.environ.get("EXIT7_API", api)
        if beacon:
            cmd.extend(["--api", beacon])
        for flag, key in (("--config", "EXIT7_CONFIG"), ("--addr", "EXIT7_ADDR")):
            if os.environ.get(key):
                cmd.extend([flag, os.environ[key]])
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            die(proc.stderr or proc.stdout or f"{name} helper failed")
        print(proc.stdout, end="")
        return
    if item["driver"] != "buildoor-action-plan":
        print(json.dumps({"driven": False, "needed": item["needed"]}))
        return
    req = urllib.request.Request(api.rstrip("/") + "/api/buildoor/action-plan", data=json.dumps(drive_body(name, int(slot))).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(resp.read().decode())
    except urllib.error.HTTPError as err:
        die(f"buildoor action plan failed: {err.code} {err.read().decode('utf-8', 'replace')}")
    except urllib.error.URLError as err:
        die(f"buildoor action plan failed: {err}")
def images_of(yaml_path: Path, dest: Path) -> None:
    found: dict[str, str] = {}
    for raw in yaml_path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0]
        if "@sha256:" not in line:
            continue
        token = line.split()[-1]
        if "@sha256:" in token:
            image, digest = token.split("@", 1)
            found[image] = digest
    dest.write_text(json.dumps(found, indent=2) + "\n", encoding="utf-8")
def revealed_root(api: str) -> str:
    _, slot = head_of(api)
    for check in range(slot, 0, -1):
        try:
            root = slot_root(api, check)
        except (urllib.error.URLError, urllib.error.HTTPError, KeyError, IndexError):
            continue
        if envelope_present(api, root):
            return root
    die("no known revealed block to probe")
    raise AssertionError
def known_root(api: str) -> None:
    print(revealed_root(api))
def vote_count(rows: list, slot: int, root: str) -> int:
    union = 0
    for row in rows:
        data = row.get("data", row)
        if str(data.get("slot")) != str(slot) or data.get("beacon_block_root") != root:
            continue
        bits = str(row.get("aggregation_bits") or "")
        raw = bits[2:] if bits.startswith("0x") else bits
        if raw:
            union |= int(raw, 16)
    return union.bit_count()
def envelope_present(api: str, root: str) -> bool:
    try:
        _get(api + "/eth/v1/beacon/execution_payload_envelopes/" + root)
        return True
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return False
        raise
def bid_hash_of(api: str, root: str) -> tuple[str, str]:
    bid = _get(api + "/eth/v2/beacon/blocks/" + root)["data"]["message"]["body"]["signed_execution_payload_bid"]["message"]
    return str(bid["block_hash"]).lower(), str(bid["parent_block_hash"]).lower()
def observe(api: str, name: str, slot: str, watch_path: str | None = None) -> None:
    slot_i = int(slot)
    watch = json.loads(Path(watch_path).read_text(encoding="utf-8")) if watch_path else {}
    known = watch.get("known_root") or revealed_root(api)
    if not envelope_present(api, known):
        die(f"the known block {known} has no envelope")
    headers = watch.get("headers") or [{"root": row["root"], "seen_ms": int(time.time() * 1000)} for row in _get(api + f"/eth/v1/beacon/headers?slot={slot_i}")["data"]]
    roots = list(dict.fromkeys(item["root"] for item in headers))
    if not roots:
        print("0")
        return
    root = roots[0]
    start = (int(watch.get("genesis_time") or _get(api + "/eth/v1/beacon/genesis")["data"]["genesis_time"]) + slot_i * 6) * 1000
    seen_ms = next((int(item["seen_ms"]) for item in watch.get("envelopes", []) if item.get("root") == root), None)
    seen = False
    if name == "withholding":
        bid, _parent = bid_hash_of(api, root)
        seen = (not envelope_present(api, root)) and bid != STOLEN
    elif name == "late_reveal":
        if seen_ms is None and envelope_present(api, root):
            die("late reveal needs the envelope arrival time")
        seen = seen_ms is not None and seen_ms >= start + REVEAL_DEADLINE_MS
    elif name == "substitution":
        bid, parent = bid_hash_of(api, root)
        seen = bid == STOLEN and bid != parent
    elif name == "equivocation":
        seen = len(roots) >= 2
    elif name == "ptc_timing":
        rows = watch["payload_attestations"] if "payload_attestations" in watch else _get(api + f"/eth/v1/beacon/pool/payload_attestations?slot={slot_i}")["data"]
        seen = vote_count(rows, slot_i, root) < PTC_SIZE
    elif name == "boost_manipulation":
        later = max((int(item["seen_ms"]) for item in headers), default=0)
        first = min(headers, key=lambda item: int(item["seen_ms"]))["root"] if headers else ""
        boost = str(watch.get("proposer_boost_root") or "")
        seen = len(roots) >= 2 and later < start + BOOST_CUTOFF_MS and watch.get("head") == first and boost == first and boost != "0x" + "00" * 32
    print("1" if seen else "0")
def watch_slot(api: str, slot: str, known: str, dest: str, scenario: str = "") -> None:
    slot_i = int(slot)
    genesis = int(_get(api + "/eth/v1/beacon/genesis")["data"]["genesis_time"])
    headers: dict[str, int] = {}
    envelopes: dict[str, int] = {}
    slot_end = genesis + (slot_i + 1) * (SLOT_MS // 1000)
    head, choice = "", {}
    while time.time() < slot_end + WATCH_TAIL_S:
        now = int(time.time() * 1000)
        try:
            try: rows = _get(api + f"/eth/v1/beacon/headers?slot={slot_i}")["data"]
            except urllib.error.HTTPError as err:
                if err.code != 404: raise
                rows = []
            for row in rows:
                headers.setdefault(row["root"], now)
                if row["root"] not in envelopes and envelope_present(api, row["root"]):
                    envelopes[row["root"]] = now
            if time.time() < slot_end:
                head, _ = head_of(api)
                if scenario == "boost_manipulation":
                    choice = _get(api + "/eth/v2/debug/fork_choice")["data"]
        except urllib.error.HTTPError as err:
            die(f"watch HTTP {err.code} for slot {slot_i}")
        except (urllib.error.URLError, KeyError) as err:
            die(f"watch failed: {err}")
        time.sleep(0.2)
    if not head:
        die(f"watch recorded no head for slot {slot_i}")
    try:
        votes = _get(api + f"/eth/v1/beacon/pool/payload_attestations?slot={slot_i}")["data"]
    except urllib.error.HTTPError as err:
        die(f"watch HTTP {err.code} after slot {slot_i}")
    except (urllib.error.URLError, KeyError) as err:
        die(f"watch failed: {err}")
    extra = choice.get("extra_data") or {}
    Path(dest).write_text(json.dumps({
        "genesis_time": genesis, "slot": slot_i, "known_root": known,
        "headers": [{"root": root, "seen_ms": seen} for root, seen in headers.items()],
        "envelopes": [{"root": root, "seen_ms": seen} for root, seen in envelopes.items()],
        "payload_attestations": votes, "heads": [], "head": head,
        "proposer_boost_root": extra.get("proposer_boost_root") or extra.get("proposerBoostRoot") or "",
    }) + "\n", encoding="utf-8")
def watch_heads(api: str, dest: str, label: str, slot: str) -> None:
    slot_i, heads, event = int(slot), [], None
    req = urllib.request.Request(api + "/eth/v1/events?topics=head_v2", headers={"Accept": "text/event-stream"})
    try:
        with urllib.request.urlopen(req, timeout=SLOT_MS / 1000 * 6) as resp:
            while True:
                line = resp.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace").rstrip("\n")
                if text.startswith("event:"):
                    event = text.split(":", 1)[1].strip()
                elif text.startswith("data:") and event == "head_v2":
                    data = _event_data(json.loads(text.split(":", 1)[1].strip()))
                    heads.append({"api": label, "slot": int(data["slot"]), "block": data["block"], "payload_status": str(data["payload_status"]).lower()})
                    if int(data["slot"]) > slot_i:
                        break
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, ValueError) as err:
        die(f"head_v2 watch failed: {err}")
    Path(dest).write_text(json.dumps({"heads": heads}) + "\n", encoding="utf-8")
def main(argv: list[str]) -> None:
    usage = "usage: exit7.py plan | evaluate RUN REPORT | sample DEST SCENARIO OURS REF SLOT CRASHED RESTARTED SEEN NEEDED [WATCH] | drive API SCENARIO SLOT | images YAML DEST | observe API SCENARIO SLOT [WATCH] | payload-status API SLOT ROOT | watch API SLOT KNOWN DEST [SCENARIO] | watch-heads API DEST LABEL SLOT | known API"
    if len(argv) < 2:
        die(usage, 2)
    cmd, n = argv[1], len(argv)
    if cmd == "plan" and n == 2:
        return plan()
    if cmd == "evaluate" and n == 4:
        return evaluate(Path(argv[2]), Path(argv[3]))
    if cmd == "sample" and n in (11, 12):
        return sample_row(argv[2:])
    if cmd == "drive" and n == 5:
        return drive(argv[2], argv[3], argv[4])
    if cmd == "images" and n == 4:
        return images_of(Path(argv[2]), Path(argv[3]))
    if cmd == "observe" and n in (5, 6):
        return observe(argv[2], argv[3], argv[4], argv[5] if n == 6 else None)
    if cmd == "payload-status" and n == 5:
        print(payload_status_of(argv[2], int(argv[3]), argv[4]))
        return
    if cmd == "watch" and n in (6, 7):
        return watch_slot(argv[2], argv[3], argv[4], argv[5], argv[6] if n == 7 else "")
    if cmd == "watch-heads" and n == 6:
        return watch_heads(argv[2], argv[3], argv[4], argv[5])
    if cmd == "known" and n == 3:
        return known_root(argv[2])
    die(usage, 2)
if __name__ == "__main__":
    main(sys.argv)
