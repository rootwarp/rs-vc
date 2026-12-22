"""Node-mode Kurtosis harness of issue 1916.
Renders the checkpoint-provider file, checks the minimal-preset timing, and
judges a collected run archive. Standard library only. Run with python3 -I.
"""
from __future__ import annotations
import ipaddress
import json
import sys
from pathlib import Path
SERVICES = ("cl-verify", "cl-engine", "cl-chain", "cl-store", "cl-discv5", "cl-p2p", "cl-sync", "cl-api")
FOLLOW_SLOTS = 16
MAX_LAG = 2
SLOT_SECS = 6
SLOTS_PER_EPOCH = 8
# Hello links. Excluded: cl-api→cl-p2p, cl-api→cl-sync (no Hello, unary);
# cl-api→cl-discv5, cl-sync→cl-store (V-9 callers with no client in the code).
# Direction: side is the logged role. On a server line the caller is peer and
# the server is local. On a client line the caller is local and the server is peer.
HELLO_LINKS = (("cl-chain", "cl-verify"), ("cl-chain", "cl-engine"), ("cl-p2p", "cl-chain"), ("cl-store", "cl-chain"), ("cl-sync", "cl-chain"), ("cl-api", "cl-chain"), ("cl-api", "cl-store"), ("cl-p2p", "cl-store"), ("cl-p2p", "cl-discv5"), ("cl-chain", "cl-p2p"), ("cl-sync", "cl-p2p"))
CATCH_UP_SECS = 96
STALL_SECS = 24
def die(message: str, code: int = 2) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)
def parse_ip(text: str) -> str:
    try:
        addr = ipaddress.ip_address(text)
    except ValueError as exc:
        die(f"{text}: not an IP address ({exc})")
    if addr.is_loopback:
        die(f"{text}: a provider IP is not a loopback address")
    return str(addr)
def parse_port(text: str) -> int:
    if not text.isdigit():
        die(f"{text}: not a port")
    port = int(text)
    if port < 1 or port > 65535:
        die(f"{text}: not a port")
    return port
def render_anchor(path: Path, ip_a: str, port_a: str, ip_b: str, port_b: str) -> None:
    a = parse_ip(ip_a)
    b = parse_ip(ip_b)
    if a == b:
        die("the two checkpoint providers need distinct IPs")
    pa = parse_port(port_a)
    pb = parse_port(port_b)
    path.write_text(
        "allow_insecure_http = true\n"
        "[[provider]]\n"
        'name = "lighthouse"\n'
        'operator = "lighthouse"\n'
        f'url = "http://{a}:{pa}"\n'
        "[[provider]]\n"
        'name = "lodestar"\n'
        'operator = "lodestar"\n'
        f'url = "http://{b}:{pb}"\n',
        encoding="utf-8",
    )
def require_minimal(slot_secs: str, slots: str) -> None:
    try:
        got_slot = int(slot_secs)
        got_slots = int(slots)
    except ValueError:
        die("slot timing is not an integer")
    if got_slot != SLOT_SECS or got_slots != SLOTS_PER_EPOCH:
        die(
            f"the run needs {SLOT_SECS} s slots and {SLOTS_PER_EPOCH} slots per epoch; "
            f"the spec reports {got_slot} s slots and {got_slots} slots per epoch"
        )
def read_text(path: Path) -> str:
    if not path.is_file():
        die(f"{path}: missing", 1)
    return path.read_text(encoding="utf-8")
def load_heads(path: Path) -> list[dict]:
    rows = []
    for no, line in enumerate(read_text(path).splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            die(f"{path} line {no}: not JSON ({exc})", 1)
        if not isinstance(row, dict):
            die(f"{path} line {no}: not an object", 1)
        rows.append(row)
    if not rows:
        die(f"{path}: no samples", 1)
    return rows
def as_int(row: dict, key: str, path: Path) -> int:
    value = row.get(key)
    if type(value) is not int:
        die(f"{path}: {key} is not an integer", 1)
    return value
def judge_heads(directory: Path) -> list[str]:
    path = directory / "heads.jsonl"
    fails = []
    rows = load_heads(path)
    launch = read_text(directory / "launch.ts").strip()
    if not launch.isdigit():
        fails.append("the archive has no launch timestamp")
        return fails
    launch_ts = int(launch)
    prev_slot = None
    prev_ts = None
    caught_up = False
    follow_slots = []
    stall_from = None
    for row in rows:
        ts = as_int(row, "ts", path)
        cl_slot = as_int(row, "cl_slot", path)
        our_slot = as_int(row, "our_slot", path)
        lag = max(0, cl_slot - our_slot)
        if prev_slot is not None and our_slot < prev_slot and row.get("on_chain") is not True:
            fails.append("the head of our node went down")
            break
        if not caught_up:
            if lag <= MAX_LAG:
                caught_up = True
                if ts - launch_ts > CATCH_UP_SECS:
                    fails.append("catch-up took more than 2 epochs")
            elif prev_slot is not None and our_slot == prev_slot:
                if stall_from is None:
                    stall_from = prev_ts if prev_ts is not None else ts
                elif ts - stall_from >= STALL_SECS:
                    fails.append("the head of our node stalled before it reached the CLs")
                    break
            else:
                stall_from = None
        if caught_up:
            if not follow_slots or cl_slot > follow_slots[-1]:
                follow_slots.append(cl_slot)
        prev_slot = our_slot
        prev_ts = ts
    if not caught_up:
        fails.append("our node did not reach the head of the CLs")
        return fails
    if len(follow_slots) < FOLLOW_SLOTS:
        fails.append(f"the follow window has {len(follow_slots)} slots, want {FOLLOW_SLOTS}")
        return fails
    window = set(follow_slots[:FOLLOW_SLOTS])
    for row in rows:
        if as_int(row, "cl_slot", path) not in window:
            continue
        lag = max(0, as_int(row, "cl_slot", path) - as_int(row, "our_slot", path))
        if lag > MAX_LAG:
            fails.append(f"head lag {lag} is above {MAX_LAG}")
            break
        if row.get("on_chain") is not True:
            fails.append("the head root of our node is not on the chain of the CLs")
            break
    return fails
def judge_ready(path: Path) -> list[str]:
    text = read_text(path)
    fails = []
    for name in SERVICES:
        found = False
        for line in text.splitlines():
            if line.startswith(name + " ") and "ready=1" in line and "pid=" in line:
                pid = line.split("pid=", 1)[1].split()[0]
                if pid.isdigit() and int(pid) > 0:
                    found = True
                    break
        if not found:
            fails.append(f"{name} is not ready with a main PID")
    return fails
def judge_stop(path: Path) -> list[str]:
    text = read_text(path)
    fails = []
    got = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            got[parts[0]] = parts[1]
    for name in SERVICES:
        if got.get(name) != "0":
            fails.append(f"{name} did not stop with status 0")
    return fails
def service_of(build: str) -> str:
    return build.split("/", 1)[0]
def hello_fields(line: str) -> dict | None:
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        doc = json.loads(line)
    except json.JSONDecodeError:
        return None
    fields = doc.get("fields") if isinstance(doc, dict) else None
    return fields if isinstance(fields, dict) else None
def judge_hello(directory: Path) -> list[str]:
    text = read_text(directory / "hello.log")
    fails = []
    accepted = set()
    for line in text.splitlines():
        fields = hello_fields(line)
        if fields is None:
            continue
        message = str(fields.get("message", ""))
        if message == "hello accepted":
            local = service_of(str(fields.get("local", "")))
            peer = service_of(str(fields.get("peer", "")))
            side = str(fields.get("side", ""))
            if side == "server":
                accepted.add((peer, local))
            elif side == "client":
                accepted.add((local, peer))
    if "hello refused" in text:
        fails.append("the log has a refused Hello")
    for caller, server in HELLO_LINKS:
        if (caller, server) not in accepted:
            fails.append(f"Hello of {caller} {server} is not accepted")
    acl = read_text(directory / "acl.log")
    if "caller refused by the method ACL" in acl or "refusing a server that is not the expected service user" in acl:
        fails.append("the log has an ACL refusal")
    return fails
def judge_anchor(directory: Path) -> list[str]:
    fails = []
    checkpoint = read_text(directory / "checkpoint").strip()
    if ":" not in checkpoint:
        fails.append("the checkpoint has no root and epoch")
        return fails
    root, epoch = checkpoint.split(":", 1)
    if not root.startswith("0x") or len(root) != 66:
        fails.append("the checkpoint root is not a 32-byte hex root")
    if not epoch.isdigit() or int(epoch) < 1:
        fails.append("the checkpoint epoch is not a finalized epoch")
    log = read_text(directory / "anchor.log")
    if "the payload of the anchor is verified" not in log or (
        root not in log and root[2:] not in log
    ):
        fails.append("the run log does not show that the payload of the anchor is FULL")
    verdict = read_text(directory / "el-verdict.txt")
    block_hash = ""
    for line in verdict.splitlines():
        if line.startswith("block_hash "):
            block_hash = line.split(" ", 1)[1].strip()
    if not block_hash.startswith("0x") or len(block_hash) != 66:
        fails.append("the EL verdict has no anchor block hash")
    node_log = read_text(directory / "node.log")
    valid_at = None
    child_at = None
    for index, line in enumerate(node_log.splitlines()):
        fields = hello_fields(line)
        if fields is None:
            continue
        message = str(fields.get("message", ""))
        if (
            valid_at is None
            and message == "newPayload verdict"
            and str(fields.get("block_hash", "")).lower() == block_hash.lower()
            and str(fields.get("verdict", "")) == "valid"
        ):
            valid_at = index
        if child_at is None and message == "block imported":
            parent = str(fields.get("parent_root", "")).lower()
            if parent in (root.lower(), root[2:].lower()):
                child_at = index
    if valid_at is None:
        fails.append("the EL verdict of the anchor block hash is not VALID")
    elif child_at is None or valid_at > child_at:
        fails.append("the VALID verdict of the anchor is not before the first child import")
    try:
        child = json.loads(read_text(directory / "child.json"))
    except json.JSONDecodeError:
        fails.append("child.json is not JSON")
        return fails
    if str(child.get("parent_root", "")).lower() != root.lower():
        fails.append("the first child is not on the anchor root")
    if str(child.get("parent_block_hash", "")).lower() != block_hash.lower():
        fails.append("the first child parent_block_hash is not the anchor block hash")
    if type(child.get("slot")) is not int or child["slot"] < 1:
        fails.append("the first child has no slot")
    child_root = str(child.get("root", ""))
    if not child_root.startswith("0x") or len(child_root) != 66:
        fails.append("the first child has no root")
    return fails
def show_values(text: str) -> dict[str, list[str]]:
    got = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        got[key] = value.split()
    return got
def judge_units(directory: Path) -> list[str]:
    fails = []
    diff = read_text(directory / "units.diff")
    if diff.strip():
        fails.append("the installed units are not the output of cl-node units")
    before = {}
    for line in read_text(directory / "restarts-before-stop.txt").splitlines():
        parts = line.split()
        if len(parts) == 3:
            before[parts[0]] = (parts[1], parts[2])
    ready = {}
    for line in read_text(directory / "ready.txt").splitlines():
        parts = line.split()
        if parts and "pid=" in line:
            ready[parts[0]] = line.split("pid=", 1)[1].split()[0]
    for name in SERVICES:
        restarts, pid = before.get(name, ("", ""))
        if restarts != "0":
            fails.append(f"{name} restarted")
        if not pid.isdigit() or int(pid) < 1 or ready.get(name) != pid:
            fails.append(f"{name} MainPID changed before stop")
    unit = show_values(read_text(directory / "chain-unit.txt"))
    families = set(unit.get("RestrictAddressFamilies", []))
    if families != {"AF_UNIX", "AF_INET"}:
        fails.append("systemctl show of cl-chain RestrictAddressFamilies is not AF_UNIX AF_INET")
    allow = set(unit.get("IPAddressAllow", []))
    if allow not in ({"localhost"}, {"127.0.0.0/8", "::1/128"}):
        fails.append("systemctl show of cl-chain IPAddressAllow is not localhost")
    deny = set(unit.get("IPAddressDeny", []))
    if deny not in ({"any"}, {"0.0.0.0/0", "::/0"}):
        fails.append("systemctl show of cl-chain IPAddressDeny is not any")
    metrics = read_text(directory / "metrics.txt")
    if not metrics.strip():
        fails.append("cl-chain /metrics has no answer")
    return fails
def judge(directory: Path) -> int:
    fails: list[str] = []
    sha = read_text(directory / "sha").strip()
    if len(sha) < 7:
        fails.append("the archive has no commit of the binaries")
    start = read_text(directory / "start").strip()
    if start not in ("launch", "units"):
        fails.append("the archive start is not launch or units")
    package = read_text(directory / "package").strip()
    if "ethereum-package@" not in package:
        fails.append("the archive has no commit of the ethereum-package")
    images = read_text(directory / "images")
    if "@sha256:" not in images:
        fails.append("the archive has no image digest")
    fails.extend(judge_anchor(directory))
    fails.extend(judge_heads(directory))
    fails.extend(judge_hello(directory))
    fails.extend(judge_ready(directory / "ready.txt"))
    node_log = read_text(directory / "node.log")
    if "did not stop within" in node_log:
        fails.append("a service did not stop within the grace")
    if start == "launch":
        for name in SERVICES:
            if f"{name} exit 0" not in node_log:
                fails.append(f"{name} did not log exit 0")
        if "cl-node 0" not in read_text(directory / "stop.txt"):
            fails.append("cl-node did not exit 0")
    peers_raw = read_text(directory / "peers.json")
    try:
        peers = json.loads(peers_raw)
    except json.JSONDecodeError:
        fails.append("peers.json is not JSON")
        peers = {}
    if peers.get("lighthouse") is not True or peers.get("lodestar") is not True:
        fails.append("a reference CL does not have our node as a connected peer")
    if peers.get("fault_disconnect") is True:
        fails.append("a reference CL disconnected our node for a fault")
    refs = {peers.get("lighthouse_peer"), peers.get("lodestar_peer")}
    for line in read_text(directory / "node.log").splitlines():
        fields = hello_fields(line)
        if fields is None or str(fields.get("message", "")) != "goodbye_received":
            continue
        if fields.get("peer") in refs and fields.get("reason") == 3:
            fails.append("a reference CL disconnected our node for a fault")
            break
    answers = read_text(directory / "answers.log")
    if "verdict: PASS" not in answers:
        fails.append("devnet-probe answers did not pass")
    fails.extend(judge_stop(directory / "stop.txt"))
    if start == "units":
        fails.extend(judge_units(directory))
    print(f"commit SHA: {sha}")
    print(f"start: {start}")
    print(f"package: {package}")
    if fails:
        for item in fails:
            print(f"FAIL {item}")
        print("verdict: FAIL")
        return 1
    print("verdict: PASS")
    return 0
def main(argv: list[str]) -> int:
    if len(argv) < 2:
        die(
            "usage: run_node.py eval DIR | render-anchor FILE IP PORT IP PORT | "
            "require-minimal SLOT_SECS SLOTS"
        )
    cmd = argv[1]
    if cmd == "eval":
        if len(argv) != 3:
            die("usage: run_node.py eval DIR")
        return judge(Path(argv[2]))
    if cmd == "render-anchor":
        if len(argv) != 7:
            die("usage: run_node.py render-anchor FILE IP PORT IP PORT")
        render_anchor(Path(argv[2]), argv[3], argv[4], argv[5], argv[6])
        return 0
    if cmd == "require-minimal":
        if len(argv) != 4:
            die("usage: run_node.py require-minimal SLOT_SECS SLOTS")
        require_minimal(argv[2], argv[3])
        return 0
    die(f"unknown command {cmd}")
    return 2
if __name__ == "__main__":
    sys.exit(main(sys.argv))
