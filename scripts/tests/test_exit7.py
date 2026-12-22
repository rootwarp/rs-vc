"""Exit 7 of issue 1532: the scenario evaluator, the run report, and the CI wiring.
The live Kurtosis run is a dedicated-host run. These tests stay offline.
"""
from __future__ import annotations
import json, os, subprocess, sys, threading, time, yaml
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from pytest_socket import enable_socket
ROOT = Path(__file__).resolve().parents[2]
EVAL = ROOT / "testing" / "kurtosis" / "lib" / "exit7.py"
ARGS = ROOT / "testing" / "kurtosis" / "adversarial-epbs.yaml"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
SCENARIOS = ("withholding", "late_reveal", "substitution", "equivocation", "ptc_timing", "boost_manipulation")
HEAD, OTHER = "0x" + "11" * 32, "0x" + "22" * 32
SHA = "25c1f78f7d482cc5e0560f2339c6ac5c7aad3ed7"
DIGEST = "sha256:0352e947054d3195e43e8cb46b8704e16395779ba79c25d2369accb54b0bf87a"
MEMORY_MAX = 3 * (1 << 30)
def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", str(EVAL), *args], capture_output=True, text=True)
def _row(name: str, **over: object) -> dict:
    status = "empty" if name == "withholding" else "full"
    row = {"name": name, "driver": "buildoor-action-plan", "adversarial_seen": True, "slot": 16, "check_slot": 17, "ours_head": HEAD, "ref_head": HEAD, "ours_payload_status": status, "ref_payload_status": status, "crashed": False, "restarted": False, "needed": ""}
    row.update(over)
    return row
def _write_run(path: Path, rows: list[dict], **extra: object) -> None:
    path.mkdir(parents=True, exist_ok=True)
    (path / "sha").write_text(SHA + "\n", encoding="utf-8")
    (path / "images.json").write_text(json.dumps({"ethpandaops/buildoor:main-9f07c67": DIGEST, "ethpandaops/lighthouse:unstable-c8ddac7": "sha256:" + "5b" * 32}) + "\n", encoding="utf-8")
    (path / "scenarios.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    (path / "node.log").write_text("thread panicked at boom\n" if extra.get("panic") else "cl-api is connected to cl-chain\n", encoding="utf-8")
    memory = {"rss_bytes": 512 * (1 << 20), "memory_max_bytes": MEMORY_MAX, "n_restarts": 0}
    memory.update({k: extra[k] for k in extra if k in memory or k == "panic"})
    (path / "memory.json").write_text(json.dumps(memory) + "\n", encoding="utf-8")
def _passing_rows() -> list[dict]:
    return [_row(name) for name in SCENARIOS]
def _eval(tmp_path: Path, rows: list[dict], **extra: object) -> tuple[subprocess.CompletedProcess[str], str]:
    run, report = tmp_path / "run", tmp_path / "summary.md"
    _write_run(run, rows, **extra)
    proc = _run("evaluate", str(run), str(report))
    text = report.read_text(encoding="utf-8") if report.is_file() else ""
    return proc, text
def test_a_matching_head_and_payload_status_pass(tmp_path: Path) -> None:
    proc, text = _eval(tmp_path, _passing_rows())
    assert proc.returncode == 0, proc.stderr + proc.stdout
    for name in SCENARIOS:
        assert f"{name}: PASS" in text, f"the report has one pass line for {name}"
    assert SHA in text and DIGEST in text and "verdict: PASS" in text
def test_evaluate_fail_paths(tmp_path: Path) -> None:
    cases = [
        ("head", lambda rows: rows[0].update(ours_head=OTHER), {}, "withholding: FAIL"),
        ("payload", lambda rows: rows[1].update(ours_payload_status="empty", ref_payload_status="full"), {}, "late_reveal: FAIL"),
        ("slot", lambda rows: rows[2].update(check_slot=19), {}, "substitution: FAIL"),
        ("restart", lambda rows: rows[3].update(restarted=True), {}, "equivocation: FAIL"),
        ("unseen", lambda rows: rows[3].update(adversarial_seen=False, needed="two blocks of one slot"), {}, "equivocation: FAIL"),
        ("panic", lambda rows: None, {"panic": True}, "panic"),
        ("rss", lambda rows: None, {"rss_bytes": MEMORY_MAX}, "MemoryMax"),
        ("missing", lambda rows: rows.pop(), {}, "boost_manipulation"),
    ]
    for name, mutate, extra, needle in cases:
        rows = _passing_rows()
        mutate(rows)
        proc, text = _eval(tmp_path / name, rows, **extra)
        assert proc.returncode != 0, name
        assert needle.lower() in (text + proc.stderr).lower(), name
        if name == "head":
            assert "late_reveal: PASS" in text, "a later scenario still reports its own result"
        if name == "unseen":
            assert "two blocks of one slot" in text, "the report records the missing event"
def test_the_plan_names_the_six_scenarios_and_the_stock_drivers() -> None:
    proc = _run("plan")
    assert proc.returncode == 0, proc.stderr + proc.stdout
    plan = json.loads(proc.stdout)
    assert [item["name"] for item in plan] == list(SCENARIOS)
    by_name = {item["name"]: item for item in plan}
    assert by_name["withholding"]["reveal"]["mode"] == "disabled"
    assert by_name["late_reveal"]["reveal"]["reveal_time_ms"] > 6000
    bid = by_name["substitution"]["transforms"]["bid"]
    assert "parent_block_hash" not in bid, "a bid whose block hash is the parent hash is rejected"
    assert "0x" + "5b" * 32 in bid, "the substituted bid commits to a different payload hash"
    assert by_name["equivocation"]["driver"] == "equivocate-helper"
    assert by_name["ptc_timing"]["driver"] == "pause-vc"
    assert by_name["boost_manipulation"]["driver"] == "equivocate-helper"
def test_the_args_file_pins_every_image() -> None:
    text = ARGS.read_text(encoding="utf-8")
    assert "gloas_fork_epoch: 0" in text and "builder_count: 1" in text and "@sha256:" in text
    assert "ethpandaops/buildoor:main-9f07c67@sha256:" in text
def test_the_scripts_job_runs_the_offline_exit7_tests() -> None:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    runs = "\n".join(str(step.get("run", "")) for step in doc["jobs"]["scripts"]["steps"])
    assert "testing/kurtosis/tests/exit7.test.sh" in runs and "exit7.sh" in runs
def test_the_live_run_is_not_a_full_ci_job() -> None:
    assert "exit7" not in yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
SLOT, GENESIS = 16, 1_700_000_000
START = (GENESIS + SLOT * 6) * 1000
A, B, KNOWN = ("0x" + c * 32 for c in "abc")
STOLEN, HONEST, PARENT = "0x" + "5b" * 32, "0x" + "22" * 32, "0x" + "11" * 32
class _Stub(BaseHTTPRequestHandler):
    spec: dict = {}
    def log_message(self, *_a: object) -> None:
        return
    def _send(self, code: int, body: object, ctype: str = "application/json") -> None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self) -> None:  # noqa: N802
        spec, parsed = type(self).spec, urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        spec.setdefault("paths", []).append(path)
        if path == "/eth/v1/beacon/genesis":
            return self._send(200, {"data": {"genesis_time": str(spec.get("genesis", GENESIS))}})
        if spec.get("http_error") == path or spec.get("http_error") == path.split("?")[0]:
            code = int(spec.get("http_code", 500))
            return self._send(code, {"code": code})
        if path == "/eth/v1/beacon/headers":
            if spec.get("http_error") == "/eth/v1/beacon/headers":
                return self._send(500, {"code": 500})
            return self._send(200, {"data": spec.get("headers", {}).get((query.get("slot") or [""])[0], [])})
        if path.startswith("/eth/v1/beacon/headers/"):
            header = spec.get("header_of", {}).get(path.rsplit("/", 1)[-1])
            return self._send(200 if header else 404, {"data": header} if header else {"code": 404})
        if path.startswith("/eth/v2/beacon/blocks/"):
            block = spec.get("blocks", {}).get(path.rsplit("/", 1)[-1])
            return self._send(200 if block else 404, {"data": block} if block else {"code": 404})
        if path.startswith("/eth/v1/beacon/execution_payload_envelope/"):
            spec["singular"] = spec.get("singular", 0) + 1
            return self._send(404, {"code": 404})
        if path.startswith("/eth/v1/beacon/execution_payload_envelopes/"):
            root = path.rsplit("/", 1)[-1]
            late = spec.get("reveal_root") == root and time.time() >= float(spec.get("reveal_after", 0))
            ok = root in spec.get("envelopes", {}) or late
            return self._send(200 if ok else 404, {"data": {"ok": True}} if ok else {"code": 404})
        if path == "/eth/v1/beacon/pool/payload_attestations":
            if spec.get("http_error") == path:
                return self._send(500, {"code": 500})
            return self._send(200, {"data": spec.get("payload_attestations", [])})
        if path == "/eth/v2/debug/fork_choice":
            if spec.get("http_error") == path:
                code = int(spec.get("http_code", 500))
                return self._send(code, {"code": code})
            return self._send(200, spec.get("fork_choice", {"data": {"fork_choice_nodes": [], "extra_data": {}}}))
        if path == "/eth/v1/events":
            frames = spec.get("head_v2", [])
            body = "".join(f"event: head_v2\ndata: {json.dumps(f)}\n\n" for f in frames).encode()
            return self._send(200, body, "text/event-stream")
        self._send(404, {"code": 404})
    def do_POST(self) -> None:  # noqa: N802
        spec = type(self).spec
        spec.setdefault("posts", []).append(self.path)
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        code = int(spec.get("plan_status", 200)) if self.path.endswith("action-plan") else 404
        self._send(code, {"ok": code == 200})
def _serve(spec: dict):
    enable_socket()
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("H", (_Stub,), {"spec": spec}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    return server, f"http://{host}:{port}"
def _hdr(root: str, slot: int = SLOT) -> dict:
    return {"root": root, "canonical": root == A, "header": {"message": {"slot": str(slot)}}}
def _vote(bits: str, root: str = A) -> dict:
    return {"aggregation_bits": bits, "data": {"beacon_block_root": root, "slot": str(SLOT), "payload_present": True}, "signature": "0x" + "00" * 96}
def _blk(root: str, block_hash: str) -> dict:
    bid = {"message": {"block_hash": block_hash, "parent_block_hash": PARENT}}
    return {"message": {"slot": str(SLOT), "body": {"signed_execution_payload_bid": bid}}}
def _watch(path: Path, **over: object) -> str:
    watch = {"genesis_time": GENESIS, "slot": SLOT, "known_root": KNOWN, "headers": [{"root": A, "seen_ms": START + 200}], "envelopes": [{"root": KNOWN, "seen_ms": START - 6000}, {"root": A, "seen_ms": START + 400}], "payload_attestations": [_vote("0xffff")], "heads": [], "head": A, "boost_weight": "40", "proposer_boost_root": A}
    watch.update(over)
    path.write_text(json.dumps(watch) + "\n", encoding="utf-8")
    return str(path)
def _base(**over: object) -> dict:
    spec = {"headers": {str(SLOT): [_hdr(A)]}, "envelopes": {KNOWN: True, A: True}, "header_of": {"head": _hdr(KNOWN, SLOT - 2)}, "blocks": {A: _blk(A, HONEST)}}
    spec.update(over)
    return spec
def _seen(api: str, name: str, watch: str) -> str:
    proc = _run("observe", api, name, str(SLOT), watch)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()
def test_observe_detectors(tmp_path: Path) -> None:
    two = [{"root": A, "seen_ms": START + 200}, {"root": B, "seen_ms": START + 800}]
    late_two = [{"root": A, "seen_ms": START + 200}, {"root": B, "seen_ms": START + 4500}]
    spec = _base(headers={str(SLOT): [_hdr(A), _hdr(B)]}, envelopes={KNOWN: True})
    server, api = _serve(spec)
    try:
        assert _seen(api, "equivocation", _watch(tmp_path / "eq.json", headers=two)) == "1"
        assert _seen(api, "equivocation", _watch(tmp_path / "one.json")) == "0"
        early = [{"root": A, "seen_ms": START + 200}, {"root": B, "seen_ms": START + 800}]
        assert _seen(api, "boost_manipulation", _watch(tmp_path / "be.json", headers=early)) == "1"
        assert _seen(api, "boost_manipulation", _watch(tmp_path / "bl.json", headers=late_two)) == "0"
        assert _seen(api, "boost_manipulation", _watch(tmp_path / "bn.json", headers=early, boost_weight="", head="", proposer_boost_root="")) == "0"
        assert _seen(api, "boost_manipulation", _watch(tmp_path / "bz.json", headers=early, proposer_boost_root="")) == "0"
        assert _seen(api, "boost_manipulation", _watch(tmp_path / "b0.json", headers=early, proposer_boost_root="0x" + "00" * 32)) == "0"
        assert _seen(api, "boost_manipulation", _watch(tmp_path / "wh.json", headers=early, head=B)) == "0", "the head after the early equivocation is the first root"
        assert _seen(api, "boost_manipulation", _watch(tmp_path / "wb.json", headers=early, proposer_boost_root=B)) == "0", "proposer_boost_root is the first timely root"
        spec["headers"] = {str(SLOT): [_hdr(A)]}
        spec["envelopes"] = {KNOWN: True, A: True}
        assert _seen(api, "late_reveal", _watch(tmp_path / "on.json")) == "0"
        late_env = [{"root": KNOWN, "seen_ms": START - 6000}, {"root": A, "seen_ms": START + 4500}]
        assert _seen(api, "late_reveal", _watch(tmp_path / "lr.json", envelopes=late_env)) == "1"
        spec["envelopes"] = {KNOWN: True}
        watch = _watch(tmp_path / "w.json", envelopes=[{"root": KNOWN, "seen_ms": START - 6000}])
        assert _seen(api, "withholding", watch) == "1"
        assert spec.get("singular", 0) == 0
        assert any(p.startswith("/eth/v1/beacon/execution_payload_envelopes/") for p in spec["paths"])
        assert any(p.endswith("/" + KNOWN) for p in spec["paths"])
        spec["blocks"] = {A: _blk(A, STOLEN)}
        assert _seen(api, "substitution", watch) == "1"
        spec["blocks"] = {A: _blk(A, HONEST)}
        assert _seen(api, "substitution", watch) == "0"
        spec["envelopes"] = {KNOWN: True, A: True}
        assert _seen(api, "ptc_timing", _watch(tmp_path / "m.json", payload_attestations=[])) == "1"
        assert _seen(api, "ptc_timing", _watch(tmp_path / "onebit.json", payload_attestations=[_vote("0x0100")])) == "1"
        assert _seen(api, "ptc_timing", _watch(tmp_path / "f.json")) == "0"
        split = [_vote("0x00ff"), _vote("0xff00")]
        assert _seen(api, "ptc_timing", _watch(tmp_path / "u.json", payload_attestations=split)) == "0"
        no_env = _watch(tmp_path / "e.json", envelopes=[{"root": KNOWN, "seen_ms": START - 6000}])
        assert _seen(api, "ptc_timing", no_env) == "0"
        spec["envelopes"] = {}
        miss = _run("observe", api, "withholding", str(SLOT), _watch(tmp_path / "miss.json", envelopes=[]))
        assert "usage:" not in miss.stderr and miss.returncode != 0
    finally:
        server.shutdown()
def _v2(slot: int, root: str, status: str) -> dict:
    return {"data": {"slot": str(slot), "block": root, "payload_status": status}}
def test_payload_status_matches_slot_and_block_root() -> None:
    server, api = _serve({"head_v2": [_v2(SLOT + 1, B, "full"), _v2(SLOT, A, "empty"), _v2(SLOT, A, "full")]})
    try:
        hit = _run("payload-status", api, str(SLOT), A)
        miss = _run("payload-status", api, str(SLOT), B)
        assert hit.returncode == 0 and hit.stdout.strip() == "full", "the latest head_v2 of that slot and root wins"
        assert miss.returncode != 0 and miss.stdout.strip() != "empty"
    finally:
        server.shutdown()
def test_payload_status_does_not_fall_back_to_the_envelope_route() -> None:
    spec = {"head_v2": [], "envelopes": {A: True}}
    server, api = _serve(spec)
    try:
        proc = _run("payload-status", api, str(SLOT), A)
        assert "usage:" not in proc.stderr and proc.returncode != 0
        assert spec.get("singular", 0) == 0
        assert not any("execution_payload_envelope" in p for p in spec.get("paths", []))
    finally:
        server.shutdown()
def test_sample_reads_the_adversarial_block_at_the_scenario_slot(tmp_path: Path) -> None:
    node = {
        "header_of": {"head": _hdr(B, SLOT + 1)},
        "headers": {str(SLOT): [_hdr(A)]},
        "head_v2": [_v2(SLOT + 1, B, "full"), _v2(SLOT, A, "empty")],
        "envelopes": {KNOWN: True},
    }
    ours, ours_api = _serve(dict(node))
    ref, ref_api = _serve(dict(node))
    dest = tmp_path / "scenarios.jsonl"
    watch = _watch(tmp_path / "h.json", heads=[
        {"api": "ours", "slot": SLOT, "block": A, "payload_status": "empty"},
        {"api": "ours", "slot": SLOT, "block": A, "payload_status": "full"},
        {"api": "ref", "slot": SLOT, "block": A, "payload_status": "empty"},
        {"api": "ref", "slot": SLOT, "block": A, "payload_status": "full"},
    ])
    try:
        proc = _run("sample", str(dest), "withholding", ours_api, ref_api, str(SLOT), "0", "0", "1", "", watch)
        assert proc.returncode == 0, proc.stderr
        row = json.loads(dest.read_text(encoding="utf-8").splitlines()[0])
        assert row["ours_payload_status"] == row["ref_payload_status"] == "full"
        assert row["check_slot"] == SLOT + 1
    finally:
        ours.shutdown(); ref.shutdown()
def test_drive_fails_when_the_action_plan_post_fails() -> None:
    server, api = _serve({"plan_status": 500})
    try:
        assert _run("drive", api, "withholding", str(SLOT)).returncode != 0
    finally:
        server.shutdown()
def test_drive_equivocation_and_boost_call_the_helper(tmp_path: Path) -> None:
    helper, log = tmp_path / "helper.sh", tmp_path / "helper.log"
    helper.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$EXIT7_HELPER_LOG\"\n", encoding="utf-8")
    helper.chmod(0o755)
    env = os.environ.copy()
    env.update({"EXIT7_HELPER": str(helper), "EXIT7_HELPER_LOG": str(log), "EXIT7_API": "http://127.0.0.1:5052"})
    for name in ("equivocation", "boost_manipulation"):
        proc = subprocess.run([sys.executable, "-I", str(EVAL), "drive", "http://127.0.0.1:9", name, str(SLOT)], capture_output=True, text=True, env=env)
        assert proc.returncode == 0, proc.stderr
    text = log.read_text(encoding="utf-8")
    assert "equivocation" in text and "boost_manipulation" in text and str(SLOT) in text
def test_known_root_walks_back_to_a_revealed_block() -> None:
    spec = {"header_of": {"head": _hdr(A, SLOT)}, "headers": {str(SLOT): [_hdr(A, SLOT)], str(SLOT - 1): [_hdr(B, SLOT - 1)], str(SLOT - 2): [_hdr(KNOWN, SLOT - 2)]}, "envelopes": {KNOWN: True}}
    server, api = _serve(spec)
    try:
        proc = _run("known", api)
        assert proc.returncode == 0 and proc.stdout.strip() == KNOWN, proc.stderr
    finally:
        server.shutdown()
def _watch_run(tmp_path: Path, spec: dict, *extra: str):
    server, api = _serve(spec)
    dest = tmp_path / "watch.json"
    try:
        return _run("watch", api, "0", KNOWN, str(dest), *extra), dest, spec
    finally:
        server.shutdown()
def test_watch_fails_on_an_http_error(tmp_path: Path) -> None:
    proc, _, _ = _watch_run(tmp_path, {"http_error": "/eth/v1/beacon/headers", "http_code": 500, "genesis": int(time.time())})
    assert proc.returncode != 0 and "usage:" not in proc.stderr
def test_watch_treats_headers_404_as_no_block_yet(tmp_path: Path) -> None:
    proc, dest, spec = _watch_run(tmp_path, {"genesis": int(time.time()), "header_of": {"head": _hdr(A, 0)}, "http_error": "/eth/v1/beacon/headers", "http_code": 404}, "withholding")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(dest.read_text(encoding="utf-8"))["head"] == A
    assert "/eth/v2/debug/fork_choice" not in spec.get("paths", [])
def test_watch_boost_fails_when_fork_choice_is_missing(tmp_path: Path) -> None:
    proc, _, _ = _watch_run(tmp_path, {"genesis": int(time.time()), "headers": {"0": [_hdr(A, 0)]}, "header_of": {"head": _hdr(A, 0)}, "envelopes": {KNOWN: True, A: True}, "http_error": "/eth/v2/debug/fork_choice", "http_code": 404}, "boost_manipulation")
    assert proc.returncode != 0 and "usage:" not in proc.stderr
def test_watch_keeps_a_reveal_after_the_slot_end(tmp_path: Path) -> None:
    proc, dest, _ = _watch_run(tmp_path, {"genesis": int(time.time()), "headers": {"0": [_hdr(A, 0)]}, "header_of": {"head": _hdr(A, 0)}, "envelopes": {}, "reveal_after": time.time() + 7.2, "reveal_root": A})
    assert proc.returncode == 0, proc.stderr
    assert any(item["root"] == A for item in json.loads(dest.read_text(encoding="utf-8"))["envelopes"])
def test_the_helper_reads_the_parent_state_root_and_gossips_the_second_block() -> None:
    text = (ROOT / "crates/tools/testkit/src/bin/exit7-equivocate.rs").read_text(encoding="utf-8")
    assert "state_root" in text and "post_ssz" not in text and "beacon_block" in text and "--addr" in text
    assert "mplex" in text and "tree_hash_root" in text and "headers?slot=" in text
