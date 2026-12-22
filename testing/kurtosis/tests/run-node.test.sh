#!/usr/bin/env bash
# Offline tests for testing/kurtosis/run-node.sh and the node-mode evaluator.
# Kurtosis, Docker, systemd and the node binaries are stubs. No enclave starts.
# Run: bash testing/kurtosis/tests/run-node.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../run-node.sh"
eval_py="$here/../lib/run_node.py"
args="$here/../gloas-genesis.yaml"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() { failed=$((failed + 1)); echo "FAIL - $1"; if [[ -n ${2:-} ]]; then printf '%s\n' "$2" | sed 's/^/       /'; fi; }
want() {
  local name=$1 rc_want=$2 needle=$3; shift 3
  local out rc=0
  out=$("$@" 2>&1) || rc=$?
  if [[ $rc -eq $rc_want ]] && { [[ -z $needle ]] || grep -Fq "$needle" <<<"$out"; }; then ok "$name"
  else bad "$name" "exit $rc"$'\n'"$out"; fi
}
[[ -f $script && -f $eval_py && -f $args ]] || { echo "FAIL - harness files are missing"; exit 1; }
text=$(cat "$script")
for needle in 'gloas-genesis.yaml' 'cl-node launch --foreground' 'cl-node units' 'allow_insecure_http' 'finalized' '6 s' '8 slots'; do
  if grep -Fq "$needle" <<<"$text"; then ok "the script names $needle"; else bad "the script names $needle"; fi
done
if grep -Fq -- '--start launch' <<<"$text" && grep -Fq -- '--start units' <<<"$text"; then ok "the script names both start paths"; else bad "the script names both start paths"; fi
if grep -Fq 'kurtosis clean' <<<"$text"; then bad "the script does not clean the engine"; else ok "the script does not clean the engine"; fi
if grep -Fq 'preset: minimal' "$args" && grep -Fq 'gloas_fork_epoch: 0' "$args"; then ok "gloas-genesis.yaml is the minimal Gloas network"; else bad "gloas-genesis.yaml is the minimal Gloas network"; fi
stubs="$tmp/stubs"; mkdir -p "$stubs"
want "a missing kurtosis exits 2" 2 kurtosis env PATH="$stubs" /bin/bash "$script" --start launch
want "--help exits 0" 0 "node mode" bash "$script" --help
want "a missing --start is a usage error" 2 "usage:" bash "$script"
want "an unknown --start is a usage error" 2 "usage:" bash "$script" --start other
run_script() { PATH="$stubs" RUN_NODE_ROOT="$1" /bin/bash "$script" --start launch; }
unmarked="$tmp/unmarked"; secret="$unmarked/etc/ethswarm/credentials/jwt"
mkdir -p "$(dirname "$secret")"; printf '%s\n' 'keep-this-secret' >"$secret"
out=$(run_script "$unmarked" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'refuses to delete' <<<"$out" && [[ $(cat "$secret") == keep-this-secret ]]; then ok "an unmarked production path exits 2 and is not deleted"
else bad "an unmarked production path exits 2 and is not deleted" "exit $rc"$'\n'"$out"; fi
marked_root="$tmp/marked-run"; marked_secret="$marked_root/etc/ethswarm/credentials/jwt"
mkdir -p "$(dirname "$marked_secret")"; printf '%s\n' 'keep-this-secret' >"$marked_secret"
printf '%s\n' 'run-node fixture' >"$marked_root/etc/ethswarm/.run-node-fixture"
out=$(run_script "$marked_root" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" && ! grep -Fq 'refuses to delete' <<<"$out" && [[ $(cat "$marked_secret") == keep-this-secret ]]; then ok "a marked tree proceeds past the host check"
else bad "a marked tree proceeds past the host check" "exit $rc"$'\n'"$out"; fi
out=$(run_script "$tmp/absent" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" && ! grep -Fq 'refuses to delete' <<<"$out"; then ok "an empty host proceeds past the host check"
else bad "an empty host proceeds past the host check" "exit $rc"$'\n'"$out"; fi
foreign="$tmp/foreign/etc/ethswarm"; mkdir -p "$foreign/credentials"
empty="$tmp/empty/etc/ethswarm"; marked="$tmp/marked/etc/ethswarm"; mkdir -p "$marked"
printf '%s\n' 'run-node fixture' >"$marked/.run-node-fixture"
run_check() {
  cat >"$tmp/run-check.sh" <<'EOF'
script=$1; marker=$2; shift 2; paths=("$@"); set --
source "$script"
refuse_foreign_node "$marker" "${paths[@]}"
EOF
  RUN_NODE_LIB_ONLY=1 bash "$tmp/run-check.sh" "$script" "$@"
}
want "a foreign node is refused" 2 "refuses to delete" run_check "$foreign/.run-node-fixture" "$foreign"
want "an empty host is allowed" 0 "" run_check "$empty/.run-node-fixture" "$empty"
want "a tree with the run-node marker is allowed" 0 "" run_check "$marked/.run-node-fixture" "$marked" "$tmp/marked/var/lib/ethswarm-sync"
anchor="$tmp/anchor-fetch.toml"
out=$(python3 -I "$eval_py" render-anchor "$anchor" 172.18.0.2 4000 172.18.0.3 4000 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'allow_insecure_http = true' "$anchor" && grep -Fq 'http://172.18.0.2:4000' "$anchor" && grep -Fq 'http://172.18.0.3:4000' "$anchor"; then ok "rendered anchor-fetch.toml has two HTTP providers and allow_insecure_http"
else bad "rendered anchor-fetch.toml has two HTTP providers and allow_insecure_http" "exit $rc"$'\n'"$out"; fi
want "two providers on one IP fail" 2 "" python3 -I "$eval_py" render-anchor "$anchor" 172.18.0.2 4000 172.18.0.2 4000
want "6 s slots and 8 slots per epoch are the run timing" 0 "" python3 -I "$eval_py" require-minimal 6 8
want "mainnet timing is refused" 2 "6 s" python3 -I "$eval_py" require-minimal 12 32

write_pass() {
  local dir=$1 start=$2
  mkdir -p "$dir"
  printf '%s\n' '25c1f78f7d482cc5e0560f2339c6ac5c7aad3ed7' >"$dir/sha"
  printf '%s\n' "$start" >"$dir/start"
  printf '%s\n' 'github.com/ethpandaops/ethereum-package@3416a0252e5bc25a0d31d24fea9c46707447eb08' >"$dir/package"
  printf '%s\n' 'ethpandaops/lighthouse:unstable-c8ddac7@sha256:5b666c7b7d18454828a205bd94edd76c8d19068d62365c0fa676980cdd548bdd' >"$dir/images"
  printf '%s\n' '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:3' >"$dir/checkpoint"
  python3 - "$dir" "$start" <<'PY'
import json, sys
from pathlib import Path
dest, start = Path(sys.argv[1]), sys.argv[2]
ts = 1_700_000_000
rows = []
ours = 24
for i, cl in enumerate(range(40, 48)):
    ours = min(cl, 24 + i * 2)
    rows.append({"ts": ts + i * 6, "cl_slot": cl, "our_slot": ours, "our_root": "0x" + "bb" * 32, "cl_root": "0x" + "bb" * 32, "on_chain": True})
for i, cl in enumerate(range(48, 64)):
    rows.append({"ts": ts + 48 + i * 6, "cl_slot": cl, "our_slot": cl - 1, "our_root": "0x" + "cc" * 32, "cl_root": "0x" + "cc" * 32, "on_chain": True})
(dest / "heads.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
(dest / "launch.ts").write_text(str(ts) + "\n")
root = "0x" + "aa" * 32
(dest / "anchor.log").write_text('{"fields":{"message":"the payload of the anchor is verified","anchor":"' + root + '"}}\n')
(dest / "el-verdict.txt").write_text("block_hash 0x" + "dd" * 32 + "\n")
(dest / "child.json").write_text(json.dumps({"root": "0x" + "ee" * 32, "slot": 25, "parent_root": root, "parent_block_hash": "0x" + "dd" * 32}) + "\n")
links = [("cl-verify","cl-chain"),("cl-engine","cl-chain"),("cl-chain","cl-p2p"),("cl-chain","cl-store"),("cl-chain","cl-sync"),("cl-chain","cl-api"),("cl-store","cl-api"),("cl-store","cl-p2p"),("cl-discv5","cl-p2p"),("cl-p2p","cl-chain"),("cl-p2p","cl-sync")]
(dest / "hello.log").write_text("".join(json.dumps({"fields":{"message":"hello accepted","local":a+"/test","peer":b+"/test","version":1,"side":"server"}}) + "\n" for a, b in links))
(dest / "acl.log").write_text("")
(dest / "node.log").write_text(json.dumps({"fields":{"message":"newPayload verdict","block_hash":"0x"+"dd"*32,"verdict":"valid"}}) + "\n" + json.dumps({"fields":{"message":"block imported","root":"0x"+"ee"*32,"parent_root":"0x"+"aa"*32}}) + "\n" + "".join(f"{n} exit 0\n" for n in ("cl-verify","cl-engine","cl-chain","cl-store","cl-discv5","cl-p2p","cl-sync","cl-api")))
(dest / "ready.txt").write_text("".join(f"{n} pid={i} ready=1\n" for i, n in enumerate(("cl-verify","cl-engine","cl-chain","cl-store","cl-discv5","cl-p2p","cl-sync","cl-api"), 11)))
(dest / "peers.json").write_text(json.dumps({"lighthouse": True, "lodestar": True, "fault_disconnect": False}) + "\n")
(dest / "answers.log").write_text("verdict: PASS\n")
stop = "cl-verify 0\ncl-engine 0\ncl-chain 0\ncl-store 0\ncl-discv5 0\ncl-p2p 0\ncl-sync 0\ncl-api 0\n"
(dest / "stop.txt").write_text(("cl-node 0\n" if start == "launch" else "") + stop)
if start == "units":
    (dest / "units.diff").write_text("")
    (dest / "restarts.txt").write_text("".join(f"{n} 0\n" for n in ("cl-verify","cl-engine","cl-chain","cl-store","cl-discv5","cl-p2p","cl-sync","cl-api")))
    (dest / "chain-unit.txt").write_text("RestrictAddressFamilies=AF_INET AF_UNIX\nIPAddressAllow=127.0.0.0/8 ::1/128\nIPAddressDeny=0.0.0.0/0 ::/0\n")
    (dest / "restarts-before-stop.txt").write_text("".join(f"cl-{s} 0 {i}\n" for i, s in enumerate(("verify","engine","chain","store","discv5","p2p","sync","api"), 11)))
    (dest / "metrics.txt").write_text("ethswarm_memory_current_bytes 1\n")
PY
}
eval_archive() { bash "$script" --eval-only "$1"; }
pass_launch="$tmp/pass-launch"; write_pass "$pass_launch" launch
want "a passing launch archive prints verdict PASS" 0 "verdict: PASS" eval_archive "$pass_launch"
pass_units="$tmp/pass-units"; write_pass "$pass_units" units
want "a passing units archive prints verdict PASS" 0 "verdict: PASS" eval_archive "$pass_units"
fail_lag="$tmp/fail-lag"; write_pass "$fail_lag" launch
python3 - "$fail_lag/heads.jsonl" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
for row in rows[-16:]:
    row["our_slot"] = row["cl_slot"] - 5
path.write_text("".join(json.dumps(row) + "\n" for row in rows))
PY
want "a lag above 2 slots fails the archive" 1 "verdict: FAIL" eval_archive "$fail_lag"
fail_hello="$tmp/fail-hello"; write_pass "$fail_hello" launch
printf '%s\n' '{"fields":{"message":"hello refused","local":"cl-chain/test","peer":"cl-p2p/test"}}' >>"$fail_hello/hello.log"
want "a refused Hello fails the archive" 1 Hello eval_archive "$fail_hello"
out=$(python3 -I - "$eval_py" <<'PY'
import runpy, sys
from pathlib import Path
mod = runpy.run_path(sys.argv[1])
want_links = {("cl-chain","cl-verify"),("cl-chain","cl-engine"),("cl-p2p","cl-chain"),("cl-store","cl-chain"),("cl-sync","cl-chain"),("cl-api","cl-chain"),("cl-api","cl-store"),("cl-p2p","cl-store"),("cl-p2p","cl-discv5"),("cl-chain","cl-p2p"),("cl-sync","cl-p2p")}
src = Path(sys.argv[1]).read_text()
need = ("cl-api→cl-p2p","cl-api→cl-sync","cl-api→cl-discv5","cl-sync→cl-store","no Hello","no client")
if set(mod["HELLO_LINKS"]) != want_links or any(item not in src for item in need):
    raise SystemExit("HELLO_LINKS or the exclusion comment")
PY
) && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then ok "HELLO_LINKS excludes the four V-9 links that carry no live Hello"
else bad "HELLO_LINKS excludes the four V-9 links that carry no live Hello" "exit $rc"$'\n'"$out"; fi
pass_extra_store="$tmp/pass-extra-store"; write_pass "$pass_extra_store" launch
printf '%s\n' '{"fields":{"message":"hello accepted","local":"cl-sync/test","peer":"cl-store/test","version":1}}' >>"$pass_extra_store/hello.log"
want "an accepted Hello for cl-sync cl-store does not fail the archive" 0 "verdict: PASS" eval_archive "$pass_extra_store"
fail_missing_hello="$tmp/fail-missing-hello"; write_pass "$fail_missing_hello" launch
grep -v cl-verify "$fail_missing_hello/hello.log" >"$tmp/hello-missing" && mv "$tmp/hello-missing" "$fail_missing_hello/hello.log"
want "a missing accepted Hello for cl-chain cl-verify fails the archive" 1 "cl-chain cl-verify" eval_archive "$fail_missing_hello"
fail_valid="$tmp/fail-valid"; write_pass "$fail_valid" launch
printf '%s\n' 'SYNCING ACCEPTED optimistic' >"$fail_valid/el-verdict.txt"
grep -v 'newPayload verdict' "$fail_valid/node.log" >"$tmp/node-valid" && mv "$tmp/node-valid" "$fail_valid/node.log"
want "SYNCING or ACCEPTED does not pass as VALID" 1 VALID eval_archive "$fail_valid"
fail_acl="$tmp/fail-acl"; write_pass "$fail_acl" launch
printf '%s\n' 'caller refused by the method ACL' >"$fail_acl/acl.log"
want "an ACL refusal fails the archive" 1 ACL eval_archive "$fail_acl"
fail_units="$tmp/fail-units"; write_pass "$fail_units" units
printf '%s\n' 'hand edit' >"$fail_units/units.diff"
want "a changed unit file fails the units archive" 1 units eval_archive "$fail_units"
if grep -Fq 'kurtosis run --enclave' <<<"$text" && grep -Fq 'kurtosis enclave rm -f' <<<"$text"; then ok "the script starts and removes its own enclave by name"; else bad "the script starts and removes its own enclave by name"; fi
if grep -Fq 'started_enclave' <<<"$text"; then ok "the script records whether it started the enclave"; else bad "the script records whether it started the enclave"; fi
fail_hello_dir="$tmp/fail-hello-dir"; write_pass "$fail_hello_dir" launch
python3 - "$fail_hello_dir/hello.log" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
kept = [line for line in path.read_text().splitlines() if not (json.loads(line)["fields"].get("local","").startswith("cl-p2p/") and json.loads(line)["fields"].get("peer","").startswith("cl-chain/"))]
path.write_text("\n".join(kept) + "\n")
PY
want "one Hello direction does not satisfy the reverse link" 1 "cl-chain cl-p2p" eval_archive "$fail_hello_dir"
fail_reverse_server="$tmp/fail-reverse-server"; write_pass "$fail_reverse_server" launch
python3 - "$fail_reverse_server/hello.log" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
kept = [line for line in path.read_text().splitlines() if not (json.loads(line)["fields"].get("local","").startswith("cl-p2p/") and json.loads(line)["fields"].get("peer","").startswith("cl-chain/"))]
kept.append(json.dumps({"fields":{"message":"hello accepted","local":"cl-chain/test","peer":"cl-p2p/test","version":1,"side":"server"}}))
path.write_text("\n".join(kept) + "\n")
PY
want "a server line from the reverse stream does not satisfy the other direction" 1 "cl-chain cl-p2p" eval_archive "$fail_reverse_server"
pass_open_server="$tmp/pass-open-server"; write_pass "$pass_open_server" launch
python3 - "$pass_open_server/hello.log" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
lines = path.read_text().splitlines()
lines.append(json.dumps({"fields":{"message":"hello accepted","local":"cl-chain/test","peer":"cl-p2p/test","version":1,"side":"server"}}))
path.write_text("\n".join(lines) + "\n")
PY
want "a server-side Link::open line keeps the pass archive" 0 "verdict: PASS" eval_archive "$pass_open_server"
if grep -Fq side "$eval_py" && grep -Fq 'caller is peer' "$eval_py"; then ok "Hello direction is decided from the logged side"; else bad "Hello direction is decided from the logged side"; fi
if grep -Fq '/eth/v1/beacon/states/finalized/validators' <<<"$text" && grep -Fq '|| true' <<<"$(grep -F '/eth/v1/beacon/states/finalized/validators' <<<"$text")" && ! grep -Fq '/eth/v1/beacon/states/head/validators' <<<"$text"; then ok "the run calls the finalized validators route without aborting"; else bad "the run calls the finalized validators route without aborting"; fi
hello_at=$(grep -n "hello accepted" "$script" | tail -n 1 | cut -d: -f1)
answers_at=$(grep -n 'devnet-probe" answers' "$script" | head -n 1 | cut -d: -f1)
if [[ -n $hello_at && -n $answers_at && $hello_at -gt $answers_at ]]; then ok "hello.log is collected after devnet-probe answers"; else bad "hello.log is collected after devnet-probe answers" "hello $hello_at answers $answers_at"; fi
if grep -Fq WatchPublish <<<"$text"; then ok "the GossipService ACL grants WatchPublish"; else bad "the GossipService ACL grants WatchPublish"; fi
if grep -Fq "journalctl -n 1 --show-cursor" <<<"$text" && ! grep -Fq "journalctl -u 'ethswarm-*' -n 1 --show-cursor" <<<"$text"; then ok "the journal cursor is captured without the unit filter"; else bad "the journal cursor is captured without the unit filter"; fi
if grep -Fq follow_seen <<<"$text"; then ok "the follow loop stops on 16 distinct sampled slots"; else bad "the follow loop stops on 16 distinct sampled slots"; fi
if grep -Fq "wait \"\$node_pid\" || true" <<<"$text"; then bad "launch stop keeps the cl-node exit status"; else ok "launch stop keeps the cl-node exit status"; fi
fail_stopped="$tmp/fail-stopped"; write_pass "$fail_stopped" launch
printf '%s\n' stopped stopped stopped stopped stopped stopped stopped stopped 'cl-p2p stopped' >"$fail_stopped/node.log"
want "eight stopped lines do not pass a launch stop" 1 exit eval_archive "$fail_stopped"
fail_valid_child="$tmp/fail-valid-child"; write_pass "$fail_valid_child" launch
python3 - "$fail_valid_child" <<'PY'
import json, sys
from pathlib import Path
dest = Path(sys.argv[1])
exits = "".join(line + "\n" for line in (dest / "node.log").read_text().splitlines() if line.endswith(" exit 0"))
(dest / "node.log").write_text(json.dumps({"fields":{"message":"newPayload verdict","block_hash":"0x"+"dd"*32,"verdict":"optimistic"}}) + "\n" + json.dumps({"fields":{"message":"block imported","root":"0x"+"ee"*32,"parent_root":"0x"+"aa"*32}}) + "\n" + json.dumps({"fields":{"message":"newPayload verdict","block_hash":"0x"+"11"*32,"verdict":"valid"}}) + "\n" + exits)
PY
want "a VALID child does not prove the anchor verdict" 1 VALID eval_archive "$fail_valid_child"
pass_no_held="$tmp/pass-no-held"; write_pass "$pass_no_held" launch
python3 - "$pass_no_held" <<'PY'
import json, sys
from pathlib import Path
dest = Path(sys.argv[1])
exits = "".join(line + "\n" for line in (dest / "node.log").read_text().splitlines() if line.endswith(" exit 0"))
(dest / "node.log").write_text(json.dumps({"fields":{"message":"newPayload verdict","block_hash":"0x"+"dd"*32,"verdict":"valid"}}) + "\n" + json.dumps({"fields":{"message":"block imported","root":"0x"+"ee"*32,"parent_root":"0x"+"aa"*32}}) + "\n" + exits)
PY
want "a clean run with no held child still passes when VALID precedes the first child import" 0 "verdict: PASS" eval_archive "$pass_no_held"
fail_valid_after="$tmp/fail-valid-after"; write_pass "$fail_valid_after" launch
python3 - "$fail_valid_after" <<'PY'
import json, sys
from pathlib import Path
dest = Path(sys.argv[1])
exits = "".join(line + "\n" for line in (dest / "node.log").read_text().splitlines() if line.endswith(" exit 0"))
(dest / "node.log").write_text(json.dumps({"fields":{"message":"block imported","root":"0x"+"ee"*32,"parent_root":"0x"+"aa"*32}}) + "\n" + json.dumps({"fields":{"message":"newPayload verdict","block_hash":"0x"+"dd"*32,"verdict":"valid"}}) + "\n" + exits)
PY
want "VALID after the first child import fails" 1 "first child import" eval_archive "$fail_valid_after"
fail_goodbye="$tmp/fail-goodbye"; write_pass "$fail_goodbye" launch
python3 - "$fail_goodbye" <<'PY'
import json, sys
from pathlib import Path
dest = Path(sys.argv[1])
peers = json.loads((dest / "peers.json").read_text())
peers.update(lighthouse_peer="16Ulh", lodestar_peer="16Uls")
(dest / "peers.json").write_text(json.dumps(peers) + "\n")
(dest / "node.log").write_text((dest / "node.log").read_text() + json.dumps({"fields":{"message":"goodbye_received","peer":"16Uother","reason":3}}) + "\ndisconnected 16Ulh default\n")
PY
want "a goodbye from another peer and the word default do not fail" 0 "verdict: PASS" eval_archive "$fail_goodbye"
fail_fault="$tmp/fail-fault"; write_pass "$fail_fault" launch
python3 - "$fail_fault" <<'PY'
import json, sys
from pathlib import Path
dest = Path(sys.argv[1])
peers = json.loads((dest / "peers.json").read_text())
peers.update(lighthouse_peer="16Ulh", lodestar_peer="16Uls")
(dest / "peers.json").write_text(json.dumps(peers) + "\n")
(dest / "node.log").write_text((dest / "node.log").read_text() + json.dumps({"fields":{"message":"goodbye_received","peer":"16Ulh","reason":3}}) + "\n")
PY
want "a fault goodbye from a reference CL fails" 1 fault eval_archive "$fail_fault"
fail_parent="$tmp/fail-parent"; write_pass "$fail_parent" launch
python3 - "$fail_parent/child.json" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
child = json.loads(path.read_text())
child["parent_block_hash"] = "0x" + "22" * 32
path.write_text(json.dumps(child) + "\n")
PY
want "a child parent_block_hash that is not the anchor fails" 1 parent_block_hash eval_archive "$fail_parent"
if grep -Fq 'cl-api→cl-sync' "$here/../README.md"; then ok "the README records the cl-api cl-sync follow-up"; else bad "the README records the cl-api cl-sync follow-up"; fi
echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
