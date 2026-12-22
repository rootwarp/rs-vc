#!/usr/bin/env bash
# Offline tests for testing/kurtosis/chaos.sh and the AC8 evaluator.
# Kurtosis, Docker, systemd and the node binaries are stubs. No enclave starts.
# Run: bash testing/kurtosis/tests/chaos.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../chaos.sh"
eval_py="$here/../lib/chaos_eval.py"
args="$here/../chaos.yaml"
root=$(cd "$here/../../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() {
  failed=$((failed + 1)); echo "FAIL - $1"
  if [[ -n ${2:-} ]]; then printf '%s\n' "$2" | sed 's/^/       /'; fi
}

if [[ ! -f $script ]]; then
  echo "FAIL - testing/kurtosis/chaos.sh is missing"
  exit 1
fi
if [[ ! -f $eval_py ]]; then
  echo "FAIL - testing/kurtosis/lib/chaos_eval.py is missing"
  exit 1
fi
if [[ ! -f $args ]]; then
  echo "FAIL - testing/kurtosis/chaos.yaml is missing"
  exit 1
fi

text=$(cat "$script")
for needle in \
  'chaos.yaml' \
  'kill -9' \
  'ethswarm-chain.service' \
  'ethswarm-p2p.service' \
  '/eth/v1/node/syncing' \
  'goodbye_sent' \
  'systemctl start --no-block ethswarm-chain.service'
do
  if grep -Fq "$needle" <<<"$text"; then
    ok "the script names $needle"
  else
    bad "the script names $needle"
  fi
done

if grep -Fq '1 epoch' <<<"$text" && grep -Fq '2 epoch' <<<"$text"; then
  ok "the script names the 1-epoch and 2-epoch outages"
else
  bad "the script names the 1-epoch and 2-epoch outages"
fi

if grep -Fq '2 epochs + 1 slot' <<<"$text" && grep -Fq '2epoch1slot' <<<"$text"; then
  ok "the script names the 2 epochs + 1 slot outage"
else
  bad "the script names the 2 epochs + 1 slot outage"
fi

# chaos.yaml holds at least two reference CL/EL pairs. Every image has a tag and a digest.
python3 - "$args" <<'PY' && rc=0 || rc=$?
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
parts = doc.get("participants") or []
if len(parts) < 2:
    raise SystemExit("fewer than 2 participants")
for i, p in enumerate(parts):
    for key in ("cl_image", "el_image", "vc_image"):
        image = p.get(key, "")
        if "@sha256:" not in image or ":" not in image.split("@", 1)[0]:
            raise SystemExit(f"participants[{i}].{key} is not tag@digest")
PY
if [[ $rc -eq 0 ]]; then
  ok "chaos.yaml has two pinned CL/EL pairs"
else
  bad "chaos.yaml has two pinned CL/EL pairs"
fi

# The pin lint of CI accepts chaos.yaml with the other args files.
if bash "$root/scripts/check-kurtosis-pins.sh" "$here/.." >/dev/null; then
  ok "the pin lint accepts chaos.yaml"
else
  bad "the pin lint accepts chaos.yaml"
fi

stubs="$tmp/stubs"
mkdir -p "$stubs"
out=$(PATH="$stubs" /bin/bash "$script" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'kurtosis' <<<"$out"; then
  ok "a missing kurtosis exits 2"
else
  bad "a missing kurtosis exits 2" "exit $rc"$'\n'"$out"
fi

help=$(bash "$script" --help 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'AC8' <<<"$help"; then
  ok "--help exits 0"
else
  bad "--help exits 0" "exit $rc"$'\n'"$help"
fi

run_script() {
  PATH="$stubs" CHAOS_NODE_ROOT="$1" /bin/bash "$script"
}
unmarked="$tmp/unmarked"
secret="$unmarked/etc/ethswarm/credentials/jwt"
mkdir -p "$(dirname "$secret")"
printf '%s\n' 'keep-this-secret' >"$secret"
out=$(run_script "$unmarked" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'refuses to delete' <<<"$out" \
  && [[ $(cat "$secret") == keep-this-secret ]]; then
  ok "an unmarked production path exits 2 and is not deleted"
else
  bad "an unmarked production path exits 2 and is not deleted" "exit $rc"$'\n'"$out"
fi
marked_root="$tmp/marked-run"
marked_secret="$marked_root/etc/ethswarm/credentials/jwt"
mkdir -p "$(dirname "$marked_secret")"
printf '%s\n' 'keep-this-secret' >"$marked_secret"
printf '%s\n' 'chaos fixture' >"$marked_root/etc/ethswarm/.chaos-fixture"
out=$(run_script "$marked_root" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" \
  && ! grep -Fq 'refuses to delete' <<<"$out" \
  && [[ $(cat "$marked_secret") == keep-this-secret ]]; then
  ok "a marked tree proceeds past the host check"
else
  bad "a marked tree proceeds past the host check" "exit $rc"$'\n'"$out"
fi
out=$(run_script "$tmp/absent" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 2 ]] && grep -Fq 'missing kurtosis' <<<"$out" \
  && ! grep -Fq 'refuses to delete' <<<"$out"; then
  ok "an empty host proceeds past the host check"
else
  bad "an empty host proceeds past the host check" "exit $rc"$'\n'"$out"
fi

# Evaluator: a passing archive prints the criteria table and exits 0.
write_run() {
  local dir=$1 name=$2 peers=$3 goodbye=$4 lag=$5
  local epochs=1
  [[ $name == 2epoch-* ]] && epochs=2
  mkdir -p "$dir/$name"
  python3 - "$dir/$name" "$peers" "$goodbye" "$lag" "$epochs" <<'PY'
import json, sys
from pathlib import Path
dest, peers, goodbye, lag, epochs = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
slot_secs, slots = 12, 32
epoch_secs = slot_secs * slots
kill_at = 1_000_000.0
restart = kill_at + epochs * epoch_secs
(dest / "timing.json").write_text(json.dumps({
    "epochs": epochs,
    "slot_secs": slot_secs,
    "slots_per_epoch": slots,
    "kill_at": kill_at,
    "restart_issued_at": restart,
}) + "\n", encoding="utf-8")
rows = []
for i in range(epochs * slots):
    rows.append({
        "phase": "outage",
        "slot": i,
        "sampled_at": kill_at + i * slot_secs,
        "peers": peers,
        "pre_fault_peers": 10,
        "goodbye3": goodbye,
        "is_syncing": True,
        "head_lag": 8,
    })
for i in range(2 * slots):
    rows.append({
        "phase": "recover",
        "slot": epochs * slots + i,
        "sampled_at": restart + i * slot_secs,
        "peers": peers,
        "pre_fault_peers": 10,
        "goodbye3": goodbye,
        "is_syncing": False,
        "head_lag": lag,
    })
with (dest / "samples.jsonl").open("w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
PY
  printf '%s\n' '{"message":"peer connected"}' >"$dir/$name/churn.log"
}

# Issue 1618: one 2 epochs + 1 slot run. Goodbye or is_syncing. Peer recovery
# starts when head lag is at most 2 slots.
write_plus_slot() {
  local dir=$1 peers_outage=$2 goodbye=$3 syncing=$4 peers_recover=$5 lag_recover=$6
  local recover_delay_slots=${7:-0}
  mkdir -p "$dir/2epoch1slot"
  python3 - "$dir/2epoch1slot" "$peers_outage" "$goodbye" "$syncing" "$peers_recover" "$lag_recover" "$recover_delay_slots" <<'PY'
import json, sys
from pathlib import Path
dest = Path(sys.argv[1])
peers_outage, goodbye, peers_recover, lag_recover, delay = (
    int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[5]), int(sys.argv[6]), int(sys.argv[7])
)
syncing = sys.argv[4] == "1"
slot_secs, slots = 12, 32
outage_slots = 2 * slots + 1
kill_at = 1_000_000.0
restart = kill_at + outage_slots * slot_secs
(dest / "timing.json").write_text(json.dumps({
    "epochs": 2,
    "extra_slots": 1,
    "outage_slots": outage_slots,
    "slot_secs": slot_secs,
    "slots_per_epoch": slots,
    "kill_at": kill_at,
    "restart_issued_at": restart,
}) + "\n", encoding="utf-8")
rows = []
for i in range(outage_slots):
    rows.append({
        "phase": "outage",
        "slot": i,
        "sampled_at": kill_at + i * slot_secs,
        "peers": peers_outage,
        "pre_fault_peers": 10,
        "goodbye3": goodbye,
        "is_syncing": syncing,
        "head_lag": 8,
    })
# Catch-up samples keep lag above 2. Then the node is at head.
for i in range(delay):
    rows.append({
        "phase": "recover",
        "slot": outage_slots + i,
        "sampled_at": restart + i * slot_secs,
        "peers": peers_outage,
        "pre_fault_peers": 10,
        "goodbye3": goodbye,
        "is_syncing": syncing,
        "head_lag": 8,
    })
head_at = restart + delay * slot_secs
for i in range(2 * slots + 1):
    rows.append({
        "phase": "recover",
        "slot": outage_slots + delay + i,
        "sampled_at": head_at + i * slot_secs,
        "peers": peers_recover,
        "pre_fault_peers": 10,
        "goodbye3": goodbye,
        "is_syncing": False,
        "head_lag": lag_recover,
    })
with (dest / "samples.jsonl").open("w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
PY
  printf '%s\n' '{"message":"peer connected"}' >"$dir/2epoch1slot/churn.log"
}

pass_dir="$tmp/pass"
mkdir -p "$pass_dir"
printf '%s\n' 'abc123' >"$pass_dir/sha"
for name in 1epoch-1 1epoch-2 2epoch-1 2epoch-2; do
  write_run "$pass_dir" "$name" 10 0 1
done
write_plus_slot "$pass_dir" 4 0 1 10 1 4
out=$(python3 -I "$eval_py" "$pass_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'criteria' <<<"$out" && grep -Fq 'PASS' <<<"$out" \
  && grep -Fq 'abc123' <<<"$out"; then
  ok "the evaluator passes a complete archive and prints the table"
else
  bad "the evaluator passes a complete archive and prints the table" "exit $rc"$'\n'"$out"
fi

fail_dir="$tmp/fail-peers"
mkdir -p "$fail_dir"
printf '%s\n' 'abc123' >"$fail_dir/sha"
for name in 1epoch-1 1epoch-2 2epoch-1 2epoch-2; do
  write_run "$fail_dir" "$name" 10 0 1
done
write_run "$fail_dir" "1epoch-1" 8 0 1
write_plus_slot "$fail_dir" 4 0 1 10 1 4
out=$(python3 -I "$eval_py" "$fail_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when peer count drops below 90 percent"
else
  bad "the evaluator fails when peer count drops below 90 percent" "exit $rc"$'\n'"$out"
fi

g_dir="$tmp/fail-goodbye"
mkdir -p "$g_dir"
printf '%s\n' 'abc123' >"$g_dir/sha"
for name in 1epoch-1 1epoch-2 2epoch-1 2epoch-2; do
  write_run "$g_dir" "$name" 10 0 1
done
write_run "$g_dir" "2epoch-1" 10 1 1
write_plus_slot "$g_dir" 4 0 1 10 1 4
out=$(python3 -I "$eval_py" "$g_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when a run sends Goodbye reason 3"
else
  bad "the evaluator fails when a run sends Goodbye reason 3" "exit $rc"$'\n'"$out"
fi

lag_dir="$tmp/fail-lag"
mkdir -p "$lag_dir"
printf '%s\n' 'abc123' >"$lag_dir/sha"
for name in 1epoch-1 1epoch-2 2epoch-1 2epoch-2; do
  write_run "$lag_dir" "$name" 10 0 1
done
write_run "$lag_dir" "2epoch-2" 10 0 5
write_plus_slot "$lag_dir" 4 0 1 10 1 4
out=$(python3 -I "$eval_py" "$lag_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when head lag stays above 2 slots"
else
  bad "the evaluator fails when head lag stays above 2 slots" "exit $rc"$'\n'"$out"
fi

# --eval-only runs the evaluator on an archive and does not start Kurtosis.
out=$(bash "$script" --eval-only "$pass_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'PASS' <<<"$out"; then
  ok "--eval-only prints the passing table"
else
  bad "--eval-only prints the passing table" "exit $rc"$'\n'"$out"
fi

# P0-1: slot timing comes from /eth/v1/config/spec, not from config.yaml.
spec_main="$tmp/spec-mainnet.json"
printf '%s\n' '{"data":{"SLOTS_PER_EPOCH":"32","SECONDS_PER_SLOT":"12"}}' >"$spec_main"
out=$(CHAOS_LIB_ONLY=1 CHAOS_SCRIPT="$script" CHAOS_SPEC="$spec_main" bash -c 'set --; source "$CHAOS_SCRIPT"; slot_seconds "$CHAOS_SPEC"' 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 && $out == "12 32" ]]; then
  ok "slot_seconds reads 12 s slots and 32 slots per epoch from the spec"
else
  bad "slot_seconds reads 12 s slots and 32 slots per epoch from the spec" "exit $rc"$'\n'"$out"
fi
spec_ms="$tmp/spec-ms.json"
printf '%s\n' '{"data":{"SLOTS_PER_EPOCH":"32","SLOT_DURATION_MS":"12000"}}' >"$spec_ms"
out=$(CHAOS_LIB_ONLY=1 CHAOS_SCRIPT="$script" CHAOS_SPEC="$spec_ms" bash -c 'set --; source "$CHAOS_SCRIPT"; slot_seconds "$CHAOS_SPEC"' 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 && $out == "12 32" ]]; then
  ok "slot_seconds reads SLOT_DURATION_MS from the spec"
else
  bad "slot_seconds reads SLOT_DURATION_MS from the spec" "exit $rc"$'\n'"$out"
fi
cfg_no_slots="$tmp/config.yaml"
printf '%s\n' 'SLOT_DURATION_MS: 12000' 'SECONDS_PER_SLOT: 12' >"$cfg_no_slots"
out=$(CHAOS_LIB_ONLY=1 CHAOS_SCRIPT="$script" CHAOS_SPEC="$cfg_no_slots" bash -c 'set --; source "$CHAOS_SCRIPT"; slot_seconds "$CHAOS_SPEC"' 2>&1) && rc=0 || rc=$?
if [[ $rc -ne 0 ]] && grep -Fq 'spec' <<<"$out"; then
  ok "slot_seconds rejects a config.yaml that has no SLOTS_PER_EPOCH"
else
  bad "slot_seconds rejects a config.yaml that has no SLOTS_PER_EPOCH" "exit $rc"$'\n'"$out"
fi

# P0-4: chaos.yaml uses mainnet timing. Any other timing exits non-zero.
if python3 - "$args" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
preset = (doc.get("network_params") or {}).get("preset")
if preset != "mainnet":
    raise SystemExit(f"preset is {preset!r}")
PY
then
  ok "chaos.yaml sets preset mainnet"
else
  bad "chaos.yaml sets preset mainnet"
fi
out=$(CHAOS_LIB_ONLY=1 CHAOS_SCRIPT="$script" bash -c 'set --; source "$CHAOS_SCRIPT"; require_mainnet_timing 12 32' 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]]; then
  ok "require_mainnet_timing accepts 12 s slots and 32 slots per epoch"
else
  bad "require_mainnet_timing accepts 12 s slots and 32 slots per epoch" "exit $rc"$'\n'"$out"
fi
out=$(CHAOS_LIB_ONLY=1 CHAOS_SCRIPT="$script" bash -c 'set --; source "$CHAOS_SCRIPT"; require_mainnet_timing 6 8' 2>&1) && rc=0 || rc=$?
if [[ $rc -ne 0 ]] && grep -Fq 'mainnet' <<<"$out"; then
  ok "require_mainnet_timing exits non-zero for minimal-preset timing"
else
  bad "require_mainnet_timing exits non-zero for minimal-preset timing" "exit $rc"$'\n'"$out"
fi

# P0-2 and P0-3: rendered configs carry the checkpoint, the p2p link and the API grants.
id_stub="$tmp/idbin"
mkdir -p "$id_stub"
cat >"$id_stub/id" <<'EOF'
#!/usr/bin/env bash
case ${1:-} in
  -u|-g) echo 1001 ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$id_stub/id"
cfg_dir="$tmp/cfg"
mkdir -p "$cfg_dir"
ws="0x$(printf 'ab%.0s' {1..32}):3"
out=$(PATH="$id_stub:$PATH" CHAOS_LIB_ONLY=1 CHAOS_CFG_DIR="$cfg_dir" CHAOS_SCRIPT="$script" CHAOS_WS="$ws" bash -c '
  set --
  source "$CHAOS_SCRIPT"
  write_configs "http://127.0.0.1:18551" "\"/ip4/127.0.0.1/tcp/9000/p2p/peer\"" "\"enr:abc\"" "$CHAOS_WS"
  write_anchor_fetch "http://172.18.0.2:4000" "http://172.18.0.3:4000"
' 2>&1) && rc=0 || rc=$?
sync_toml="$cfg_dir/cl-sync.toml"
api_toml="$cfg_dir/cl-api.toml"
p2p_toml="$cfg_dir/cl-p2p.toml"
anchor="$cfg_dir/anchor-fetch.toml"
if [[ $rc -eq 0 ]] && grep -Fq "ws_checkpoint = \"$ws\"" "$sync_toml" \
  && grep -Fq 'checkpoint_config = "/etc/ethswarm/anchor-fetch.toml"' "$sync_toml"; then
  ok "rendered [sync] names ws_checkpoint and checkpoint_config"
else
  bad "rendered [sync] names ws_checkpoint and checkpoint_config" "exit $rc"$'\n'"$out"$'\n'"$(cat "$sync_toml" 2>/dev/null || true)"
fi
if [[ -f $anchor ]] && grep -Fq 'allow_insecure_http = true' "$anchor" \
  && grep -Fq 'url = "http://172.18.0.2:4000"' "$anchor" \
  && grep -Fq 'url = "http://172.18.0.3:4000"' "$anchor"; then
  ok "rendered anchor-fetch.toml names two distinct provider hosts"
else
  bad "rendered anchor-fetch.toml names two distinct provider hosts" "$(cat "$anchor" 2>/dev/null || true)"
fi
if grep -Fq 'p2p_socket = "/run/ethswarm/cl-p2p/cl-p2p.sock"' "$api_toml" \
  && grep -Fq 'p2p_uid = 1001' "$api_toml"; then
  ok "rendered [api] names p2p_socket and p2p_uid"
else
  bad "rendered [api] names p2p_socket and p2p_uid" "$(cat "$api_toml" 2>/dev/null || true)"
fi
if grep -Fq 'cl-api = 1001' "$p2p_toml" \
  && grep -Fq '"/ethswarm.p2p.v1.NetworkService/GetNodeIdentity" = ["cl-api"]' "$p2p_toml" \
  && grep -Fq '"/ethswarm.p2p.v1.NetworkService/ListNodePeers" = ["cl-api"]' "$p2p_toml"; then
  ok "rendered cl-p2p.toml grants GetNodeIdentity and ListNodePeers to cl-api"
else
  bad "rendered cl-p2p.toml grants GetNodeIdentity and ListNodePeers to cl-api" "$(cat "$p2p_toml" 2>/dev/null || true)"
fi

# P0-5: the evaluator requires both phases, a tight outage window, and recovery within 2 epochs.
# The passing archive must carry timestamps and timing.json after the evaluator change.
for name in 1epoch-1 1epoch-2 2epoch-1 2epoch-2; do
  write_run "$pass_dir" "$name" 10 0 1
done
write_plus_slot "$pass_dir" 4 0 1 10 1 4
out=$(python3 -I "$eval_py" "$pass_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq 'PASS' <<<"$out"; then
  ok "the evaluator passes a timed archive with both phases"
else
  bad "the evaluator passes a timed archive with both phases" "exit $rc"$'\n'"$out"
fi

phase_dir="$tmp/fail-phase"
mkdir -p "$phase_dir"
printf '%s\n' 'abc123' >"$phase_dir/sha"
for name in 1epoch-1 1epoch-2 2epoch-1 2epoch-2; do
  write_run "$phase_dir" "$name" 10 0 1
done
write_plus_slot "$phase_dir" 4 0 1 10 1 4
python3 - "$phase_dir/1epoch-1/samples.jsonl" <<'PY'
import json, sys
path = sys.argv[1]
rows = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
rows = [row for row in rows if row.get("phase") != "outage"]
with open(path, "w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
PY
out=$(python3 -I "$eval_py" "$phase_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when a run has no outage samples"
else
  bad "the evaluator fails when a run has no outage samples" "exit $rc"$'\n'"$out"
fi

drift_dir="$tmp/fail-drift"
mkdir -p "$drift_dir"
printf '%s\n' 'abc123' >"$drift_dir/sha"
for name in 1epoch-1 1epoch-2 2epoch-1 2epoch-2; do
  write_run "$drift_dir" "$name" 10 0 1
done
write_plus_slot "$drift_dir" 4 0 1 10 1 4
python3 - "$drift_dir/2epoch-1/timing.json" <<'PY'
import json, sys
path = sys.argv[1]
doc = json.load(open(path, encoding="utf-8"))
doc["restart_issued_at"] = doc["kill_at"] + 2 * 32 * 12 + 30
json.dump(doc, open(path, "w", encoding="utf-8"))
PY
out=$(python3 -I "$eval_py" "$drift_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when a 2-epoch outage drifts past 2 epochs"
else
  bad "the evaluator fails when a 2-epoch outage drifts past 2 epochs" "exit $rc"$'\n'"$out"
fi

late_dir="$tmp/fail-late"
mkdir -p "$late_dir"
printf '%s\n' 'abc123' >"$late_dir/sha"
for name in 1epoch-1 1epoch-2 2epoch-1 2epoch-2; do
  write_run "$late_dir" "$name" 10 0 1
done
write_plus_slot "$late_dir" 4 0 1 10 1 4
python3 - "$late_dir/1epoch-2/samples.jsonl" "$late_dir/1epoch-2/timing.json" <<'PY'
import json, sys
samples, timing = sys.argv[1], sys.argv[2]
doc = json.load(open(timing, encoding="utf-8"))
deadline = doc["restart_issued_at"] + 2 * doc["slots_per_epoch"] * doc["slot_secs"]
rows = [json.loads(line) for line in open(samples, encoding="utf-8") if line.strip()]
for row in rows:
    if row.get("phase") == "recover":
        row["head_lag"] = 5 if row["sampled_at"] <= deadline else 1
        if row["sampled_at"] <= deadline:
            row["head_lag"] = 5
with open(samples, "w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
# One recover sample after the 2-epoch deadline has lag 1. Recovery inside the window stays above 2.
rows[-1]["sampled_at"] = deadline + 12
rows[-1]["head_lag"] = 1
with open(samples, "w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
PY
out=$(python3 -I "$eval_py" "$late_dir" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when head lag recovers after 2 epochs"
else
  bad "the evaluator fails when head lag recovers after 2 epochs" "exit $rc"$'\n'"$out"
fi

if grep -Fq 'restart_issued_at' "$script" && grep -Fq 'kill_at' "$script" \
  && grep -Fq 'sleep_until' "$script"; then
  ok "the script records kill_at and restart_issued_at and sleeps until each slot deadline"
else
  bad "the script records kill_at and restart_issued_at and sleeps until each slot deadline"
fi

# P0-6: Goodbye counts and archived logs start at a journal mark taken before the kill.
jstub="$tmp/jbin"
mkdir -p "$jstub"
jlog="$tmp/journalctl.args"
cat >"$jstub/journalctl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$jlog"
if [[ " \$* " == *" --show-cursor "* ]]; then
  echo '-- cursor: s=chaos-cursor'
  exit 0
fi
echo '{"fields":{"message":"goodbye_sent","reason":3}}'
EOF
chmod +x "$jstub/journalctl"
: >"$jlog"
out=$(PATH="$jstub:$PATH" CHAOS_LIB_ONLY=1 CHAOS_SCRIPT="$script" bash -c '
  set --
  source "$CHAOS_SCRIPT"
  mark=$(journal_mark)
  goodbye3_count "$mark"
  journal_export "$mark"
' 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq -- '--after-cursor s=chaos-cursor' "$jlog" \
  && grep -Fq -- '--show-cursor' "$jlog"; then
  ok "goodbye3_count and the log export use the journal cursor of this run"
else
  bad "goodbye3_count and the log export use the journal cursor of this run" "exit $rc"$'\n'"$out"$'\n'"$(cat "$jlog")"
fi

# P0-2: the checkpoint comes from states/finalized, and a zero root is refused.
cstub="$tmp/cbin"
mkdir -p "$cstub"
clog="$tmp/curl.log"
zero_root="0x$(printf '0%.0s' {1..64})"
good_root="0x$(printf 'ab%.0s' {1..32})"
cat >"$cstub/curl" <<EOF
#!/usr/bin/env bash
url=\${@: -1}
printf '%s\n' "\$url" >>"$clog"
if [[ \$url == *states/finalized/finality_checkpoints ]]; then
  root=\${CHAOS_TEST_ROOT:-$good_root}
  printf '{"data":{"finalized":{"epoch":"3","root":"%s"}}}\n' "\$root"
  exit 0
fi
echo "unexpected URL \$url" >&2
exit 1
EOF
chmod +x "$cstub/curl"
: >"$clog"
out=$(PATH="$cstub:$PATH" CHAOS_LIB_ONLY=1 CHAOS_SCRIPT="$script" bash -c '
  set --
  source "$CHAOS_SCRIPT"
  finalized_of "http://127.0.0.1:4000"
' 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 && $out == "3 $good_root" ]] \
  && grep -Fq '/eth/v1/beacon/states/finalized/finality_checkpoints' "$clog" \
  && ! grep -Fq '/eth/v1/beacon/states/head/finality_checkpoints' "$clog"; then
  ok "finalized_of queries states/finalized/finality_checkpoints"
else
  bad "finalized_of queries states/finalized/finality_checkpoints" "exit $rc"$'\n'"$out"$'\n'"$(cat "$clog")"
fi
: >"$clog"
out=$(PATH="$cstub:$PATH" CHAOS_TEST_ROOT="$zero_root" CHAOS_LIB_ONLY=1 CHAOS_SCRIPT="$script" bash -c '
  set --
  source "$CHAOS_SCRIPT"
  finalized_of "http://127.0.0.1:4000"
' 2>&1) && rc=0 || rc=$?
if [[ $rc -ne 0 ]] && grep -Fq 'zero' <<<"$out"; then
  ok "finalized_of rejects a zero finalized root"
else
  bad "finalized_of rejects a zero finalized root" "exit $rc"$'\n'"$out"
fi

# N-1: a zero root on the first polls must not abort the checkpoint wait.
nstub="$tmp/nbin"
mkdir -p "$nstub"
ncount="$tmp/curl.count"
printf '%s\n' 0 >"$ncount"
cat >"$nstub/curl" <<EOF
#!/usr/bin/env bash
url=\${@: -1}
n=\$(cat "$ncount")
n=\$((n + 1))
printf '%s\n' "\$n" >"$ncount"
if [[ \$url != *states/finalized/finality_checkpoints ]]; then
  echo "unexpected URL \$url" >&2
  exit 1
fi
if [[ \$n -le 4 ]]; then
  printf '{"data":{"finalized":{"epoch":"0","root":"%s"}}}\n' "$zero_root"
else
  printf '{"data":{"finalized":{"epoch":"3","root":"%s"}}}\n' "$good_root"
fi
EOF
cat >"$nstub/sleep" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$nstub/curl" "$nstub/sleep"
out=$(PATH="$nstub:$PATH" CHAOS_LIB_ONLY=1 CHAOS_SCRIPT="$script" bash -c '
  set -euo pipefail
  set --
  source "$CHAOS_SCRIPT"
  wait_checkpoint "http://127.0.0.1:4000" "http://127.0.0.1:4001"
' 2>"$tmp/wait.err") && rc=0 || rc=$?
if [[ $rc -eq 0 && $out == "$good_root:3" ]]; then
  ok "the checkpoint wait continues past a zero root and returns the later checkpoint"
else
  bad "the checkpoint wait continues past a zero root and returns the later checkpoint" "exit $rc"$'\n'"$out"$'\n'"$(cat "$tmp/wait.err")"
fi

# Issue 1618: one 2 epochs + 1 slot run. Goodbye or is_syncing. Peer recovery
# starts when head lag is at most 2 slots.
write_four() {
  local dir=$1
  local name
  mkdir -p "$dir"
  printf '%s\n' 'abc123' >"$dir/sha"
  for name in 1epoch-1 1epoch-2 2epoch-1 2epoch-2; do
    write_run "$dir" "$name" 10 0 1
  done
}

plus_pass="$tmp/plus-pass"
write_four "$plus_pass"
write_plus_slot "$plus_pass" 4 0 1 10 1 4
out=$(python3 -I "$eval_py" "$plus_pass" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq '2epoch1slot' <<<"$out" && grep -Fq 'PASS' <<<"$out" \
  && grep -Fq 'abc123' <<<"$out"; then
  ok "the evaluator passes a 2 epochs + 1 slot run that reports is_syncing and recovers peers"
else
  bad "the evaluator passes a 2 epochs + 1 slot run that reports is_syncing and recovers peers" "exit $rc"$'\n'"$out"
fi

plus_goodbye="$tmp/plus-goodbye"
write_four "$plus_goodbye"
write_plus_slot "$plus_goodbye" 4 1 0 10 1 4
out=$(python3 -I "$eval_py" "$plus_goodbye" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 0 ]] && grep -Fq '2epoch1slot' <<<"$out" && grep -Fq 'PASS' <<<"$out"; then
  ok "the evaluator passes a 2 epochs + 1 slot run that sends Goodbye"
else
  bad "the evaluator passes a 2 epochs + 1 slot run that sends Goodbye" "exit $rc"$'\n'"$out"
fi

plus_neither="$tmp/plus-neither"
write_four "$plus_neither"
write_plus_slot "$plus_neither" 10 0 0 10 1 0
out=$(python3 -I "$eval_py" "$plus_neither" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails a 2 epochs + 1 slot run with no Goodbye and is_syncing false"
else
  bad "the evaluator fails a 2 epochs + 1 slot run with no Goodbye and is_syncing false" "exit $rc"$'\n'"$out"
fi

plus_peers="$tmp/plus-peers"
write_four "$plus_peers"
write_plus_slot "$plus_peers" 4 0 1 8 1 2
out=$(python3 -I "$eval_py" "$plus_peers" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when peers stay below 90 percent after the node returns to head"
else
  bad "the evaluator fails when peers stay below 90 percent after the node returns to head" "exit $rc"$'\n'"$out"
fi

plus_late="$tmp/plus-late"
write_four "$plus_late"
write_plus_slot "$plus_late" 4 0 1 8 1 2
python3 - "$plus_late/2epoch1slot/samples.jsonl" "$plus_late/2epoch1slot/timing.json" <<'PY'
import json, sys
samples, timing = sys.argv[1], sys.argv[2]
doc = json.load(open(timing, encoding="utf-8"))
rows = [json.loads(line) for line in open(samples, encoding="utf-8") if line.strip()]
head_at = None
for row in rows:
    if row.get("phase") == "recover" and row.get("head_lag", 99) <= 2:
        head_at = row["sampled_at"]
        break
deadline = head_at + 2 * doc["slots_per_epoch"] * doc["slot_secs"]
for row in rows:
    if row.get("phase") == "recover" and row["sampled_at"] <= deadline:
        row["peers"] = 8
rows[-1]["sampled_at"] = deadline + 12
rows[-1]["peers"] = 10
rows[-1]["head_lag"] = 1
with open(samples, "w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
PY
out=$(python3 -I "$eval_py" "$plus_late" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when peers recover after 2 epochs of the node returning to head"
else
  bad "the evaluator fails when peers recover after 2 epochs of the node returning to head" "exit $rc"$'\n'"$out"
fi

plus_missing="$tmp/plus-missing"
write_four "$plus_missing"
out=$(python3 -I "$eval_py" "$plus_missing" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails an archive that has no 2 epochs + 1 slot run"
else
  bad "the evaluator fails an archive that has no 2 epochs + 1 slot run" "exit $rc"$'\n'"$out"
fi

plus_churn="$tmp/plus-churn"
write_four "$plus_churn"
write_plus_slot "$plus_churn" 4 0 1 10 1 4
: >"$plus_churn/2epoch1slot/churn.log"
out=$(python3 -I "$eval_py" "$plus_churn" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when the 2 epochs + 1 slot run has an empty churn log"
else
  bad "the evaluator fails when the 2 epochs + 1 slot run has an empty churn log" "exit $rc"$'\n'"$out"
fi

if grep -Fq 'run_outage 2epoch1slot' "$script" && grep -Fq 'SLOTS_PER_EPOCH' "$script"; then
  ok "the script runs the 2 epochs + 1 slot outage"
else
  bad "the script runs the 2 epochs + 1 slot outage"
fi

plus_short="$tmp/plus-short"
write_four "$plus_short"
write_plus_slot "$plus_short" 4 0 1 10 1 4
python3 - "$plus_short/2epoch1slot/timing.json" <<'PY'
import json, sys
path = sys.argv[1]
doc = json.load(open(path, encoding="utf-8"))
doc["restart_issued_at"] = doc["kill_at"] + 64 * 12
doc["outage_slots"] = 64
json.dump(doc, open(path, "w", encoding="utf-8"))
PY
out=$(python3 -I "$eval_py" "$plus_short" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails a 64-slot outage that is not 2 epochs + 1 slot"
else
  bad "the evaluator fails a 64-slot outage that is not 2 epochs + 1 slot" "exit $rc"$'\n'"$out"
fi

plus_recover_goodbye="$tmp/plus-recover-goodbye"
write_four "$plus_recover_goodbye"
write_plus_slot "$plus_recover_goodbye" 4 0 0 10 1 4
python3 - "$plus_recover_goodbye/2epoch1slot/samples.jsonl" <<'PY'
import json, sys
path = sys.argv[1]
rows = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
for row in rows:
    if row.get("phase") == "outage":
        row["goodbye3"] = 0
        row["is_syncing"] = False
    if row.get("phase") == "recover":
        row["goodbye3"] = 1
        row["is_syncing"] = False
with open(path, "w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
PY
out=$(python3 -I "$eval_py" "$plus_recover_goodbye" 2>&1) && rc=0 || rc=$?
if [[ $rc -eq 1 ]] && grep -Fq 'FAIL' <<<"$out"; then
  ok "the evaluator fails when Goodbye reason 3 appears only during recover"
else
  bad "the evaluator fails when Goodbye reason 3 appears only during recover" "exit $rc"$'\n'"$out"
fi

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
